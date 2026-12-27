use crate::models::ProjectReport;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspacePackageReport {
    pub name: String,
    pub path: PathBuf,
    pub files: usize,
    pub lines: usize,
    pub secrets_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceReport {
    pub root: PathBuf,
    pub packages: Vec<WorkspacePackageReport>,
}

/// قراءة الملفات المتأثرة في PR عبر git diff
pub fn changed_files_since(root: &Path, diff_spec: &str) -> Result<Vec<PathBuf>> {
    let mut args = vec!["diff", "--name-only", "--diff-filter=ACMR"];
    if diff_spec.contains("..") {
        args.push(diff_spec);
    } else {
        args.push(diff_spec);
        args.push("HEAD");
    }

    let output = Command::new("git")
        .args(&args)
        .current_dir(root)
        .output()
        .context("تعذر تشغيل git diff لقراءة الملفات المتأثرة.")?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        bail!("فشل git diff: {}", err.trim());
    }

    let files = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|rel| root.join(rel))
        .filter(|p| p.is_file())
        .collect();

    Ok(files)
}

/// اكتشاف الحزم/الخدمات الفرعية في Monorepo
pub fn detect_workspaces(root: &Path) -> Vec<(String, PathBuf)> {
    let mut found = Vec::new();
    let group_dirs = ["packages", "apps", "services", "modules"];

    for group in group_dirs {
        let gp = root.join(group);
        if let Ok(entries) = fs::read_dir(&gp) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() && has_manifest(&p) {
                    let name = format!("{group}/{}", entry.file_name().to_string_lossy());
                    found.push((name, p));
                }
            }
        }
    }

    for direct in ["backend", "frontend", "web", "mobile", "api", "cli"] {
        let dp = root.join(direct);
        if dp.is_dir() && has_manifest(&dp) {
            found.push((direct.to_string(), dp));
        }
    }

    if found.is_empty() {
        found.push(("root".to_string(), root.to_path_buf()));
    }

    found
}

fn has_manifest(dir: &Path) -> bool {
    let markers = [
        "Cargo.toml",
        "package.json",
        "composer.json",
        "pubspec.yaml",
        "pom.xml",
        "pyproject.toml",
    ];
    if markers.iter().any(|m| dir.join(m).is_file()) {
        return true;
    }
    fs::read_dir(dir)
        .map(|entries| {
            entries.flatten().any(|e| {
                e.path()
                    .extension()
                    .and_then(|x| x.to_str())
                    .map(|x| x.eq_ignore_ascii_case("csproj"))
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

/// تجميع تقرير المشروع حسب الحزم/الخدمات المكتشفة
pub fn build_workspace_report(root: &Path, report: &ProjectReport) -> WorkspaceReport {
    let workspaces = detect_workspaces(root);
    let mut buckets: BTreeMap<String, WorkspacePackageReport> = BTreeMap::new();

    for (name, path) in &workspaces {
        buckets.insert(
            name.clone(),
            WorkspacePackageReport {
                name: name.clone(),
                path: path.clone(),
                files: 0,
                lines: 0,
                secrets_count: 0,
            },
        );
    }

    for f in &report.top_files {
        let pkg_name = match_workspace(&f.path, &workspaces);
        if let Some(bucket) = buckets.get_mut(&pkg_name) {
            bucket.files += 1;
            bucket.lines += f.lines;
        }
    }

    for s in &report.secrets {
        let pkg_name = match_workspace(&s.file, &workspaces);
        if let Some(bucket) = buckets.get_mut(&pkg_name) {
            bucket.secrets_count += 1;
        }
    }

    WorkspaceReport {
        root: root.to_path_buf(),
        packages: buckets.into_values().collect(),
    }
}

fn match_workspace(file: &Path, workspaces: &[(String, PathBuf)]) -> String {
    let mut best: Option<(usize, &str)> = None;
    for (name, ws_path) in workspaces {
        if file.starts_with(ws_path) {
            let len = ws_path.as_os_str().len();
            if best.map(|(b, _)| len > b).unwrap_or(true) {
                best = Some((len, name.as_str()));
            }
        }
    }
    best.map(|(_, n)| n.to_string())
        .unwrap_or_else(|| "root".to_string())
}