use crate::config::DepsAuditConfig;
use crate::models::Severity;
use anyhow::Result;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DepIssue {
    pub ecosystem: String,
    pub file: PathBuf,
    pub package: Option<String>,
    pub kind: String,
    pub severity: Severity,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DepsAuditReport {
    pub manifests_found: usize,
    pub lockfiles_audited: usize,
    pub packages_checked: usize,
    pub issues: Vec<DepIssue>,
}

const KNOWN_RISKY_PACKAGES: &[&str] = &[
    "request",
    "event-stream",
    "node-uuid",
    "colors",
    "faker",
    "tslint",
];

pub fn run_deps_audit(root: &Path, cfg: &DepsAuditConfig) -> Result<DepsAuditReport> {
    let mut manifests_found = 0usize;
    let mut lockfiles_audited = 0usize;
    let mut packages_checked = 0usize;
    let mut issues = Vec::new();

    let manifests = discover_manifests(root, 4);

    for manifest in manifests {
        let dir = manifest.parent().unwrap_or(root);
        let file_name = manifest.file_name().and_then(|n| n.to_str()).unwrap_or("");

        match file_name {
            "composer.json" => {
                manifests_found += 1;
                audit_composer(dir, &manifest, cfg, &mut lockfiles_audited, &mut packages_checked, &mut issues);
            }
            "package.json" => {
                manifests_found += 1;
                audit_npm(dir, &manifest, cfg, &mut lockfiles_audited, &mut packages_checked, &mut issues);
            }
            "Cargo.toml" => {
                manifests_found += 1;
                audit_cargo(dir, &manifest, cfg, &mut lockfiles_audited, &mut packages_checked, &mut issues);
            }
            "pubspec.yaml" => {
                manifests_found += 1;
                audit_pubspec(dir, &manifest, cfg, &mut lockfiles_audited, &mut packages_checked, &mut issues);
            }
            _ if file_name.ends_with(".csproj") => {
                manifests_found += 1;
                audit_dotnet(dir, &manifest, cfg, &mut lockfiles_audited, &mut issues);
            }
            "pom.xml" => {
                manifests_found += 1;
                audit_text_manifest("java/maven", &manifest, cfg, &mut issues);
            }
            "build.gradle" | "build.gradle.kts" => {
                manifests_found += 1;
                audit_gradle(dir, &manifest, cfg, &mut lockfiles_audited, &mut issues);
            }
            _ => {}
        }
    }

    print_report(manifests_found, lockfiles_audited, packages_checked, &issues);
    Ok(DepsAuditReport {
        manifests_found,
        lockfiles_audited,
        packages_checked,
        issues,
    })
}

fn discover_manifests(root: &Path, max_depth: usize) -> Vec<PathBuf> {
    let mut results = Vec::new();
    walk_manifests(root, 0, max_depth, &mut results);
    results
}

fn walk_manifests(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
    if depth > max_depth {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if matches!(
                name.as_str(),
                ".git" | "node_modules" | "vendor" | "target" | "build" | "dist" | ".dart_tool" | "bin" | "obj"
            ) {
                continue;
            }
            walk_manifests(&path, depth + 1, max_depth, out);
        } else if path.is_file()
            && (matches!(
                name.as_str(),
                "composer.json"
                    | "package.json"
                    | "Cargo.toml"
                    | "pubspec.yaml"
                    | "pom.xml"
                    | "build.gradle"
                    | "build.gradle.kts"
            ) || name.ends_with(".csproj"))
        {
            out.push(path);
        }
        }
    }


fn audit_composer(
    dir: &Path,
    manifest: &Path,
    cfg: &DepsAuditConfig,
    lockfiles_audited: &mut usize,
    packages_checked: &mut usize,
    issues: &mut Vec<DepIssue>,
) {
    let lock_path = dir.join("composer.lock");
    if !lock_path.is_file() {
        push_missing_lock(cfg, "laravel/php", manifest, &lock_path, issues);
        return;
    }

    *lockfiles_audited += 1;
    let Ok(content) = fs::read_to_string(&lock_path) else {
        return;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&content) else {
        return;
    };

    for section in ["packages", "packages-dev"] {
        if let Some(arr) = json.get(section).and_then(|v| v.as_array()) {
            for pkg in arr {
                *packages_checked += 1;
                let name = pkg.get("name").and_then(|v| v.as_str()).unwrap_or("unknown");
                check_package_risk("laravel/php", &lock_path, name, cfg, issues);

                if let Some(licenses) = pkg.get("license").and_then(|v| v.as_array()) {
                    for lic in licenses.iter().filter_map(|v| v.as_str()) {
                        check_license_policy("laravel/php", &lock_path, Some(name), lic, cfg, issues);
                    }
                }
            }
        }
    }
}

fn audit_npm(
    dir: &Path,
    manifest: &Path,
    cfg: &DepsAuditConfig,
    lockfiles_audited: &mut usize,
    packages_checked: &mut usize,
    issues: &mut Vec<DepIssue>,
) {
 if let Ok(raw) = fs::read_to_string(manifest)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        if let Some(lic) = val.get("license").and_then(|v| v.as_str()) {
            check_license_policy("node/react", manifest, None, lic, cfg, issues);
        }
        for section in ["dependencies", "devDependencies"] {
            if let Some(obj) = val.get(section).and_then(|v| v.as_object()) {
                for (pkg, ver) in obj {
                    let v_str = ver.as_str().unwrap_or("");
                    if v_str.starts_with("file:") || v_str.contains("git+") || v_str == "*" {
                        issues.push(DepIssue {
                            ecosystem: "node/react".into(),
                            file: manifest.to_path_buf(),
                            package: Some(pkg.clone()),
                            kind: "unpinned-source".into(),
                            severity: Severity::Medium,
                            message: format!("اعتماد غير مقيد أو محلي في `{pkg}`: {v_str}"),
                        });
                    }
                    check_package_risk("node/react", manifest, pkg, cfg, issues);
                }
            }
        }
    }    let lock_path = dir.join("package-lock.json");
    if !lock_path.is_file() {
        let alt_locks = ["pnpm-lock.yaml", "yarn.lock", "bun.lock"];
        if !alt_locks.iter().any(|f| dir.join(f).is_file()) {
            push_missing_lock(cfg, "node/react", manifest, &lock_path, issues);
        }
        return;
    }

    *lockfiles_audited += 1;
    let Ok(content) = fs::read_to_string(&lock_path) else {
        return;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&content) else {
        return;
    };

    if let Some(packages) = json.get("packages").and_then(|v| v.as_object()) {
        for (pkg_path, meta) in packages {
            if pkg_path.is_empty() {
                continue;
            }
            *packages_checked += 1;
            let pkg_name = pkg_path.split("node_modules/").last().unwrap_or(pkg_path);
            check_package_risk("node/react", &lock_path, pkg_name, cfg, issues);

            if let Some(lic) = meta.get("license").and_then(|v| v.as_str()) {
                check_license_policy("node/react", &lock_path, Some(pkg_name), lic, cfg, issues);
            }
        }
    }
}

fn audit_cargo(
    dir: &Path,
    manifest: &Path,
    cfg: &DepsAuditConfig,
    lockfiles_audited: &mut usize,
    packages_checked: &mut usize,
    issues: &mut Vec<DepIssue>,
) {
    let lock_path = dir.join("Cargo.lock");
    if !lock_path.is_file() {
        push_missing_lock(cfg, "rust", manifest, &lock_path, issues);
        return;
    }

    *lockfiles_audited += 1;
    let Ok(content) = fs::read_to_string(&lock_path) else {
        return;
    };

    let mut versions_by_crate: HashMap<String, HashSet<String>> = HashMap::new();
    let mut current_name: Option<String> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            current_name = None;
        } else if let Some(rest) = trimmed.strip_prefix("name = ") {
            let name = rest.trim_matches('"').to_string();
            *packages_checked += 1;
            check_package_risk("rust", &lock_path, &name, cfg, issues);
            current_name = Some(name);
      } else if let Some(rest) = trimmed.strip_prefix("version = ")
            && let Some(ref name) = current_name
        {
            versions_by_crate
                .entry(name.clone())
                .or_default()
                .insert(rest.trim_matches('"').to_string());
        }
  
    }

    for (crate_name, versions) in versions_by_crate {
        if versions.len() >= 3 {
            issues.push(DepIssue {
                ecosystem: "rust".into(),
                file: lock_path.clone(),
                package: Some(crate_name.clone()),
                kind: "duplicate-versions".into(),
                severity: Severity::Low,
                message: format!(
                    "تكرار إصدارات المكتبة `{crate_name}` ({} نسخ مختلفة في Cargo.lock).",
                    versions.len()
                ),
            });
        }
    }
}

fn audit_pubspec(
    dir: &Path,
    manifest: &Path,
    cfg: &DepsAuditConfig,
    lockfiles_audited: &mut usize,
    packages_checked: &mut usize,
    issues: &mut Vec<DepIssue>,
) {
    let lock_path = dir.join("pubspec.lock");
    if !lock_path.is_file() {
        push_missing_lock(cfg, "flutter/dart", manifest, &lock_path, issues);
        return;
    }

    *lockfiles_audited += 1;
    if let Ok(content) = fs::read_to_string(&lock_path) {
        for line in content.lines() {
            if !line.starts_with(' ') && line.ends_with(':') {
                let pkg = line.trim_end_matches(':').trim();
                if pkg != "packages" {
                    *packages_checked += 1;
                    check_package_risk("flutter/dart", &lock_path, pkg, cfg, issues);
                }
            }
        }
    }
}

fn audit_dotnet(
    dir: &Path,
    manifest: &Path,
    cfg: &DepsAuditConfig,
    lockfiles_audited: &mut usize,
    issues: &mut Vec<DepIssue>,
) {
    let lock_path = dir.join("packages.lock.json");
    if !lock_path.is_file() {
        push_missing_lock(cfg, "dotnet", manifest, &lock_path, issues);
    } else {
        *lockfiles_audited += 1;
    }
    audit_text_manifest("dotnet", manifest, cfg, issues);
}

fn audit_gradle(
    dir: &Path,
    manifest: &Path,
    cfg: &DepsAuditConfig,
    lockfiles_audited: &mut usize,
    issues: &mut Vec<DepIssue>,
) {
    let lock_path = dir.join("gradle.lockfile");
    if !lock_path.is_file() {
        push_missing_lock(cfg, "java/gradle", manifest, &lock_path, issues);
    } else {
        *lockfiles_audited += 1;
    }
    audit_text_manifest("java/gradle", manifest, cfg, issues);
}

fn audit_text_manifest(
    ecosystem: &str,
    manifest: &Path,
    cfg: &DepsAuditConfig,
    issues: &mut Vec<DepIssue>,
) {
    let Ok(content) = fs::read_to_string(manifest) else {
        return;
    };
    for pkg in &cfg.deprecated_packages {
        if content.contains(pkg) {
            issues.push(DepIssue {
                ecosystem: ecosystem.into(),
                file: manifest.to_path_buf(),
                package: Some(pkg.clone()),
                kind: "deprecated-package".into(),
                severity: Severity::High,
                message: format!("إشارة إلى حزمة مهجورة `{pkg}` في {}", manifest.display()),
            });
        }
    }
}

fn push_missing_lock(
    cfg: &DepsAuditConfig,
    ecosystem: &str,
    manifest: &Path,
    lock_path: &Path,
    issues: &mut Vec<DepIssue>,
) {
    if cfg.require_lockfiles {
        issues.push(DepIssue {
            ecosystem: ecosystem.into(),
            file: manifest.to_path_buf(),
            package: None,
            kind: "missing-lockfile".into(),
            severity: Severity::Medium,
            message: format!("ملف القفل مفقود: {}", lock_path.display()),
        });
    }
}

fn check_package_risk(
    ecosystem: &str,
    file: &Path,
    pkg: &str,
    cfg: &DepsAuditConfig,
    issues: &mut Vec<DepIssue>,
) {
    let is_custom_deprecated = cfg
        .deprecated_packages
        .iter()
        .any(|d| d.eq_ignore_ascii_case(pkg));
    let is_known_risky = KNOWN_RISKY_PACKAGES
        .iter()
        .any(|r| r.eq_ignore_ascii_case(pkg));

    if is_custom_deprecated || is_known_risky {
        issues.push(DepIssue {
            ecosystem: ecosystem.into(),
            file: file.to_path_buf(),
            package: Some(pkg.to_string()),
            kind: "risky-package".into(),
            severity: Severity::High,
            message: format!("الحزمة `{pkg}` مصنفة كمهجورة أو عالية الخطورة."),
        });
    }
}

fn check_license_policy(
    ecosystem: &str,
    file: &Path,
    pkg: Option<&str>,
    license: &str,
    cfg: &DepsAuditConfig,
    issues: &mut Vec<DepIssue>,
) {
    let upper = license.to_uppercase();
    for denied in &cfg.denied_licenses {
        if upper.contains(&denied.to_uppercase()) {
            issues.push(DepIssue {
                ecosystem: ecosystem.into(),
                file: file.to_path_buf(),
                package: pkg.map(ToString::to_string),
                kind: "denied-license".into(),
                severity: Severity::Critical,
                message: format!("الترخيص `{license}` محظور بموجب السياسة ({denied})."),
            });
        }
    }

    if !cfg.allowed_licenses.is_empty() {
        let allowed = cfg
            .allowed_licenses
            .iter()
            .any(|a| upper.contains(&a.to_uppercase()));
        if !allowed {
            issues.push(DepIssue {
                ecosystem: ecosystem.into(),
                file: file.to_path_buf(),
                package: pkg.map(ToString::to_string),
                kind: "disallowed-license".into(),
                severity: Severity::Medium,
                message: format!("الترخيص `{license}` خارج قائمة التراخيص المسموحة."),
            });
        }
    }
}

fn print_report(
    manifests: usize,
    lockfiles: usize,
    packages: usize,
    issues: &[DepIssue],
) {
    println!("\n{}", "=== ProjGuard Dependencies Audit ===".cyan().bold());
    println!(
        "Manifests: {} | Lockfiles audited: {} | Packages checked: {}",
        manifests.to_string().yellow().bold(),
        lockfiles.to_string().yellow().bold(),
        packages.to_string().yellow().bold()
    );

    if issues.is_empty() {
        println!("{}", "DEPS AUDIT PASSED: لا توجد مخالفات تبعيات أو تراخيص.".green().bold());
        return;
    }

    println!("{} ({}):", "DEPS AUDIT ISSUES".red().bold(), issues.len());
    for (i, issue) in issues.iter().enumerate() {
        let pkg = issue.package.as_deref().unwrap_or("-");
        println!(
            "  {}. [{}] [{}] ({}) pkg={}: {}",
            i + 1,
            issue.severity.as_str().red(),
            issue.ecosystem,
            issue.kind,
            pkg,
            issue.message
        );
    }
}