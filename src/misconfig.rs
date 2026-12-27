use crate::models::Severity;
use anyhow::Result;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MisconfigFinding {
    pub file: PathBuf,
    pub line: usize,
    pub rule_id: String,
    pub severity: Severity,
    pub message: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MisconfigReport {
    pub files_scanned: usize,
    pub findings: Vec<MisconfigFinding>,
}

pub fn run_misconfig_scan(root: &Path) -> Result<MisconfigReport> {
    let mut files = Vec::new();
    collect_config_files(root, root, 0, 5, &mut files);

    let mut findings = Vec::new();
    for file in &files {
        let Ok(content) = fs::read_to_string(file) else {
            continue;
        };
        let rel = file.strip_prefix(root).unwrap_or(file);
        let rel_posix = rel.to_string_lossy().replace('\\', "/").to_lowercase();
        let file_name = file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();

        if is_env_prod_file(&file_name, &rel_posix) {
            scan_env_prod(file, &content, &mut findings);
        }

        if is_docker_file(&file_name) {
            scan_dockerfile(file, &content, &mut findings);
        }

        if is_github_workflow(&rel_posix) {
            scan_github_workflow(file, &content, &mut findings);
        }

        if is_cors_candidate(&file_name, &rel_posix) {
            scan_cors(file, &content, &mut findings);
        }
    }

    print_report(files.len(), &findings);
    Ok(MisconfigReport {
        files_scanned: files.len(),
        findings,
    })
}

fn collect_config_files(
    root: &Path,
    dir: &Path,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<PathBuf>,
) {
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
                ".git"
                    | "node_modules"
                    | "vendor"
                    | "target"
                    | "build"
                    | "dist"
                    | ".dart_tool"
                    | "bin"
                    | "obj"
            ) {
                continue;
            }
            collect_config_files(root, &path, depth + 1, max_depth, out);
        } else if path.is_file() {
            let lower = name.to_lowercase();
            let rel = path.strip_prefix(root).unwrap_or(&path);
            let rel_posix = rel.to_string_lossy().replace('\\', "/").to_lowercase();

            if lower.starts_with(".env")
                || lower.starts_with("dockerfile")
                || rel_posix.starts_with(".github/workflows/")
                || matches!(
                    lower.as_str(),
                    "cors.php"
                        | "cors.json"
                        | "appsettings.json"
                        | "appsettings.production.json"
                )
                || lower.ends_with(".config.js")
                || lower.ends_with(".config.ts")
            {
                out.push(path);
            }
        }
    }
}

fn is_env_prod_file(file_name: &str, rel_posix: &str) -> bool {
    if file_name.contains("example")
        || file_name.contains("sample")
        || file_name.contains("template")
    {
        return false;
    }
    file_name.contains("prod")
        || file_name.contains("production")
        || file_name.contains("staging")
        || rel_posix.ends_with("/.env")
}

fn is_docker_file(file_name: &str) -> bool {
    file_name == "dockerfile" || file_name.starts_with("dockerfile.")
}

fn is_github_workflow(rel_posix: &str) -> bool {
    rel_posix.starts_with(".github/workflows/")
        && (rel_posix.ends_with(".yml") || rel_posix.ends_with(".yaml"))
}

fn is_cors_candidate(file_name: &str, rel_posix: &str) -> bool {
    !rel_posix.contains("/test")
        && !rel_posix.contains("/tests")
        && (file_name.contains("cors")
            || file_name.contains("config")
            || file_name.contains("appsettings")
            || file_name.ends_with(".env")
            || file_name.contains(".env."))
}

fn scan_env_prod(file: &Path, content: &str, out: &mut Vec<MisconfigFinding>) {
    for (idx, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let upper = line.to_uppercase();
        let snippet: String = line.chars().take(90).collect();

        if upper.starts_with("APP_DEBUG=") && (upper.contains("=TRUE") || upper.contains("=1")) {
            out.push(MisconfigFinding {
                file: file.to_path_buf(),
                line: idx + 1,
                rule_id: "ENV_DEBUG_ENABLED".into(),
                severity: Severity::Critical,
                message: "تفعيل APP_DEBUG في ملف بيئة إنتاجي/مرحلي.".into(),
                snippet: snippet.clone(),
            });
        }

        if upper.starts_with("DEBUG=") && (upper.contains("=TRUE") || upper.contains("=1")) {
            out.push(MisconfigFinding {
                file: file.to_path_buf(),
                line: idx + 1,
                rule_id: "DEBUG_FLAG_ENABLED".into(),
                severity: Severity::High,
                message: "تفعيل DEBUG في ملف بيئة غير محلي.".into(),
                snippet: snippet.clone(),
            });
        }

        if upper.starts_with("APP_ENV=")
            && (upper.contains("=LOCAL") || upper.contains("=TESTING") || upper.contains("=DEV"))
        {
            out.push(MisconfigFinding {
                file: file.to_path_buf(),
                line: idx + 1,
                rule_id: "ENV_NON_PROD_APP_ENV".into(),
                severity: Severity::High,
                message: "قيمة APP_ENV غير مناسبة للبيئة الإنتاجية.".into(),
                snippet,
            });
        }
    }
}

fn scan_dockerfile(file: &Path, content: &str, out: &mut Vec<MisconfigFinding>) {
    let mut last_user: Option<(usize, String)> = None;
    let mut total_lines = 0usize;

    for (idx, raw) in content.lines().enumerate() {
        total_lines = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let upper = line.to_uppercase();
        if let Some(rest) = upper.strip_prefix("USER ") {
            let user = rest.split_whitespace().next().unwrap_or("").to_string();
            last_user = Some((idx + 1, user));
        }
    }

    match last_user {
        None => {
            out.push(MisconfigFinding {
                file: file.to_path_buf(),
                line: total_lines.max(1),
                rule_id: "DOCKER_MISSING_NON_ROOT_USER".into(),
                severity: Severity::High,
                message: "ملف Dockerfile يفتقر إلى تعليمة USER غير root.".into(),
                snippet: "USER <non-root>".into(),
            });
        }
        Some((line_no, user)) if user == "ROOT" || user == "0" => {
            out.push(MisconfigFinding {
                file: file.to_path_buf(),
                line: line_no,
                rule_id: "DOCKER_RUNS_AS_ROOT".into(),
                severity: Severity::High,
                message: "الحاوية مضبوطة للعمل بصلاحية root في نهاية Dockerfile.".into(),
                snippet: format!("USER {user}"),
            });
        }
        _ => {}
    }
}

fn scan_github_workflow(file: &Path, content: &str, out: &mut Vec<MisconfigFinding>) {
    let mut has_write_all = false;
    let mut has_permissions_block = false;

    for (idx, raw) in content.lines().enumerate() {
        let line = raw.trim();
        let lower = line.to_lowercase();
        let snippet: String = line.chars().take(90).collect();

        if lower.contains("pull_request_target") {
            out.push(MisconfigFinding {
                file: file.to_path_buf(),
                line: idx + 1,
                rule_id: "GHA_PULL_REQUEST_TARGET".into(),
                severity: Severity::Critical,
                message: "استخدام pull_request_target قد يعرّض المستودع لتنفيذ شيفرة غير موثوقة.".into(),
                snippet,
            });
        }

        if lower == "permissions:" {
            has_permissions_block = true;
        }

        if lower.contains("write-all") {
            has_write_all = true;
            out.push(MisconfigFinding {
                file: file.to_path_buf(),
                line: idx + 1,
                rule_id: "GHA_PERMISSIONS_WRITE_ALL".into(),
                severity: Severity::High,
                message: "منح صلاحيات write-all واسعة لـ GITHUB_TOKEN.".into(),
                snippet: line.chars().take(90).collect(),
            });
        }
    }

    if !has_permissions_block && !has_write_all {
        out.push(MisconfigFinding {
            file: file.to_path_buf(),
            line: 1,
            rule_id: "GHA_MISSING_PERMISSIONS".into(),
            severity: Severity::Medium,
            message: "ملف Workflow لا يصرّح بقسم permissions لتقليل صلاحيات GITHUB_TOKEN.".into(),
            snippet: "permissions: { contents: read }".into(),
        });
    }
}

fn scan_cors(file: &Path, content: &str, out: &mut Vec<MisconfigFinding>) {
    for (idx, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let lower = line.to_lowercase();
        let is_wildcard = (lower.contains("access-control-allow-origin") && lower.contains('*'))
            || (lower.contains("allowed_origins") && lower.contains('*'))
            || (lower.starts_with("cors=") && lower.contains('*'))
            || (lower.contains("cors") && (lower.contains("'*'") || lower.contains("\"*\"")));

        if is_wildcard {
            out.push(MisconfigFinding {
                file: file.to_path_buf(),
                line: idx + 1,
                rule_id: "CORS_WILDCARD".into(),
                severity: Severity::Medium,
                message: "السماح بجميع المصادر (*) في إعدادات CORS.".into(),
                snippet: line.chars().take(90).collect(),
            });
        }
    }
}

fn print_report(files_scanned: usize, findings: &[MisconfigFinding]) {
    println!("\n{}", "=== ProjGuard Misconfig Report ===".cyan().bold());
    println!(
        "Config files scanned: {}",
        files_scanned.to_string().yellow().bold()
    );

    if findings.is_empty() {
        println!(
            "{}",
            "MISCONFIG PASSED: لا توجد مشاكل إعدادات أو جاهزية.".green().bold()
        );
        return;
    }

    println!("{} ({}):", "MISCONFIG FINDINGS".red().bold(), findings.len());
    for (i, f) in findings.iter().enumerate() {
        println!(
            "  {}. [{}] [{}] {}:{} -> {} ({})",
            i + 1,
            f.severity.as_str().red(),
            f.rule_id,
            f.file.display(),
            f.line,
            f.message,
            f.snippet.dimmed()
        );
    }
}