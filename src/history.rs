use crate::analyzers::secrets::SecretScanner;
use crate::models::SecretFinding;
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn scan_git_history(
    root: &Path,
    scanner: &SecretScanner,
    commits: usize,
    range: Option<&str>,
) -> Result<Vec<SecretFinding>> {
    let mut args = vec!["log", "-p", "-U0", "--no-color"];
    let limit_arg;
    if let Some(r) = range {
        args.push(r);
    } else {
        limit_arg = format!("-n{commits}");
        args.push(&limit_arg);
    }

    let output = Command::new("git")
        .args(&args)
        .current_dir(root)
        .output()
        .context("تعذر تشغيل git log لفحص التاريخ.")?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        bail!("فشل فحص سجل Git: {}", err.trim());
    }

    let diff_text = String::from_utf8_lossy(&output.stdout);
    let mut current_commit: Option<String> = None;
    let mut current_file = PathBuf::new();
    let mut line_no = 0usize;
    let mut findings = Vec::new();

    for raw_line in diff_text.lines() {
        if let Some(rest) = raw_line.strip_prefix("commit ") {
            current_commit = rest.split_whitespace().next().map(|s| s.chars().take(8).collect());
            continue;
        }
        if let Some(rest) = raw_line.strip_prefix("+++ b/") {
            current_file = PathBuf::from(rest.trim());
            continue;
        }
        if raw_line.starts_with("@@ ") {
            // مثال: @@ -12 +12 @@
            if let Some(plus_part) = raw_line.split('+').nth(1) {
                let num_str = plus_part.split([',', ' ']).next().unwrap_or("1");
                line_no = num_str.parse::<usize>().unwrap_or(1);
            }
            continue;
        }

        if let Some(added) = raw_line.strip_prefix('+') {
            if raw_line.starts_with("+++") {
                continue;
            }
            findings.extend(scanner.scan_line(
                &current_file,
                line_no,
                added,
                false,
                current_commit.clone(),
            ));
            line_no += 1;
        } else if let Some(deleted) = raw_line.strip_prefix('-') {
            if raw_line.starts_with("---") {
                continue;
            }
            // كشف الأسرار التي أُضيفت ثم حُذفت في التاريخ
            findings.extend(scanner.scan_line(
                &current_file,
                line_no,
                deleted,
                true,
                current_commit.clone(),
            ));
        }
    }

    Ok(findings)
}