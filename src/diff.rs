use crate::models::ProjectReport;
use crate::report::format_bytes;
use anyhow::Result;
use colored::Colorize;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

pub fn compare_with_baseline(baseline_path: &Path, current: &ProjectReport) -> Result<bool> {
    let raw = fs::read_to_string(baseline_path)?;
    let baseline: ProjectReport = serde_json::from_str(&raw)?;

    let size_diff = current.total_bytes as i64 - baseline.total_bytes as i64;
    let lines_diff = current.total_lines as i64 - baseline.total_lines as i64;
    let files_diff = current.total_files as i64 - baseline.total_files as i64;

    let old_secrets: HashSet<String> = baseline
        .secrets
        .iter()
        .map(|s| format!("{}:{}:{}", s.file.display(), s.line, s.rule_name))
        .collect();

    let new_secrets: Vec<_> = current
        .secrets
        .iter()
        .filter(|s| !old_secrets.contains(&format!("{}:{}:{}", s.file.display(), s.line, s.rule_name)))
        .collect();

    println!("\n{}", "=== ProjGuard Diff vs Baseline ===".cyan().bold());
    println!(
        "Files: {} ({:+}) | Lines: {} ({:+}) | Size: {} ({}{})",
        current.total_files,
        files_diff,
        current.total_lines,
        lines_diff,
        format_bytes(current.total_bytes),
        if size_diff >= 0 { "+" } else { "-" },
        format_bytes(size_diff.unsigned_abs())
    );

    if new_secrets.is_empty() {
        println!("{}", "New Secrets: 0 (Clean)".green().bold());
        Ok(false)
    } else {
        println!(
            "{} ({})",
            "NEW SECRETS DETECTED".red().bold(),
            new_secrets.len()
        );
        for s in new_secrets {
            println!("  + [{}] {}:{}", s.rule_name.red(), s.file.display(), s.line);
        }
        Ok(true)
    }
}