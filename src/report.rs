use crate::cli::OutputFormat;
use crate::models::ProjectReport;
use anyhow::Result;
use colored::Colorize;
use std::fs;
use std::path::Path;
use serde_json::{json, Value};

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;

    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.2} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}



pub fn render_report(
    report: &ProjectReport,
    format: &OutputFormat,
    output_file: Option<&Path>,
) -> Result<()> {
    let rendered = match format {
        OutputFormat::Json => serde_json::to_string_pretty(report)?,
        OutputFormat::Markdown => to_markdown(report),
        OutputFormat::Text => to_terminal_text(report),
        OutputFormat::Sarif => to_sarif(report)?,
    };

    if let Some(path) = output_file {
        fs::write(path, rendered)?;
        println!("{} {}", "Report saved to:".green().bold(), path.display());
    } else {
        println!("{}", rendered);
    }

    Ok(())
}

pub fn to_sarif(report: &ProjectReport) -> Result<String> {
    let results: Vec<Value> = report
        .secrets
        .iter()
        .map(|s| {
            let uri = s.file.to_string_lossy().replace('\\', "/");
           json!({
                "ruleId": s.rule_name,
                "level": s.severity.sarif_level(),
                "message": {
                    "text": format!(
                        "[{}{}] {}",
                        s.severity.as_str(),
                        if s.deleted { ", deleted-in-history" } else { "" },
                        s.snippet
                    )
                },
                "properties": {
                    "entropy": s.entropy,
                    "deleted": s.deleted,
                    "commit": s.commit
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": { "uri": uri },
                            "region": { "startLine": s.line }
                        }
                    }
                ]
            })
    
    
    
        })
        .collect();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "projguard",
                        "version": env!("CARGO_PKG_VERSION"),
                        "informationUri": "https://github.com/Laith6Esmaeel/projguard"
                    }
                },
                "results": results
            }
        ]
    });

    Ok(serde_json::to_string_pretty(&sarif)?)
}
fn to_terminal_text(report: &ProjectReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "\n{}\n{}\n",
        "=== ProjGuard Project Report ===".cyan().bold(),
        format!("Path: {}", report.scanned_path.display()).dimmed()
    ));

    out.push_str(&format!(
        "Files: {} | Lines: {} | Total Size: {}\n\n",
        report.total_files.to_string().yellow().bold(),
        report.total_lines.to_string().yellow().bold(),
        format_bytes(report.total_bytes).yellow().bold()
    ));

    if !report.languages.is_empty() {
        out.push_str(&format!("{}\n", "Top Extensions by Lines:".blue().bold()));
        for lang in report.languages.iter().take(8) {
            out.push_str(&format!(
                "  .{:<10} {:>5} files | {:>8} lines | {:>10}\n",
                lang.extension,
                lang.file_count,
                lang.total_lines,
                format_bytes(lang.total_bytes)
            ));
        }
    }

    if !report.top_files.is_empty() {
        out.push_str(&format!("\n{}\n", "Largest Files:".blue().bold()));
        for file in &report.top_files {
            out.push_str(&format!(
                "  {:>10} | {}\n",
                format_bytes(file.size_bytes),
                file.path.display()
            ));
        }
    }

    if !report.large_files.is_empty() {
        out.push_str(&format!(
            "\n{} ({})\n",
            "WARNING - Files exceeding size limit:".red().bold(),
            report.large_files.len()
        ));
        for f in &report.large_files {
            out.push_str(&format!(
                "  ! {} ({})\n",
                f.path.display(),
                format_bytes(f.size_bytes)
            ));
        }
    }

    if report.secrets.is_empty() {
        out.push_str(&format!(
            "\n{}\n",
            "Secrets Check: Clean (0 findings)".green().bold()
        ));
    } else {
        out.push_str(&format!(
            "\n{} ({})\n",
            "SECURITY - Potential Secrets Found:".red().bold(),
            report.secrets.len()
        ));
        for s in &report.secrets {
            let sev_label = match s.severity {
                crate::models::Severity::Critical => s.severity.as_str().red().bold(),
                crate::models::Severity::High => s.severity.as_str().red(),
                crate::models::Severity::Medium => s.severity.as_str().yellow(),
                crate::models::Severity::Low => s.severity.as_str().cyan(),
            };

            let status_tag = if s.deleted { " [deleted]" } else { "" };
            let commit_tag = s
                .commit
                .as_deref()
                .map(|c| format!(" @{c}"))
                .unwrap_or_default();

            out.push_str(&format!(
                "  [{}] [{}]{}{} {}:{} (H={:.2}) -> {}\n",
                sev_label,
                s.rule_name,
                status_tag.yellow(),
                commit_tag.dimmed(),
                s.file.display(),
                s.line,
                s.entropy,
                s.snippet.dimmed()
            ));
        }
    }

    out
}
fn to_markdown(report: &ProjectReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("# ProjGuard Report: `{}`\n\n", report.scanned_path.display()));
    out.push_str(&format!(
        "- **Total Files:** {}\n- **Total Lines:** {}\n- **Total Size:** {}\n\n",
        report.total_files,
        report.total_lines,
        format_bytes(report.total_bytes)
    ));

    out.push_str("## Languages / Extensions\n\n| Extension | Files | Lines | Size |\n|---|---:|---:|---:|\n");
    for lang in report.languages.iter().take(10) {
        out.push_str(&format!(
            "| `.{}` | {} | {} | {} |\n",
            lang.extension,
            lang.file_count,
            lang.total_lines,
            format_bytes(lang.total_bytes)
        ));
    }

    out.push_str("\n## Largest Files\n\n");
    for f in &report.top_files {
        out.push_str(&format!("- `{}` — {}\n", f.path.display(), format_bytes(f.size_bytes)));
    }

    out.push_str(&format!("\n## Potential Secrets ({})\n\n", report.secrets.len()));
    for s in &report.secrets {
        out.push_str(&format!("- **{}** at `{}:{}`\n", s.rule_name, s.file.display(), s.line));
    }

    out
}