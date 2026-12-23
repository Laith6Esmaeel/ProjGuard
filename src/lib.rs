pub mod analyzers;
pub mod cleaner;
pub mod cli;
pub mod config;
pub mod diff;
pub mod doctor;
pub mod git_tools;
pub mod models;
pub mod report;
pub mod scanner;
pub mod signals;
pub mod history;


use analyzers::{secrets::SecretScanner, stats::StatsAnalyzer, Analyzer};
use anyhow::{bail, Result};
use clap::Parser;
use cli::{Cli, Commands, HookAction};
use config::ProjectConfig;
use indicatif::{ProgressBar, ProgressStyle};
use models::ProjectReport;
use rayon::prelude::*;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

fn build_progress_bar(total: u64, msg: &str) -> ProgressBar {
    let pb = ProgressBar::new(total);
    let style = ProgressStyle::with_template(
        "{spinner:.cyan} [{elapsed_precise}] [{bar:30.cyan/blue}] {pos}/{len} {msg}",
    )
    .unwrap_or_else(|_| ProgressStyle::default_bar())
    .progress_chars("=>-");
    pb.set_style(style);
    pb.set_message(msg.to_string());
    pb
}

pub fn build_report(
    path: &Path,
    cfg: &ProjectConfig,
    top: usize,
    max_size_mb: f64,
    check_secrets: bool,
    staged: bool,
    cancel_flag: &Arc<AtomicBool>,
) -> Result<ProjectReport> {
    let files = if staged {
        git_tools::staged_files(path)?
    } else {
        scanner::collect_files(path, &cfg.ignore_paths)
    };

    let stats_analyzer = StatsAnalyzer;

    let pb_stats = build_progress_bar(files.len() as u64, "Analyzing files");
    let analyzed_files: Vec<_> = files
        .par_iter()
        .filter_map(|p| {
            if signals::is_cancelled(cancel_flag) {
                return None;
            }
            let res = stats_analyzer.analyze(p);
            pb_stats.inc(1);
            res
        })
        .collect();
    pb_stats.finish_and_clear();

    let secrets = if check_secrets && !signals::is_cancelled(cancel_flag) {
        let secret_scanner = SecretScanner::new(&cfg.custom_secret_rules, &cfg.secret_allowlist);
        let pb_sec = build_progress_bar(files.len() as u64, "Scanning secrets");
        let found: Vec<_> = files
            .par_iter()
            .filter_map(|p| {
                if signals::is_cancelled(cancel_flag) {
                    return None;
                }
                let res = secret_scanner.analyze(p);
                pb_sec.inc(1);
                res
            })
            .flatten()
            .collect();
        pb_sec.finish_and_clear();
        found
    } else {
        Vec::new()
    };

    let max_size_bytes = (max_size_mb * 1024.0 * 1024.0) as u64;
    Ok(ProjectReport::from_maps(
        path.to_path_buf(),
        analyzed_files,
        max_size_bytes,
        top,
        secrets,
    ))
}

/// يرمز Exit Code (0 = OK, 1 = مشاكل/أسرار مكتشفة)
pub fn run_cli_from_iter<I, T>(args: I) -> Result<i32>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let cancel_flag = signals::install_cancel_handler()?;
    let cli = Cli::parse_from(args);

    match cli.command {
        Commands::HistoryScan {
            path,
            commits,
            range,
            format,
            output,
        } => {
            if !path.exists() {
                bail!("المسار غير موجود: {}", path.display());
            }
            let cfg = ProjectConfig::load_or_default(&path)?;
            let scanner_engine =
                SecretScanner::new(&cfg.custom_secret_rules, &cfg.secret_allowlist);
            let findings =
                history::scan_git_history(&path, &scanner_engine, commits, range.as_deref())?;
            let rep = ProjectReport::from_maps(path, Vec::new(), u64::MAX, 0, findings);
            report::render_report(&rep, &format, output.as_deref())?;
            Ok(0)
        }
        Commands::Init { path } => {
            if !path.exists() {
                bail!("المسار غير موجود: {}", path.display());
            }
            ProjectConfig::write_default(&path)?;
            println!("تم إنشاء ملف .projguard.toml بنجاح في: {}", path.display());
            Ok(0)
        }
        Commands::Scan {
            path,
            top,
            max_size_mb,
            format,
            check_secrets,
            staged,
            output,
        } => {
            if !path.exists() {
                bail!("المسار غير موجود: {}", path.display());
            }
            let cfg = ProjectConfig::load_or_default(&path)?;
            let rep = build_report(
                &path,
                &cfg,
                top,
                max_size_mb,
                check_secrets,
                staged,
                &cancel_flag,
            )?;
            report::render_report(&rep, &format, output.as_deref())?;
            Ok(0)
        }
        Commands::Doctor { path, staged } => {
            if !path.exists() {
                bail!("المسار غير موجود: {}", path.display());
            }
            let cfg = ProjectConfig::load_or_default(&path)?;
            let res = doctor::run_doctor(&path, &cfg, staged)?;
            Ok(if res.issues.is_empty() { 0 } else { 1 })
        }
        Commands::Diff { path, baseline } => {
            if !path.exists() || !baseline.exists() {
                bail!("تأكد من وجود مسار المشروع وملف baseline.json.");
            }
            let cfg = ProjectConfig::load_or_default(&path)?;
            let current = build_report(
                &path,
                &cfg,
                cfg.top,
                cfg.max_size_mb,
                cfg.check_secrets,
                false,
                &cancel_flag,
            )?;
            let has_new_secrets = diff::compare_with_baseline(&baseline, &current)?;
            Ok(if has_new_secrets { 1 } else { 0 })
        }
        Commands::CleanPreview { path, delete } => {
            if !path.exists() {
                bail!("المسار غير موجود: {}", path.display());
            }
            let cfg = ProjectConfig::load_or_default(&path)?;
            let files = scanner::collect_files(&path, &cfg.ignore_paths);
            cleaner::run_clean_preview(&files, delete)?;
            Ok(0)
        }
        Commands::Hook { action } => match action {
            HookAction::Install { path, force } => {
                if !path.exists() {
                    bail!("المسار غير موجود: {}", path.display());
                }
                let hook_path = git_tools::install_pre_commit_hook(&path, force)?;
                println!("تم تثبيت pre-commit hook بنجاح في: {}", hook_path.display());
                Ok(0)
            }
        },
    }
}