pub mod analyzers;
pub mod cache;
pub mod cleaner;
pub mod cli;
pub mod config;
pub mod deps_audit;
pub mod diff;
pub mod doctor;
pub mod git_tools;
pub mod history;
pub mod misconfig;
pub mod models;
pub mod report;
pub mod scanner;
pub mod signals;
pub mod workspace;

use analyzers::{secrets::SecretScanner, stats::StatsAnalyzer, Analyzer};
use anyhow::{bail, Result};
use cache::{build_cache_key, compute_config_hash, relative_key, CachedEntry, ScanCache};
use clap::Parser;
use cli::{Cli, Commands, HookAction};
use config::ProjectConfig;
use indicatif::{ProgressBar, ProgressStyle};
use models::{FileInfo, ProjectReport, SecretFinding};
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

#[allow(clippy::too_many_arguments)]
pub fn build_report_with_options(
    path: &Path,
    cfg: &ProjectConfig,
    top: usize,
    max_size_mb: f64,
    check_secrets: bool,
    staged: bool,
    changed_since: Option<&str>,
    no_cache: bool,
    cancel_flag: &Arc<AtomicBool>,
) -> Result<ProjectReport> {
    let files = if let Some(diff_ref) = changed_since {
        workspace::changed_files_since(path, diff_ref)?
    } else if staged {
        git_tools::staged_files(path)?
    } else {
        scanner::collect_files(path, &cfg.ignore_paths)
    };

    let config_json = serde_json::to_string(cfg).unwrap_or_default();
    let config_hash = compute_config_hash(&config_json);
    let mut scan_cache = if no_cache {
        ScanCache::default()
    } else {
        ScanCache::load(path)
    };

    let stats_analyzer = StatsAnalyzer;
    let secret_scanner = SecretScanner::new(&cfg.custom_secret_rules, &cfg.secret_allowlist);

    let mut files_to_scan = Vec::new();
    let mut cached_infos: Vec<FileInfo> = Vec::new();
    let mut cached_secrets: Vec<SecretFinding> = Vec::new();
    let mut cache_hits = 0usize;

    for file in &files {
        if signals::is_cancelled(cancel_flag) {
            break;
        }
        let rel_key = relative_key(path, file);
        let current_key = build_cache_key(file, &config_hash);

        if !no_cache
            && let Some(ref key) = current_key
            && let Some(entry) = scan_cache.entries.get(&rel_key)
            && &entry.key == key
        {
            cache_hits += 1;
            cached_infos.push(entry.file_info.clone());
            if check_secrets {
                cached_secrets.extend(entry.secrets.clone());
            }
            continue;
        }

        files_to_scan.push((file.clone(), rel_key, current_key));
    }

    let pb = build_progress_bar(files_to_scan.len() as u64, "Scanning changed/uncached files");
    let scanned_entries: Vec<(String, CachedEntry)> = files_to_scan
        .par_iter()
        .filter_map(|(file, rel_key, current_key)| {
            if signals::is_cancelled(cancel_flag) {
                return None;
            }
            let info = stats_analyzer.analyze(file)?;
            let secrets = if check_secrets {
                secret_scanner.analyze(file).unwrap_or_default()
            } else {
                Vec::new()
            };
            pb.inc(1);

            let entry = current_key.as_ref().map(|key| CachedEntry {
                key: key.clone(),
                file_info: info.clone(),
                secrets: secrets.clone(),
            });
            Some((rel_key.clone(), info, secrets, entry))
        })
        .filter_map(|(rel_key, info, secrets, entry)| {
            entry.map(|e| (rel_key, (info, secrets, e)))
        })
        .map(|(rel_key, (_info, _secrets, entry))| (rel_key, entry))
        .collect();
    pb.finish_and_clear();

    let mut analyzed_files = cached_infos;
    let mut all_secrets = cached_secrets;

    for (rel_key, entry) in scanned_entries {
        analyzed_files.push(entry.file_info.clone());
        if check_secrets {
            all_secrets.extend(entry.secrets.clone());
        }
        if !no_cache {
            scan_cache.entries.insert(rel_key, entry);
        }
    }

    if !no_cache && !signals::is_cancelled(cancel_flag) {
        let _ = scan_cache.save(path);
    }

    if !no_cache && !files.is_empty() {
        eprintln!(
            "[projguard cache] hits: {cache_hits}/{} | scanned: {}",
            files.len(),
            files.len().saturating_sub(cache_hits)
        );
    }

    let max_size_bytes = (max_size_mb * 1024.0 * 1024.0) as u64;
    Ok(ProjectReport::from_maps(
        path.to_path_buf(),
        analyzed_files,
        max_size_bytes,
        top,
        all_secrets,
    ))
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
    build_report_with_options(
        path,
        cfg,
        top,
        max_size_mb,
        check_secrets,
        staged,
        None,
        false,
        cancel_flag,
    )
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
        Commands::Misconfig {
            path,
            output,
            strict,
        } => {
            if !path.exists() {
                bail!("المسار غير موجود: {}", path.display());
            }
            let rep = misconfig::run_misconfig_scan(&path)?;
            if let Some(out_path) = output {
                let json = serde_json::to_string_pretty(&rep)?;
                std::fs::write(&out_path, json)?;
                println!("تم حفظ تقرير الإعدادات في: {}", out_path.display());
            }
            let has_findings = !rep.findings.is_empty();
            Ok(if strict && has_findings { 1 } else { 0 })
        }
        Commands::DepsAudit {
            path,
            output,
            strict,
        } => {
            if !path.exists() {
                bail!("المسار غير موجود: {}", path.display());
            }
            let cfg = ProjectConfig::load_or_default(&path)?;
            let rep = deps_audit::run_deps_audit(&path, &cfg.deps_audit)?;
            if let Some(out_path) = output {
                let json = serde_json::to_string_pretty(&rep)?;
                std::fs::write(&out_path, json)?;
                println!("تم حفظ تقرير التبعيات في: {}", out_path.display());
            }
            let has_issues = !rep.issues.is_empty();
            Ok(if strict && has_issues { 1 } else { 0 })
        }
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
            no_cache,
            changed_since,
            workspace: ws_mode,
            output,
        } => {
            if !path.exists() {
                bail!("المسار غير موجود: {}", path.display());
            }
            let cfg = ProjectConfig::load_or_default(&path)?;
            let rep = build_report_with_options(
                &path,
                &cfg,
                top,
                max_size_mb,
                check_secrets,
                staged,
                changed_since.as_deref(),
                no_cache,
                &cancel_flag,
            )?;
            report::render_report(&rep, &format, output.as_deref())?;

            if ws_mode {
                let ws_report = workspace::build_workspace_report(&path, &rep);
                println!("\n=== ProjGuard Workspace Summary ===");
                for pkg in ws_report.packages {
                    println!(
                        "  - {} ({}): {} top files, {} lines, {} secrets",
                        pkg.name,
                        pkg.path.display(),
                        pkg.files,
                        pkg.lines,
                        pkg.secrets_count
                    );
                }
            }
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