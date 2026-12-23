use crate::report::format_bytes;
use anyhow::Result;
use colored::Colorize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

fn is_temp_file(path: &Path) -> bool {
    let temp_exts = ["tmp", "bak", "log", "swp", "cache", "old"];
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| temp_exts.contains(&ext.to_lowercase().as_str()))
}

fn hash_file(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

pub fn run_clean_preview(files: &[PathBuf], delete: bool) -> Result<()> {
    let mut empty_files = Vec::new();
    let mut temp_files = Vec::new();
    let mut by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();

    for path in files {
        let Ok(meta) = fs::metadata(path) else { continue };
        let size = meta.len();

        if size == 0 {
            empty_files.push(path.clone());
        } else {
            by_size.entry(size).or_default().push(path.clone());
        }

        if is_temp_file(path) {
            temp_files.push(path.clone());
        }
    }

    let mut duplicate_groups: Vec<Vec<PathBuf>> = Vec::new();
    for (_size, candidates) in by_size {
        if candidates.len() < 2 {
            continue;
        }
        let mut by_hash: HashMap<String, Vec<PathBuf>> = HashMap::new();
        for p in candidates {
            if let Some(h) = hash_file(&p) {
                by_hash.entry(h).or_default().push(p);
            }
        }
        for (_h, group) in by_hash {
            if group.len() > 1 {
                duplicate_groups.push(group);
            }
        }
    }

    println!("\n{}", "=== ProjGuard Clean Preview ===".cyan().bold());
    if !delete {
        println!("{}", "MODE: --dry-run (لن يتم حذف أي ملف فعلياً)".yellow());
    } else {
        println!("{}", "MODE: --delete (سيتم حذف الملفات المؤقتة والفارغة فقط بأمان)".red().bold());
    }

    println!("\n{} ({})", "Empty Files:".blue().bold(), empty_files.len());
    for f in &empty_files {
        println!("  - {}", f.display());
    }

    println!("\n{} ({})", "Temp Files (.tmp/.log/.bak/...):".blue().bold(), temp_files.len());
    let mut temp_bytes = 0u64;
    for f in &temp_files {
        let sz = fs::metadata(f).map(|m| m.len()).unwrap_or(0);
        temp_bytes += sz;
        println!("  - {} ({})", f.display(), format_bytes(sz));
    }

    println!("\n{} ({} groups)", "Duplicate Files (SHA-256):".blue().bold(), duplicate_groups.len());
    for group in &duplicate_groups {
        println!("  * Group:");
        for p in group {
            println!("      {}", p.display());
        }
    }

    if delete {
        let mut deleted = 0usize;
        for f in empty_files.iter().chain(temp_files.iter()) {
            if f.exists() && fs::remove_file(f).is_ok() {
                deleted += 1;
            }
        }
        println!(
            "\n{} تم حذف {} ملف (مؤقت/فارغ). الملفات المكررة لا تُحذف تلقائياً لحمايتك.",
            "DONE:".green().bold(),
            deleted
        );
    } else {
        println!("\nإجمالي حجم الملفات المؤقتة القابلة للتنظيف: {}", format_bytes(temp_bytes).yellow());
    }

    Ok(())
}