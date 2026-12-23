use crate::analyzers::{secrets::SecretScanner, Analyzer};
use crate::config::ProjectConfig;
use crate::git_tools;
use crate::scanner;
use anyhow::Result;
use colored::Colorize;
use rayon::prelude::*;
use std::fs;
use std::path::Path;

pub struct DoctorReport {
    pub issues: Vec<String>,
}

pub fn run_doctor(root: &Path, cfg: &ProjectConfig, staged: bool) -> Result<DoctorReport> {
    let mut issues = Vec::new();

    // 1. التحقق من وجود ملف .env غير مدرج في .gitignore
    let gitignore_content = fs::read_to_string(root.join(".gitignore")).unwrap_or_default();
    let env_ignored = gitignore_content
        .lines()
        .any(|l| matches!(l.trim(), ".env" | ".env*" | "*.env"));

    if root.join(".env").exists() && !env_ignored {
        issues.push(
            "ملف .env موجود وغير مدرج في .gitignore (خطر تسريب الأسرار عند git push)."
                .to_string(),
        );
    }

    // 2. التحقق من مجلدات البناء الثقيلة إذا كانت موجودة وغير مستبعدة في .gitignore
    for dir in ["target", "vendor", "node_modules", "build", "dist"] {
        let dir_path = root.join(dir);
        let ignored = gitignore_content.lines().any(|l| {
            let t = l.trim();
            t == dir || t == format!("/{dir}") || t == format!("{dir}/")
        });

        if dir_path.is_dir() && !ignored {
            issues.push(format!(
                "المجلد الثقيل `{}/` موجود ولا يظهر بشكل واضح في .gitignore.",
                dir
            ));
        }
    }

    // 3. اختيار الملفات (staged فقط أو كامل المشروع)
    let files = if staged {
        git_tools::staged_files(root)?
    } else {
        scanner::collect_files(root, &cfg.ignore_paths)
    };

    // 4. فحص الأسرار بالتوازي
    let secret_scanner = SecretScanner::new(&cfg.custom_secret_rules, &cfg.secret_allowlist);
    let secrets: Vec<_> = files
        .par_iter()
        .filter_map(|p| secret_scanner.analyze(p))
        .flatten()
        .collect();

    if !secrets.is_empty() {
        issues.push(format!(
            "تم العثور على {} احتمال لمفاتيح أو أسرار مكشوفة في الملفات.",
            secrets.len()
        ));
    }

    // 5. طباعة التقرير
    println!("\n{}", "=== ProjGuard Doctor Report ===".cyan().bold());
    if staged {
        println!(
            "{}",
            "Scope: staged files only (git diff --cached)".dimmed()
        );
    }

    if issues.is_empty() {
        println!(
            "{}",
            "ALL CHECKS PASSED: المشروع جاهز للنشر و Git.".green().bold()
        );
    } else {
        println!(
            "{} ({}):",
            "FAILED: تم اكتشاف مشاكل تمنع الجاهزية".red().bold(),
            issues.len()
        );
        for (i, issue) in issues.iter().enumerate() {
            println!("  {}. {}", i + 1, issue.red());
        }
    }

    Ok(DoctorReport { issues })
}