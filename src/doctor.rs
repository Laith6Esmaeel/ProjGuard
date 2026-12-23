use crate::analyzers::{secrets::SecretScanner, Analyzer};
use crate::config::ProjectConfig;
use crate::scanner;
use colored::Colorize;
use rayon::prelude::*;
use std::fs;
use std::path::Path;

pub struct DoctorReport {
    pub issues: Vec<String>,
}

pub fn run_doctor(root: &Path, cfg: &ProjectConfig) -> DoctorReport {
    let mut issues = Vec::new();

    // 1. التحقق من وجود ملفات .env غير متجاهلة في .gitignore
    let gitignore_content = fs::read_to_string(root.join(".gitignore")).unwrap_or_default();
    let env_ignored = gitignore_content
        .lines()
        .any(|l| l.trim() == ".env" || l.trim() == ".env*" || l.trim() == "*.env");

    if root.join(".env").exists() && !env_ignored {
        issues.push("ملف .env موجود وغير مدرج في .gitignore (خطر تسريب الأسرار عند git push).".into());
    }

    // 2. التحقق من مجلدات البناء الثقيلة إذا كانت موجودة وغير مستبعدة في .gitignore
    for dir in ["target", "vendor", "node_modules", "build", "dist"] {
        let dir_path = root.join(dir);
        let ignored = gitignore_content
            .lines()
            .any(|l| l.trim() == dir || l.trim() == format!("/{dir}") || l.trim() == format!("{dir}/"));

        if dir_path.is_dir() && !ignored {
            issues.push(format!(
                "المجلد الثقيل `{}/` موجود ولا يظهر بشكل واضح في .gitignore.",
                dir
            ));
        }
    }

    // 3. فحص الأسرار داخل الملفات
    let files = scanner::collect_files(root, &cfg.ignore_paths);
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

    // 4. طباعة النتيجة
    println!("\n{}", "=== ProjGuard Doctor Report ===".cyan().bold());
    if issues.is_empty() {
        println!("{}", "ALL CHECKS PASSED: المشروع جاهز للنشر و Git.".green().bold());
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

    DoctorReport { issues }
}