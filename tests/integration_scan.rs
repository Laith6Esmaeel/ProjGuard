use projguard::analyzers::{secrets::SecretScanner, stats::StatsAnalyzer, Analyzer};
use projguard::config::ProjectConfig;
use projguard::models::ProjectReport;
use projguard::scanner;
use std::fs;
use std::path::PathBuf;

fn make_temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("projguard_test_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("ignored_dir")).unwrap();
    fs::create_dir_all(dir.join(".git")).unwrap(); // حتى يعتبره WalkBuilder مستودع Git ويطبق .gitignore
    dir
}

#[test]
fn test_gitignore_and_secret_detection_with_allowlist() {
    let root = make_temp_dir("secrets");

    // إنشاء .gitignore لتجاهل ignored_dir
    fs::write(root.join(".gitignore"), "ignored_dir/\n").unwrap();

    // ملف كود يحتوي سر حقيقي وسطر مسموح به (allowlist)
    fs::write(
        root.join("app.rs"),
        "let demo = \"AKIA_EXAMPLE_KEY\";\nlet real = \"AKIA1234567890ABCDEF\";\n",
    )
    .unwrap();

    // ملف داخل مجلد متجاهل يجب ألا يُفحص
    fs::write(
        root.join("ignored_dir/secret.env"),
        "AWS_KEY=AKIA9999999999999999\n",
    )
    .unwrap();

    let mut cfg = ProjectConfig::default();
    cfg.secret_allowlist.push("EXAMPLE".into());

    let files = scanner::collect_files(&root, &cfg.ignore_paths);
    let scanner_engine = SecretScanner::new(&cfg.custom_secret_rules, &cfg.secret_allowlist);

    let findings: Vec<_> = files
        .iter()
        .filter_map(|p| scanner_engine.analyze(p))
        .flatten()
        .collect();

    assert_eq!(findings.len(), 1, "يجب التقاط سر واحد فقط وتجاهل الملف المحذوف بـ .gitignore");
    assert_eq!(findings[0].rule_name, "AWS Access Key");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_large_file_threshold_and_streaming_stats() {
    let root = make_temp_dir("large");
    let big_path = root.join("big.bin");
    let data = vec![b'a'; 2 * 1024 * 1024]; // 2 MB
    fs::write(&big_path, &data).unwrap();

    let files = scanner::collect_files(&root, &[]);
    let stats = StatsAnalyzer;
    let analyzed: Vec<_> = files.iter().filter_map(|p| stats.analyze(p)).collect();

    let report = ProjectReport::from_maps(root.clone(), analyzed, 1024 * 1024, 5, vec![]);
    assert_eq!(report.large_files.len(), 1);
    assert_eq!(report.total_files, 1);

    let _ = fs::remove_dir_all(&root);
}