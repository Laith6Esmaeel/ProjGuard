use crate::analyzers::Analyzer;
use crate::models::FileInfo;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;

pub struct StatsAnalyzer;

impl Analyzer for StatsAnalyzer {
    type Output = FileInfo;

    fn analyze(&self, path: &Path) -> Option<Self::Output> {
        let metadata = fs::metadata(path).ok()?;
        let size_bytes = metadata.len();

        let extension = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_lowercase())
            .unwrap_or_else(|| "(no ext)".to_string());

        let lines = count_lines_streaming(path, size_bytes);

        Some(FileInfo {
            path: path.to_path_buf(),
            extension,
            size_bytes,
            lines,
        })
    }
}

fn count_lines_streaming(path: &Path, size_bytes: u64) -> usize {
    // نتخطى الملفات الضخمة جداً (> 50 MB) للحفاظ على سرعة الفحص
    if size_bytes > 50 * 1024 * 1024 {
        return 0;
    }

    let Ok(file) = File::open(path) else {
        return 0;
    };

    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut buf = String::with_capacity(1024);
    let mut line_count = 0usize;

    loop {
        buf.clear();
        match reader.read_line(&mut buf) {
            Ok(0) => break,
            Ok(_) => line_count += 1,
            Err(_) => return 0, // غالباً ملف ثنائي غير UTF-8
        }
    }

    line_count
}