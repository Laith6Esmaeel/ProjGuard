use serde::Serialize;
use std::collections::HashMap;
use std::path::PathBuf;
use serde::{Deserialize};


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}


impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "note",
        }
    }
}




#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretFinding {
    pub file: PathBuf,
    pub line: usize,
    pub rule_name: String,
    pub snippet: String,
    #[serde(default = "default_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub entropy: f64,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub commit: Option<String>,
}

fn default_severity() -> Severity {
    Severity::High
}


#[derive(Debug, Clone, Serialize,Deserialize)]
pub struct FileInfo {
    pub path: PathBuf,
    pub extension: String,
    pub size_bytes: u64,
    pub lines: usize,
}



#[derive(Debug, Clone, Serialize,Deserialize)]
pub struct LanguageStat {
    pub extension: String,
    pub file_count: usize,
    pub total_lines: usize,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize,Deserialize)]
pub struct ProjectReport {
    pub scanned_path: PathBuf,
    pub total_files: usize,
    pub total_bytes: u64,
    pub total_lines: usize,
    pub large_files: Vec<FileInfo>,
    pub top_files: Vec<FileInfo>,
    pub languages: Vec<LanguageStat>,
    pub secrets: Vec<SecretFinding>,
}

impl ProjectReport {
    pub fn from_maps(
        scanned_path: PathBuf,
        files: Vec<FileInfo>,
        max_size_bytes: u64,
        top_n: usize,
        secrets: Vec<SecretFinding>,
    ) -> Self {
        let total_files = files.len();
        let total_bytes: u64 = files.iter().map(|f| f.size_bytes).sum();
        let total_lines: usize = files.iter().map(|f| f.lines).sum();

        let large_files: Vec<FileInfo> = files
            .iter()
            .filter(|f| f.size_bytes >= max_size_bytes)
            .cloned()
            .collect();

        let mut sorted_files = files.clone();
sorted_files.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
        let top_files = sorted_files.into_iter().take(top_n).collect();

        let mut lang_map: HashMap<String, LanguageStat> = HashMap::new();
        for f in files {
            let entry = lang_map
                .entry(f.extension.clone())
                .or_insert_with(|| LanguageStat {
                    extension: f.extension,
                    file_count: 0,
                    total_lines: 0,
                    total_bytes: 0,
                });
            entry.file_count += 1;
            entry.total_lines += f.lines;
            entry.total_bytes += f.size_bytes;
        }

        let mut languages: Vec<LanguageStat> = lang_map.into_values().collect();
languages.sort_by_key(|a| std::cmp::Reverse(a.total_lines));
        Self {
            scanned_path,
            total_files,
            total_bytes,
            total_lines,
            large_files,
            top_files,
            languages,
            secrets,
        }
    }
}