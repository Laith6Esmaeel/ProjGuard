use crate::analyzers::Analyzer;
use crate::config::CustomSecretRule;
use crate::models::SecretFinding;
use regex::RegexSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;

pub struct SecretScanner {
    rule_names: Vec<String>,
    regex_set: RegexSet,
    allowlist: Vec<String>,
}

impl SecretScanner {
    pub fn new(custom_rules: &[CustomSecretRule], allowlist: &[String]) -> Self {
        let mut entries: Vec<(String, String)> = vec![
            ("AWS Access Key".into(), r"AKIA[0-9A-Z]{16}".into()),
            ("GitHub Token".into(), r"gh[pousr]_[A-Za-z0-9_]{36,255}".into()),
            ("OpenRouter API Key".into(), r"sk-or-v1-[A-Za-z0-9]{20,}".into()),
            (
                "Generic API Key".into(),
                r#"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}['"]"#.into(),
            ),
            (
                "Private Key Block".into(),
                r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----".into(),
            ),
            (
                "Hardcoded Password".into(),
                r#"(?i)(password|passwd|pwd)\s*[:=]\s*['"][^'"]{8,}['"]"#.into(),
            ),
        ];

        for rule in custom_rules {
            entries.push((rule.name.clone(), rule.pattern.clone()));
        }

        let mut rule_names = Vec::with_capacity(entries.len());
        let mut patterns = Vec::with_capacity(entries.len());

        for (name, pat) in entries {
            if RegexSet::new(std::slice::from_ref(&pat)).is_ok() {
                rule_names.push(name);
                patterns.push(pat);
            }
        }

        let regex_set = RegexSet::new(&patterns).expect("valid compiled RegexSet");

        Self {
            rule_names,
            regex_set,
            allowlist: allowlist.to_vec(),
        }
    }

    pub fn rule_count(&self) -> usize {
        self.rule_names.len()
    }
}

impl Analyzer for SecretScanner {
    type Output = Vec<SecretFinding>;

    fn analyze(&self, path: &Path) -> Option<Self::Output> {
        let meta = fs::metadata(path).ok()?;
        // قراءة متدفقة حتى 10 MB مع تجنب الملفات الضخمة جداً
        if meta.len() > 10 * 1024 * 1024 {
            return None;
        }

        let file = File::open(path).ok()?;
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut line = String::with_capacity(1024);
        let mut line_no = 0usize;
        let mut findings = Vec::new();

        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    line_no += 1;

                    if self.allowlist.iter().any(|allowed| line.contains(allowed)) {
                        continue;
                    }

                    let matches = self.regex_set.matches(&line);
                    if !matches.matched_any() {
                        continue;
                    }

                    let snippet: String = line.trim().chars().take(80).collect();
                    for idx in matches.iter() {
                        if let Some(rule_name) = self.rule_names.get(idx) {
                            findings.push(SecretFinding {
                                file: path.to_path_buf(),
                                line: line_no,
                                rule_name: rule_name.clone(),
                                snippet: snippet.clone(),
                            });
                        }
                    }
                }
                Err(_) => return None,
            }
        }

        if findings.is_empty() {
            None
        } else {
            Some(findings)
        }
    }
}