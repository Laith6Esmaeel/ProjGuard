use crate::analyzers::Analyzer;
use crate::config::CustomSecretRule;
use crate::models::{SecretFinding, Severity};
use regex::{Regex, RegexSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;

struct RuleMeta {
    name: String,
    severity: Severity,
}

pub struct SecretScanner {
    rules: Vec<RuleMeta>,
    regex_set: RegexSet,
    token_regex: Regex,
    allowlist: Vec<String>,
    entropy_threshold: f64,
}

/// حساب Shannon Entropy لسلسلة نصية
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let mut total = 0usize;
    for b in s.as_bytes() {
        counts[*b as usize] += 1;
        total += 1;
    }
    let total_f = total as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / total_f;
            -p * p.log2()
        })
        .sum()
}

impl SecretScanner {
    pub fn new(custom_rules: &[CustomSecretRule], allowlist: &[String]) -> Self {
        let mut entries: Vec<(String, String, Severity)> = vec![
            ("AWS Access Key".into(), r"AKIA[0-9A-Z]{16}".into(), Severity::Critical),
            ("GitHub Token".into(), r"gh[pousr]_[A-Za-z0-9_]{36,255}".into(), Severity::Critical),
            ("OpenRouter API Key".into(), r"sk-or-v1-[A-Za-z0-9]{20,}".into(), Severity::Critical),
            (
                "Private Key Block".into(),
                r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----".into(),
                Severity::Critical,
            ),
            (
                "Generic API Key".into(),
                r#"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}['"]"#.into(),
                Severity::High,
            ),
            (
                "Hardcoded Password".into(),
                r#"(?i)(password|passwd|pwd)\s*[:=]\s*['"][^'"]{8,}['"]"#.into(),
                Severity::Medium,
            ),
        ];

        for rule in custom_rules {
            entries.push((rule.name.clone(), rule.pattern.clone(), Severity::High));
        }

        let mut rules = Vec::with_capacity(entries.len());
        let mut patterns = Vec::with_capacity(entries.len());

        for (name, pat, severity) in entries {
            if RegexSet::new(std::slice::from_ref(&pat)).is_ok() {
                rules.push(RuleMeta { name, severity });
                patterns.push(pat);
            }
        }

        let regex_set = RegexSet::new(&patterns).expect("valid compiled RegexSet");
        let token_regex = Regex::new(r"[A-Za-z0-9_\-+/=]{24,}").expect("valid token regex");

        Self {
            rules,
            regex_set,
            token_regex,
            allowlist: allowlist.to_vec(),
            entropy_threshold: 4.5,
        }
    }

    /// فحص سطر واحد (يُستخدم في الملفات وفي git diff history)
    pub fn scan_line(
        &self,
        file: &Path,
        line_no: usize,
        line: &str,
        deleted: bool,
        commit: Option<String>,
    ) -> Vec<SecretFinding> {
        if self.allowlist.iter().any(|allowed| line.contains(allowed)) {
            return Vec::new();
        }

        let mut findings = Vec::new();
        let snippet: String = line.trim().chars().take(80).collect();
        let matches = self.regex_set.matches(line);

        let max_token_entropy = self
            .token_regex
            .find_iter(line)
            .map(|m| shannon_entropy(m.as_str()))
            .fold(0.0_f64, f64::max);

        if matches.matched_any() {
            for idx in matches.iter() {
                if let Some(rule) = self.rules.get(idx) {
                    let mut sev = rule.severity;
                    if deleted && sev == Severity::Critical {
                        sev = Severity::High;
                    }
                    findings.push(SecretFinding {
                        file: file.to_path_buf(),
                        line: line_no,
                        rule_name: rule.name.clone(),
                        snippet: snippet.clone(),
                        severity: sev,
                        entropy: max_token_entropy,
                        deleted,
                        commit: commit.clone(),
                    });
                }
            }
        } else if max_token_entropy >= self.entropy_threshold {
            // تقليل الضجيج: تجاهل التعليقات الواضحة أو المسارات الطويلة
            let lower = line.to_lowercase();
            let looks_like_url_or_hash = lower.contains("http://") || lower.contains("https://") || lower.contains("sha256");
            if !looks_like_url_or_hash {
                findings.push(SecretFinding {
                    file: file.to_path_buf(),
                    line: line_no,
                    rule_name: "High Entropy Token".to_string(),
                    snippet,
                    severity: if deleted { Severity::Low } else { Severity::Medium },
                    entropy: max_token_entropy,
                    deleted,
                    commit,
                });
            }
        }

        findings
    }
}

impl Analyzer for SecretScanner {
    type Output = Vec<SecretFinding>;

    fn analyze(&self, path: &Path) -> Option<Self::Output> {
        let meta = fs::metadata(path).ok()?;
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
                    findings.extend(self.scan_line(path, line_no, &line, false, None));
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