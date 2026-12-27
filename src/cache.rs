use crate::models::{FileInfo, SecretFinding};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheKey {
    pub size: u64,
    pub mtime_ns: u128,
    pub config_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedEntry {
    pub key: CacheKey,
    pub file_info: FileInfo,
    pub secrets: Vec<SecretFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanCache {
    pub entries: HashMap<String, CachedEntry>,
}

impl ScanCache {
    pub fn cache_path(root: &Path) -> PathBuf {
        root.join(".projguard").join("cache.json")
    }

    pub fn load(root: &Path) -> Self {
        let path = Self::cache_path(root);
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save(&self, root: &Path) -> Result<()> {
        let path = Self::cache_path(root);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json)?;
        Ok(())
    }
}

/// حساب بصمة سريعة لإعدادات الفحص (FNV-1a 64-bit)
pub fn compute_config_hash(config_json: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in config_json.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

pub fn build_cache_key(path: &Path, config_hash: &str) -> Option<CacheKey> {
    let meta = fs::metadata(path).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    Some(CacheKey {
        size: meta.len(),
        mtime_ns,
        config_hash: config_hash.to_string(),
    })
}

pub fn relative_key(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/")
}