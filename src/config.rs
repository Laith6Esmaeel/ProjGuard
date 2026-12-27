use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomSecretRule {
    pub name: String,
    pub pattern: String,
}





#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DepsAuditConfig {
    #[serde(default)]
    pub require_lockfiles: bool,
    #[serde(default)]
    pub denied_licenses: Vec<String>,
    #[serde(default)]
    pub allowed_licenses: Vec<String>,
    #[serde(default)]
    pub deprecated_packages: Vec<String>,
}





#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectConfig {
    #[serde(default = "default_max_size_mb")]
    pub max_size_mb: f64,

    #[serde(default = "default_top")]
    pub top: usize,

    #[serde(default = "default_check_secrets")]
    pub check_secrets: bool,

    #[serde(default)]
    pub ignore_paths: Vec<String>,

    #[serde(default)]
    pub secret_allowlist: Vec<String>,

    #[serde(default)]
    pub custom_secret_rules: Vec<CustomSecretRule>,
    #[serde(default)]
    pub deps_audit: DepsAuditConfig,
}

fn default_max_size_mb() -> f64 {
    5.0
}
fn default_top() -> usize {
    10
}
fn default_check_secrets() -> bool {
    true
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            max_size_mb: default_max_size_mb(),
            top: default_top(),
            check_secrets: default_check_secrets(),
            ignore_paths: vec![
                "**/node_modules/**".into(),
                "**/target/**".into(),
                "**/vendor/**".into(),
                "**/build/**".into(),
                "**/dist/**".into(),
            ],
            secret_allowlist: vec!["EXAMPLE".into(), "YOUR_API_KEY".into()],
            custom_secret_rules: Vec::new(),
            deps_audit: DepsAuditConfig::default(),
        }
    }
}

impl ProjectConfig {
    /// يحمّل .projguard.toml من جذر المشروع إذا كان موجوداً، وإلا يرجع الإعدادات الافتراضية
    pub fn load_or_default(root: &Path) -> Result<Self> {
        let cfg_path = root.join(".projguard.toml");
        if !cfg_path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&cfg_path)?;
        let cfg: Self = toml::from_str(&raw)?;
        Ok(cfg)
    }

    /// إنشاء ملف .projguard.toml نموذجي داخل المشروع
    pub fn write_default(root: &Path) -> Result<()> {
        let cfg_path = root.join(".projguard.toml");
        let content = toml::to_string_pretty(&Self::default())?;
        fs::write(cfg_path, content)?;
        Ok(())
    }
}