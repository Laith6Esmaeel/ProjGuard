pub mod secrets;
pub mod stats;

use std::path::Path;

/// واجهة موحدة لأي محلل نضيفه مستقبلاً (Trait-based extensibility)
pub trait Analyzer: Sync {
    type Output: Send;
    fn analyze(&self, path: &Path) -> Option<Self::Output>;
}