use anyhow::{bail, Context, Result};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// يعيد قائمة الملفات الموجودة في الـ staging area (git diff --cached --name-only)
pub fn staged_files(root: &Path) -> Result<Vec<PathBuf>> {
    let output = Command::new("git")
        .args(["diff", "--cached", "--name-only", "--diff-filter=ACMR"])
        .current_dir(root)
        .output()
        .context("تعذر تشغيل أمر git. تأكد أن Git مثبت وأن المسار مستودع Git.")?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        bail!("فشل قراءة staged files من Git: {}", err.trim());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let files = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|rel| root.join(rel))
        .filter(|p| p.is_file())
        .collect();

    Ok(files)
}

/// يثبّت pre-commit hook يشغّل projguard doctor --staged (مع fallback إلى cargo run إذا لم يكن في PATH)
pub fn install_pre_commit_hook(root: &Path, force: bool) -> Result<PathBuf> {
    let git_dir = root.join(".git");
    if !git_dir.is_dir() {
        bail!("المجلد {} ليس مستودع Git صالحاً (.git غير موجود).", root.display());
    }

    let hooks_dir = git_dir.join("hooks");
    fs::create_dir_all(&hooks_dir)?;
    let hook_path = hooks_dir.join("pre-commit");

    if hook_path.exists() && !force {
        bail!(
            "الملف {} موجود مسبقاً. استخدم --force لاستبداله.",
            hook_path.display()
        );
    }

    let script = r#"#!/bin/sh
set -e

if command -v projguard >/dev/null 2>&1; then
  projguard doctor --path . --staged
else
  echo "[projguard] warning: projguard not found in PATH, skipping pre-commit check."
fi
"#;

    fs::write(&hook_path, script)?;

    #[cfg(unix)]
    {
        let mut perms = fs::metadata(&hook_path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&hook_path, perms)?;
    }

    Ok(hook_path)
}