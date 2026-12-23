use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use std::path::{Path, PathBuf};

pub fn build_ignore_set(patterns: &[String]) -> GlobSet {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        if let Ok(glob) = Glob::new(pat) {
            builder.add(glob);
        }
    }
    builder.build().unwrap_or_else(|_| GlobSet::empty())
}

pub fn collect_files(root: &Path, ignore_patterns: &[String]) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let ignore_set = build_ignore_set(ignore_patterns);

    let walker = WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .filter_entry(|entry| entry.file_name() != ".git")
        .build();

    for result in walker.flatten() {
        let path = result.path();
        if result.file_type().is_some_and(|ft| ft.is_file()) {
            let rel = path.strip_prefix(root).unwrap_or(path);
            if !ignore_set.is_match(rel) && !ignore_set.is_match(path) {
                files.push(path.to_path_buf());
            }
        }
    }

    files
}