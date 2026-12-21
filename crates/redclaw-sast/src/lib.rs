//! redclaw-sast — static source review (p0-modules 1/2).
//!
//! Reads a repository and reviews it; it **never executes** target code. Three
//! parts: a gitignore-aware [`map_repo`] inventory, a [`CoverageLedger`] so re-runs
//! skip unchanged files, and high-precision [`detectors`] that yield PoE 0–1
//! findings. An LLM challenge/judge reviewer is a seam on top of the deterministic
//! [`HeuristicReviewer`] (the local/POC path); both implement [`SourceReviewer`].
#![forbid(unsafe_code)]

pub mod detectors;

use detectors::{Detector, RawFinding};
use ignore::WalkBuilder;
use redclaw_core::model::Finding;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;

/// Crate version, surfaced for diagnostics.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// A file in the repository map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    pub path: String,
    pub language: String,
    pub bytes: u64,
}

/// The repository inventory.
#[derive(Clone, Debug, Default)]
pub struct RepoMap {
    pub files: Vec<FileEntry>,
}

fn language_of(path: &str) -> String {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    match ext {
        "rs" => "rust",
        "ts" | "tsx" => "typescript",
        "js" | "jsx" | "mjs" | "cjs" => "javascript",
        "py" => "python",
        "go" => "go",
        "java" => "java",
        "rb" => "ruby",
        "php" => "php",
        "c" | "h" => "c",
        "cpp" | "cc" | "hpp" => "cpp",
        "sh" | "bash" => "shell",
        "sql" => "sql",
        "yaml" | "yml" => "yaml",
        _ => "other",
    }
    .to_string()
}

/// Build a repository map, honouring `.gitignore` and `.redclawignore`.
pub fn map_repo(root: &Path) -> Result<RepoMap, SastError> {
    let mut files = Vec::new();
    let walker = WalkBuilder::new(root)
        .add_custom_ignore_filename(".redclawignore")
        .standard_filters(true)
        // Honour .gitignore even when the target is not (yet) a git checkout.
        .require_git(false)
        .build();
    for result in walker {
        let entry = result.map_err(|e| SastError::Walk(e.to_string()))?;
        if entry.file_type().is_some_and(|t| t.is_file()) {
            let md = entry
                .metadata()
                .map_err(|e| SastError::Walk(e.to_string()))?;
            let rel = entry
                .path()
                .strip_prefix(root)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .to_string();
            files.push(FileEntry {
                language: language_of(&rel),
                path: rel,
                bytes: md.len(),
            });
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(RepoMap { files })
}

/// Tracks which files have been reviewed, keyed by content hash, so an unchanged
/// file is not re-reviewed on the next run.
#[derive(Clone, Debug, Default)]
pub struct CoverageLedger {
    reviewed: HashMap<String, String>,
}

impl CoverageLedger {
    pub fn new() -> Self {
        Self::default()
    }
    /// True if this (path, content) pair has not been reviewed.
    pub fn needs_review(&self, path: &str, content_hash: &str) -> bool {
        self.reviewed
            .get(path)
            .map(|h| h != content_hash)
            .unwrap_or(true)
    }
    pub fn mark(&mut self, path: &str, content_hash: &str) {
        self.reviewed
            .insert(path.to_string(), content_hash.to_string());
    }
    pub fn reviewed_count(&self) -> usize {
        self.reviewed.len()
    }
}

/// Hex SHA-256 of file content.
pub fn content_hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Stable finding fingerprint: `sha256(rule | path | normalized-excerpt)`. Note it
/// does **not** include the line number, so a finding survives code moving around.
pub fn fingerprint(rule: &str, path: &str, excerpt: &str) -> String {
    let norm = excerpt.split_whitespace().collect::<Vec<_>>().join(" ");
    hex::encode(Sha256::digest(format!("{rule}|{path}|{norm}").as_bytes()))
}

/// Convert a raw detector hit into a core finding (severity already capped by PoE
/// inside `Finding::new`).
pub fn to_finding(raw: &RawFinding, path: &str) -> Finding {
    let fp = fingerprint(&raw.rule, path, &raw.excerpt);
    let title = format!("{}: {}", raw.rule, raw.message);
    let detail = format!("{path}:{}\n\n{}\n\n{}", raw.line, raw.excerpt, raw.message);
    Finding::new(fp, title, raw.category.clone(), raw.poe, raw.severity).with_detail(detail)
}

/// A source reviewer. The deterministic detectors are one impl; an LLM
/// challenge/judge reviewer is another, layered on top.
pub trait SourceReviewer {
    /// Review one file's text, returning raw findings.
    fn review(&self, path: &str, text: &str) -> Vec<RawFinding>;
}

/// The deterministic reviewer: runs the built-in detectors. The POC path.
pub struct HeuristicReviewer {
    detectors: Vec<Box<dyn Detector>>,
}
impl Default for HeuristicReviewer {
    fn default() -> Self {
        HeuristicReviewer {
            detectors: detectors::builtin(),
        }
    }
}
impl SourceReviewer for HeuristicReviewer {
    fn review(&self, path: &str, text: &str) -> Vec<RawFinding> {
        self.detectors
            .iter()
            .flat_map(|d| d.scan_file(path, text))
            .collect()
    }
}

/// Review a repository: map it, review each not-yet-covered text file, and return
/// deduped findings. Binary/huge files are skipped.
pub fn scan_repo<R: SourceReviewer>(
    root: &Path,
    reviewer: &R,
    ledger: &mut CoverageLedger,
) -> Result<Vec<Finding>, SastError> {
    let map = map_repo(root)?;
    let mut findings = Vec::new();
    let mut seen_fp = std::collections::HashSet::new();
    for file in &map.files {
        if file.bytes > 2 * 1024 * 1024 {
            continue; // skip very large files
        }
        let bytes = std::fs::read(root.join(&file.path)).map_err(SastError::Io)?;
        let Ok(text) = String::from_utf8(bytes) else {
            continue; // skip binary
        };
        let hash = content_hash(text.as_bytes());
        if !ledger.needs_review(&file.path, &hash) {
            continue;
        }
        for raw in reviewer.review(&file.path, &text) {
            let f = to_finding(&raw, &file.path);
            if seen_fp.insert(f.fingerprint.clone()) {
                findings.push(f);
            }
        }
        ledger.mark(&file.path, &hash);
    }
    Ok(findings)
}

/// SAST errors.
#[derive(Debug, thiserror::Error)]
pub enum SastError {
    #[error("walk error: {0}")]
    Walk(String),
    #[error("io error: {0}")]
    Io(#[source] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write(dir: &Path, rel: &str, body: &str) {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let mut f = std::fs::File::create(p).unwrap();
        f.write_all(body.as_bytes()).unwrap();
    }

    #[test]
    fn map_repo_honors_gitignore_and_redclawignore() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "src/main.rs", "fn main() {}\n");
        write(dir.path(), "secret.env", "API_KEY=zzz\n");
        write(dir.path(), "vendor/big.js", "// generated\n");
        write(dir.path(), ".gitignore", "secret.env\n");
        write(dir.path(), ".redclawignore", "vendor/\n");

        let map = map_repo(dir.path()).unwrap();
        let paths: Vec<_> = map.files.iter().map(|f| f.path.as_str()).collect();
        assert!(paths.contains(&"src/main.rs"));
        assert!(
            !paths.iter().any(|p| p.contains("secret.env")),
            "gitignore respected"
        );
        assert!(
            !paths.iter().any(|p| p.contains("vendor")),
            "redclawignore respected"
        );
        assert_eq!(
            map.files
                .iter()
                .find(|f| f.path == "src/main.rs")
                .unwrap()
                .language,
            "rust"
        );
    }

    #[test]
    fn coverage_ledger_skips_unchanged() {
        let mut led = CoverageLedger::new();
        assert!(led.needs_review("a.rs", "h1"));
        led.mark("a.rs", "h1");
        assert!(!led.needs_review("a.rs", "h1"));
        assert!(led.needs_review("a.rs", "h2")); // content changed
    }

    #[test]
    fn fingerprint_is_line_independent() {
        let a = fingerprint("dangerous-sink", "x.js", "const x = eval(y);");
        let b = fingerprint("dangerous-sink", "x.js", "const x = eval(y);");
        let c = fingerprint("dangerous-sink", "x.js", "const x =   eval(y);"); // whitespace
        assert_eq!(a, b);
        assert_eq!(a, c, "normalized whitespace -> same fingerprint");
    }

    #[test]
    fn scan_repo_finds_and_dedups() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "a.js", "const x = eval(userInput);\n");
        write(dir.path(), "clean.rs", "fn ok() {}\n");
        let mut led = CoverageLedger::new();
        let reviewer = HeuristicReviewer::default();
        let findings = scan_repo(dir.path(), &reviewer, &mut led).unwrap();
        assert!(findings.iter().any(|f| f.category == "command-injection"));

        // Re-scan: unchanged files are skipped, so no new findings.
        let again = scan_repo(dir.path(), &reviewer, &mut led).unwrap();
        assert!(again.is_empty(), "coverage ledger skips unchanged files");
    }
}
