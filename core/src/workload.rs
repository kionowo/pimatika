//! The link between a signed permit and the workload actually launched.
//!
//! A permit declares `workload_identity.code_digest`, `config_digest` and
//! `dependency_digest`. Signing proves who wrote those values; it does not
//! prove that the program about to run is the one they describe. This module
//! recomputes the digest of what is on disk and compares it with what was
//! signed, so a runtime can refuse to start a workload the permit is not about.
//!
//! **Digest format.** Both forms are `blake3:<64 lowercase hex>`.
//!
//! - A **file** digests to BLAKE3 of its bytes — what `b3sum` prints, and what
//!   the examples' `make_permit.py` already writes.
//! - A **directory** digests to BLAKE3 over the domain line
//!   `pimatika-tree-v1\n` followed by one record per regular file below it,
//!   sorted by path bytes: `<path>\0<blake3 hex of the file>\n`, where `<path>`
//!   is relative to the directory and uses `/`. Nothing is skipped: a `.git`
//!   or a `__pycache__` inside the directory is part of what was launched, so
//!   the caller passes the exact directory it means.
//!
//! A symbolic link anywhere in the walk is refused rather than followed or
//! skipped: followed, it lets the digest describe a file outside the tree;
//! skipped, it lets an unhashed file run.

use crate::WorkloadPermit;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

/// The domain line a directory digest starts with. Changing the format means a
/// new line, never a new meaning for this one.
pub const TREE_DOMAIN: &[u8] = b"pimatika-tree-v1\n";

const PREFIX: &str = "blake3:";

/// Why a path could not be digested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestError(pub String);

impl std::fmt::Display for DigestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DigestError {}

fn file_hex(path: &Path) -> Result<String, DigestError> {
    // `walk` saw a regular file; between its look and this open the entry can
    // be swapped for a link, which `File::open` would follow. Read only what
    // was looked at: a regular file, and on unix the very same inode.
    let before = fs::symlink_metadata(path)
        .map_err(|e| DigestError(format!("cannot stat {}: {e}", path.display())))?;
    if !before.file_type().is_file() {
        return Err(DigestError(format!(
            "{} changed while it was being read: it is no longer a regular file",
            path.display()
        )));
    }
    let mut file = fs::File::open(path)
        .map_err(|e| DigestError(format!("cannot read {}: {e}", path.display())))?;
    let opened = file
        .metadata()
        .map_err(|e| DigestError(format!("cannot stat {}: {e}", path.display())))?;
    #[cfg(unix)]
    let same = {
        use std::os::unix::fs::MetadataExt;
        opened.dev() == before.dev() && opened.ino() == before.ino()
    };
    #[cfg(not(unix))]
    let same = true;
    if !opened.is_file() || !same {
        return Err(DigestError(format!(
            "{} changed while it was being read",
            path.display()
        )));
    }
    let mut hasher = blake3::Hasher::new();
    hasher
        .update_reader(&mut file)
        .map_err(|e| DigestError(format!("cannot read {}: {e}", path.display())))?;
    Ok(hasher.finalize().to_hex().to_string())
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<(), DigestError> {
    let entries = fs::read_dir(dir)
        .map_err(|e| DigestError(format!("cannot list {}: {e}", dir.display())))?;
    for entry in entries {
        let entry =
            entry.map_err(|e| DigestError(format!("cannot list {}: {e}", dir.display())))?;
        let path = entry.path();
        let kind = entry
            .file_type()
            .map_err(|e| DigestError(format!("cannot stat {}: {e}", path.display())))?;
        if kind.is_symlink() {
            return Err(DigestError(format!(
                "{} is a symbolic link; a workload digest covers files, not what a link points at",
                path.display()
            )));
        }
        if kind.is_dir() {
            walk(root, &path, out)?;
        } else if kind.is_file() {
            let rel = path.strip_prefix(root).map_err(|_| {
                DigestError(format!("{} escapes {}", path.display(), root.display()))
            })?;
            let mut parts = Vec::new();
            for c in rel.components() {
                let s = c.as_os_str().to_str().ok_or_else(|| {
                    DigestError(format!("{} is not a UTF-8 path", path.display()))
                })?;
                parts.push(s);
            }
            out.push((parts.join("/"), path));
        } else {
            return Err(DigestError(format!(
                "{} is neither a file nor a directory",
                path.display()
            )));
        }
    }
    Ok(())
}

/// The `blake3:<hex>` digest of a file or a directory, in the format above.
pub fn digest_path(path: &Path) -> Result<String, DigestError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| DigestError(format!("cannot read {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(DigestError(format!(
            "{} is a symbolic link; pass the file or directory it points at",
            path.display()
        )));
    }
    if meta.is_file() {
        return Ok(format!("{PREFIX}{}", file_hex(path)?));
    }
    if !meta.is_dir() {
        return Err(DigestError(format!(
            "{} is neither a file nor a directory",
            path.display()
        )));
    }
    let mut files = Vec::new();
    walk(path, path, &mut files)?;
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut tree = blake3::Hasher::new();
    tree.update(TREE_DOMAIN);
    for (rel, full) in &files {
        tree.update(rel.as_bytes());
        tree.update(b"\0");
        tree.update(file_hex(full)?.as_bytes());
        tree.update(b"\n");
    }
    Ok(format!("{PREFIX}{}", tree.finalize().to_hex()))
}

/// Why a workload field was refused. One value renders both the stable code
/// and the sentence, so the two cannot drift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkloadRefusal {
    /// What is on disk is not what the permit signed.
    Mismatch { declared: String, observed: String },
    /// The permit's value is not a `blake3:<64 hex>` digest this check can compare.
    Unsupported { declared: String },
    /// The path could not be digested.
    Unreadable { detail: String },
}

impl WorkloadRefusal {
    /// The stable machine code. Never reworded once published.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Mismatch { .. } => "workload_digest_mismatch",
            Self::Unsupported { .. } => "workload_digest_unsupported",
            Self::Unreadable { .. } => "workload_unreadable",
        }
    }

    fn message(&self, field: &str) -> String {
        match self {
            Self::Mismatch { declared, observed } => format!(
                "workload_identity.{field}: the permit signed {declared}, the path given digests to {observed}"
            ),
            Self::Unsupported { declared } => format!(
                "workload_identity.{field} is {declared:?}, not a blake3:<64 hex> digest this check can compare"
            ),
            Self::Unreadable { detail } => format!("workload_identity.{field}: {detail}"),
        }
    }
}

/// The paths a caller says it is about to launch. `code` is required: a
/// workload check that does not look at the code checks nothing that matters.
#[derive(Debug, Clone)]
pub struct WorkloadPaths<'a> {
    pub code: &'a Path,
    pub config: Option<&'a Path>,
    pub dependencies: Option<&'a Path>,
}

/// One field compared.
#[derive(Debug, Clone, Serialize)]
pub struct WorkloadFieldCheck {
    /// `code_digest`, `config_digest` or `dependency_digest`.
    pub field: &'static str,
    pub path: String,
    pub declared: Option<String>,
    pub observed: Option<String>,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// The whole comparison. `ok` only when every field given matched.
#[derive(Debug, Clone, Serialize)]
pub struct WorkloadReport {
    pub ok: bool,
    pub permit_digest: String,
    pub checks: Vec<WorkloadFieldCheck>,
    /// The codes of the failed checks, in order, beside the sentences.
    pub reasons: Vec<&'static str>,
    pub errors: Vec<String>,
}

fn is_blake3_digest(v: &str) -> bool {
    v.strip_prefix(PREFIX)
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

fn check_field(permit: &WorkloadPermit, field: &'static str, path: &Path) -> WorkloadFieldCheck {
    let declared = permit
        .workload_identity
        .get(field)
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let observed = digest_path(path);
    let refusal = match (&declared, &observed) {
        (_, Err(e)) => Some(WorkloadRefusal::Unreadable {
            detail: e.0.clone(),
        }),
        (Some(d), Ok(_)) if !is_blake3_digest(d) => Some(WorkloadRefusal::Unsupported {
            declared: d.clone(),
        }),
        (None, Ok(_)) => Some(WorkloadRefusal::Unsupported {
            declared: String::new(),
        }),
        (Some(d), Ok(o)) if d != o => Some(WorkloadRefusal::Mismatch {
            declared: d.clone(),
            observed: o.clone(),
        }),
        _ => None,
    };
    WorkloadFieldCheck {
        field,
        path: path.display().to_string(),
        declared,
        observed: observed.ok(),
        ok: refusal.is_none(),
        reason: refusal.as_ref().map(WorkloadRefusal::reason),
        message: refusal.as_ref().map(|r| r.message(field)),
    }
}

/// Compare what is on disk with what the (already verified) permit signed.
///
/// The permit must have gone through [`WorkloadPermit::load_and_verify`]: this compares
/// digests, it does not check who signed them.
pub fn verify_workload(permit: &WorkloadPermit, paths: &WorkloadPaths<'_>) -> WorkloadReport {
    let mut checks = vec![check_field(permit, "code_digest", paths.code)];
    if let Some(p) = paths.config {
        checks.push(check_field(permit, "config_digest", p));
    }
    if let Some(p) = paths.dependencies {
        checks.push(check_field(permit, "dependency_digest", p));
    }
    let reasons = checks.iter().filter_map(|c| c.reason).collect();
    let errors = checks.iter().filter_map(|c| c.message.clone()).collect();
    WorkloadReport {
        ok: checks.iter().all(|c| c.ok),
        permit_digest: permit.permit_digest().to_string(),
        checks,
        reasons,
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("pimatika-workload-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_file_digests_to_blake3_of_its_bytes() {
        let d = tmp("file");
        let f = d.join("app.py");
        fs::write(&f, b"print('hi')\n").unwrap();
        assert_eq!(
            digest_path(&f).unwrap(),
            format!("blake3:{}", blake3::hash(b"print('hi')\n").to_hex())
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_directory_digest_follows_the_published_format() {
        let d = tmp("tree");
        fs::create_dir_all(d.join("pkg")).unwrap();
        fs::write(d.join("b.txt"), b"B").unwrap();
        fs::write(d.join("pkg/a.py"), b"A").unwrap();
        let mut expect = blake3::Hasher::new();
        expect.update(TREE_DOMAIN);
        for (p, c) in [("b.txt", b"B"), ("pkg/a.py", b"A")] {
            expect.update(p.as_bytes());
            expect.update(b"\0");
            expect.update(blake3::hash(c).to_hex().as_bytes());
            expect.update(b"\n");
        }
        assert_eq!(
            digest_path(&d).unwrap(),
            format!("blake3:{}", expect.finalize().to_hex())
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn any_change_in_a_tree_changes_its_digest() {
        let d = tmp("change");
        fs::write(d.join("a"), b"1").unwrap();
        let before = digest_path(&d).unwrap();
        // A new file, even empty, is a change.
        fs::write(d.join("b"), b"").unwrap();
        let added = digest_path(&d).unwrap();
        assert_ne!(before, added);
        // A rename with the same bytes is a change.
        fs::rename(d.join("b"), d.join("c")).unwrap();
        assert_ne!(added, digest_path(&d).unwrap());
        fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    // Creating a symlink needs privileges on Windows; the refusal it tests is
    // the same code on every platform.
    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_is_refused_not_followed() {
        let d = tmp("link");
        fs::write(d.join("real"), b"x").unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("link")).unwrap();
        let err = digest_path(&d).unwrap_err();
        assert!(err.0.contains("symbolic link"), "{err}");
        assert!(digest_path(&d.join("link")).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_missing_path_is_an_error() {
        assert!(digest_path(Path::new("/nonexistent/pimatika/workload")).is_err());
    }

    #[test]
    fn refusal_codes_are_stable() {
        let m = WorkloadRefusal::Mismatch {
            declared: "a".into(),
            observed: "b".into(),
        };
        assert_eq!(m.reason(), "workload_digest_mismatch");
        assert_eq!(
            WorkloadRefusal::Unsupported {
                declared: "sha256:x".into()
            }
            .reason(),
            "workload_digest_unsupported"
        );
        assert_eq!(
            WorkloadRefusal::Unreadable {
                detail: String::new()
            }
            .reason(),
            "workload_unreadable"
        );
    }

    #[test]
    fn only_a_blake3_hex_digest_is_comparable() {
        assert!(is_blake3_digest(&format!("blake3:{}", "a".repeat(64))));
        assert!(!is_blake3_digest("blake3:placeholder"));
        assert!(!is_blake3_digest(&format!("blake3:{}", "A".repeat(64))));
        assert!(!is_blake3_digest(&format!("sha256:{}", "a".repeat(64))));
    }
}
