//! Portable proof bundle — the "Sovereign Evidence Plane" deliverable.
//!
//! A bundle is a directory an auditor can verify on a bare machine with only
//! the open-source verifier and an out-of-band trust anchor — no shared
//! secret, no network. It packages:
//!
//! ```text
//! bundle/
//!   manifest.json     paths of the parts + the model digest to cross-check
//!   permit.yaml          Ed25519-signed permit
//!   evidence.jsonl    sealed, chained evidence log
//!   registry.json     (optional) root-signed key registry — enables rotation
//!   model.onnx        (optional) the model artifact, for digest cross-anchor
//! ```
//!
//! [`verify_bundle`] runs three checks, all fail-closed:
//! 1. **permit** — Ed25519 signature valid; the signer key is trusted (pinned
//!    leaf, or authorized for role `permit` by the registry under the pinned root).
//! 2. **Chain** — full `litatoli` chain verification (per-entry Ed25519 +
//!    seq + prev_hash), trusted the same way for role `evidence`.
//! 3. **Cross-anchor** — every `ai_inference` entry names the permit's digest and
//!    the model digest; the model digest also matches the permit's
//!    `workload_identity.model_digest` and (when the artifact is bundled) the
//!    artifact on disk.
//!
//! The trust anchor is supplied by the CALLER, never taken from inside the
//! bundle — a bundle that vouches for its own anchor proves nothing.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use litatoli_core::trust::{SignedKeyRegistry, ROLE_EVIDENCE, ROLE_PERMIT};
use litatoli_core::verify::{verify_chain, TrustPolicy};

use crate::permit::WorkloadPermit;

pub const BUNDLE_VERSION: &str = "1";
pub const MANIFEST_NAME: &str = "manifest.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleManifest {
    pub bundle_version: String,
    /// Relative path of the signed permit (e.g. `permit.yaml`).
    pub permit: String,
    /// Relative path of the evidence log (e.g. `evidence.jsonl`).
    pub evidence: String,
    /// Relative path of the signed key registry, when the bundle uses
    /// rotation / root-anchor mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<String>,
    /// Relative path of the model artifact, when bundled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The model digest to cross-check (also present in the permit). Kept in the
    /// manifest so the check runs even when the artifact itself is not bundled.
    pub model_digest: String,
    pub created_at: String,
}

/// How the caller pins trust for a bundle verification.
pub enum BundleTrust {
    /// Pin the permit signer and the evidence signer directly (single keys). The
    /// two may be the same key.
    Leaf {
        permit_pubkey: String,
        evidence_pubkey: String,
    },
    /// Pin a root; the bundle's registry must authorize the permit key (role
    /// `permit`) and each evidence key (role `evidence`).
    Root(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct BundleCheck {
    pub name: String,
    pub ok: bool,
    pub detail: serde_json::Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct BundleReport {
    pub ok: bool,
    pub checks: Vec<BundleCheck>,
}

impl BundleReport {
    fn push(&mut self, name: &str, ok: bool, detail: serde_json::Value) {
        if !ok {
            self.ok = false;
        }
        self.checks.push(BundleCheck {
            name: name.to_string(),
            ok,
            detail,
        });
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    #[error("io: {0}")]
    Io(String),
    #[error("manifest: {0}")]
    Manifest(String),
}

fn read(path: &Path) -> Result<String, BundleError> {
    std::fs::read_to_string(path)
        .map_err(|e| BundleError::Io(format!("read {}: {e}", path.display())))
}

fn blake3_file(path: &Path) -> Result<String, BundleError> {
    let bytes = std::fs::read(path)
        .map_err(|e| BundleError::Io(format!("read {}: {e}", path.display())))?;
    Ok(format!("blake3:{}", blake3::hash(&bytes).to_hex()))
}

/// Load and structurally validate the manifest of a bundle directory.
pub fn load_manifest(dir: &Path) -> Result<BundleManifest, BundleError> {
    let text = read(&dir.join(MANIFEST_NAME))?;
    let manifest: BundleManifest = serde_json::from_str(&text)
        .map_err(|e| BundleError::Manifest(format!("parse {MANIFEST_NAME}: {e}")))?;
    if manifest.bundle_version != BUNDLE_VERSION {
        return Err(BundleError::Manifest(format!(
            "bundle_version must be '{BUNDLE_VERSION}', got '{}'",
            manifest.bundle_version
        )));
    }
    Ok(manifest)
}

/// Pull a `blake3:` string field out of a permit sub-object (`workload_identity`,
/// `attestation_proof`, …).
fn json_str<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|x| x.as_str())
}

/// Whether the registry step produced a usable answer, or has already refused
/// the bundle. `Ready(None)` is leaf mode, where there is legitimately none.
enum RegistryOutcome {
    Ready(Option<SignedKeyRegistry>),
    Refused,
}

/// Load and verify the signed key registry. Root-anchor mode only: in leaf mode
/// the caller pinned the keys directly and there is nothing to load.
fn load_bundle_registry(
    dir: &Path,
    trust: &BundleTrust,
    manifest: &BundleManifest,
    report: &mut BundleReport,
) -> Result<RegistryOutcome, BundleError> {
    let root = match trust {
        BundleTrust::Root(root) => root,
        BundleTrust::Leaf { .. } => return Ok(RegistryOutcome::Ready(None)),
    };
    let Some(rel) = &manifest.registry else {
        report.push(
            "registry",
            false,
            serde_json::json!("root-anchor mode requires a registry in the bundle"),
        );
        return Ok(RegistryOutcome::Refused);
    };
    let text = read(&dir.join(rel))?;
    let reg: SignedKeyRegistry = match serde_json::from_str(&text) {
        Ok(reg) => reg,
        Err(e) => {
            report.push(
                "registry",
                false,
                serde_json::json!(format!("parse registry: {e}")),
            );
            return Ok(RegistryOutcome::Refused);
        }
    };
    if let Err(e) = reg.verify(root.trim()) {
        report.push("registry", false, serde_json::json!(e.to_string()));
        return Ok(RegistryOutcome::Refused);
    }
    report.push(
        "registry",
        true,
        serde_json::json!({ "root_pubkey": reg.payload.root_pubkey, "keys": reg.payload.keys.len() }),
    );
    Ok(RegistryOutcome::Ready(Some(reg)))
}

/// Check 1 — the permit's Ed25519 signature; in root mode its signer must also be
/// registry-authorized for role `permit` at the permit's own `signed_at`.
///
/// Returns the parsed permit even when authorization failed: the cross-anchor
/// check still has something to compare, and the refusal is already recorded.
fn check_permit(
    dir: &Path,
    manifest: &BundleManifest,
    trust: &BundleTrust,
    registry: Option<&SignedKeyRegistry>,
    report: &mut BundleReport,
) -> Result<Option<WorkloadPermit>, BundleError> {
    let permit_yaml = read(&dir.join(&manifest.permit))?;
    let verified = match trust {
        BundleTrust::Leaf { permit_pubkey, .. } => {
            WorkloadPermit::verify_ed25519(&permit_yaml, Some(permit_pubkey), false)
        }
        // Root mode: verify the signature self-consistently (unpinned), then
        // authorize the embedded key against the registry below.
        BundleTrust::Root(_) => WorkloadPermit::verify_ed25519(&permit_yaml, None, true),
    };
    let b = match verified {
        Ok(b) => b,
        Err(e) => {
            report.push("permit", false, serde_json::json!(e.to_string()));
            return Ok(None);
        }
    };
    match (trust, registry) {
        (BundleTrust::Root(_), Some(reg)) => {
            let pk = b.policy_identity.ed25519_pubkey.clone().unwrap_or_default();
            let signed_at = json_str(&b.attestation_proof, "signed_at")
                .unwrap_or(&reg.payload.issued_at)
                .to_string();
            match reg.authorizes_at(&pk, ROLE_PERMIT, &signed_at) {
                Ok(()) => report.push(
                    "permit",
                    true,
                    serde_json::json!({ "permit_digest": b.permit_digest(), "signer": pk, "mode": "registry" }),
                ),
                Err(e) => report.push("permit", false, serde_json::json!(e.to_string())),
            }
        }
        _ => report.push(
            "permit",
            true,
            serde_json::json!({ "permit_digest": b.permit_digest(), "mode": "leaf" }),
        ),
    }
    Ok(Some(b))
}

/// Check 2 — full `litatoli` chain verification (per-entry Ed25519 + seq +
/// prev_hash), trusted the same way as the permit but for role `evidence`.
fn check_chain(
    entries: &[litatoli_core::types::EvidenceEntry],
    trust: &BundleTrust,
    registry: Option<&SignedKeyRegistry>,
    report: &mut BundleReport,
) {
    let policy = match trust {
        BundleTrust::Leaf {
            evidence_pubkey, ..
        } => TrustPolicy::Pinned(evidence_pubkey.trim().to_ascii_lowercase()),
        BundleTrust::Root(_) => TrustPolicy::Registry {
            registry: Box::new(registry.cloned().expect("registry present in root mode")),
            role: ROLE_EVIDENCE.to_string(),
        },
    };
    let chain = verify_chain(entries, &policy);
    // `Finding.errors` is now `Vec<Failure>` (a stable `reason` code beside the
    // prose `message`, the refusal shape the licensing engine settled on).
    // `Failure` is not `Serialize`, so render each into a `{reason, message}`
    // object here — keeping the machine code, not flattening it into prose.
    let chain_errors: Vec<Vec<serde_json::Value>> = chain
        .findings
        .iter()
        .filter(|f| !f.ok)
        .map(|f| {
            f.errors
                .iter()
                .map(|e| serde_json::json!({"reason": e.reason, "message": e.message}))
                .collect()
        })
        .collect();
    report.push(
        "chain",
        chain.ok,
        serde_json::json!({
            "entries": chain.total_entries,
            "ed25519_signed": chain.ed25519_signed,
            "distinct_pubkeys": chain.distinct_pubkeys.len(),
            "trust_mode": chain.trust_label,
            // Whether every entry is in its place: format-1 entries no legacy
            // commitment covers are signed but not bound to their positions
            // (litatoli FORMAT.md §2.1), whatever the head checks say.
            "positions_bound": chain.positions_bound,
            "unbound_seqs": chain.unbound_seqs,
            "integrity": if chain.unbound_seqs.is_empty() { "full" } else { "limited" },
            "errors": chain_errors,
        }),
    );
}

/// Check 3 — the model digest agrees across manifest, permit and (when bundled)
/// the artifact on disk, and every `ai_inference` entry names both the permit
/// digest and that model digest.
fn check_cross_anchor(
    dir: &Path,
    manifest: &BundleManifest,
    permit: Option<&WorkloadPermit>,
    entries: &[litatoli_core::types::EvidenceEntry],
    report: &mut BundleReport,
) {
    let mut anchor_errors: Vec<String> = Vec::new();

    let permit_model_digest =
        permit.and_then(|b| json_str(&b.workload_identity, "model_digest").map(str::to_string));
    if let Some(bmd) = &permit_model_digest {
        if bmd != &manifest.model_digest {
            anchor_errors.push(format!(
                "manifest.model_digest {} != permit workload_identity.model_digest {bmd}",
                manifest.model_digest
            ));
        }
    } else {
        anchor_errors.push("permit has no workload_identity.model_digest".to_string());
    }

    if let Some(model_rel) = &manifest.model {
        match blake3_file(&dir.join(model_rel)) {
            Ok(disk) => {
                if disk != manifest.model_digest {
                    anchor_errors.push(format!(
                        "bundled model artifact digest {disk} != manifest.model_digest {}",
                        manifest.model_digest
                    ));
                }
            }
            Err(e) => anchor_errors.push(e.to_string()),
        }
    }

    let permit_digest = permit.map(|b| b.permit_digest().to_string());
    let mut ai_entries = 0usize;
    for entry in entries {
        if entry.evidence_type != "ai_inference" {
            continue;
        }
        ai_entries += 1;
        let p = &entry.payload;
        if let Some(bd) = &permit_digest {
            if json_str(p, "permit_digest") != Some(bd.as_str()) {
                anchor_errors.push(format!("entry seq {} permit_digest != permit", entry.seq));
            }
        }
        if json_str(p, "model_digest") != Some(manifest.model_digest.as_str()) {
            anchor_errors.push(format!("entry seq {} model_digest != manifest", entry.seq));
        }
    }
    if ai_entries == 0 {
        anchor_errors.push("no ai_inference entries in the evidence log".to_string());
    }

    report.push(
        "cross_anchor",
        anchor_errors.is_empty(),
        serde_json::json!({
            "ai_inference_entries": ai_entries,
            "model_digest": manifest.model_digest,
            "errors": anchor_errors.iter().take(10).collect::<Vec<_>>(),
        }),
    );
}

/// Check 4 — anti-truncation.
///
/// A hash-chain detects tampering, reordering and middle-deletion, but NOT
/// truncation of the tail (a shorter prefix stays internally consistent).
/// A finalized bundle must therefore END with a checkpoint that covers every
/// preceding entry. `verify_chain` already recomputed that checkpoint's
/// Merkle root and its entry_count/through_seq against the entries actually
/// present (§2), so requiring the LAST entry to be a checkpoint closes the
/// gap: dropping the tail either removes the checkpoint (the last entry is
/// then not a checkpoint) or leaves counts that no longer match (caught by
/// the chain check). An attacker without the evidence key cannot forge a
/// fresh covering checkpoint.
fn check_head_checkpoint(
    entries: &[litatoli_core::types::EvidenceEntry],
    expected_head_merkle: Option<&str>,
    report: &mut BundleReport,
) {
    let last = entries.last();
    let head_is_checkpoint = matches!(last, Some(e) if e.evidence_type == "checkpoint");
    let mut head_errors: Vec<String> = Vec::new();
    if !head_is_checkpoint {
        head_errors.push(
            "bundle must end with a checkpoint covering all entries (anti-truncation)".to_string(),
        );
    } else if let Some(expected) = expected_head_merkle {
        // Optional out-of-band head anchor: pinning the terminal checkpoint's
        // merkle_root is what actually closes ROLLBACK (truncation to a prior
        // valid checkpoint) — which is otherwise undetectable in a self-contained
        // offline bundle. Without --expect-head, this residual stands (documented).
        let got = last
            .and_then(|e| json_str(&e.payload, "merkle_root"))
            .unwrap_or("");
        if got != expected.trim() {
            head_errors.push(format!(
                "head checkpoint merkle_root {got} != pinned --expect-head {}                  (rollback / truncation to a prior checkpoint)",
                expected.trim()
            ));
        }
    }
    report.push(
        "head_checkpoint",
        head_errors.is_empty(),
        serde_json::json!({
            "last_evidence_type": last.map(|e| e.evidence_type.as_str()),
            "head_pinned": expected_head_merkle.is_some(),
            "errors": head_errors,
        }),
    );
}

/// Verify a bundle directory against a caller-supplied trust anchor.
/// Everything runs offline; no secret is consulted.
///
/// Each numbered check is its own function above; this is the order they run
/// in and the three points at which the bundle is refused outright.
pub fn verify_bundle(
    dir: &Path,
    trust: &BundleTrust,
    expected_head_merkle: Option<&str>,
) -> Result<BundleReport, BundleError> {
    let manifest = load_manifest(dir)?;
    let mut report = BundleReport {
        ok: true,
        checks: Vec::new(),
    };

    // Load the registry once, when in root mode.
    let registry = match load_bundle_registry(dir, trust, &manifest, &mut report)? {
        RegistryOutcome::Ready(reg) => reg,
        RegistryOutcome::Refused => return Ok(report),
    };

    // ---- 1. permit ------------------------------------------------------------
    let permit = check_permit(dir, &manifest, trust, registry.as_ref(), &mut report)?;

    // ---- 2. Chain ----------------------------------------------------------
    let evidence_path = dir.join(&manifest.evidence);
    let entries = match litatoli_core::evidence_log::read_entries_raw(&evidence_path) {
        Ok(e) => e,
        Err(e) => {
            report.push(
                "chain",
                false,
                serde_json::json!(format!("read evidence: {e}")),
            );
            return Ok(report);
        }
    };
    check_chain(&entries, trust, registry.as_ref(), &mut report);

    // ---- 3. Cross-anchor ---------------------------------------------------
    check_cross_anchor(dir, &manifest, permit.as_ref(), &entries, &mut report);

    // ---- 4. Head checkpoint (anti-truncation) ------------------------------
    check_head_checkpoint(&entries, expected_head_merkle, &mut report);

    Ok(report)
}

/// A scratch directory inside the bundle, removed however assembly ends.
struct StagingDir(PathBuf);

impl StagingDir {
    /// Inside `out_dir`, so publishing is a rename on one filesystem.
    fn new(out_dir: &Path) -> Result<Self, BundleError> {
        let pid = std::process::id();
        for attempt in 0..1024u32 {
            let path = out_dir.join(format!(".bundle-create-{pid}-{attempt}"));
            match std::fs::create_dir(&path) {
                Ok(()) => return Ok(StagingDir(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(BundleError::Io(format!("mkdir {}: {e}", path.display())));
                }
            }
        }
        Err(BundleError::Io(format!(
            "no free staging directory in {}",
            out_dir.display()
        )))
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Assemble a bundle directory: copy the parts in and write the manifest.
/// `model` is optional; when omitted, `model_digest` must be supplied (it is
/// read from the permit's `workload_identity.model_digest`).
///
/// A source may BE a destination (`--permit bundle/permit.yaml --out bundle`),
/// by path, symlink or hard link, and copying straight onto it truncates it
/// before the first byte is read: the permit and the log went to zero bytes,
/// then the parse failed. So the parts are assembled in a staging directory and
/// renamed into place once everything has been read and parsed; a run that
/// fails leaves what was there untouched.
#[allow(clippy::too_many_arguments)]
pub fn create_bundle(
    out_dir: &Path,
    permit_src: &Path,
    evidence_src: &Path,
    registry_src: Option<&Path>,
    model_src: Option<&Path>,
    created_at: String,
) -> Result<PathBuf, BundleError> {
    std::fs::create_dir_all(out_dir)
        .map_err(|e| BundleError::Io(format!("mkdir {}: {e}", out_dir.display())))?;

    let staging = StagingDir::new(out_dir)?;

    let copy = |src: &Path, name: &str| -> Result<String, BundleError> {
        std::fs::copy(src, staging.0.join(name))
            .map_err(|e| BundleError::Io(format!("copy {} -> {name}: {e}", src.display())))?;
        Ok(name.to_string())
    };

    let permit = copy(permit_src, "permit.yaml")?;
    let evidence = copy(evidence_src, "evidence.jsonl")?;
    let registry = match registry_src {
        Some(p) => Some(copy(p, "registry.json")?),
        None => None,
    };

    // model_digest is authoritative from the permit; cross-checked at verify time.
    let permit_yaml = read(&staging.0.join(&permit))?;
    // Read the way verification reads it, so the digest recorded here is the
    // one the signed bytes carry.
    let parsed: WorkloadPermit = crate::canon::parse_value(&permit_yaml)
        .map_err(|e| e.to_string())
        .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
        .map_err(|e| BundleError::Manifest(format!("parse permit for model_digest: {e}")))?;
    let model_digest = json_str(&parsed.workload_identity, "model_digest")
        .ok_or_else(|| {
            BundleError::Manifest("permit has no workload_identity.model_digest".into())
        })?
        .to_string();

    let model = match model_src {
        Some(p) => {
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("bin");
            Some(copy(p, &format!("model.{ext}"))?)
        }
        None => None,
    };

    let manifest = BundleManifest {
        bundle_version: BUNDLE_VERSION.to_string(),
        permit,
        evidence,
        registry,
        model,
        model_digest,
        created_at,
    };
    let json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| BundleError::Manifest(format!("serialize manifest: {e}")))?;
    std::fs::write(staging.0.join(MANIFEST_NAME), json + "\n")
        .map_err(|e| BundleError::Io(format!("write manifest: {e}")))?;

    // The manifest last: it names the other parts, so it must not appear first.
    let parts: Vec<&str> = [&manifest.permit, &manifest.evidence]
        .into_iter()
        .chain(manifest.registry.as_ref())
        .chain(manifest.model.as_ref())
        .map(String::as_str)
        .chain([MANIFEST_NAME])
        .collect();
    // A part the previous manifest named and this one does not — a registry or
    // a model dropped from the new bundle — was left behind, unreferenced, for
    // a reader to mistake for part of it. It goes with the generation it
    // belonged to.
    let obsolete = previous_parts(out_dir)
        .into_iter()
        .filter(|name| !parts.contains(&name.as_str()))
        .collect::<Vec<_>>();
    let obsolete: Vec<&str> = obsolete.iter().map(String::as_str).collect();
    publish(out_dir, &staging.0, &parts, &obsolete)?;
    Ok(out_dir.join(MANIFEST_NAME))
}

/// The parts the manifest already in `out_dir` names, when it reads. Only plain
/// file names: a manifest is not trusted to point anywhere outside the bundle.
fn previous_parts(out_dir: &Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(out_dir.join(MANIFEST_NAME)) else {
        return Vec::new();
    };
    let Ok(old) = serde_json::from_str::<BundleManifest>(&text) else {
        return Vec::new();
    };
    [
        Some(old.permit),
        Some(old.evidence),
        old.registry,
        old.model,
    ]
    .into_iter()
    .flatten()
    .filter(|name| {
        !name.is_empty()
                && name != MANIFEST_NAME
                && !name.starts_with('.')
                && Path::new(name).file_name() == Some(std::ffi::OsStr::new(name))
                // A regular file only: never carry off a directory it names.
                && std::fs::symlink_metadata(out_dir.join(name)).is_ok_and(|m| m.is_file())
    })
    .collect()
}

/// Move the staged `parts` into `out_dir` as one generation. Replacing them one
/// by one left a mix when a rename failed halfway: new permit and log beside
/// the old manifest, and a bundle that had verified no longer did. So nothing
/// is touched until every destination is known to be replaceable, the files
/// being replaced are set aside (the old manifest first, so no stale manifest
/// ever names new parts), and any failure puts them back. `obsolete` are the
/// previous generation's parts this one does not carry: set aside the same way,
/// so they leave with it on success and come back with it on failure.
///
/// Not one atomic swap — a crash between two renames can still leave the
/// directory with no manifest — but never a manifest naming a part of another
/// generation, and never a verified bundle turned into a failing one.
fn publish(
    out_dir: &Path,
    staging: &Path,
    parts: &[&str],
    obsolete: &[&str],
) -> Result<(), BundleError> {
    for name in parts {
        let dst = out_dir.join(name);
        if std::fs::symlink_metadata(&dst).is_ok_and(|m| m.is_dir()) {
            return Err(BundleError::Io(format!(
                "publish {name}: {} is a directory",
                dst.display()
            )));
        }
    }
    let previous = staging.join(".previous");
    std::fs::create_dir(&previous)
        .map_err(|e| BundleError::Io(format!("mkdir {}: {e}", previous.display())))?;

    let mut set_aside: Vec<&str> = Vec::new();
    let mut published: Vec<&str> = Vec::new();
    let mut run = || -> Result<(), BundleError> {
        let manifest_first = parts
            .iter()
            .filter(|n| **n == MANIFEST_NAME)
            .chain(parts.iter().filter(|n| **n != MANIFEST_NAME))
            .chain(obsolete.iter());
        for name in manifest_first {
            let dst = out_dir.join(name);
            if std::fs::symlink_metadata(&dst).is_ok() {
                std::fs::rename(&dst, previous.join(name))
                    .map_err(|e| BundleError::Io(format!("set aside {name}: {e}")))?;
                set_aside.push(name);
            }
        }
        for name in parts {
            std::fs::rename(staging.join(name), out_dir.join(name))
                .map_err(|e| BundleError::Io(format!("publish {name}: {e}")))?;
            published.push(name);
        }
        Ok(())
    };
    let result = run();
    if result.is_err() {
        for name in published.iter().rev() {
            let _ = std::fs::remove_file(out_dir.join(name));
        }
        for name in set_aside.iter().rev() {
            let _ = std::fs::rename(previous.join(name), out_dir.join(name));
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use litatoli_core::evidence_log::AppendOnlyLog;
    use litatoli_core::hasher::{Ed25519SigningKey, SigningKey};
    use litatoli_core::trust::{
        KeyRegistryPayload, SignedKeyRegistry, SignerKey, REGISTRY_VERSION,
    };

    fn model_digest_of(bytes: &[u8]) -> String {
        format!("blake3:{}", blake3::hash(bytes).to_hex())
    }

    /// Build a minimal signed permit whose workload_identity.model_digest is
    /// `md`, signed by `ed`.
    fn make_signed_permit(md: &str, mac: &SigningKey, ed: &Ed25519SigningKey) -> String {
        let yaml = format!(
            r#"
permit_version: "0.1"
runtime_identity:
  runtime_type: "onnxruntime"
  runtime_version: "1.x"
  sandbox: "none"
  runtime_digest: "blake3:0"
workload_identity:
  service_name: "bundle-test"
  code_digest: "blake3:0"
  dependency_digest: "blake3:0"
  config_digest: "blake3:0"
  model_digest: "{md}"
policy_identity:
  permit_digest: "unsigned"
  signer_id: "test"
  trust_anchor: "test"
  signature: "unsigned"
component_scope:
  owner: "t"
  environment: "test"
  trust_tier: 1
  criticality: "high"
intent_profile:
  usage_contracts:
    - name: "t"
      target: "https://x.example"
      purpose: "fleet_evidence"
      data_class: "telemetry"
      allowed_methods: ["POST"]
      max_payload_kb: 8
runtime_capabilities:
  network_egress:
    default_policy: "DENY"
attestation_proof:
  muundo_digest: "blake3:0"
  merkle_root: "blake3:0"
  evidence_ref: "t"
  signed_at: "1970-01-01T00:00:00Z"
"#
        );
        WorkloadPermit::sign_yaml(&yaml, mac, Some(ed)).unwrap()
    }

    #[test]
    fn bundle_roundtrip_leaf_mode() {
        let dir = std::env::temp_dir().join("pimatika_bundle_leaf");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // model + digest
        let model = dir.join("model.bin");
        std::fs::write(&model, b"fake-model-bytes").unwrap();
        let md = model_digest_of(b"fake-model-bytes");

        // one key signs permit + evidence (leaf mode)
        let mac = SigningKey::from_bytes([0xAA; 32]);
        let ed = Ed25519SigningKey::from_seed([0x42; 32]);
        let permit_path = dir.join("permit.yaml");
        std::fs::write(&permit_path, make_signed_permit(&md, &mac, &ed)).unwrap();
        let permit_obj =
            WorkloadPermit::load_and_verify(&std::fs::read_to_string(&permit_path).unwrap(), &mac)
                .unwrap();
        let permit_digest = permit_obj.permit_digest().to_string();

        // seal one ai_inference entry naming that permit + model digest
        let ev_path = dir.join("evidence.jsonl");
        {
            let mut log = AppendOnlyLog::open_with_keys(
                &ev_path,
                mac.clone(),
                Some(Ed25519SigningKey::from_seed([0x42; 32])),
            )
            .unwrap();
            log.append_evidence(
                "ai_inference",
                serde_json::json!({
                    "permit_digest": permit_digest,
                    "model_digest": md,
                    "input_hash": "blake3:1",
                    "output_hash": "blake3:2",
                    "output_summary": {},
                    "latency_ms": 1.0
                }),
            )
            .unwrap();
            // seal a covering head checkpoint so the bundle is anti-truncation-complete
            let entries = log.read_entries();
            let root_ck = litatoli_core::verify::checkpoint_root(&entries);
            let through_seq = entries.last().map(|e| e.seq).unwrap_or(0);
            log.append_evidence(
                "checkpoint",
                serde_json::json!({
                    "merkle_root": root_ck,
                    "through_seq": through_seq,
                    "entry_count": entries.len() as u64,
                }),
            )
            .unwrap();
        }

        let out = dir.join("bundle");
        create_bundle(
            &out,
            &permit_path,
            &ev_path,
            None,
            Some(&model),
            "2026-07-08T00:00:00Z".into(),
        )
        .unwrap();

        let pk = ed.public_key_hex();
        let report = verify_bundle(
            &out,
            &BundleTrust::Leaf {
                permit_pubkey: pk.clone(),
                evidence_pubkey: pk,
            },
            None,
        )
        .unwrap();
        assert!(report.ok, "{:#?}", report.checks);

        // Tamper the model artifact -> cross-anchor fails.
        std::fs::write(out.join("model.bin"), b"different-bytes!").unwrap();
        let pk2 = ed.public_key_hex();
        let bad = verify_bundle(
            &out,
            &BundleTrust::Leaf {
                permit_pubkey: pk2.clone(),
                evidence_pubkey: pk2,
            },
            None,
        )
        .unwrap();
        assert!(!bad.ok);
        assert!(bad.checks.iter().any(|c| c.name == "cross_anchor" && !c.ok));

        // Anti-truncation: drop the trailing checkpoint (keep the internally
        // consistent prefix). The hash-chain still validates, but the missing
        // head checkpoint must reject the bundle.
        std::fs::write(out.join("model.bin"), b"fake-model-bytes").unwrap(); // restore model
        let ev_lines: Vec<String> = std::fs::read_to_string(out.join("evidence.jsonl"))
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert!(ev_lines.len() >= 2, "bundle must have a checkpoint to drop");
        std::fs::write(
            out.join("evidence.jsonl"),
            ev_lines[..ev_lines.len() - 1].join("\n") + "\n",
        )
        .unwrap();
        let pk3 = ed.public_key_hex();
        let truncated = verify_bundle(
            &out,
            &BundleTrust::Leaf {
                permit_pubkey: pk3.clone(),
                evidence_pubkey: pk3,
            },
            None,
        )
        .unwrap();
        assert!(!truncated.ok, "truncated bundle must be rejected");
        assert!(
            truncated
                .checks
                .iter()
                .any(|c| c.name == "head_checkpoint" && !c.ok),
            "truncation must fail the head_checkpoint check: {:#?}",
            truncated.checks
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn bundle_root_mode_registry() {
        let dir = std::env::temp_dir().join("pimatika_bundle_root");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let md = model_digest_of(b"m");
        let model = dir.join("model.bin");
        std::fs::write(&model, b"m").unwrap();

        let mac = SigningKey::from_bytes([0xAA; 32]);
        let permit_ed = Ed25519SigningKey::from_seed([0x0b; 32]);
        let ev_ed = Ed25519SigningKey::from_seed([0x0e; 32]);
        let root = Ed25519SigningKey::from_seed([0x01; 32]);

        // registry authorizes permit key (role permit) and evidence key (role evidence)
        let payload = KeyRegistryPayload {
            registry_version: REGISTRY_VERSION.to_string(),
            root_pubkey: root.public_key_hex(),
            issued_at: "2020-01-01T00:00:00Z".to_string(),
            keys: vec![
                SignerKey {
                    pubkey: permit_ed.public_key_hex(),
                    role: ROLE_PERMIT.to_string(),
                    not_before: "2020-01-01T00:00:00Z".to_string(),
                    not_after: None,
                    revoked_at: None,
                },
                SignerKey {
                    pubkey: ev_ed.public_key_hex(),
                    role: ROLE_EVIDENCE.to_string(),
                    not_before: "2020-01-01T00:00:00Z".to_string(),
                    not_after: None,
                    revoked_at: None,
                },
            ],
        };
        let reg = SignedKeyRegistry::sign(payload, &root).unwrap();
        let reg_path = dir.join("registry.json");
        std::fs::write(&reg_path, serde_json::to_string(&reg).unwrap()).unwrap();

        let permit_path = dir.join("permit.yaml");
        std::fs::write(&permit_path, make_signed_permit(&md, &mac, &permit_ed)).unwrap();
        let permit_digest =
            WorkloadPermit::load_and_verify(&std::fs::read_to_string(&permit_path).unwrap(), &mac)
                .unwrap()
                .permit_digest()
                .to_string();

        let ev_path = dir.join("evidence.jsonl");
        {
            let mut log = AppendOnlyLog::open_with_keys(
                &ev_path,
                mac.clone(),
                Some(Ed25519SigningKey::from_seed([0x0e; 32])),
            )
            .unwrap();
            log.append_evidence(
                "ai_inference",
                serde_json::json!({
                    "permit_digest": permit_digest, "model_digest": md,
                    "input_hash": "blake3:1", "output_hash": "blake3:2",
                    "output_summary": {}, "latency_ms": 1.0
                }),
            )
            .unwrap();
            // seal a covering head checkpoint so the bundle is anti-truncation-complete
            let entries = log.read_entries();
            let root_ck = litatoli_core::verify::checkpoint_root(&entries);
            let through_seq = entries.last().map(|e| e.seq).unwrap_or(0);
            log.append_evidence(
                "checkpoint",
                serde_json::json!({
                    "merkle_root": root_ck,
                    "through_seq": through_seq,
                    "entry_count": entries.len() as u64,
                }),
            )
            .unwrap();
        }

        let out = dir.join("bundle");
        create_bundle(
            &out,
            &permit_path,
            &ev_path,
            Some(&reg_path),
            Some(&model),
            "2026-07-08T00:00:00Z".into(),
        )
        .unwrap();

        // Pin ONLY the root.
        let report = verify_bundle(&out, &BundleTrust::Root(root.public_key_hex()), None).unwrap();
        assert!(report.ok, "{:#?}", report.checks);

        // A different root must fail the registry check.
        let other = Ed25519SigningKey::from_seed([0x09; 32]).public_key_hex();
        let bad = verify_bundle(&out, &BundleTrust::Root(other), None).unwrap();
        assert!(!bad.ok);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A signed permit and an evidence file, in a directory of their own.
    fn sources(name: &str) -> (PathBuf, PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "pimatika_bundle_create_{name}_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mac = SigningKey::from_bytes([0xAA; 32]);
        let ed = Ed25519SigningKey::from_seed([0x0b; 32]);
        let permit = dir.join("permit.yaml");
        std::fs::write(
            &permit,
            make_signed_permit(&model_digest_of(b"model"), &mac, &ed),
        )
        .unwrap();
        let evidence = dir.join("evidence.jsonl");
        std::fs::write(&evidence, b"{\"the\":\"log\"}\n").unwrap();
        (dir, permit, evidence)
    }

    fn create(out: &Path, permit: &Path, evidence: &Path) -> Result<PathBuf, BundleError> {
        create_bundle(
            out,
            permit,
            evidence,
            None,
            None,
            "2026-11-02T00:00:00Z".into(),
        )
    }

    fn only_published_files(out: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(out)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn create_keeps_sources_that_are_its_own_destinations() {
        let (dir, permit, evidence) = sources("in_place");
        let (permit_bytes, evidence_bytes) = (
            std::fs::read(&permit).unwrap(),
            std::fs::read(&evidence).unwrap(),
        );

        // `--permit dir/permit.yaml --evidence dir/evidence.jsonl --out dir`.
        create(&dir, &permit, &evidence).unwrap();

        assert_eq!(std::fs::read(&permit).unwrap(), permit_bytes);
        assert_eq!(std::fs::read(&evidence).unwrap(), evidence_bytes);
        assert_eq!(
            only_published_files(&dir),
            ["evidence.jsonl", "manifest.json", "permit.yaml"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_keeps_a_source_hard_linked_to_its_destination() {
        // No path comparison sees this one: the two names share one file.
        let (dir, permit, evidence) = sources("hard_link");
        let out = dir.join("bundle");
        create(&out, &permit, &evidence).unwrap();
        let bytes = std::fs::read(&permit).unwrap();
        let alias = dir.join("alias.yaml");
        std::fs::hard_link(out.join("permit.yaml"), &alias).unwrap();

        create(&out, &alias, &evidence).unwrap();

        assert_eq!(std::fs::read(&alias).unwrap(), bytes);
        assert_eq!(std::fs::read(out.join("permit.yaml")).unwrap(), bytes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_create_leaves_the_existing_bundle_untouched() {
        let (dir, permit, evidence) = sources("failure");
        let out = dir.join("bundle");
        create(&out, &permit, &evidence).unwrap();
        let before = only_published_files(&out);
        let manifest = std::fs::read(out.join(MANIFEST_NAME)).unwrap();
        let log = std::fs::read(out.join("evidence.jsonl")).unwrap();

        let not_a_permit = dir.join("not_a_permit.yaml");
        std::fs::write(&not_a_permit, "permit_version: [").unwrap();
        let other_log = dir.join("other.jsonl");
        std::fs::write(&other_log, b"another log").unwrap();
        assert!(create(&out, &not_a_permit, &other_log).is_err());

        assert_eq!(only_published_files(&out), before);
        assert_eq!(std::fs::read(out.join(MANIFEST_NAME)).unwrap(), manifest);
        assert_eq!(std::fs::read(out.join("evidence.jsonl")).unwrap(), log);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_publish_collision_leaves_the_existing_bundle_untouched() {
        // A directory where the model goes: the permit and the log used to be
        // replaced before the model's rename failed, beside the old manifest.
        let (dir, permit, evidence) = sources("collision");
        let out = dir.join("bundle");
        create(&out, &permit, &evidence).unwrap();
        let manifest = std::fs::read(out.join(MANIFEST_NAME)).unwrap();
        let log = std::fs::read(out.join("evidence.jsonl")).unwrap();
        std::fs::create_dir(out.join("model.bin")).unwrap();

        let model = dir.join("model.bin");
        std::fs::write(&model, b"model").unwrap();
        let other_log = dir.join("other.jsonl");
        std::fs::write(&other_log, b"another log").unwrap();
        let res = create_bundle(
            &out,
            &permit,
            &other_log,
            None,
            Some(&model),
            "2026-11-04T00:00:00Z".into(),
        );

        assert!(res.is_err());
        assert_eq!(std::fs::read(out.join(MANIFEST_NAME)).unwrap(), manifest);
        assert_eq!(std::fs::read(out.join("evidence.jsonl")).unwrap(), log);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_part_the_new_bundle_drops_leaves_with_the_old_one() {
        // Re-created without --model: the old model stayed beside a manifest
        // that no longer named it.
        let (dir, permit, evidence) = sources("obsolete");
        let out = dir.join("bundle");
        let model = dir.join("model.bin");
        std::fs::write(&model, b"model").unwrap();
        create_bundle(&out, &permit, &evidence, None, Some(&model), "t".into()).unwrap();
        assert!(out.join("model.bin").is_file());

        create(&out, &permit, &evidence).unwrap();

        assert_eq!(
            only_published_files(&out),
            ["evidence.jsonl", "manifest.json", "permit.yaml"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_create_keeps_the_part_it_would_have_dropped() {
        let (dir, permit, evidence) = sources("obsolete_kept");
        let out = dir.join("bundle");
        let model = dir.join("model.bin");
        std::fs::write(&model, b"model").unwrap();
        create_bundle(&out, &permit, &evidence, None, Some(&model), "t".into()).unwrap();
        let before = only_published_files(&out);
        // The evidence goes where a directory now stands: the publish fails.
        std::fs::remove_file(out.join("evidence.jsonl")).unwrap();
        std::fs::create_dir(out.join("evidence.jsonl")).unwrap();

        assert!(create(&out, &permit, &evidence).is_err());

        assert_eq!(only_published_files(&out), before);
        assert!(out.join("model.bin").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rename_failing_midway_restores_the_previous_generation() {
        let (dir, permit, evidence) = sources("rollback");
        let out = dir.join("bundle");
        create(&out, &permit, &evidence).unwrap();
        let before = only_published_files(&out);
        let manifest = std::fs::read(out.join(MANIFEST_NAME)).unwrap();
        let log = std::fs::read(out.join("evidence.jsonl")).unwrap();

        // The second part is missing from staging, so its rename fails after
        // the first one has been published.
        let staging = StagingDir::new(&out).unwrap();
        std::fs::write(staging.0.join("evidence.jsonl"), b"another log").unwrap();
        std::fs::write(staging.0.join(MANIFEST_NAME), b"{}").unwrap();
        let res = publish(
            &out,
            &staging.0,
            &["evidence.jsonl", "permit.yaml", MANIFEST_NAME],
            &[],
        );
        drop(staging);

        assert!(res.is_err());
        assert_eq!(only_published_files(&out), before);
        assert_eq!(std::fs::read(out.join(MANIFEST_NAME)).unwrap(), manifest);
        assert_eq!(std::fs::read(out.join("evidence.jsonl")).unwrap(), log);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
