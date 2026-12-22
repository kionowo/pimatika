//! RFC 3161 trusted timestamping for signed permits.
//!
//! pimatika signs with a **symmetric MAC** (`blake3-keyed`) and records a
//! **self-asserted** `signed_at`: the key holder controls both the key and the
//! claimed time, so nothing independently proves *when* a permit was signed. A
//! trusted timestamp over the signature anchors the signing time to a
//! third-party TSA, which the key holder cannot forge — turning `signed_at`
//! from a claim into something an auditor can verify (and letting post-key-
//! compromise back-dating be detected).
//!
//! The RFC 3161 machinery lives in `litatoli-core` (which pimatika already depends
//! on for `SigningKey`); this module is the thin permit-shaped adapter over it.

use std::path::Path;

use crate::permit::WorkloadPermit;
use crate::types::{Overlay, PimatikaError};

// Re-export so callers get the token type without reaching into litatoli-core.
pub use litatoli_core::evidence_log::TimestampToken;

/// Timestamp a `blake3-keyed` signature value. Both permits and overlays sign the
/// same way, so timestamping the signature proves *a valid signature over this
/// artifact existed by real time T*. When `ca_path` is `Some`, the token is
/// fully validated (imprint + nonce + CMS signature + TSA cert chain) before it
/// is returned; the caller persists `token.token_der` as the `.tsr` sidecar.
fn stamp_signature(
    signature: &str,
    tsa_url: &str,
    ca_path: Option<&Path>,
    work_dir: &Path,
) -> Result<TimestampToken, PimatikaError> {
    let sig = signature.trim();
    if sig.is_empty() {
        return Err(PimatikaError::Timestamp(
            "artifact has no signature to timestamp".to_string(),
        ));
    }
    litatoli_core::evidence_log::request_timestamp_over(sig.as_bytes(), tsa_url, ca_path, work_dir)
        .map_err(|e| PimatikaError::Timestamp(e.to_string()))
}

/// Trusted-timestamp a signed permit. When the permit carries the Ed25519 dual
/// signature the token is taken over THAT signature — it is the one a third
/// party can verify, so the timestamp chain (pubkey → signature → TSA time)
/// stays auditable end-to-end without the MAC secret. MAC-only permits keep the
/// original behaviour (token over the keyed-BLAKE3 `signature`).
pub fn stamp_permit_signature(
    permit: &WorkloadPermit,
    tsa_url: &str,
    ca_path: Option<&Path>,
    work_dir: &Path,
) -> Result<TimestampToken, PimatikaError> {
    let signature = permit
        .policy_identity
        .ed25519_signature
        .as_deref()
        .unwrap_or(&permit.policy_identity.signature);
    stamp_signature(signature, tsa_url, ca_path, work_dir)
}

/// Trusted-timestamp a signed overlay (over its `signature`). Overlays expire
/// and are renewed, so anchoring *when* an overlay was signed/renewed to a
/// third-party TSA is the same self-asserted-time gap the permit stamp closes.
pub fn stamp_overlay_signature(
    overlay: &Overlay,
    tsa_url: &str,
    ca_path: Option<&Path>,
    work_dir: &Path,
) -> Result<TimestampToken, PimatikaError> {
    stamp_signature(&overlay.signature, tsa_url, ca_path, work_dir)
}
