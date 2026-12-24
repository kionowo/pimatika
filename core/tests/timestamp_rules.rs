//! What trusted timestamping must refuse, and which signature it must cover.
//!
//! `timestamp.rs` had no tests at all. It is short, but it makes one decision
//! that matters and one refusal that matters, and neither was pinned.
//!
//! The decision: a permit carrying both signatures must be stamped over the
//! **Ed25519** one. The module says why — that is the signature a third party
//! can verify, so the chain `pubkey → signature → TSA time` stays auditable
//! without the MAC secret. Stamping the MAC instead would produce a token that
//! only the key holder can make sense of, which defeats the point of anchoring
//! time to somebody else.
//!
//! Both rules are checked without a network: the empty-signature refusal
//! happens before any request, and the choice between the two signatures is
//! observed through it.

use std::path::Path;

use pimatika_core::permit::WorkloadPermit;
use pimatika_core::timestamp::{stamp_overlay_signature, stamp_permit_signature};
use pimatika_core::types::{Overlay, PimatikaError};

/// A TSA that cannot answer, reached only if the code gets past the refusal.
/// Port 1 refuses immediately rather than hanging, so a wrong implementation
/// fails fast instead of stalling the suite.
const DEAD_TSA: &str = "http://127.0.0.1:1/tsa";

fn overlay_signed_with(signature: &str) -> Overlay {
    serde_json::from_value(serde_json::json!({
        "overlay_id": "ov-1",
        "expires_at": "2030-01-01T00:00:00Z",
        "restricted_targets": [],
        "max_rate_per_min": null,
        "max_payload_kb": null,
        "signature": signature,
        "key_id": null,
        "base_permit_digest": "blake3:abc"
    }))
    .expect("overlay fixture")
}

fn permit_signed_with(mac: &str, ed25519: Option<&str>) -> WorkloadPermit {
    let ed_line = match ed25519 {
        Some(v) => format!("  ed25519_signature: \"{v}\"\n"),
        None => String::new(),
    };
    let yaml = format!(
        r#"
permit_version: "0.1"
runtime_identity:
  runtime_type: "test"
  runtime_version: "0.0.0"
  sandbox: "none"
  runtime_digest: "blake3:placeholder"
workload_identity:
  service_name: "test-service"
  code_digest: "blake3:placeholder"
  dependency_digest: "blake3:placeholder"
  config_digest: "blake3:placeholder"
policy_identity:
  permit_digest: "blake3:placeholder"
  signer_id: "test-signer"
  trust_anchor: "test"
  signature: "{mac}"
{ed_line}component_scope:
  owner: "test"
  environment: "test"
  trust_tier: 0
  criticality: "low"
intent_profile:
  usage_contracts:
    - name: "api-primary"
      target: "https://api.example.com"
      purpose: "fetch reference data"
      data_class: "public"
      allowed_methods: ["GET"]
      max_payload_kb: 64
runtime_capabilities:
  network_egress:
    default_policy: "DENY"
attestation_proof:
  muundo_digest: "blake3:placeholder"
  merkle_root: "blake3:placeholder"
  evidence_ref: "test"
  signed_at: "2026-01-01T00:00:00Z"
"#
    );
    let value = pimatika_core::canon::yaml_to_json(&yaml).expect("permit fixture");
    serde_json::from_value(value).expect("permit fixture")
}

fn says_no_signature(err: &PimatikaError) -> bool {
    matches!(err, PimatikaError::Timestamp(m) if m.contains("no signature"))
}

// ── The refusal ─────────────────────────────────────────────────────────────

#[test]
fn an_unsigned_overlay_is_refused_before_any_request_goes_out() {
    // Timestamping nothing would produce a token that proves a signature
    // existed when none did.
    let err = stamp_overlay_signature(&overlay_signed_with(""), DEAD_TSA, None, Path::new("."))
        .expect_err("an empty signature must be refused");
    assert!(says_no_signature(&err), "wrong refusal: {err:?}");
}

#[test]
fn a_signature_of_only_whitespace_is_refused_too() {
    // The code trims before checking; without that, "   " would be sent to the
    // TSA as the thing being attested.
    let err = stamp_overlay_signature(
        &overlay_signed_with("   \t \n "),
        DEAD_TSA,
        None,
        Path::new("."),
    )
    .expect_err("a whitespace signature must be refused");
    assert!(says_no_signature(&err), "wrong refusal: {err:?}");
}

#[test]
fn a_real_overlay_signature_gets_past_the_refusal() {
    // The control for the two tests above: they would both pass against a
    // function that refused everything.
    let err = stamp_overlay_signature(
        &overlay_signed_with("blake3-keyed:deadbeef"),
        DEAD_TSA,
        None,
        Path::new("."),
    )
    .expect_err("no TSA is listening, so this must fail — but not for lack of a signature");
    assert!(
        !says_no_signature(&err),
        "a present signature was treated as absent: {err:?}"
    );
}

// ── Which signature the token covers ────────────────────────────────────────

#[test]
fn a_permit_with_both_signatures_is_stamped_over_the_ed25519_one() {
    // Observed without a network. The Ed25519 signature is present but empty
    // and the MAC is real, so:
    //   choosing Ed25519 -> the empty-signature refusal
    //   choosing the MAC -> a request to a TSA that is not there
    // The two errors are different, which is what makes the choice visible.
    let permit = permit_signed_with("blake3-keyed:the-mac-signature", Some(""));
    let err = stamp_permit_signature(&permit, DEAD_TSA, None, Path::new("."))
        .expect_err("either path fails here; the question is which one ran");
    assert!(
        says_no_signature(&err),
        "the MAC was stamped instead of the Ed25519 signature, so the token \
         would only be meaningful to whoever holds the MAC secret: {err:?}"
    );
}

#[test]
fn a_mac_only_permit_falls_back_to_the_mac() {
    // The other half: permits signed before the dual-signature scheme must still
    // be stampable, or timestamping would silently stop working for them.
    let permit = permit_signed_with("blake3-keyed:the-mac-signature", None);
    let err = stamp_permit_signature(&permit, DEAD_TSA, None, Path::new("."))
        .expect_err("no TSA is listening");
    assert!(
        !says_no_signature(&err),
        "a MAC-only permit was treated as unsigned: {err:?}"
    );
}

#[test]
fn a_permit_with_neither_signature_is_refused() {
    let permit = permit_signed_with("", None);
    let err = stamp_permit_signature(&permit, DEAD_TSA, None, Path::new("."))
        .expect_err("an unsigned permit must be refused");
    assert!(says_no_signature(&err), "wrong refusal: {err:?}");
}
