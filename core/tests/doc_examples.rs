//! Executable documentation contract.
//!
//! These tests load the *exact* permit and `EgressRequest` examples published in
//! `README.md` / `docs/ARCHITECTURE.md` and drive them through the public API. If
//! the request, decision, or permit schema drifts away from what the docs show,
//! one of these tests fails — so the documentation cannot silently rot.
//!
//! The example strings below are the single source of truth: when the docs
//! change, update them here (and vice-versa).

use litatoli_core::hasher::SigningKey;
use pimatika_core::{EgressRequest, Enforcer, WorkloadPermit};

/// The permit example documented in `docs/ARCHITECTURE.md` (Permit Schema v0.1) and
/// `README.md`, with `PERMIT_DIGEST_PLACEHOLDER` / `signature: "placeholder"`
/// filled in at test time.
const DOC_PERMIT_TEMPLATE: &str = r#"
permit_version: "0.1"
runtime_identity:
  runtime_type: "container"
  runtime_version: "1.0.0"
  sandbox: "gvisor"
  runtime_digest: "blake3:placeholder"
workload_identity:
  service_name: "reference-agent"
  code_digest: "blake3:placeholder"
  dependency_digest: "blake3:placeholder"
  config_digest: "blake3:placeholder"
policy_identity:
  permit_digest: "PERMIT_DIGEST_PLACEHOLDER"
  signer_id: "release-signer"
  trust_anchor: "demo-root"
  signature: "placeholder"
  signature_algorithm: "blake3-keyed"
component_scope:
  owner: "platform"
  environment: "prod"
  trust_tier: 2
  criticality: "medium"
intent_profile:
  usage_contracts:
    - name: "github_api"
      target: "https://api.github.com"
      purpose: "fetch reference data"
      data_class: "public"
      allowed_methods: ["GET"]
      max_payload_kb: 8
runtime_capabilities:
  network_egress:
    default_policy: "DENY"
attestation_proof:
  muundo_digest: "blake3:placeholder"
  merkle_root: "blake3:placeholder"
  evidence_ref: "in-toto://build/42"
  signed_at: "2026-01-01T00:00:00Z"
"#;

/// The `EgressRequest` example documented in `README.md`. Must deserialize
/// into the real `EgressRequest` struct with `deny_unknown_fields`.
const DOC_REQUEST_JSON: &str = r#"{
  "request_id": "req-001",
  "workload_id": "reference-agent",
  "target": "https://api.github.com",
  "method": "GET",
  "payload_kb": 2,
  "purpose": "fetch reference data",
  "data_class": "public"
}"#;

fn doc_key() -> SigningKey {
    SigningKey::from_bytes([0x11; 32])
}

/// Reproduce the sign-and-load dance the CLI/tests use so the documented permit
/// verifies against `doc_key`.
fn sign_doc_permit(key: &SigningKey) -> WorkloadPermit {
    let probe = DOC_PERMIT_TEMPLATE.replace("PERMIT_DIGEST_PLACEHOLDER", "blake3:0");
    let canonical = pimatika_core::canon::canonicalize_for_signing(&probe).unwrap();
    let digest = format!("blake3:{}", blake3::hash(&canonical).to_hex());
    let signature = key.sign(&canonical);
    let signed = DOC_PERMIT_TEMPLATE
        .replace("PERMIT_DIGEST_PLACEHOLDER", &digest)
        .replace(
            "signature: \"placeholder\"",
            &format!("signature: \"{signature}\""),
        );
    WorkloadPermit::load_and_verify(&signed, key).expect("documented permit must load and verify")
}

#[test]
fn documented_request_example_deserializes() {
    let req: EgressRequest =
        serde_json::from_str(DOC_REQUEST_JSON).expect("documented request example must parse");
    assert_eq!(req.target, "https://api.github.com");
    assert_eq!(req.method, "GET");
    assert_eq!(req.purpose, "fetch reference data");
    assert_eq!(req.data_class, "public");
    assert_eq!(req.payload_kb, 2);
}

#[test]
fn documented_permit_loads_and_allows_documented_request() {
    let key = doc_key();
    let permit = sign_doc_permit(&key);
    let enf = Enforcer::new(permit);
    let req: EgressRequest = serde_json::from_str(DOC_REQUEST_JSON).unwrap();
    let decision = enf.check(&req);

    // The documented EgressDecision fields (README "Egress check").
    assert_eq!(decision.event_type, "EGRESS_ALLOWED");
    assert!(decision.decision_reason.is_none());
    assert_eq!(decision.request_id, "req-001");
    assert!(!decision.request_id_missing_warning);
    assert!(!decision.idempotency_key.is_empty());
    assert!(!decision.event_id.is_empty());
    assert_eq!(decision.purpose, "fetch reference data");
    assert!(decision.permit_digest.starts_with("blake3:"));
}

#[test]
fn documented_decision_serializes_with_uppercase_reason() {
    // A denied decision must serialize `decision_reason` as an uppercase
    // SCREAMING_SNAKE_CASE string, as documented.
    let key = doc_key();
    let permit = sign_doc_permit(&key);
    let enf = Enforcer::new(permit);
    let mut req: EgressRequest = serde_json::from_str(DOC_REQUEST_JSON).unwrap();
    req.target = "https://evil.example.com".into();
    let decision = enf.check(&req);
    assert_eq!(decision.event_type, "EGRESS_DENIED");
    let json = serde_json::to_string(&decision).unwrap();
    assert!(
        json.contains("\"TARGET_NOT_IN_USAGE_CONTRACTS\""),
        "decision_reason must serialize uppercase: {json}"
    );
}
