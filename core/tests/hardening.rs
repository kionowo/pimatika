//! Regressions from the pre-launch security review (2026-11-30): each test is
//! the review's repro, turned into the behaviour that must hold.

use pimatika_core::drift::{DriftAccumulator, DriftBaseline};
use pimatika_core::litatoli_core::hasher::SigningKey;
use pimatika_core::{canon, EgressRequest, Enforcer, WorkloadPermit};
use std::sync::Arc;

const PERMIT: &str = r#"
permit_version: "0.1"
runtime_identity:
  runtime_type: "test"
  runtime_version: "0.0.0"
  sandbox: "none"
  runtime_digest: "blake3:x"
workload_identity:
  service_name: SVC
  code_digest: "blake3:x"
  dependency_digest: "blake3:x"
  config_digest: "blake3:x"
policy_identity:
  permit_digest: ""
  signer_id: "s"
  trust_anchor: "t"
  signature: ""
component_scope:
  owner: "o"
  environment: "e"
  trust_tier: 0
  criticality: "low"
intent_profile:
  usage_contracts:
    - name: "c"
      target: "https://api.example.com"
      purpose: "p"
      data_class: "public"
      allowed_methods: ["GET"]
      max_payload_kb: 64
EXTRA
runtime_capabilities:
  network_egress:
    default_policy: "DENY"
attestation_proof:
  muundo_digest: "blake3:x"
  merkle_root: "blake3:x"
  evidence_ref: "r"
  signed_at: "2026-01-01T00:00:00Z"
"#;

fn key() -> SigningKey {
    SigningKey::from_bytes([7; 32])
}

fn permit(service: &str, extra: &str) -> Result<WorkloadPermit, String> {
    let yaml = PERMIT.replace("SVC", service).replace("EXTRA", extra);
    let signed =
        WorkloadPermit::sign_yaml(&yaml, &key(), None).map_err(|e| format!("sign: {e}"))?;
    WorkloadPermit::load_and_verify(&signed, &key()).map_err(|e| format!("load: {e}"))
}

fn req(workload: &str) -> EgressRequest {
    EgressRequest {
        request_id: Some("r".into()),
        run_id: None,
        workload_id: workload.into(),
        target: "https://api.example.com".into(),
        method: "GET".into(),
        payload_kb: 1,
        purpose: "p".into(),
        data_class: "public".into(),
    }
}

#[test]
fn drift_counts_every_allowed_egress_under_parallel_callers() {
    // It skipped on lock contention: 16 threads lost 43% of the count.
    let drift = Arc::new(DriftAccumulator::new());
    let ceiling = DriftBaseline {
        max_rate_per_min: u64::MAX / 2,
        max_volume_kb_per_min: u64::MAX / 2,
        max_payload_kb: u64::MAX / 2,
    };
    let enforcer = Arc::new(Enforcer::with_drift(
        permit("\"svc\"", "").unwrap(),
        Arc::new(pimatika_core::enforcer::NoopEvidenceWriter),
        drift.clone(),
        ceiling,
    ));
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let enforcer = enforcer.clone();
            std::thread::spawn(move || {
                let r = req("svc");
                (0..2_000)
                    .filter(|_| enforcer.check(&r).event_type == "EGRESS_ALLOWED")
                    .count() as u64
            })
        })
        .collect();
    let allowed: u64 = threads.into_iter().map(|t| t.join().unwrap()).sum();
    let key = pimatika_core::target::canonical_key(
        &pimatika_core::target::resolve("https://api.example.com").unwrap(),
    );
    assert_eq!(allowed, 16_000);
    assert_eq!(drift.debug_request_count(&key), allowed);
}

#[test]
fn a_duplicate_key_is_refused() {
    assert!(canon::parse_value("a: 1\na: 2\n").is_err());
    // One key after NFC.
    assert!(canon::parse_value("\"e\u{301}\": 1\n\"\u{e9}\": 2\n").is_err());
    // The contract its reviewer reads as 64 KB is not enforced at 999999.
    assert!(permit("\"svc\"", "      max_payload_kb: 999999").is_err());
}

#[test]
fn a_tagged_value_is_refused() {
    // `a: !foo 1` was signed as `{"a": {"!foo": 1}}`: a number became an
    // object nobody wrote, and the independent verifier cannot read it.
    for yaml in [
        "a: !foo 1\n",      // unknown tag on a scalar
        "a: !!str 1\n",     // standard tag: still not plain
        "a: !foo [1]\n",    // on a list
        "a: !foo {b: 1}\n", // on a map
        "!foo\na: 1\n",     // on the document itself
    ] {
        let err = canon::parse_value(yaml)
            .expect_err(&format!("tagged YAML was accepted: {yaml:?}"))
            .to_string();
        assert!(
            err.contains("YAML tags forbidden"),
            "the refusal does not say why: {err}"
        );
    }
    // A `!` that is content, not a tag, is still a plain value.
    assert_eq!(
        canon::parse_value("a: \"!foo\"\nb: x!y\n").unwrap(),
        serde_json::json!({"a": "!foo", "b": "x!y"})
    );
}

#[test]
fn a_service_name_a_request_cannot_name_is_refused_at_load() {
    for service in ["\"\"", "\" svc\"", "\"svc \"", "123"] {
        assert!(
            permit(service, "").is_err(),
            "service_name {service} loaded"
        );
    }
    assert!(permit("\"svc\"", "").is_ok());
}
