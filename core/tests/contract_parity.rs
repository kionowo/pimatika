//! The authority's side of `tests/fixtures/contract_parity.json`.
//!
//! The same list is read by the SaaS signer's pre-flight and by the naZelo
//! translation; this test fixes what the contract itself says for each case —
//! accepted or not, and on which port — by signing a manifest carrying it
//! (`WorkloadPermit::sign_yaml` self-verifies through `load_and_verify`) and resolving
//! its target. If this file and the fixture disagree, the fixture is wrong.

use litatoli_core::hasher::SigningKey;
use pimatika_core::WorkloadPermit;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../tests/fixtures/contract_parity.json"
);

fn permit_with(contract: serde_json::Value) -> String {
    let doc = serde_json::json!({
        "permit_version": "0.1",
        "runtime_identity": {"runtime_type": "test", "runtime_version": "0.0.0",
                             "sandbox": "none", "runtime_digest": "blake3:runtime"},
        "workload_identity": {"service_name": "parity", "code_digest": "blake3:code",
                              "dependency_digest": "blake3:deps", "config_digest": "blake3:config"},
        "policy_identity": {"permit_digest": "", "signer_id": "parity-signer",
                            "trust_anchor": "parity", "signature": ""},
        "component_scope": {"owner": "test", "environment": "test", "trust_tier": 0,
                            "criticality": "low"},
        "intent_profile": {"usage_contracts": [contract]},
        "runtime_capabilities": {"network_egress": {"default_policy": "DENY"}},
        "attestation_proof": {"muundo_digest": "blake3:muundo", "merkle_root": "blake3:root",
                              "evidence_ref": "parity", "signed_at": "2026-10-14T00:00:00Z"},
    });
    pimatika_core::canon::to_yaml_string(&doc)
}

#[test]
fn every_shared_case_gets_the_verdict_and_port_the_fixture_records() {
    let fixture: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(FIXTURE).unwrap()).unwrap();
    let key = SigningKey::from_bytes([0x5a; 32]);
    let cases = fixture["cases"].as_array().unwrap();
    assert!(cases.len() >= 15, "the fixture lost its cases");
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let target = case["target"].as_str().unwrap();
        let mut contract = serde_json::json!({
            "name": name, "target": target, "purpose": "parity",
            "data_class": "public", "max_payload_kb": 1,
        });
        if let Some(methods) = case.get("allowed_methods") {
            contract["allowed_methods"] = methods.clone();
        }
        let signed = WorkloadPermit::sign_yaml(&permit_with(contract), &key, None);
        let accept = case["accept"].as_bool().unwrap();
        assert_eq!(signed.is_ok(), accept, "{name}: {:?}", signed.err());
        if accept {
            let resolved = pimatika_core::target::resolve(target).unwrap();
            assert_eq!(
                resolved.port.map(u64::from),
                case["port"].as_u64(),
                "{name}: port"
            );
        }
    }
}
