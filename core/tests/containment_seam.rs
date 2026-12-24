//! The containment seam: what the enforcer does with a policy installed, and
//! what it does without one.
//!
//! The engine ships no containment rules. These tests install a minimal policy
//! that contains a destination after the first drift proposal, and check the
//! three things the seam promises: the policy sees the proposal, its event is
//! sealed in the same evidence as the decisions, and the next request to that
//! destination is refused with `CONTAINED`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use litatoli_core::hasher::SigningKey;
use pimatika_core::drift::{DriftAccumulator, DriftBaseline, JaqProposal};
use pimatika_core::{
    Containment, ContainmentEvent, DecisionReason, EgressDecision, EgressRequest, Enforcer,
    EvidenceWriter, PimatikaError, WorkloadPermit,
};

fn signed_permit() -> WorkloadPermit {
    let doc = serde_json::json!({
        "permit_version": "0.1",
        "runtime_identity": {"runtime_type": "test", "runtime_version": "0.0.0",
                             "sandbox": "none", "runtime_digest": "blake3:runtime"},
        "workload_identity": {"service_name": "seam", "code_digest": "blake3:code",
                              "dependency_digest": "blake3:deps", "config_digest": "blake3:conf"},
        "policy_identity": {"permit_digest": "", "signer_id": "seam-signer",
                            "trust_anchor": "seam", "signature": ""},
        "component_scope": {"owner": "test", "environment": "test", "trust_tier": 0,
                            "criticality": "low"},
        "intent_profile": {"usage_contracts": [{
            "name": "api", "target": "https://api.example.com", "purpose": "seam",
            "data_class": "public", "max_payload_kb": 64, "allowed_methods": ["POST"]}]},
        "runtime_capabilities": {"network_egress": {"default_policy": "DENY"}},
        "attestation_proof": {"muundo_digest": "blake3:muundo", "merkle_root": "blake3:root",
                              "evidence_ref": "seam", "signed_at": "2026-10-14T00:00:00Z"},
    });
    let key = SigningKey::from_bytes([0x3c; 32]);
    let yaml =
        WorkloadPermit::sign_yaml(&pimatika_core::canon::to_yaml_string(&doc), &key, None).unwrap();
    WorkloadPermit::load_and_verify(&yaml, &key).unwrap()
}

#[derive(Default)]
struct Recorder(Mutex<Vec<EgressDecision>>);

impl EvidenceWriter for Recorder {
    fn write(&self, d: &EgressDecision) -> Result<(), PimatikaError> {
        self.0.lock().unwrap().push(d.clone());
        Ok(())
    }
}

/// Contains a destination as soon as one proposal names it.
#[derive(Default)]
struct ContainOnFirstProposal {
    held: Mutex<Option<String>>,
    observed: AtomicBool,
}

impl Containment for ContainOnFirstProposal {
    fn observe(&self, _workload: &str, proposal: &JaqProposal) -> Option<ContainmentEvent> {
        self.observed.store(true, Ordering::SeqCst);
        *self.held.lock().unwrap() = Some(proposal.target.clone());
        Some(ContainmentEvent {
            event_type: "CONTAINMENT_TEST".into(),
            detail: format!("{{\"target\":\"{}\"}}", proposal.target),
        })
    }

    fn refusal(&self, _workload: &str, target_key: &str) -> Option<String> {
        let held = self.held.lock().unwrap();
        (held.as_deref() == Some(target_key)).then(|| format!("{target_key} is held"))
    }
}

fn request() -> EgressRequest {
    EgressRequest {
        request_id: Some("r".into()),
        run_id: Some("RUN".into()),
        workload_id: "seam".into(),
        target: "https://api.example.com".into(),
        method: "POST".into(),
        payload_kb: 1,
        purpose: "seam".into(),
        data_class: "public".into(),
    }
}

/// A floor of one request a minute: the second request already drifts.
fn tight() -> DriftBaseline {
    DriftBaseline {
        max_rate_per_min: 1,
        max_volume_kb_per_min: 1_000,
        max_payload_kb: 64,
    }
}

fn decisions(enforcer: &Enforcer, n: usize) -> Vec<EgressDecision> {
    (0..n).map(|_| enforcer.check(&request())).collect()
}

#[test]
fn a_contained_destination_is_refused_and_the_containment_is_sealed() {
    let evidence = Arc::new(Recorder::default());
    let policy = Arc::new(ContainOnFirstProposal::default());
    let enforcer = Enforcer::with_drift(
        signed_permit(),
        evidence.clone(),
        Arc::new(DriftAccumulator::new()),
        tight(),
    )
    .with_containment(policy.clone());

    let out = decisions(&enforcer, 6);
    assert!(
        policy.observed.load(Ordering::SeqCst),
        "the policy never saw a proposal"
    );
    assert_eq!(out[0].event_type, "EGRESS_ALLOWED");
    let refused: Vec<_> = out
        .iter()
        .filter(|d| d.decision_reason == Some(DecisionReason::Contained))
        .collect();
    assert!(!refused.is_empty(), "nothing was contained: {out:#?}");
    assert!(refused[0].decision_detail.ends_with("is held"));

    let records = evidence.0.lock().unwrap();
    let sealed: Vec<_> = records
        .iter()
        .filter(|d| d.event_type == "CONTAINMENT_TEST")
        .collect();
    assert_eq!(sealed.len(), 1, "the containment event must be sealed once");
    assert_eq!(sealed[0].workload, "seam");
    assert_eq!(sealed[0].run_id, "RUN");
    // The event lands after the proposal it answers.
    let jaq = records
        .iter()
        .position(|d| d.event_type == "JAQ_PROPOSAL")
        .unwrap();
    let cont = records
        .iter()
        .position(|d| d.event_type == "CONTAINMENT_TEST")
        .unwrap();
    assert!(jaq < cont);
}

#[test]
fn without_a_policy_nothing_is_ever_contained() {
    let enforcer = Enforcer::with_drift(
        signed_permit(),
        Arc::new(Recorder::default()),
        Arc::new(DriftAccumulator::new()),
        tight(),
    );
    let out = decisions(&enforcer, 6);
    assert!(
        out.iter().all(|d| d.event_type == "EGRESS_ALLOWED"),
        "{out:#?}"
    );
}

#[test]
fn a_denied_request_never_reaches_the_policy() {
    // Containment is asked about requests a contract allowed. A request no
    // contract allows is refused for that reason, and keeps it.
    let policy = Arc::new(ContainOnFirstProposal::default());
    *policy.held.lock().unwrap() = Some("anything".into());
    let enforcer = Enforcer::with_evidence(signed_permit(), Arc::new(Recorder::default()))
        .with_containment(policy);
    let mut req = request();
    req.target = "https://other.example.com".into();
    let d = enforcer.check(&req);
    assert_eq!(
        d.decision_reason,
        Some(DecisionReason::TargetNotInUsageContracts)
    );
}
