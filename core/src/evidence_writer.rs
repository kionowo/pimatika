//! Litatoli-backed `EvidenceWriter` for Pimatika.
//!
//! Wraps an `AppendOnlyLog` in a `Mutex` so that `Enforcer` can write
//! chain-linked, BLAKE3-signed evidence entries from multiple threads.

use std::path::Path;
use std::sync::Mutex;

use litatoli_core::evidence_log::AppendOnlyLog;
use litatoli_core::hasher::{require_signing_key_in_production, Ed25519SigningKey, SigningKey};
use litatoli_core::types::EvidenceError;

use crate::enforcer::EvidenceWriter;
use crate::types::{EgressDecision, PimatikaError};

pub struct LitatoliEvidenceWriter {
    log: Mutex<AppendOnlyLog>,
}

impl LitatoliEvidenceWriter {
    pub fn new(log_path: &Path) -> Result<Self, EvidenceError> {
        // Fail loudly in production if no signing key (BLAKE3 or Ed25519) is
        // configured; no-op in dev/test.
        require_signing_key_in_production()?;
        // `AppendOnlyLog::open` wires the Ed25519 signer as the primary
        // (non-repudiable) signature, keeping the keyed-BLAKE3 MAC as a
        // secondary integrity check.
        let log = AppendOnlyLog::open(log_path)?;
        Ok(Self {
            log: Mutex::new(log),
        })
    }

    pub fn new_with_key(log_path: &Path, key: SigningKey) -> Result<Self, EvidenceError> {
        let log = AppendOnlyLog::open_with_key(log_path, key)?;
        Ok(Self {
            log: Mutex::new(log),
        })
    }

    /// An explicit MAC key, with the Ed25519 signer resolved as [`Self::new`]
    /// resolves it (`LITATOLI_ED25519_KEY`, else the key file, else none).
    /// `new_with_key` writes MAC-only entries: an embedder that supplied its
    /// MAC key lost the non-repudiable signature a provisioned Ed25519 key
    /// would have given every entry.
    pub fn new_with_mac_key(log_path: &Path, key: SigningKey) -> Result<Self, EvidenceError> {
        let ed25519 = Ed25519SigningKey::load_optional()?;
        let log = AppendOnlyLog::open_with_keys(log_path, key, ed25519)?;
        Ok(Self {
            log: Mutex::new(log),
        })
    }
}

impl EvidenceWriter for LitatoliEvidenceWriter {
    /// Audit-grade write: serialization, lock, and append failures are
    /// **propagated** (not swallowed) so the enforcer can fail an allowed
    /// egress closed rather than let it proceed without an evidence record.
    fn write(&self, decision: &EgressDecision) -> Result<(), PimatikaError> {
        let payload = serde_json::to_value(decision)
            .map_err(|e| PimatikaError::EvidenceWrite(format!("serialize failed: {e}")))?;
        let evidence_type = if decision.event_type == "ASYNC_DRIFT_DETECTED" {
            "ASYNC_DRIFT_DETECTED"
        } else {
            "PIMATIKA_EGRESS_DECISION"
        };
        let mut log = self.log.lock().map_err(|e| {
            PimatikaError::EvidenceWrite(format!("evidence log mutex poisoned: {e}"))
        })?;
        log.append_evidence(evidence_type, payload)
            .map_err(|e| PimatikaError::EvidenceWrite(format!("append failed: {e}")))?;
        Ok(())
    }

    /// Production writer: an allowed egress whose evidence cannot be persisted
    /// must be failed closed.
    fn is_strict(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforcer::{Enforcer, EvidenceWriter};
    use crate::types::{DecisionReason, EgressDecision};
    use std::sync::Arc;

    fn test_key() -> SigningKey {
        SigningKey::from_bytes([0xCC; 32])
    }

    fn sample_decision() -> EgressDecision {
        EgressDecision {
            event_type: "EGRESS_ALLOWED".into(),
            timestamp: "2026-04-14T00:00:00Z".into(),
            workload: "w".into(),
            target: "https://api.example.com".into(),
            method: "GET".into(),
            payload_kb: 1,
            data_class: None,
            permit_digest: "blake3:abc".into(),
            overlay_id: None,
            decision_reason: None,
            decision_detail: "ok".into(),
            request_id: "r1".into(),
            request_id_missing_warning: false,
            run_id: "run-1".into(),
            idempotency_key: "idem".into(),
            event_id: "evt".into(),
            purpose: "fetch".into(),
        }
    }

    #[test]
    fn evidence_writer_appends_to_log() {
        let dir = std::env::temp_dir().join("pimatika_evidence_writer_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("pimatika.jsonl");

        let writer = LitatoliEvidenceWriter::new_with_key(&log_path, test_key()).unwrap();
        writer.write(&sample_decision()).unwrap();
        writer.write(&sample_decision()).unwrap();

        let log = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
        let entries = log.read_entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].evidence_type, "PIMATIKA_EGRESS_DECISION");
        assert!(entries[1].prev_hash.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn drift_signal_emits_evidence_event() {
        use crate::canon;
        use crate::drift::{DriftAccumulator, DriftBaseline};
        use crate::permit::WorkloadPermit;
        use crate::types::EgressRequest;

        let dir = std::env::temp_dir().join("pimatika_drift_emit_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("pimatika.jsonl");

        let key = test_key();
        let writer =
            Arc::new(LitatoliEvidenceWriter::new_with_key(&log_path, key.clone()).unwrap());

        let yaml_template = r#"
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
  permit_digest: "PERMIT_DIGEST_PLACEHOLDER"
  signer_id: "test-signer"
  trust_anchor: "test"
  signature: "placeholder"
component_scope:
  owner: "test"
  environment: "test"
  trust_tier: 0
  criticality: "low"
intent_profile:
  usage_contracts:
    - name: "api-primary"
      target: "https://api.example.com"
      purpose: "fetch"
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
"#;
        let probe = yaml_template.replace("PERMIT_DIGEST_PLACEHOLDER", "blake3:0");
        let canonical = canon::canonicalize_for_signing(&probe).unwrap();
        let correct = format!("blake3:{}", blake3::hash(&canonical).to_hex());
        let with_digest = yaml_template.replace("PERMIT_DIGEST_PLACEHOLDER", &correct);
        let signature = key.sign(&canonical);
        let yaml_signed = with_digest.replace(
            "signature: \"placeholder\"",
            &format!("signature: \"{}\"", signature),
        );
        let permit = WorkloadPermit::load_and_verify(&yaml_signed, &key).unwrap();

        let drift = Arc::new(DriftAccumulator::new());
        let baseline = DriftBaseline {
            max_rate_per_min: 1,
            max_volume_kb_per_min: 1,
            max_payload_kb: 64,
        };
        let evidence: Arc<dyn EvidenceWriter> = writer.clone();
        let enf = Enforcer::with_drift(permit, evidence, drift, baseline);

        let req = EgressRequest {
            request_id: Some("r1".into()),
            run_id: None,
            workload_id: "test-service".into(),
            target: "https://api.example.com".into(),
            method: "GET".into(),
            payload_kb: 10,
            purpose: "fetch".into(),
            data_class: "public".into(),
        };
        for _ in 0..5 {
            let _ = enf.check(&req);
        }
        drop(enf);
        drop(writer);

        let log = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
        let entries = log.read_entries();
        let drift_events: Vec<_> = entries
            .iter()
            .filter(|e| e.evidence_type == "ASYNC_DRIFT_DETECTED")
            .collect();
        assert!(
            !drift_events.is_empty(),
            "expected at least one ASYNC_DRIFT_DETECTED"
        );
        // Avoid unused import warnings
        let _ = DecisionReason::PermitScopeMismatch;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
