use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DecisionReason {
    TargetNotInUsageContracts,
    MethodNotAllowed,
    PayloadExceedsLimit,
    OverlayRestrictedDestination,
    OverlayRateLimited,
    PermitSignatureInvalid,
    PermitScopeMismatch,
    PurposeMismatch,
    DataClassMismatch,
    /// Fail-closed outcome: an *allowed* egress whose audit-grade evidence
    /// record could not be persisted is downgraded to a denial. This is an
    /// infrastructure outcome, not a policy denial, but it must be
    /// machine-readable and distinct from a successful allow.
    EvidenceWriteFailed,
    /// A containment installed on the enforcer (see `containment.rs`) has
    /// quarantined this destination or cut this workload off, after drift.
    Contained,
}

impl DecisionReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            DecisionReason::TargetNotInUsageContracts => "TARGET_NOT_IN_USAGE_CONTRACTS",
            DecisionReason::MethodNotAllowed => "METHOD_NOT_ALLOWED",
            DecisionReason::PayloadExceedsLimit => "PAYLOAD_EXCEEDS_LIMIT",
            DecisionReason::OverlayRestrictedDestination => "OVERLAY_RESTRICTED_DESTINATION",
            DecisionReason::OverlayRateLimited => "OVERLAY_RATE_LIMITED",
            DecisionReason::PermitSignatureInvalid => "PERMIT_SIGNATURE_INVALID",
            DecisionReason::PermitScopeMismatch => "PERMIT_SCOPE_MISMATCH",
            DecisionReason::PurposeMismatch => "PURPOSE_MISMATCH",
            DecisionReason::DataClassMismatch => "DATA_CLASS_MISMATCH",
            DecisionReason::EvidenceWriteFailed => "EVIDENCE_WRITE_FAILED",
            DecisionReason::Contained => "CONTAINED",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_reason_enum_is_exactly_frozen_eleven_values() {
        let all = [
            DecisionReason::TargetNotInUsageContracts,
            DecisionReason::MethodNotAllowed,
            DecisionReason::PayloadExceedsLimit,
            DecisionReason::OverlayRestrictedDestination,
            DecisionReason::OverlayRateLimited,
            DecisionReason::PermitSignatureInvalid,
            DecisionReason::PermitScopeMismatch,
            DecisionReason::PurposeMismatch,
            DecisionReason::DataClassMismatch,
            DecisionReason::EvidenceWriteFailed,
            DecisionReason::Contained,
        ];
        assert_eq!(all.len(), 11);
        let serialized: Vec<String> = all
            .iter()
            .map(|r| serde_json::to_string(r).unwrap())
            .collect();
        let expected = [
            "\"TARGET_NOT_IN_USAGE_CONTRACTS\"",
            "\"METHOD_NOT_ALLOWED\"",
            "\"PAYLOAD_EXCEEDS_LIMIT\"",
            "\"OVERLAY_RESTRICTED_DESTINATION\"",
            "\"OVERLAY_RATE_LIMITED\"",
            "\"PERMIT_SIGNATURE_INVALID\"",
            "\"PERMIT_SCOPE_MISMATCH\"",
            "\"PURPOSE_MISMATCH\"",
            "\"DATA_CLASS_MISMATCH\"",
            "\"EVIDENCE_WRITE_FAILED\"",
            "\"CONTAINED\"",
        ];
        assert_eq!(serialized, expected);
        let err = serde_json::from_str::<DecisionReason>("\"OVERLAY_EXPIRED\"");
        assert!(
            err.is_err(),
            "OVERLAY_EXPIRED must not be part of DecisionReason"
        );
    }

    #[test]
    fn egress_request_rejects_unknown_fields() {
        let json = r#"{
            "workload_id":"w","target":"https://x","method":"GET",
            "payload_kb":1,"purpose":"p","data_class":"public",
            "smuggled":"value"
        }"#;
        let err = serde_json::from_str::<EgressRequest>(json);
        assert!(err.is_err(), "unknown request field must be rejected");
    }

    #[test]
    fn overlay_rejects_unknown_fields() {
        let json = r#"{
            "overlay_id":"o","expires_at":"9999-12-31T00:00:00Z",
            "restricted_targets":[],"max_rate_per_min":null,"max_payload_kb":null,
            "signature":"","key_id":null,"base_permit_digest":"blake3:0",
            "smuggled":"value"
        }"#;
        let err = serde_json::from_str::<Overlay>(json);
        assert!(err.is_err(), "unknown overlay field must be rejected");
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressRequest {
    #[serde(default)]
    pub request_id: Option<String>,
    /// Correlation id for the whole run — the SAME id naZelo stamps into its
    /// evidence, so a run is traceable across naZelo, PimaTika and Litatoli by one
    /// key (ADR-0005, nazelo-critical). Supplied by the caller for a correlated
    /// run; absent otherwise.
    #[serde(default)]
    pub run_id: Option<String>,
    pub workload_id: String,
    pub target: String,
    pub method: String,
    pub payload_kb: u64,
    pub purpose: String,
    pub data_class: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressDecision {
    pub event_type: String,
    pub timestamp: String,
    pub workload: String,
    pub target: String,
    pub method: String,
    pub payload_kb: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_class: Option<String>,
    pub permit_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlay_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_reason: Option<DecisionReason>,
    pub decision_detail: String,
    pub request_id: String,
    pub request_id_missing_warning: bool,
    /// The run's correlation id, echoed from the request — the join key with
    /// naZelo's evidence and Litatoli's chain (ADR-0005). Empty when the caller
    /// supplied none.
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub idempotency_key: String,
    #[serde(default)]
    pub event_id: String,
    #[serde(default)]
    pub purpose: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedTarget {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Overlay {
    pub overlay_id: String,
    pub expires_at: String,
    pub restricted_targets: Vec<String>,
    pub max_rate_per_min: Option<u64>,
    pub max_payload_kb: Option<u64>,
    pub signature: String,
    pub key_id: Option<String>,
    /// permit digest the overlay is bound to. The overlay is rejected at
    /// activation time if this does not match the active permit.
    #[serde(default)]
    pub base_permit_digest: String,
    /// The run this overlay contains. Sealed into every OVERLAY_* event it
    /// produces, so a chain shared by several runs says whose containment each
    /// one was. Signed when present; absent from overlays made before
    /// 2026-10-18, whose events then carry an empty run_id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// Resolved (canonical) form of `restricted_targets`, computed at
    /// activation time. Not serialized — re-derived on every load.
    #[serde(skip)]
    pub resolved_restricted: Vec<ResolvedTarget>,
    /// Parsed epoch-second representation of `expires_at`, computed at
    /// activation time so expiry comparisons use real time arithmetic
    /// instead of lexicographic string comparison.
    #[serde(skip)]
    pub expires_at_epoch: Option<i64>,
}

#[derive(Debug, Error)]
pub enum PimatikaError {
    #[error("permit load error: {0}")]
    PermitLoad(String),
    #[error("permit signature invalid")]
    PermitSignatureInvalid,
    #[error("permit scope mismatch: {0}")]
    PermitScopeMismatch(String),
    #[error("canonicalization error: {0}")]
    CanonError(String),
    #[error("invalid target: {0}")]
    InvalidTarget(String),
    #[error("overlay invalid: {0}")]
    OverlayInvalid(String),
    #[error("overlay signature invalid")]
    OverlaySignatureInvalid,
    #[error("evidence write failed: {0}")]
    EvidenceWrite(String),
    #[error("trusted timestamp failed: {0}")]
    Timestamp(String),
}
