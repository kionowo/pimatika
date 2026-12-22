use crate::canon;
use crate::target;
use crate::types::{PimatikaError, ResolvedTarget};
use litatoli_core::hasher::{Ed25519SigningKey, SigningKey};
use serde::{Deserialize, Serialize};

pub const PERMIT_SCHEMA_VERSION: &str = "0.1";

/// Sentinel a machine-drafted permit leaves in string fields (`purpose`,
/// `data_class`) that a human must fill before signing. A signed permit that still
/// carries this literal (after trimming) is rejected at load — see
/// `validate_schema`. Numeric fields (`max_payload_kb`) reject the placeholder
/// earlier, at YAML parse time, since a string cannot deserialize into `u64`.
pub const HUMAN_REQUIRED_PLACEHOLDER: &str = "HUMAN_REQUIRED";

/// Sentinel the industry permit templates (and any machine draft) leave in the
/// identity fields a signer MUST replace with production values before signing
/// — `signer_id`, `trust_anchor`, the runtime/workload/attestation digests,
/// owner/environment, etc. Templates carry it either bare (`"PLACEHOLDER"`) or
/// digest-prefixed (`"blake3:PLACEHOLDER"`). Signing a template verbatim
/// produces a signature-valid permit whose whole identity is the sentinel; the
/// load-time guard in `validate_schema` rejects that so a raw template can never
/// stand in for a real, attributable manifest. Case-sensitive on purpose: the
/// crate's own lowercase `"blake3:placeholder"` test fixtures are real (filled)
/// values and must keep verifying.
pub const UNFILLED_IDENTITY_PLACEHOLDER: &str = "PLACEHOLDER";

/// True when `value` (trimmed) is the unfilled identity sentinel — either the
/// bare token or a `<algo>:PLACEHOLDER` digest form.
fn is_unfilled_placeholder(value: &str) -> bool {
    let v = value.trim();
    v == UNFILLED_IDENTITY_PLACEHOLDER || v.ends_with(&format!(":{UNFILLED_IDENTITY_PLACEHOLDER}"))
}

/// Recursively reject any string leaf under an identity section that is still
/// the unfilled placeholder. `path` names the section for the error.
fn reject_placeholders_in(value: &serde_json::Value, path: &str) -> Result<(), PimatikaError> {
    match value {
        serde_json::Value::String(s) if is_unfilled_placeholder(s) => {
            Err(PimatikaError::PermitScopeMismatch(format!(
                "{path} is the unfilled '{UNFILLED_IDENTITY_PLACEHOLDER}' placeholder — \
                 a signer must replace every template identity field with production \
                 values before signing"
            )))
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                reject_placeholders_in(v, &format!("{path}.{k}"))?;
            }
            Ok(())
        }
        serde_json::Value::Array(arr) => {
            for (i, v) in arr.iter().enumerate() {
                reject_placeholders_in(v, &format!("{path}[{i}]"))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Whether a contract `target` string names a gRPC endpoint. For gRPC
/// contracts the RPC method lives in the target path (`grpc://service/Method`)
/// and `allowed_methods` is not consulted — method enforcement happens through
/// exact target resolution instead of HTTP-verb matching.
pub fn target_is_grpc(target: &str) -> bool {
    target
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("grpc://")
}

/// Whether a target is HTTP(S) — the only schemes whose `allowed_methods` are
/// HTTP verbs. gRPC encodes its method in the target; OT/industrial schemes
/// (modbus/s7/mqtt/opc.tcp/…) carry their operation vocabulary (function codes,
/// topics) at their own layer, so their `allowed_methods` are NOT HTTP verbs.
pub fn target_is_http(target: &str) -> bool {
    let t = target.trim_start().to_ascii_lowercase();
    t.starts_with("http://") || t.starts_with("https://")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadPermit {
    pub permit_version: String,
    pub runtime_identity: serde_json::Value,
    pub workload_identity: serde_json::Value,
    pub policy_identity: PolicyIdentity,
    pub component_scope: serde_json::Value,
    pub intent_profile: IntentProfile,
    pub runtime_capabilities: RuntimeCapabilities,
    pub attestation_proof: serde_json::Value,
    #[serde(skip)]
    computed_digest: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentProfile {
    pub usage_contracts: Vec<UsageContract>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyIdentity {
    pub permit_digest: String,
    pub signer_id: String,
    pub trust_anchor: String,
    pub signature: String,
    #[serde(default)]
    pub signature_algorithm: Option<String>,
    #[serde(default)]
    pub signature_key_id: Option<String>,
    /// Optional Ed25519 (public-key, non-repudiable) secondary signature over
    /// the same canonical bytes as the keyed-BLAKE3 MAC. Hex, 128 chars.
    /// Unlike the MAC, a third party can verify it without any shared secret —
    /// this is the auditor-facing signature (see `WorkloadPermit::verify_ed25519`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_signature: Option<String>,
    /// Compressed Ed25519 public key (hex, 64 chars). Travels with the permit so
    /// verification is self-contained; it is COVERED by both signatures (not
    /// zeroed during canonicalization), so it cannot be swapped without
    /// re-signing. Trust still requires pinning the expected key at
    /// verification time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_pubkey: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageContract {
    pub name: String,
    pub target: String,
    pub purpose: Option<String>,
    pub data_class: Option<String>,
    // Optional at parse: HTTP contracts must still declare verbs (enforced at
    // load), but an OT/other-scheme contract need not — its operation vocabulary
    // lives at the protocol layer.
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    pub max_payload_kb: Option<u64>,
    /// Rich-contract semantics beyond method+size, enforced by the L7 proxy.
    /// Max requests per minute to this target (a rate ceiling); None = no cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rate_per_min: Option<u64>,
    /// A JSON Schema the request body must satisfy (as a JSON string); None = no
    /// schema check. The proxy validates the body of a cleartext/terminated HTTP
    /// request against it, fail-closed on a body that does not match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_schema: Option<String>,
    /// Field-level data governance (concrete allow-list): the dotted field paths
    /// the request body may carry. A body leaf whose path is not covered by any
    /// entry is refused, so a field the contract never declared — a classified
    /// value slipped into a public call — cannot cross. Empty = no field check.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_fields: Vec<String>,
    /// Data classes this contract must NOT carry (by the data-class catalog —
    /// e.g. `phi`, `pci`, `secret`). A body field classified as one of these is
    /// refused. The catalog ships industry defaults (GDPR/HIPAA/PCI) and is
    /// customer-overridable; the contract only names the classes it forbids.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_data_classes: Vec<String>,
    /// OPC UA secure channel: the security policies a channel to this target
    /// may use, by URI or by the name after its `#` (`Basic256Sha256`). Empty =
    /// any but the two the standard deprecates. Enforced by the L7 proxy on the
    /// channel's opening, which is in clear whatever the policy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security_policies: Vec<String>,
    /// OPC UA: the client certificates allowed to open a channel, each the
    /// SHA-1 of the DER certificate in hex. Empty = any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_thumbprints: Vec<String>,
    /// OPC UA: the server certificates a channel may be opened to, each the
    /// SHA-1 of the DER certificate in hex. Empty = any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub server_thumbprints: Vec<String>,
    /// OPC UA: whether the L7 proxy holds the channel's keys instead of
    /// relaying it. An encrypted channel relayed hides the service each request
    /// asks for, so the contract's `allowed_methods` cannot be enforced on it
    /// and every request is recorded as unobserved; terminated, each request is
    /// read and decided. The price is that the two ends authenticate the proxy
    /// rather than each other, so it is asked for and not assumed. Requires
    /// `server_thumbprints`, or the server's certificate provisioned at the
    /// proxy, and a policy the proxy can open (not the two the standard
    /// deprecates).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub terminate_channel: bool,
    #[serde(skip)]
    pub resolved_target: Option<ResolvedTarget>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeCapabilities {
    pub network_egress: NetworkEgress,
    /// Filesystem governance (declare-model). Optional and defaulted so
    /// existing v1 permits (network only) parse unchanged; when present it is part
    /// of the signed canonical (the signature is over the whole YAML). PimaTika
    /// carries and signs it; naZelo projects it into the sandbox's filesystem
    /// view and enforces it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<Filesystem>,
    /// Process / environment governance (declare-model): which binaries may
    /// spawn, which env vars survive into the workload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<Process>,
    /// Secrets governance (declare-model): which secret references a workload may
    /// read (the rest are never brokered/mounted to it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<Secrets>,
    /// Service-graph governance (decide-model): the allowed call topology between
    /// named services, projected into per-service egress allow-lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_graph: Option<ServiceGraph>,
    /// Agent-native action governance (decide-model): which action classes a
    /// workload may invoke, enforced by the action SDK/gate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_contracts: Option<ActionContracts>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkEgress {
    pub default_policy: String,
}

/// Declared filesystem capabilities. Reduction-only, like egress: anything
/// outside the read/write sets is denied by `default_policy`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filesystem {
    pub default_policy: String,
    #[serde(default)]
    pub read: Vec<FsRule>,
    #[serde(default)]
    pub write: Vec<FsRule>,
}

/// One filesystem path the workload may read or write, with its data class and
/// (for writes) a size cap.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsRule {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_kb: Option<u64>,
}

/// Declared process / environment governance. Reduction-only.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Process {
    pub default_policy: String,
    /// Absolute paths (or basenames) of binaries the workload may spawn.
    #[serde(default)]
    pub allowed_binaries: Vec<String>,
    /// Env-var names allowed through to the workload; the rest are stripped.
    #[serde(default)]
    pub env_allow: Vec<String>,
    /// Whether the workload may spawn ANY child process at all.
    #[serde(default)]
    pub allow_spawn: bool,
    /// When spawning is forbidden, enforce it with the ENFORCER-OBSERVED variant
    /// (a seccomp USER_NOTIF supervisor that records each blocked attempt) rather
    /// than a blind deny — same guarantee, sealed evidence.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub observe_spawn: bool,
}

/// Declared secrets governance. Reduction-only.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Secrets {
    pub default_policy: String,
    /// Secret references (e.g. `vault://…`, an env name) the workload may read.
    #[serde(default)]
    pub allowed_refs: Vec<String>,
}

/// Declared service-graph governance: allowed directed call edges.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceGraph {
    #[serde(default)]
    pub edges: Vec<ServiceEdge>,
}

/// One allowed edge `from -> to` (optionally naming the service's egress target).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceEdge {
    pub from: String,
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// Declared agent-native action governance.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionContracts {
    pub default_policy: String,
    #[serde(default)]
    pub allowed: Vec<ActionContract>,
}

/// One allowed action class (a tool, a memory write, an API verb), with an
/// optional human-in-the-loop gate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionContract {
    pub action_class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(default)]
    pub hitl: bool,
}

fn require_object_fields(
    value: &serde_json::Value,
    section: &str,
    required: &[&str],
) -> Result<(), PimatikaError> {
    let obj = value.as_object().ok_or_else(|| {
        PimatikaError::PermitLoad(format!("schema: '{section}' must be an object"))
    })?;
    for key in required {
        if !obj.contains_key(*key) {
            return Err(PimatikaError::PermitLoad(format!(
                "schema: '{section}' missing required field '{key}'"
            )));
        }
    }
    Ok(())
}

fn validate_schema(permit: &WorkloadPermit) -> Result<(), PimatikaError> {
    if permit.permit_version != PERMIT_SCHEMA_VERSION {
        return Err(PimatikaError::PermitLoad(format!(
            "schema: permit_version must be '{PERMIT_SCHEMA_VERSION}', got '{}'",
            permit.permit_version
        )));
    }
    require_object_fields(
        &permit.runtime_identity,
        "runtime_identity",
        &[
            "runtime_type",
            "runtime_version",
            "sandbox",
            "runtime_digest",
        ],
    )?;
    require_object_fields(
        &permit.workload_identity,
        "workload_identity",
        &[
            "service_name",
            "code_digest",
            "dependency_digest",
            "config_digest",
        ],
    )?;
    // `check` refuses every request whose workload_id is not this name, so it
    // must be one a request can name: an empty one let `workload_id: ""`
    // through, and a number loaded and then refused everything in silence.
    match permit.workload_identity["service_name"].as_str() {
        Some(s) if !s.is_empty() && s.trim() == s => {}
        _ => {
            return Err(PimatikaError::PermitLoad(
                "schema: 'workload_identity.service_name' must be a non-empty string \
                 with no leading or trailing whitespace"
                    .into(),
            ))
        }
    }
    require_object_fields(
        &permit.component_scope,
        "component_scope",
        &["owner", "environment", "trust_tier", "criticality"],
    )?;
    require_object_fields(
        &permit.attestation_proof,
        "attestation_proof",
        &["muundo_digest", "merkle_root", "evidence_ref", "signed_at"],
    )?;

    // Fail closed on templates signed without filling their identity fields:
    // scan every identity section (and signer_id/trust_anchor) for the
    // unfilled `PLACEHOLDER` sentinel. A signature over placeholder identity
    // is cryptographically valid but attributes to no one — reject it.
    reject_placeholders_in(&permit.runtime_identity, "runtime_identity")?;
    reject_placeholders_in(&permit.workload_identity, "workload_identity")?;
    reject_placeholders_in(&permit.component_scope, "component_scope")?;
    reject_placeholders_in(&permit.attestation_proof, "attestation_proof")?;
    if is_unfilled_placeholder(&permit.policy_identity.signer_id) {
        return Err(PimatikaError::PermitScopeMismatch(
            "policy_identity.signer_id is the unfilled 'PLACEHOLDER' placeholder".into(),
        ));
    }
    if is_unfilled_placeholder(&permit.policy_identity.trust_anchor) {
        return Err(PimatikaError::PermitScopeMismatch(
            "policy_identity.trust_anchor is the unfilled 'PLACEHOLDER' placeholder".into(),
        ));
    }

    // Validate each usage contract. Method validation is scheme-aware:
    //   * http/https — `allowed_methods` must be non-empty uppercase ASCII
    //     HTTP verbs (matched against the request's `method` at runtime).
    //   * grpc — the RPC method is encoded in the target itself
    //     (`grpc://service/Method`) and is validated by target resolution;
    //     `allowed_methods` is ignored.
    //   * OT / other schemes (modbus/s7/mqtt/opc.tcp/…) — the operation
    //     vocabulary (function codes, topics) lives at the protocol layer, NOT as
    //     HTTP verbs, so `allowed_methods` may be empty and, when present, its
    //     entries are only required to be non-empty (never forced to be verbs).
    // purpose/data_class (when present) must be non-empty strings.
    for uc in &permit.intent_profile.usage_contracts {
        if target_is_grpc(&uc.target) {
            // gRPC: allowed_methods is not consulted; nothing to validate here.
        } else if target_is_http(&uc.target) {
            if uc.allowed_methods.is_empty() {
                return Err(PimatikaError::PermitScopeMismatch(format!(
                    "usage_contract '{}' allowed_methods must be non-empty",
                    uc.name
                )));
            }
            for method in &uc.allowed_methods {
                if method.is_empty() || !method.chars().all(|c| c.is_ascii_uppercase()) {
                    return Err(PimatikaError::PermitScopeMismatch(format!(
                        "usage_contract '{}' allowed_methods entry '{}' must be a \
                         non-empty uppercase ASCII HTTP verb (e.g. GET, POST, PUT, \
                         DELETE, PATCH, HEAD, OPTIONS)",
                        uc.name, method
                    )));
                }
            }
        } else {
            // OT / other: methods are optional; a present entry must be non-empty
            // but is not an HTTP verb (e.g. a Modbus function name, an MQTT topic).
            for method in &uc.allowed_methods {
                if method.trim().is_empty() {
                    return Err(PimatikaError::PermitScopeMismatch(format!(
                        "usage_contract '{}' has an empty allowed_methods entry",
                        uc.name
                    )));
                }
            }
        }
        if let Some(purpose) = &uc.purpose {
            let p = purpose.trim();
            if p.is_empty() {
                return Err(PimatikaError::PermitScopeMismatch(format!(
                    "usage_contract '{}' purpose must be a non-empty string",
                    uc.name
                )));
            }
            if p == HUMAN_REQUIRED_PLACEHOLDER {
                return Err(PimatikaError::PermitScopeMismatch(format!(
                    "usage_contract '{}' purpose is the unfilled '{HUMAN_REQUIRED_PLACEHOLDER}' \
                     placeholder — a human must complete it before the permit is signed",
                    uc.name
                )));
            }
        }
        if let Some(data_class) = &uc.data_class {
            let dc = data_class.trim();
            if dc.is_empty() {
                return Err(PimatikaError::PermitScopeMismatch(format!(
                    "usage_contract '{}' data_class must be a non-empty string",
                    uc.name
                )));
            }
            if dc == HUMAN_REQUIRED_PLACEHOLDER {
                return Err(PimatikaError::PermitScopeMismatch(format!(
                    "usage_contract '{}' data_class is the unfilled '{HUMAN_REQUIRED_PLACEHOLDER}' \
                     placeholder — a human must complete it before the permit is signed",
                    uc.name
                )));
            }
        }
    }
    Ok(())
}

impl WorkloadPermit {
    pub fn permit_digest(&self) -> &str {
        &self.computed_digest
    }

    /// Parse the YAML and run the structural schema checks shared by every
    /// verification path. Returns the parsed permit together with the canonical
    /// signing bytes.
    fn parse_and_validate(yaml_text: &str) -> Result<(WorkloadPermit, Vec<u8>), PimatikaError> {
        // ONE parse. The signed bytes and the fields the enforcer acts on both
        // come from this value: when they were read from two parses — the
        // bytes from a comment-stripped copy, the fields from the original —
        // text the first did not see could change the second.
        let value = canon::parse_value(yaml_text)?;
        let canonical = canon::canonical_bytes(&canon::signing_view(&value))?;
        let permit: WorkloadPermit = serde_json::from_value(value)
            .map_err(|e| PimatikaError::PermitLoad(format!("parse: {e}")))?;
        validate_schema(&permit)?;
        Ok((permit, canonical))
    }

    /// Post-signature checks shared by every verification path: permit_digest
    /// consistency, DENY default policy, HUMAN_REQUIRED completion, target
    /// resolution. Consumes the permit and returns it ready for the enforcer.
    fn finish_load(
        mut permit: WorkloadPermit,
        canonical: &[u8],
    ) -> Result<WorkloadPermit, PimatikaError> {
        let computed = format!("blake3:{}", blake3::hash(canonical).to_hex());
        if permit.policy_identity.permit_digest != computed {
            return Err(PimatikaError::PermitLoad(format!(
                "permit_digest mismatch: expected {expected}, got {actual}",
                expected = computed,
                actual = permit.policy_identity.permit_digest,
            )));
        }

        if permit.runtime_capabilities.network_egress.default_policy != "DENY" {
            return Err(PimatikaError::PermitScopeMismatch(
                "network_egress.default_policy must be DENY".into(),
            ));
        }

        for uc in &permit.intent_profile.usage_contracts {
            if uc.purpose.is_none() {
                return Err(PimatikaError::PermitScopeMismatch(format!(
                    "HUMAN_REQUIRED field not completed: usage_contract '{}' purpose",
                    uc.name
                )));
            }
            if uc.data_class.is_none() {
                return Err(PimatikaError::PermitScopeMismatch(format!(
                    "HUMAN_REQUIRED field not completed: usage_contract '{}' data_class",
                    uc.name
                )));
            }
            if uc.max_payload_kb.is_none() {
                return Err(PimatikaError::PermitScopeMismatch(format!(
                    "HUMAN_REQUIRED field not completed: usage_contract '{}' max_payload_kb",
                    uc.name
                )));
            }
        }

        for uc in permit.intent_profile.usage_contracts.iter_mut() {
            let resolved = target::resolve(&uc.target).map_err(|e| {
                // `uc.target` may carry credentials or query tokens; redact it
                // before it lands in an error string (`e` is already redacted
                // by `target::resolve`).
                PimatikaError::PermitLoad(format!(
                    "usage_contract '{}' has invalid target '{}': {e}",
                    uc.name,
                    target::sanitize_target(&uc.target)
                ))
            })?;
            uc.resolved_target = Some(resolved);
        }

        permit.computed_digest = computed;
        Ok(permit)
    }

    /// When the optional Ed25519 dual-signature is present it must be
    /// complete (signature + pubkey) and valid over the canonical bytes; a
    /// half-populated pair is rejected rather than silently ignored.
    fn check_ed25519_consistency(
        permit: &WorkloadPermit,
        canonical: &[u8],
    ) -> Result<(), PimatikaError> {
        match (
            permit.policy_identity.ed25519_signature.as_deref(),
            permit.policy_identity.ed25519_pubkey.as_deref(),
        ) {
            (None, None) => Ok(()),
            (Some(_), None) => Err(PimatikaError::PermitLoad(
                "ed25519_signature present but ed25519_pubkey missing".into(),
            )),
            (None, Some(_)) => Err(PimatikaError::PermitLoad(
                "ed25519_pubkey present but ed25519_signature missing".into(),
            )),
            (Some(sig), Some(pubkey)) => {
                if Ed25519SigningKey::verify(canonical, sig, pubkey) {
                    Ok(())
                } else {
                    Err(PimatikaError::PermitSignatureInvalid)
                }
            }
        }
    }

    /// Trust-domain verification: requires the shared keyed-BLAKE3 MAC key.
    /// When the optional Ed25519 dual-signature is present it is verified too.
    pub fn load_and_verify(
        yaml_text: &str,
        signing_key: &SigningKey,
    ) -> Result<WorkloadPermit, PimatikaError> {
        let (permit, canonical) = Self::parse_and_validate(yaml_text)?;

        if !signing_key.verify(&canonical, &permit.policy_identity.signature) {
            return Err(PimatikaError::PermitSignatureInvalid);
        }

        if let Some(alg) = &permit.policy_identity.signature_algorithm {
            if alg != "blake3-keyed" {
                return Err(PimatikaError::PermitLoad(format!(
                    "unsupported signature_algorithm '{alg}', expected 'blake3-keyed'"
                )));
            }
        }
        if let Some(kid) = &permit.policy_identity.signature_key_id {
            if kid != signing_key.key_id() {
                return Err(PimatikaError::PermitSignatureInvalid);
            }
        }

        Self::check_ed25519_consistency(&permit, &canonical)?;

        Self::finish_load(permit, &canonical)
    }

    /// Third-party (auditor) verification: checks ONLY the Ed25519 public-key
    /// signature — no shared secret is needed, so anyone holding the signer's
    /// public key can verify the permit independently.
    ///
    /// Fail-closed pinning, mirroring litatoli's `verify-chain`: pass the
    /// expected public key (hex), or explicitly opt into unpinned mode. The
    /// embedded `ed25519_pubkey` is covered by the signature, but without
    /// pinning any keypair could have produced the document.
    ///
    /// Note: this does NOT verify the keyed-BLAKE3 MAC (the verifier does not
    /// hold that secret); trust-domain checks remain `load_and_verify`.
    pub fn verify_ed25519(
        yaml_text: &str,
        expected_pubkey: Option<&str>,
        allow_unpinned: bool,
    ) -> Result<WorkloadPermit, PimatikaError> {
        let (permit, canonical) = Self::parse_and_validate(yaml_text)?;

        let sig = permit
            .policy_identity
            .ed25519_signature
            .as_deref()
            .ok_or_else(|| {
                PimatikaError::PermitLoad(
                    "no ed25519_signature: this permit carries only the symmetric MAC, which a \
                     third party cannot verify. Re-sign it with an Ed25519 key (sign-permit with \
                     an Ed25519 key provisioned, e.g. `litatoli keygen`)."
                        .into(),
                )
            })?;
        let pubkey = permit
            .policy_identity
            .ed25519_pubkey
            .as_deref()
            .ok_or_else(|| {
                PimatikaError::PermitLoad(
                    "ed25519_signature present but ed25519_pubkey missing".into(),
                )
            })?;

        match expected_pubkey {
            Some(expected) => {
                if !expected.trim().eq_ignore_ascii_case(pubkey.trim()) {
                    return Err(PimatikaError::PermitSignatureInvalid);
                }
            }
            None if allow_unpinned => {}
            None => {
                return Err(PimatikaError::PermitLoad(
                    "refusing unpinned Ed25519 verification: pin the signer's public key \
                     (--expected-pubkey) or explicitly allow unpinned mode. Without pinning, \
                     any keypair could have produced this permit."
                        .into(),
                ))
            }
        }

        if !Ed25519SigningKey::verify(&canonical, sig, pubkey) {
            return Err(PimatikaError::PermitSignatureInvalid);
        }

        Self::finish_load(permit, &canonical)
    }

    /// Sign (or re-sign) a permit document: computes the canonical bytes, fills
    /// `permit_digest`, the keyed-BLAKE3 MAC `signature`, `signature_algorithm`,
    /// `signature_key_id` — and, when an Ed25519 key is supplied, the
    /// non-repudiable `ed25519_signature` + `ed25519_pubkey` dual signature.
    /// When no Ed25519 key is supplied any stale ed25519 fields are removed
    /// (a MAC-only re-sign must not leave dangling public-key material).
    ///
    /// The returned YAML is self-checked through `load_and_verify` before
    /// being handed back, so an unsignable or invalid draft fails here rather
    /// than at load time.
    pub fn sign_yaml(
        yaml_text: &str,
        signing_key: &SigningKey,
        ed25519_key: Option<&Ed25519SigningKey>,
    ) -> Result<String, PimatikaError> {
        let mut value = crate::canon::yaml_to_json(yaml_text)
            .map_err(|e| PimatikaError::PermitLoad(format!("parse: {e}")))?;

        // 1. Everything COVERED by the signatures must be in place before
        //    canonicalization: algorithm/key-id pins and the Ed25519 pubkey.
        //    (`ed25519_signature` is inserted empty so the canonical bytes on
        //    the verify side — where the key exists and is zeroed — match.)
        {
            let pi = value
                .get_mut("policy_identity")
                .and_then(|v| v.as_object_mut())
                .ok_or_else(|| {
                    PimatikaError::PermitLoad("policy_identity must be an object".into())
                })?;
            pi.insert(
                "signature_algorithm".to_string(),
                serde_json::Value::String("blake3-keyed".to_string()),
            );
            pi.insert(
                "signature_key_id".to_string(),
                serde_json::Value::String(signing_key.key_id().to_string()),
            );
            match ed25519_key {
                Some(key) => {
                    pi.insert(
                        "ed25519_pubkey".to_string(),
                        serde_json::Value::String(key.public_key_hex()),
                    );
                    pi.insert(
                        "ed25519_signature".to_string(),
                        serde_json::Value::String(String::new()),
                    );
                }
                None => {
                    pi.remove("ed25519_pubkey");
                    pi.remove("ed25519_signature");
                }
            }
        }

        // Stamp `attestation_proof.signed_at` with the real signing time: the
        // field means "when this signature was made", which only the signer
        // knows (a drafter leaves a placeholder). A trust anchor validates a
        // signer key's validity window against this value, so it must be
        // truthful — hence set at signing, not draft, time.
        if let Some(ap) = value
            .get_mut("attestation_proof")
            .and_then(|v| v.as_object_mut())
        {
            ap.insert(
                "signed_at".to_string(),
                serde_json::Value::String(litatoli_core::utils::now_iso()),
            );
        }

        // 2. Canonicalize (zeroes signature/permit_digest/ed25519_signature) and
        //    produce every signature over the same canonical bytes.
        let draft = serde_yaml::to_string(&value)
            .map_err(|e| PimatikaError::PermitLoad(format!("serialize: {e}")))?;
        let canonical = canon::canonicalize_for_signing(&draft)?;
        let digest = format!("blake3:{}", blake3::hash(&canonical).to_hex());
        let mac_signature = signing_key.sign(&canonical);
        let ed_signature = ed25519_key.map(|key| key.sign(&canonical));

        // 3. Fill in the signature fields (all zeroed during canonicalization,
        //    so this does not change the signed content).
        {
            let pi = value
                .get_mut("policy_identity")
                .and_then(|v| v.as_object_mut())
                .expect("policy_identity checked above");
            pi.insert(
                "permit_digest".to_string(),
                serde_json::Value::String(digest),
            );
            pi.insert(
                "signature".to_string(),
                serde_json::Value::String(mac_signature),
            );
            if let Some(sig) = ed_signature {
                pi.insert(
                    "ed25519_signature".to_string(),
                    serde_json::Value::String(sig),
                );
            }
        }

        let signed = serde_yaml::to_string(&value)
            .map_err(|e| PimatikaError::PermitLoad(format!("serialize: {e}")))?;

        // 4. Self-check through the real verification path — a document this
        //    function returns must always load.
        Self::load_and_verify(&signed, signing_key)?;
        Ok(signed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> SigningKey {
        SigningKey::from_bytes([0xAA; 32])
    }

    fn base_yaml() -> &'static str {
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
      purpose: "fetch reference data"
      data_class: "public"
      allowed_methods: ["GET", "POST"]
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
    }

    /// Sign a YAML template that has `PERMIT_DIGEST_PLACEHOLDER` and
    /// `signature: "placeholder"`. Replaces permit_digest with `digest_override`
    /// (if provided, else the correct digest), then computes the signature
    /// over that canonical content.
    fn sign_yaml(yaml: &str, key: &SigningKey, digest_override: Option<&str>) -> String {
        // Canonical-for-signing zeroes both signature AND permit_digest, so the
        // digest value in the YAML does not affect the canonical bytes. We can
        // simply compute the digest once and place it back.
        let probe = yaml.replace("PERMIT_DIGEST_PLACEHOLDER", "blake3:0");
        let canonical = canon::canonicalize_for_signing(&probe).unwrap();
        let correct = format!("blake3:{}", blake3::hash(&canonical).to_hex());
        let digest = digest_override.unwrap_or(&correct);
        let with_digest = yaml.replace("PERMIT_DIGEST_PLACEHOLDER", digest);
        let signature = key.sign(&canonical);
        with_digest.replace(
            "signature: \"placeholder\"",
            &format!("signature: \"{}\"", signature),
        )
    }

    /// The base permit with the first contract's `purpose` written as a block
    /// scalar whose content holds a line that looks like a comment.
    fn with_block_purpose(style: &str) -> String {
        base_yaml().replace(
            "      purpose: \"fetch reference data\"\n",
            &format!(
                "      purpose: {style}\n        fetch reference data\n        # scope: public datasets only\n"
            ),
        )
    }

    /// A `#` line inside a literal or folded scalar is CONTENT. Stripping it
    /// as a comment before signing let it be rewritten after signing: the
    /// signature still verified, and the enforcer read the rewritten purpose.
    #[test]
    fn editing_inside_a_literal_or_folded_scalar_breaks_verification() {
        let key = test_key();
        for style in ["|", ">"] {
            let signed = sign_yaml(&with_block_purpose(style), &key, None);
            let permit = WorkloadPermit::load_and_verify(&signed, &key).unwrap();
            let purpose = permit.intent_profile.usage_contracts[0]
                .purpose
                .clone()
                .unwrap();
            assert!(
                purpose.contains("# scope: public datasets only"),
                "{style}: {purpose:?}"
            );

            let edited = signed.replace("# scope: public datasets only", "# scope: everything");
            assert_ne!(edited, signed);
            assert!(
                WorkloadPermit::load_and_verify(&edited, &key).is_err(),
                "{style}: an edit inside the scalar still verified"
            );
        }
    }

    /// Real comments stay outside what is signed: adding, removing or editing
    /// one changes nothing a verifier checks.
    #[test]
    fn genuine_comments_do_not_affect_verification() {
        let key = test_key();
        let signed = sign_yaml(&with_block_purpose("|"), &key, None);
        let commented = format!(
            "# reviewed by the platform team\n{}",
            signed.replace(
                "      data_class: \"public\"",
                "      data_class: \"public\"  # agreed with legal",
            )
        );
        assert_ne!(commented, signed);
        let a = WorkloadPermit::load_and_verify(&signed, &key).unwrap();
        let b = WorkloadPermit::load_and_verify(&commented, &key).unwrap();
        assert_eq!(a.permit_digest(), b.permit_digest());
    }

    #[test]
    fn an_opc_ua_contract_carries_its_channel_terms() {
        let key = test_key();
        let yaml = base_yaml().replace(
            "      max_payload_kb: 64\n",
            "      max_payload_kb: 64\n    - name: \"plc\"\n      target: \"opc.tcp://plc.example:4840\"\n      purpose: \"read the level\"\n      data_class: \"public\"\n      allowed_methods: [\"read\"]\n      max_payload_kb: 64\n      security_policies: [\"Basic256Sha256\"]\n      client_thumbprints: [\"abababababababababababababababababababab\"]\n      server_thumbprints: [\"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\"]\n      terminate_channel: true\n",
        );
        let permit = WorkloadPermit::load_and_verify(&sign_yaml(&yaml, &key, None), &key).unwrap();
        let contracts = &permit.intent_profile.usage_contracts;
        let plc = contracts.iter().find(|c| c.name == "plc").unwrap();
        assert_eq!(plc.security_policies, vec!["Basic256Sha256"]);
        assert_eq!(plc.client_thumbprints.len(), 1);
        assert_eq!(plc.server_thumbprints.len(), 1);
        assert!(plc.terminate_channel);
        // A contract that names none carries none.
        let api = contracts.iter().find(|c| c.name == "api-primary").unwrap();
        assert!(api.security_policies.is_empty() && api.client_thumbprints.is_empty());
        assert!(!api.terminate_channel);
    }

    #[test]
    fn verified_digest_returned() {
        let key = test_key();
        let yaml = sign_yaml(base_yaml(), &key, None);
        let permit = WorkloadPermit::load_and_verify(&yaml, &key).unwrap();
        let canonical = canon::canonicalize_for_signing(&yaml).unwrap();
        let expected = format!("blake3:{}", blake3::hash(&canonical).to_hex());
        assert_eq!(permit.permit_digest(), expected);
    }

    #[test]
    fn permit_digest_mismatch_rejected() {
        let key = test_key();
        // Build YAML with a wrong permit_digest, signature valid for that canonical.
        let wrong = "blake3:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let yaml = sign_yaml(base_yaml(), &key, Some(wrong));
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitLoad(ref m) if m.contains("permit_digest mismatch")),
            "got: {err:?}"
        );
    }

    #[test]
    fn permit_rejects_unfilled_signer_id_placeholder() {
        // A template signed without filling signer_id: cryptographically valid
        // but attributes to nobody — must be rejected.
        let key = test_key();
        let yaml_bad =
            base_yaml().replace("signer_id: \"test-signer\"", "signer_id: \"PLACEHOLDER\"");
        let yaml = sign_yaml(&yaml_bad, &key, None);
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitScopeMismatch(ref m) if m.contains("PLACEHOLDER")),
            "got: {err:?}"
        );
    }

    #[test]
    fn permit_rejects_unfilled_digest_placeholder() {
        // The `blake3:PLACEHOLDER` digest form (as the industry templates ship)
        // in an identity field must also be rejected.
        let key = test_key();
        let yaml_bad = base_yaml().replace(
            "code_digest: \"blake3:placeholder\"",
            "code_digest: \"blake3:PLACEHOLDER\"",
        );
        let yaml = sign_yaml(&yaml_bad, &key, None);
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitScopeMismatch(ref m) if m.contains("PLACEHOLDER")),
            "got: {err:?}"
        );
    }

    #[test]
    fn permit_accepts_lowercase_placeholder_fixture() {
        // Case-sensitive guard: the crate's own lowercase `blake3:placeholder`
        // fixtures are real filled values and must keep verifying.
        let key = test_key();
        let yaml = sign_yaml(base_yaml(), &key, None);
        assert!(WorkloadPermit::load_and_verify(&yaml, &key).is_ok());
    }

    #[test]
    fn permit_rejects_bare_hostname_target() {
        let key = test_key();
        let yaml_bad = base_yaml().replace(
            "target: \"https://api.example.com\"",
            "target: \"api.example.com\"",
        );
        let yaml = sign_yaml(&yaml_bad, &key, None);
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitLoad(ref m) if m.contains("invalid target")),
            "got: {err:?}"
        );
    }

    #[test]
    fn permit_rejects_mismatched_signature_algorithm() {
        let key = test_key();
        let yaml_alg = base_yaml().replace(
            "signature: \"placeholder\"",
            "signature: \"placeholder\"\n  signature_algorithm: \"ed25519\"",
        );
        let yaml = sign_yaml(&yaml_alg, &key, None);
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitLoad(ref m) if m.contains("signature_algorithm")),
            "got: {err:?}"
        );
    }

    #[test]
    fn permit_rejects_lowercase_methods() {
        let key = test_key();
        let yaml_bad = base_yaml().replace(
            "allowed_methods: [\"GET\", \"POST\"]",
            "allowed_methods: [\"get\", \"post\"]",
        );
        let yaml = sign_yaml(&yaml_bad, &key, None);
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitScopeMismatch(ref m) if m.contains("uppercase")),
            "got: {err:?}"
        );
    }

    #[test]
    fn permit_rejects_empty_allowed_methods() {
        let key = test_key();
        let yaml_bad = base_yaml().replace(
            "allowed_methods: [\"GET\", \"POST\"]",
            "allowed_methods: []",
        );
        let yaml = sign_yaml(&yaml_bad, &key, None);
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitScopeMismatch(ref m) if m.contains("non-empty")),
            "got: {err:?}"
        );
    }

    /// gRPC base YAML: a single contract whose target embeds the RPC method.
    fn grpc_yaml() -> String {
        base_yaml()
            .replace(
                "target: \"https://api.example.com\"",
                "target: \"grpc://svc/DoThing\"",
            )
            .replace(
                "allowed_methods: [\"GET\", \"POST\"]",
                "allowed_methods: []",
            )
    }

    #[test]
    fn grpc_permit_ignores_empty_allowed_methods() {
        // For gRPC the RPC method is validated via the target path, so an
        // empty allowed_methods is accepted (unlike http/https).
        let key = test_key();
        let yaml = sign_yaml(&grpc_yaml(), &key, None);
        let permit = WorkloadPermit::load_and_verify(&yaml, &key).unwrap();
        assert_eq!(permit.intent_profile.usage_contracts.len(), 1);
        assert_eq!(
            permit.intent_profile.usage_contracts[0]
                .resolved_target
                .as_ref()
                .unwrap()
                .path
                .as_deref(),
            Some("/DoThing")
        );
    }

    #[test]
    fn grpc_permit_allows_non_http_verb_methods() {
        // gRPC contracts are not required to use uppercase HTTP verbs.
        let key = test_key();
        let yaml_g = grpc_yaml().replace("allowed_methods: []", "allowed_methods: [\"DoThing\"]");
        let yaml = sign_yaml(&yaml_g, &key, None);
        assert!(WorkloadPermit::load_and_verify(&yaml, &key).is_ok());
    }

    #[test]
    fn grpc_permit_rejects_target_without_method() {
        // A grpc target that omits the /Method segment fails target resolution.
        let key = test_key();
        let yaml_g = grpc_yaml().replace("grpc://svc/DoThing", "grpc://svc");
        let yaml = sign_yaml(&yaml_g, &key, None);
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitLoad(ref m) if m.contains("invalid target")),
            "got: {err:?}"
        );
    }

    #[test]
    fn permit_rejects_unknown_top_level_field() {
        let key = test_key();
        let yaml_bad = base_yaml().replace(
            "permit_version: \"0.1\"",
            "permit_version: \"0.1\"\nsmuggled_field: \"x\"",
        );
        let yaml = sign_yaml(&yaml_bad, &key, None);
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitLoad(ref m) if m.contains("parse")),
            "got: {err:?}"
        );
    }

    #[test]
    fn permit_rejects_unknown_usage_contract_field() {
        let key = test_key();
        let yaml_bad = base_yaml().replace(
            "      max_payload_kb: 64",
            "      max_payload_kb: 64\n      smuggled: \"x\"",
        );
        let yaml = sign_yaml(&yaml_bad, &key, None);
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitLoad(ref m) if m.contains("parse")),
            "got: {err:?}"
        );
    }

    #[test]
    fn permit_rejects_credential_bearing_target() {
        let key = test_key();
        let yaml_bad = base_yaml().replace(
            "target: \"https://api.example.com\"",
            "target: \"https://user:pass@api.example.com\"",
        );
        let yaml = sign_yaml(&yaml_bad, &key, None);
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitLoad(ref m) if m.contains("invalid target")),
            "got: {err:?}"
        );
    }

    #[test]
    fn permit_invalid_target_error_is_redacted() {
        // A contract target carrying credentials AND a query token must fail
        // validation without the error string echoing the secret material.
        let key = test_key();
        let yaml_bad = base_yaml().replace(
            "target: \"https://api.example.com\"",
            "target: \"https://alice:s3cr3t@api.example.com/?token=abc123\"",
        );
        let yaml = sign_yaml(&yaml_bad, &key, None);
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        let msg = format!("{err}");
        for secret in ["alice", "s3cr3t", "abc123", "alice:s3cr3t@"] {
            assert!(!msg.contains(secret), "error leaked '{secret}': {msg}");
        }
        assert!(matches!(err, PimatikaError::PermitLoad(_)), "got: {err:?}");
    }

    #[test]
    fn permit_rejects_human_required_purpose_placeholder() {
        let key = test_key();
        let yaml_bad = base_yaml().replace(
            "purpose: \"fetch reference data\"",
            "purpose: \"HUMAN_REQUIRED\"",
        );
        let yaml = sign_yaml(&yaml_bad, &key, None);
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitScopeMismatch(ref m) if m.contains("HUMAN_REQUIRED")),
            "got: {err:?}"
        );
    }

    #[test]
    fn permit_rejects_human_required_purpose_placeholder_with_whitespace() {
        // Surrounding whitespace must not smuggle the placeholder past the check.
        let key = test_key();
        let yaml_bad = base_yaml().replace(
            "purpose: \"fetch reference data\"",
            "purpose: \"  HUMAN_REQUIRED  \"",
        );
        let yaml = sign_yaml(&yaml_bad, &key, None);
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitScopeMismatch(ref m) if m.contains("HUMAN_REQUIRED")),
            "got: {err:?}"
        );
    }

    #[test]
    fn permit_rejects_human_required_data_class_placeholder() {
        let key = test_key();
        let yaml_bad =
            base_yaml().replace("data_class: \"public\"", "data_class: \"HUMAN_REQUIRED\"");
        let yaml = sign_yaml(&yaml_bad, &key, None);
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitScopeMismatch(ref m) if m.contains("HUMAN_REQUIRED")),
            "got: {err:?}"
        );
    }

    #[test]
    fn permit_rejects_human_required_max_payload_kb_placeholder() {
        // A string placeholder in a numeric field fails at YAML parse time
        // (cannot deserialize into u64) — still fatal, via PermitLoad.
        let key = test_key();
        let yaml_bad =
            base_yaml().replace("max_payload_kb: 64", "max_payload_kb: \"HUMAN_REQUIRED\"");
        let yaml = sign_yaml(&yaml_bad, &key, None);
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitLoad(ref m) if m.contains("parse")),
            "got: {err:?}"
        );
    }

    #[test]
    fn permit_rejects_mismatched_key_id() {
        let key = test_key();
        let yaml_kid = base_yaml().replace(
            "signature: \"placeholder\"",
            "signature: \"placeholder\"\n  signature_key_id: \"deadbeefdeadbeef\"",
        );
        let yaml = sign_yaml(&yaml_kid, &key, None);
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitSignatureInvalid),
            "got: {err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Ed25519 dual-signature (sign_yaml / verify_ed25519)
    // -----------------------------------------------------------------------

    fn test_ed_key() -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed([0x42; 32])
    }

    #[test]
    fn sign_yaml_mac_only_roundtrip() {
        let key = test_key();
        let signed = WorkloadPermit::sign_yaml(base_yaml(), &key, None).unwrap();
        let permit = WorkloadPermit::load_and_verify(&signed, &key).unwrap();
        assert!(permit.policy_identity.ed25519_signature.is_none());
        assert!(permit.policy_identity.ed25519_pubkey.is_none());
    }

    #[test]
    fn sign_yaml_dual_roundtrip_and_auditor_verify() {
        let key = test_key();
        let ed = test_ed_key();
        let signed = WorkloadPermit::sign_yaml(base_yaml(), &key, Some(&ed)).unwrap();

        // Trust-domain path verifies both signatures.
        let permit = WorkloadPermit::load_and_verify(&signed, &key).unwrap();
        assert_eq!(
            permit.policy_identity.ed25519_pubkey.as_deref(),
            Some(ed.public_key_hex().as_str())
        );

        // Auditor path: pinned pubkey, NO MAC key involved.
        let audited =
            WorkloadPermit::verify_ed25519(&signed, Some(&ed.public_key_hex()), false).unwrap();
        assert_eq!(audited.permit_digest(), permit.permit_digest());
    }

    #[test]
    fn verify_ed25519_refuses_unpinned_by_default() {
        let key = test_key();
        let ed = test_ed_key();
        let signed = WorkloadPermit::sign_yaml(base_yaml(), &key, Some(&ed)).unwrap();
        let err = WorkloadPermit::verify_ed25519(&signed, None, false).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitLoad(ref m) if m.contains("unpinned")),
            "got: {err:?}"
        );
        // Explicit unpinned opt-in works.
        assert!(WorkloadPermit::verify_ed25519(&signed, None, true).is_ok());
    }

    #[test]
    fn verify_ed25519_rejects_wrong_pinned_pubkey() {
        let key = test_key();
        let ed = test_ed_key();
        let other = Ed25519SigningKey::from_seed([0x43; 32]);
        let signed = WorkloadPermit::sign_yaml(base_yaml(), &key, Some(&ed)).unwrap();
        let err = WorkloadPermit::verify_ed25519(&signed, Some(&other.public_key_hex()), false)
            .unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitSignatureInvalid),
            "got: {err:?}"
        );
    }

    #[test]
    fn verify_ed25519_rejects_mac_only_permit() {
        let key = test_key();
        let signed = WorkloadPermit::sign_yaml(base_yaml(), &key, None).unwrap();
        let err = WorkloadPermit::verify_ed25519(&signed, None, true).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitLoad(ref m) if m.contains("no ed25519_signature")),
            "got: {err:?}"
        );
    }

    #[test]
    fn verify_ed25519_detects_content_tamper() {
        let key = test_key();
        let ed = test_ed_key();
        let signed = WorkloadPermit::sign_yaml(base_yaml(), &key, Some(&ed)).unwrap();
        // Tamper with signed content after signing.
        let tampered = signed.replace("max_payload_kb: 64", "max_payload_kb: 9999");
        let err = WorkloadPermit::verify_ed25519(&tampered, Some(&ed.public_key_hex()), false)
            .unwrap_err();
        // Digest no longer matches the canonical bytes → rejected before or at
        // signature check; both failure modes are fail-closed.
        assert!(
            matches!(
                err,
                PimatikaError::PermitSignatureInvalid | PimatikaError::PermitLoad(_)
            ),
            "got: {err:?}"
        );
    }

    #[test]
    fn verify_ed25519_detects_signature_tamper() {
        let key = test_key();
        let ed = test_ed_key();
        let signed = WorkloadPermit::sign_yaml(base_yaml(), &key, Some(&ed)).unwrap();
        let permit = WorkloadPermit::load_and_verify(&signed, &key).unwrap();
        let sig = permit.policy_identity.ed25519_signature.unwrap();
        // Flip the first hex digit of the ed25519 signature.
        let mut chars: Vec<char> = sig.chars().collect();
        chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
        let flipped: String = chars.into_iter().collect();
        let tampered = signed.replace(&sig, &flipped);
        let err = WorkloadPermit::verify_ed25519(&tampered, Some(&ed.public_key_hex()), false)
            .unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitSignatureInvalid),
            "got: {err:?}"
        );
    }

    #[test]
    fn load_and_verify_rejects_half_signed_ed25519() {
        let key = test_key();
        // pubkey present without signature.
        let ed = test_ed_key();
        let yaml_half = base_yaml().replace(
            "signature: \"placeholder\"",
            &format!(
                "signature: \"placeholder\"\n  ed25519_pubkey: \"{}\"",
                ed.public_key_hex()
            ),
        );
        let yaml = sign_yaml(&yaml_half, &key, None);
        let err = WorkloadPermit::load_and_verify(&yaml, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::PermitLoad(ref m) if m.contains("ed25519")),
            "got: {err:?}"
        );
    }

    #[test]
    fn mac_only_canonical_bytes_unchanged_by_dual_signature_support() {
        // Backward compatibility: a MAC-only permit's canonical signing bytes must
        // be identical to what they were before the ed25519 fields existed —
        // i.e. canonicalization must not inject absent ed25519 keys.
        let canonical = canon::canonicalize_for_signing(base_yaml()).unwrap();
        let as_text = String::from_utf8(canonical).unwrap();
        assert!(!as_text.contains("ed25519"));
    }
}
