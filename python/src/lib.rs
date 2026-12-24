//! In-process Python binding for the pimatika egress enforcer.
//!
//! The Rust `Enforcer` is the single source of truth (the CLI and this binding
//! both wrap it — no logic is re-implemented). A Python host loads a signed permit
//! ONCE and keeps the `Enforcer` in memory; each `check()` is an in-process Rust
//! call (microseconds), not a subprocess. This is what makes per-CALL dynamic
//! egress judging (untrusted generated code in a sandbox) affordable — the
//! subprocess CLI would fork per call, and a Python re-implementation would
//! duplicate/​drift from this enforcer.
//!
//! Auditability parity with the CLI: by default this binding wires the same
//! `LitatoliEvidenceWriter` the CLI uses, so every in-process `check()` persists
//! a chain-linked, signed evidence record AND inherits the core's fail-closed
//! downgrade (an allowed egress whose evidence cannot be written becomes
//! `EGRESS_DENIED`). A host that genuinely wants no audit trail (dev/test only)
//! must opt out explicitly with `audit=False`.

use std::path::PathBuf;
use std::sync::Arc;

use litatoli_core::hasher::SigningKey;
use pimatika_core::drift::{DriftAccumulator, DriftBaseline};
use pimatika_core::enforcer::{sign_overlay, EvidenceWriter};
use pimatika_core::types::{EgressRequest, Overlay};
use pimatika_core::{WorkloadPermit, Enforcer, LitatoliEvidenceWriter};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

/// Default evidence-log path — identical to the CLI's default so the binding
/// and the `pimatika check` subcommand write to the same audit trail.
const DEFAULT_EVIDENCE_LOG: &str = ".pimatika/evidence/pimatika-egress.jsonl";

/// A single egress verdict. `allowed` is the ONE thing a host must branch on;
/// the full decision JSON stays available on `.json`. Returning a typed verdict
/// (rather than a bare string for both allow and deny) removes the footgun where
/// `try: enf.check(req) except: block` treats every non-exception — including
/// `EGRESS_DENIED` — as an allow.
#[pyclass]
struct EgressDecision {
    #[pyo3(get)]
    allowed: bool,
    #[pyo3(get)]
    event_type: String,
    #[pyo3(get)]
    decision_reason: Option<String>,
    #[pyo3(get)]
    json: String,
}

#[pymethods]
impl EgressDecision {
    /// Python's own `repr()` of each field — `'TARGET_NOT_IN_USAGE_CONTRACTS'`
    /// and `None` — not Rust's Debug form (`"…"`, `Some("…")`), which reads as
    /// a bug in a Python REPL and is not what a doctest or a log grep expects.
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let repr =
            |v: Bound<'_, PyAny>| -> PyResult<String> { Ok(v.repr()?.to_cow()?.into_owned()) };
        Ok(format!(
            "EgressDecision(allowed={}, event_type={}, decision_reason={})",
            if self.allowed { "True" } else { "False" },
            repr(self.event_type.as_str().into_pyobject(py)?.into_any())?,
            repr(self.decision_reason.as_deref().into_pyobject(py)?)?,
        ))
    }

    /// Truthiness follows the verdict: `if enf.check(req): ...` allows only on ALLOW.
    fn __bool__(&self) -> bool {
        self.allowed
    }
}

/// A loaded, verified permit + its enforcer, ready to judge egress in-process.
#[pyclass]
struct PimatikaEnforcer {
    enforcer: Enforcer,
    permit_digest: String,
    /// Kept so the JAQ overlay methods can validate + sign against the same key
    /// the permit was verified with — set_overlay is rejected under any other key.
    key: SigningKey,
}

#[pymethods]
impl PimatikaEnforcer {
    /// Load + verify a signed permit once and keep the enforcer resident.
    ///
    /// `signing_key_hex`: an explicit 64-hex keyed-BLAKE3 key; when omitted,
    /// `SigningKey::load()` resolves it from `LITATOLI_SIGNING_KEY` (hex) or the
    /// key file — the same resolution the CLI uses. Raises `ValueError` on a
    /// missing key or a permit whose signature/contract does not verify (fail-closed).
    ///
    /// `audit` (default `True`): wire the `LitatoliEvidenceWriter` at
    /// `evidence_log_path` (default the CLI's `.pimatika/evidence/pimatika-egress.jsonl`).
    /// Every `check()` then persists a signed evidence record and an allowed
    /// egress whose evidence cannot be written is downgraded to `EGRESS_DENIED`
    /// — CLI-identical auditability. Set `audit=False` (dev/test only) to run
    /// with no audit trail: the enforcer no longer records decisions and can no
    /// longer fail closed on evidence loss.
    #[new]
    #[pyo3(signature = (permit_yaml, signing_key_hex=None, audit=true, evidence_log_path=None))]
    fn new(
        permit_yaml: &str,
        signing_key_hex: Option<&str>,
        audit: bool,
        evidence_log_path: Option<&str>,
    ) -> PyResult<Self> {
        let key = match signing_key_hex {
            Some(h) => SigningKey::from_bytes(decode_hex32(h)?),
            None => SigningKey::load()
                .map_err(|e| PyValueError::new_err(format!("signing key: {e}")))?,
        };
        let permit = WorkloadPermit::load_and_verify(permit_yaml, &key)
            .map_err(|e| PyValueError::new_err(format!("permit load/verify: {e}")))?;
        let permit_digest = permit.policy_identity.permit_digest.clone();

        let enforcer = if audit {
            let log_path = PathBuf::from(evidence_log_path.unwrap_or(DEFAULT_EVIDENCE_LOG));
            // An explicit key signs the evidence too: reloading one from the
            // environment failed with no ambient key, and could sign the
            // evidence under a key other than the permit's. The provisioned
            // Ed25519 signer still signs beside it, as on the default path.
            let writer = match signing_key_hex {
                Some(_) => LitatoliEvidenceWriter::new_with_mac_key(&log_path, key.clone()),
                None => LitatoliEvidenceWriter::new(&log_path),
            }
            .map_err(|e| {
                PyValueError::new_err(format!(
                    "open pimatika evidence log at {}: {e}",
                    log_path.display()
                ))
            })?;
            let evidence: Arc<dyn EvidenceWriter> = Arc::new(writer);
            Enforcer::with_evidence(permit, evidence)
        } else {
            // Explicit opt-out: no audit trail, no fail-closed-on-evidence-loss.
            Enforcer::new(permit)
        };

        Ok(Self {
            enforcer,
            permit_digest,
            key,
        })
    }

    /// The digest of the permit governing this enforcer.
    #[getter]
    fn permit_digest(&self) -> &str {
        &self.permit_digest
    }

    /// Judge one egress request (JSON string with the EgressRequest fields) and
    /// return a typed [`EgressDecision`]. In-process — no subprocess. When the
    /// enforcer was built with `audit=True` (the default) this also persists a
    /// signed evidence record; a persist failure downgrades an otherwise-allowed
    /// egress to `EGRESS_DENIED` (reflected in the returned `allowed=False`).
    fn check(&self, request_json: &str) -> PyResult<EgressDecision> {
        let req: EgressRequest = serde_json::from_str(request_json)
            .map_err(|e| PyValueError::new_err(format!("bad EgressRequest JSON: {e}")))?;
        let decision = self.enforcer.check(&req);
        let json = serde_json::to_string(&decision)
            .map_err(|e| PyValueError::new_err(format!("serialize decision: {e}")))?;
        Ok(EgressDecision {
            allowed: decision.event_type == "EGRESS_ALLOWED",
            event_type: decision.event_type,
            decision_reason: decision.decision_reason.map(|r| r.as_str().to_string()),
            json,
        })
    }

    /// Before launching the workload: compare the digests of `code` (and of
    /// `config` / `dependencies` when given) with the ones this permit signed.
    /// Returns the report as JSON — `ok`, one entry per field with `declared`,
    /// `observed` and, on failure, a stable `reason`. Does not raise on a
    /// mismatch: the caller decides, and should refuse to launch unless `ok`.
    #[pyo3(signature = (code, config=None, dependencies=None))]
    fn verify_workload(
        &self,
        code: PathBuf,
        config: Option<PathBuf>,
        dependencies: Option<PathBuf>,
    ) -> PyResult<String> {
        let report = pimatika_core::workload::verify_workload(
            self.enforcer.permit(),
            &pimatika_core::workload::WorkloadPaths {
                code: &code,
                config: config.as_deref(),
                dependencies: dependencies.as_deref(),
            },
        );
        serde_json::to_string(&report)
            .map_err(|e| PyValueError::new_err(format!("serialize workload report: {e}")))
    }

    // --- JAQ: apply / expire a signed overlay (adaptive containment) ---------
    //
    // The overlay REDUCES rights only (`P_eff = permit ∩ Overlay`). set_overlay
    // validates the signature against this enforcer's key and seals
    // `OVERLAY_APPLIED` into the same Litatoli chain (when audit=True);
    // expire_overlay_if_due seals `OVERLAY_EXPIRED` exactly once. So the
    // apply/expire TRANSITIONS are proof-carrying without the caller sealing
    // anything itself.

    /// Apply a signed overlay (its JSON, as produced by `sign_overlay_json`).
    /// Fail-closed: a bad signature, a wrong `base_permit_digest`, or an
    /// already-expired overlay is a `ValueError`, and the overlay is not applied.
    fn set_overlay_json(&mut self, signed_overlay_json: &str) -> PyResult<()> {
        let overlay: Overlay = serde_json::from_str(signed_overlay_json)
            .map_err(|e| PyValueError::new_err(format!("bad Overlay JSON: {e}")))?;
        self.enforcer
            .set_overlay(overlay, &self.key)
            .map_err(|e| PyValueError::new_err(format!("set_overlay: {e}")))
    }

    /// Clear the active overlay now (seals `OVERLAY_EXPIRED`).
    fn clear_overlay(&mut self) {
        self.enforcer.clear_overlay();
    }

    /// Expire the active overlay if its `expires_at` has passed. Returns `True`
    /// if this call expired it (and sealed `OVERLAY_EXPIRED`).
    fn expire_overlay_if_due(&mut self) -> bool {
        self.enforcer.expire_overlay_if_due()
    }
}

/// Sign an overlay (its JSON) with the keyed-BLAKE3 signing key, returning the
/// signed overlay JSON ready for `set_overlay_json`. `signing_key_hex` resolves
/// the same way the enforcer does when omitted.
#[pyfunction]
#[pyo3(signature = (overlay_json, signing_key_hex=None))]
fn sign_overlay_json(overlay_json: &str, signing_key_hex: Option<&str>) -> PyResult<String> {
    let key = match signing_key_hex {
        Some(h) => SigningKey::from_bytes(decode_hex32(h)?),
        None => SigningKey::load()
            .map_err(|e| PyValueError::new_err(format!("signing key: {e}")))?,
    };
    let mut overlay: Overlay = serde_json::from_str(overlay_json)
        .map_err(|e| PyValueError::new_err(format!("bad Overlay JSON: {e}")))?;
    sign_overlay(&mut overlay, &key);
    serde_json::to_string(&overlay)
        .map_err(|e| PyValueError::new_err(format!("serialize overlay: {e}")))
}

/// The JAQ drift accumulator: feed it the allowed egress it should watch, then
/// ask whether behaviour has drifted enough to propose a containment overlay.
#[pyclass(name = "DriftAccumulator")]
struct PyDriftAccumulator {
    inner: DriftAccumulator,
}

#[pymethods]
impl PyDriftAccumulator {
    #[new]
    fn new() -> Self {
        Self {
            inner: DriftAccumulator::new(),
        }
    }

    /// Record one allowed egress to `target` carrying `payload_kb` — the
    /// telemetry drift is computed from.
    fn record_allowed(&self, target: &str, payload_kb: u64) {
        self.inner.record_allowed(target, payload_kb);
    }

    /// Return a JAQ proposal (its JSON) if behaviour to `target` has drifted
    /// past the relative baseline OR the absolute floor, else `None`. The floor
    /// is the three `max_*` ceilings.
    #[pyo3(signature = (target, max_rate_per_min, max_volume_kb_per_min, max_payload_kb))]
    fn check_anomaly(
        &self,
        target: &str,
        max_rate_per_min: u64,
        max_volume_kb_per_min: u64,
        max_payload_kb: u64,
    ) -> PyResult<Option<String>> {
        let baseline = DriftBaseline {
            max_rate_per_min,
            max_volume_kb_per_min,
            max_payload_kb,
        };
        match self.inner.check_anomaly(target, &baseline) {
            Some(proposal) => serde_json::to_string(&proposal)
                .map(Some)
                .map_err(|e| PyValueError::new_err(format!("serialize proposal: {e}"))),
            None => Ok(None),
        }
    }
}

fn decode_hex32(h: &str) -> PyResult<[u8; 32]> {
    let v = hex::decode(h.trim())
        .map_err(|e| PyValueError::new_err(format!("invalid signing-key hex: {e}")))?;
    if v.len() != 32 {
        return Err(PyValueError::new_err(format!(
            "signing key must be 32 bytes (64 hex chars), got {}",
            v.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    Ok(out)
}

/// The `blake3:<hex>` digest of a file or a directory — the value a build
/// writes into `workload_identity.code_digest` before the permit is signed.
#[pyfunction]
fn digest_path(path: PathBuf) -> PyResult<String> {
    pimatika_core::workload::digest_path(&path).map_err(|e| PyValueError::new_err(e.0))
}

/// The host the engine resolves a target to. Anything that projects a contract
/// elsewhere must use this one: reading the host out of the string a second
/// time can name a different domain (`faß` is `xn--fa-hia` here, `fass` to
/// Python's IDNA codec).
#[pyfunction]
fn resolve_target_host(target: &str) -> PyResult<String> {
    pimatika_core::target::resolve(target)
        .map(|r| r.host)
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pymodule]
fn pimatika(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PimatikaEnforcer>()?;
    m.add_class::<EgressDecision>()?;
    m.add_class::<PyDriftAccumulator>()?;
    m.add_function(wrap_pyfunction!(sign_overlay_json, m)?)?;
    m.add_function(wrap_pyfunction!(digest_path, m)?)?;
    m.add_function(wrap_pyfunction!(resolve_target_host, m)?)?;
    Ok(())
}
