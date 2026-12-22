use crate::containment::Containment;
use crate::drift::{DriftAccumulator, DriftBaseline, JaqProposal};
use crate::permit::{UsageContract, WorkloadPermit};
use crate::target;
use crate::types::{DecisionReason, EgressDecision, EgressRequest, Overlay, PimatikaError};
use litatoli_core::hasher::SigningKey;
use litatoli_core::utils::now_iso;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Deterministic canonical bytes for overlay signing.
///
/// **Stable contract** — producers signing an overlay off-line MUST feed
/// these exact bytes to the signing key. The included fields (alphabetical
/// after JSON object encoding) are:
///   `base_permit_digest, expires_at, key_id, max_payload_kb,
///    max_rate_per_min, overlay_id, restricted_targets`.
/// `signature` is excluded. `null`/`None` for optional fields is encoded
/// as JSON `null`. `restricted_targets` ordering is significant — producers
/// must preserve list order between signing and submission.
pub fn overlay_canonical_for_signing(o: &Overlay) -> Vec<u8> {
    let mut v = serde_json::json!({
        "overlay_id": o.overlay_id,
        "expires_at": o.expires_at,
        "restricted_targets": o.restricted_targets,
        "max_rate_per_min": o.max_rate_per_min,
        "max_payload_kb": o.max_payload_kb,
        "base_permit_digest": o.base_permit_digest,
        "key_id": o.key_id,
    });
    // Only when present, so an overlay signed before the field existed keeps
    // the canonical bytes it was signed over.
    if let Some(run_id) = &o.run_id {
        v["run_id"] = serde_json::Value::String(run_id.clone());
    }
    serde_json::to_vec(&v).expect("overlay canonicalization")
}

/// Sign an `Overlay` in-place using `key`. Sets `key_id` to the key's
/// identifier and writes the BLAKE3-keyed signature over
/// [`overlay_canonical_for_signing`]. The resulting overlay is ready for
/// `Enforcer::set_overlay` / `renew_overlay`.
pub fn sign_overlay(overlay: &mut Overlay, key: &SigningKey) {
    overlay.key_id = Some(key.key_id().to_string());
    let canonical = overlay_canonical_for_signing(overlay);
    overlay.signature = key.sign(&canonical);
}

/// Outcome of an overlay rate-limit charge.
///
/// `Contended` is distinct from `Exceeded` so the enforcer can apply a
/// **fail-closed** containment stance under overlay: lock contention is
/// surfaced as a deny with its own `decision_detail` rather than being
/// silently allowed. Drift accounting no longer skips on contention either
/// (see `drift.rs`); overlay rate limiting never could, since an
/// adversary could otherwise deliberately contend the lock to bypass L2
/// containment.
enum RateOutcome {
    Allowed,
    Exceeded(u64),
    Contended,
}

/// Sharded per-(overlay,target) fixed-window rate limiter.
///
/// **Sharding** (Option A) reduces contention while preserving the
/// try_lock fast path; **fail-closed** behavior (Option B) is layered
/// on top so even a contended shard does not weaken containment when
/// an overlay is active. Window is one minute.
///
/// **Operational key cardinality (MVP)**: each entry is keyed by
/// `(overlay_id, canonical_target)`. For an MVP deployment with at most
/// a handful of active overlays and contracts (typical: 1 overlay,
/// 5–20 contract targets) the steady-state population per shard is
/// well under double digits. The reclamation threshold below is sized
/// so that even pathological deployments (many short-lived overlays or
/// transient targets) cannot grow the maps unbounded — once a shard
/// crosses `SHARD_RECLAIM_THRESHOLD` entries on a successful lock
/// acquisition, slots from older generations are dropped opportunistically.
const RATE_SHARDS: usize = 16;
const SHARD_RECLAIM_THRESHOLD: usize = 256;

/// Rate-counter slot: tagged with the limiter generation it belongs to.
/// An entry whose `generation` is older than the current limiter
/// generation is treated as nonexistent — that is how `reset()` becomes
/// **deterministic without needing to clear the maps**: the counter is
/// logically wiped by bumping the generation, even when shard locks are
/// contended at the moment reset is called.
#[derive(Clone, Copy)]
struct RateSlot {
    generation: u64,
    window_start: Instant,
    count: u64,
}

struct OverlayRateLimiter {
    /// Monotonic generation counter. `reset()` bumps this; any in-flight
    /// `charge()` whose entry has a stale `generation` will rebuild a
    /// fresh window. No lock is required to perform a reset.
    generation: AtomicU64,
    shards: [Mutex<HashMap<String, RateSlot>>; RATE_SHARDS],
}

impl Default for OverlayRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl OverlayRateLimiter {
    fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        }
    }

    fn shard_idx(key: &str) -> usize {
        // Cheap, deterministic dispersion — avoids std::hash overhead and
        // keeps the limiter dependency-free.
        let h = blake3::hash(key.as_bytes());
        (h.as_bytes()[0] as usize) % RATE_SHARDS
    }

    /// Deterministic reset. Bumping the generation atomically invalidates
    /// every existing slot — no shard lock needed, so reset cannot be
    /// defeated by lock contention. Stale entries are reclaimed lazily on
    /// the next `charge()` for that key.
    fn reset(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    /// Charge one request against `(overlay_id, target_key)`.
    fn charge(&self, overlay_id: &str, target_key: &str, max_per_min: u64) -> RateOutcome {
        let key = format!("{overlay_id}||{target_key}");
        let idx = Self::shard_idx(&key);
        let now = Instant::now();
        let gen = self.generation.load(Ordering::SeqCst);
        let mut g = match self.shards[idx].try_lock() {
            Ok(g) => g,
            Err(_) => {
                tracing::warn!(
                    "overlay-rate: shard {} contended; failing closed under active overlay",
                    idx
                );
                return RateOutcome::Contended;
            }
        };
        // Opportunistic reclamation: while we hold the shard lock and
        // the map has grown past the threshold, drop stale-generation
        // and stale-window slots. Bounded work per call (single pass).
        if g.len() >= SHARD_RECLAIM_THRESHOLD {
            g.retain(|_, slot| {
                slot.generation == gen
                    && now.saturating_duration_since(slot.window_start) < Duration::from_secs(60)
            });
        }
        let slot = g.entry(key).or_insert(RateSlot {
            generation: gen,
            window_start: now,
            count: 0,
        });
        // Generation mismatch ⇒ overlay was reset since this entry was
        // last touched. Treat as a fresh window.
        if slot.generation != gen
            || now.saturating_duration_since(slot.window_start) >= Duration::from_secs(60)
        {
            *slot = RateSlot {
                generation: gen,
                window_start: now,
                count: 0,
            };
        }
        slot.count = slot.count.saturating_add(1);
        if slot.count > max_per_min {
            RateOutcome::Exceeded(slot.count)
        } else {
            RateOutcome::Allowed
        }
    }
}

fn is_leap(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

/// Parse a `YYYY-MM-DDTHH:MM:SSZ` timestamp into Unix epoch seconds.
/// Returns `None` for any other format.
fn parse_iso_to_epoch(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[19] != b'Z'
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let mo: i64 = s.get(5..7)?.parse().ok()?;
    let d: i64 = s.get(8..10)?.parse().ok()?;
    let h: i64 = s.get(11..13)?.parse().ok()?;
    let mi: i64 = s.get(14..16)?.parse().ok()?;
    let se: i64 = s.get(17..19)?.parse().ok()?;
    if !(1970..=9999).contains(&y)
        || !(1..=12).contains(&mo)
        || !(1..=31).contains(&d)
        || !(0..24).contains(&h)
        || !(0..60).contains(&mi)
        || !(0..=60).contains(&se)
    {
        return None;
    }
    let mut days: i64 = 0;
    for yr in 1970..y {
        days += if is_leap(yr) { 366 } else { 365 };
    }
    let month_days: [i64; 12] = if is_leap(y) {
        [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };
    if d > month_days[(mo - 1) as usize] {
        return None;
    }
    for md in &month_days[..(mo - 1) as usize] {
        days += *md;
    }
    days += d - 1;
    Some(days * 86400 + h * 3600 + mi * 60 + se)
}

/// Scheme-aware method match.
///
/// * `http`/`https` — the request `method` must appear in the contract's
///   `allowed_methods` (uppercase HTTP verbs, validated at permit load).
/// * `grpc` — the RPC method is encoded in the target path
///   (`grpc://service/Method`) and is already enforced by exact target
///   resolution (path equality). `allowed_methods` is not consulted.
/// * OT / other schemes (modbus/s7/mqtt/opc.tcp/…) — the operation vocabulary
///   (function codes, topics) is enforced at the PROTOCOL layer by naZelo's
///   stream proxy, not here. An empty `allowed_methods` therefore matches (the
///   method is governed elsewhere); a non-empty one is still honoured as a
///   string allow-list, so a contract that DOES list operations gets them checked.
fn method_matches(scheme: &str, uc: &UsageContract, req_method: &str) -> bool {
    match scheme {
        "grpc" => true,
        "http" | "https" => uc.allowed_methods.iter().any(|m| m == req_method),
        _ => uc.allowed_methods.is_empty() || uc.allowed_methods.iter().any(|m| m == req_method),
    }
}

/// Evaluate a single usage contract against the request. On success the
/// contract is a full match. On failure returns `(rank, reason, detail)` where
/// `rank` orders how far the evaluation progressed before failing
/// (purpose < data_class < method < payload) so the caller can surface the
/// most-specific denial across several same-target candidates.
fn evaluate_contract(
    uc: &UsageContract,
    req: &EgressRequest,
    scheme: &str,
) -> Result<(), (u8, DecisionReason, String)> {
    if uc.purpose.as_deref() != Some(req.purpose.as_str()) {
        return Err((
            0,
            DecisionReason::PurposeMismatch,
            format!(
                "request purpose '{}' does not match contract '{}' purpose",
                req.purpose, uc.name
            ),
        ));
    }
    if uc.data_class.as_deref() != Some(req.data_class.as_str()) {
        return Err((
            1,
            DecisionReason::DataClassMismatch,
            format!(
                "request data_class '{}' does not match contract '{}' data_class",
                req.data_class, uc.name
            ),
        ));
    }
    if !method_matches(scheme, uc, &req.method) {
        return Err((
            2,
            DecisionReason::MethodNotAllowed,
            format!(
                "method {} not in allowed_methods for contract {}",
                req.method, uc.name
            ),
        ));
    }
    let max = uc.max_payload_kb.unwrap_or(0);
    if req.payload_kb > max {
        return Err((
            3,
            DecisionReason::PayloadExceedsLimit,
            format!("payload_kb {} > max_payload_kb {}", req.payload_kb, max),
        ));
    }
    Ok(())
}

pub trait EvidenceWriter: Send + Sync {
    /// Durably append an evidence record for `decision`.
    ///
    /// Returns `Err` if the record could not be written (serialization, lock,
    /// or append failure). Production/audit-grade writers MUST propagate the
    /// failure so [`Enforcer::check`] can refuse to treat an allowed egress
    /// as successful when its audit record was lost. See [`Self::is_strict`].
    fn write(&self, decision: &EgressDecision) -> Result<(), PimatikaError>;

    /// Whether a failed [`Self::write`] must fail an *allowed* egress closed.
    ///
    /// Audit-grade production writers (e.g. `LitatoliEvidenceWriter`) return
    /// `true`: an allowed decision whose evidence could not be persisted is
    /// downgraded to a denial. Dev/test writers ([`NoopEvidenceWriter`])
    /// return `false`.
    fn is_strict(&self) -> bool {
        false
    }
}

/// Evidence sink that discards records. **Scoped to tests and development
/// only** — it never fails and is not strict, so it must not be used where
/// an audit trail is required.
pub struct NoopEvidenceWriter;
impl EvidenceWriter for NoopEvidenceWriter {
    fn write(&self, _decision: &EgressDecision) -> Result<(), PimatikaError> {
        Ok(())
    }
}

pub trait ProposalEmitter: Send + Sync {
    fn emit(&self, proposal: &JaqProposal);
}

pub struct NoopProposalEmitter;
impl ProposalEmitter for NoopProposalEmitter {
    fn emit(&self, _proposal: &JaqProposal) {}
}

/// In-process egress enforcer. Judges every outbound action against the loaded permit.
///
/// The drift accumulator (`DriftAccumulator`) is wired in via `with_drift` / `with_drift_and_proposals`.
/// Premium drift heuristics (L3/L4 JaqLevels, tuned thresholds) are provided by `pimatika-critical`
/// and injected at construction time — this struct is agnostic to the source.
pub struct Enforcer {
    permit: WorkloadPermit,
    evidence: Arc<dyn EvidenceWriter>,
    drift: Option<Arc<DriftAccumulator>>,
    drift_baseline: Option<DriftBaseline>,
    proposals: Arc<dyn ProposalEmitter>,
    /// Active overlay, if any. Wrapped in a `Mutex` so `check` (which takes
    /// `&self`) can clear an expired overlay in-place — expiry must be
    /// processed on the check path so an expired overlay neither applies its
    /// restrictions nor leaks its `overlay_id` onto the decision/evidence.
    overlay: Mutex<Option<Overlay>>,
    overlay_rate: OverlayRateLimiter,
    /// Signatures of overlays that were replaced, cleared or expired. One is
    /// never applied again: an older overlay, still in date and less strict,
    /// could otherwise be set over the one that superseded it.
    retired_overlays: Mutex<HashSet<String>>,
    /// Consulted after drift and before every allow (see `containment.rs`).
    /// `None`: nothing is ever contained.
    containment: Option<Arc<dyn Containment>>,
}

impl Enforcer {
    pub fn new(permit: WorkloadPermit) -> Self {
        Self {
            permit,
            evidence: Arc::new(NoopEvidenceWriter),
            drift: None,
            drift_baseline: None,
            proposals: Arc::new(NoopProposalEmitter),
            overlay: Mutex::new(None),
            overlay_rate: OverlayRateLimiter::new(),
            retired_overlays: Mutex::new(HashSet::new()),
            containment: None,
        }
    }

    pub fn with_evidence(permit: WorkloadPermit, evidence: Arc<dyn EvidenceWriter>) -> Self {
        Self {
            permit,
            evidence,
            drift: None,
            drift_baseline: None,
            proposals: Arc::new(NoopProposalEmitter),
            overlay: Mutex::new(None),
            overlay_rate: OverlayRateLimiter::new(),
            retired_overlays: Mutex::new(HashSet::new()),
            containment: None,
        }
    }

    pub fn with_drift(
        permit: WorkloadPermit,
        evidence: Arc<dyn EvidenceWriter>,
        drift: Arc<DriftAccumulator>,
        baseline: DriftBaseline,
    ) -> Self {
        Self {
            permit,
            evidence,
            drift: Some(drift),
            drift_baseline: Some(baseline),
            proposals: Arc::new(NoopProposalEmitter),
            overlay: Mutex::new(None),
            overlay_rate: OverlayRateLimiter::new(),
            retired_overlays: Mutex::new(HashSet::new()),
            containment: None,
        }
    }

    pub fn with_drift_and_proposals(
        permit: WorkloadPermit,
        evidence: Arc<dyn EvidenceWriter>,
        drift: Arc<DriftAccumulator>,
        baseline: DriftBaseline,
        proposals: Arc<dyn ProposalEmitter>,
    ) -> Self {
        Self {
            permit,
            evidence,
            drift: Some(drift),
            drift_baseline: Some(baseline),
            proposals,
            overlay: Mutex::new(None),
            overlay_rate: OverlayRateLimiter::new(),
            retired_overlays: Mutex::new(HashSet::new()),
            containment: None,
        }
    }

    /// Install a containment policy. It sees every drift proposal, and is
    /// asked before every allow whether the destination or the workload has
    /// been contained since.
    pub fn with_containment(mut self, containment: Arc<dyn Containment>) -> Self {
        self.containment = Some(containment);
        self
    }

    pub fn permit(&self) -> &WorkloadPermit {
        &self.permit
    }

    fn permit_digest(&self) -> String {
        self.permit.permit_digest().to_string()
    }

    fn emit_overlay_event(&self, event_type: &str, overlay: &Overlay, detail: String) {
        let overlay_id = overlay.overlay_id.as_str();
        let event_id = Uuid::now_v7().to_string();
        let idem = blake3::hash(format!("{}||{}||{}", overlay_id, event_type, event_id).as_bytes())
            .to_hex()
            .to_string();
        let d = EgressDecision {
            event_type: event_type.to_string(),
            timestamp: now_iso(),
            workload: String::new(),
            target: String::new(),
            method: String::new(),
            payload_kb: 0,
            data_class: None,
            permit_digest: self.permit_digest(),
            overlay_id: Some(overlay_id.to_string()),
            decision_reason: None,
            decision_detail: detail,
            request_id: String::new(),
            request_id_missing_warning: false,
            // The run the overlay contains — so a chain shared by several runs
            // attributes each transition to one of them.
            run_id: overlay.run_id.clone().unwrap_or_default(),
            idempotency_key: idem,
            event_id,
            purpose: String::new(),
        };
        // Lifecycle events are best-effort: a failure here must not panic the
        // overlay-management path. Egress-decision evidence is handled with the
        // strict fail-closed policy in `check`.
        if let Err(e) = self.evidence.write(&d) {
            tracing::warn!("pimatika evidence: overlay event write failed: {e}");
        }
    }

    /// Verify, normalize, and bind an overlay to the active permit. The overlay's
    /// signature is checked against `key`, its `key_id` (if present) must match,
    /// `base_permit_digest` must equal the active permit digest, `expires_at` is parsed
    /// and required to be strictly in the future, and `restricted_targets` are
    /// resolved to canonical form.
    fn prepare_overlay(
        &self,
        mut overlay: Overlay,
        key: &SigningKey,
    ) -> Result<Overlay, PimatikaError> {
        if let Some(kid) = &overlay.key_id {
            if kid != key.key_id() {
                return Err(PimatikaError::OverlaySignatureInvalid);
            }
        }
        let canonical = overlay_canonical_for_signing(&overlay);
        if !key.verify(&canonical, &overlay.signature) {
            return Err(PimatikaError::OverlaySignatureInvalid);
        }
        if overlay.base_permit_digest != self.permit_digest() {
            return Err(PimatikaError::OverlayInvalid(format!(
                "base_permit_digest {} does not match active permit {}",
                overlay.base_permit_digest,
                self.permit_digest()
            )));
        }
        let expires_epoch = parse_iso_to_epoch(&overlay.expires_at).ok_or_else(|| {
            PimatikaError::OverlayInvalid(format!(
                "expires_at '{}' is not a valid YYYY-MM-DDTHH:MM:SSZ timestamp",
                overlay.expires_at
            ))
        })?;
        let now_epoch = parse_iso_to_epoch(&now_iso()).unwrap_or(0);
        if expires_epoch <= now_epoch {
            return Err(PimatikaError::OverlayInvalid(format!(
                "expires_at '{}' is not strictly in the future",
                overlay.expires_at
            )));
        }
        let mut resolved = Vec::with_capacity(overlay.restricted_targets.len());
        for t in &overlay.restricted_targets {
            let r = target::resolve(t).map_err(|e| {
                // `t` may carry credentials or query tokens; redact it before it
                // lands in an error string (`e` is already redacted by
                // `target::resolve`).
                PimatikaError::OverlayInvalid(format!(
                    "restricted_target '{}' invalid: {e}",
                    target::sanitize_target(t)
                ))
            })?;
            resolved.push(r);
        }
        overlay.resolved_restricted = resolved;
        overlay.expires_at_epoch = Some(expires_epoch);
        Ok(overlay)
    }

    pub fn set_overlay(&mut self, overlay: Overlay, key: &SigningKey) -> Result<(), PimatikaError> {
        let sealed = self.install_overlay(self.prepare_overlay(overlay, key)?, false)?;
        self.emit_overlay_event("OVERLAY_APPLIED", &sealed, "overlay applied".to_string());
        Ok(())
    }

    fn retire_overlay(&self, ov: &Overlay) {
        self.retired_overlays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(ov.signature.clone());
    }

    /// Make `prepared` the active overlay and return it, retiring the one it
    /// replaces. A renewal of the same `overlay_id` keeps its rate window: a
    /// reset on every renewal handed the workload a fresh minute each time.
    fn install_overlay(&self, prepared: Overlay, renewal: bool) -> Result<Overlay, PimatikaError> {
        if self
            .retired_overlays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&prepared.signature)
        {
            return Err(PimatikaError::OverlayInvalid(format!(
                "overlay '{}' was replaced, cleared or expired here; it cannot be applied again",
                prepared.overlay_id
            )));
        }
        let mut guard = self.overlay.lock().expect("overlay lock");
        let same_overlay = guard
            .as_ref()
            .is_some_and(|o| o.overlay_id == prepared.overlay_id);
        if !(renewal && same_overlay) {
            self.overlay_rate.reset();
        }
        // Active first, then sealed — the order it always had.
        let sealed = prepared.clone();
        let previous = guard.replace(prepared);
        drop(guard);
        if let Some(prev) = previous.filter(|p| p.signature != sealed.signature) {
            self.retire_overlay(&prev);
        }
        Ok(sealed)
    }

    pub fn clear_overlay(&mut self) {
        let taken = self.overlay.lock().expect("overlay lock").take();
        if let Some(ov) = taken {
            self.retire_overlay(&ov);
            self.overlay_rate.reset();
            self.emit_overlay_event("OVERLAY_EXPIRED", &ov, "overlay cleared".to_string());
        }
    }

    /// Clear the active overlay if its `expires_at` has passed, resetting the
    /// overlay rate limiter and emitting `OVERLAY_EXPIRED` **exactly once**.
    ///
    /// Takes `&self` (interior mutability via the overlay `Mutex`) so it can be
    /// called on the `check` hot path. The thread that wins the `take()` is the
    /// sole emitter of the expiry event; concurrent callers observe `None` and
    /// emit nothing. Returns `true` if this call expired the overlay.
    fn process_overlay_expiry(&self) -> bool {
        let now_epoch = parse_iso_to_epoch(&now_iso()).unwrap_or(i64::MAX);
        let expired = {
            let mut guard = self.overlay.lock().expect("overlay lock");
            let is_due = guard
                .as_ref()
                .and_then(|o| o.expires_at_epoch)
                .map(|e| e <= now_epoch)
                .unwrap_or(false);
            if is_due {
                guard.take()
            } else {
                None
            }
        };
        if let Some(ov) = expired {
            self.retire_overlay(&ov);
            self.overlay_rate.reset();
            self.emit_overlay_event(
                "OVERLAY_EXPIRED",
                &ov,
                format!("overlay expired at {}", ov.expires_at),
            );
            true
        } else {
            false
        }
    }

    pub fn expire_overlay_if_due(&mut self) -> bool {
        self.process_overlay_expiry()
    }

    pub fn renew_overlay(
        &mut self,
        overlay: Overlay,
        key: &SigningKey,
    ) -> Result<(), PimatikaError> {
        let sealed = self.install_overlay(self.prepare_overlay(overlay, key)?, true)?;
        self.emit_overlay_event("OVERLAY_RENEWED", &sealed, "overlay renewed".to_string());
        Ok(())
    }

    pub fn check(&self, req: &EgressRequest) -> EgressDecision {
        let (request_id, missing) = match &req.request_id {
            Some(id) if !id.is_empty() => (id.clone(), false),
            _ => {
                tracing::warn!(
                    "REQUEST_ID_MISSING: generating UUIDv7 for workload={}",
                    req.workload_id
                );
                (Uuid::now_v7().to_string(), true)
            }
        };

        // Process overlay expiry *before* capturing the overlay id, so an
        // expired overlay is cleared (emitting OVERLAY_EXPIRED exactly once)
        // and never leaks its `overlay_id` onto this decision's evidence nor
        // applies its restrictions below.
        self.process_overlay_expiry();
        let overlay_snapshot: Option<Overlay> = self.overlay.lock().expect("overlay lock").clone();
        let active_overlay_id = overlay_snapshot.as_ref().map(|o| o.overlay_id.clone());

        let mk =
            |event_type: &str, reason: Option<DecisionReason>, detail: String| -> EgressDecision {
                let reason_str = reason.map(|r| r.as_str()).unwrap_or("ALLOWED");
                let idem_input = format!(
                    "{}||{}||{}||{}",
                    req.workload_id, req.target, reason_str, request_id
                );
                let idempotency_key = blake3::hash(idem_input.as_bytes()).to_hex().to_string();
                let event_id = Uuid::now_v7().to_string();
                EgressDecision {
                    event_type: event_type.to_string(),
                    timestamp: now_iso(),
                    workload: req.workload_id.clone(),
                    target: req.target.clone(),
                    method: req.method.clone(),
                    payload_kb: req.payload_kb,
                    data_class: Some(req.data_class.clone()),
                    permit_digest: self.permit_digest(),
                    overlay_id: active_overlay_id.clone(),
                    decision_reason: reason,
                    decision_detail: detail,
                    request_id: request_id.clone(),
                    request_id_missing_warning: missing,
                    run_id: req.run_id.clone().unwrap_or_default(),
                    idempotency_key,
                    event_id,
                    purpose: req.purpose.clone(),
                }
            };

        // A permit is issued to one workload. A request naming another one is
        // judged under no permit at all: allowing it would also record that
        // workload's egress under this permit's digest in the evidence chain.
        let service_name = self.permit.workload_identity["service_name"].as_str();
        if service_name != Some(req.workload_id.as_str()) {
            let d = mk(
                "EGRESS_DENIED",
                Some(DecisionReason::PermitScopeMismatch),
                format!(
                    "workload_id {:?} is not the permit's workload_identity.service_name {:?}",
                    req.workload_id,
                    service_name.unwrap_or_default()
                ),
            );
            let _ = self.evidence.write(&d);
            return d;
        }

        let resolved = match target::resolve(&req.target) {
            Ok(r) => r,
            Err(e) => {
                // The raw target may carry credentials or tokens (that is often
                // *why* resolution failed). Never write it to evidence: both the
                // `target` field and `decision_detail` use the redacted form.
                // `e`'s message is already redacted by `target::resolve`.
                let safe_target = target::sanitize_target(&req.target);
                let reason = DecisionReason::TargetNotInUsageContracts;
                let mut d = mk(
                    "EGRESS_DENIED",
                    Some(reason),
                    format!("target resolution failed: {e}"),
                );
                d.target = safe_target.clone();
                // Recompute the idempotency key over the *sanitized* target so
                // no bytes of the raw credential-bearing URL feed even the hash
                // (mirrors `mk`'s formula, with the redacted target).
                let idem_input = format!(
                    "{}||{}||{}||{}",
                    req.workload_id,
                    safe_target,
                    reason.as_str(),
                    request_id
                );
                d.idempotency_key = blake3::hash(idem_input.as_bytes()).to_hex().to_string();
                let _ = self.evidence.write(&d);
                return d;
            }
        };

        let contract = match self.select_contract(req, &resolved) {
            Ok(c) => c,
            Err((reason, detail)) => {
                let d = mk("EGRESS_DENIED", Some(reason), detail);
                let _ = self.evidence.write(&d);
                return d;
            }
        };

        if let Some(ov) = &overlay_snapshot {
            // Expiry was already processed above, so `overlay_snapshot` only
            // ever holds a live overlay here.
            if let Some((reason, detail)) = self.overlay_refusal(ov, req, contract) {
                let d = mk("EGRESS_DENIED", Some(reason), detail);
                let _ = self.evidence.write(&d);
                return d;
            }
        }

        if let Some(containment) = &self.containment {
            let key = contract
                .resolved_target
                .as_ref()
                .map(target::canonical_key)
                .unwrap_or_else(|| req.target.clone());
            if let Some(detail) = containment.refusal(&req.workload_id, &key) {
                let d = mk("EGRESS_DENIED", Some(DecisionReason::Contained), detail);
                let _ = self.evidence.write(&d);
                return d;
            }
        }

        tracing::debug!(data_class = %req.data_class, "data_class ok");

        let d = mk(
            "EGRESS_ALLOWED",
            None,
            format!("matched contract {}", contract.name),
        );
        // Strict, fail-closed evidence: if an audit-grade writer cannot persist
        // the record for an *allowed* egress, the decision must not be treated
        // as successful. Downgrade to a denial so the host aborts the call
        // rather than proceeding without the promised audit record.
        if let Err(e) = self.evidence.write(&d) {
            if self.evidence.is_strict() {
                // Machine-readable, distinct outcome: `EvidenceWriteFailed` marks
                // this as a fail-closed infrastructure denial (not a policy
                // denial), and because `mk` folds the reason into the
                // idempotency input, this denial can never collide with the
                // allowed decision's idempotency key for the same request.
                let denial = mk(
                    "EGRESS_DENIED",
                    Some(DecisionReason::EvidenceWriteFailed),
                    format!(
                        "fail-closed: evidence record could not be persisted for \
                         an otherwise-allowed egress to contract '{}': {e}",
                        contract.name
                    ),
                );
                // Best-effort: try to record the fail-closed denial too. Even if
                // this also fails, we still return the denial to the caller.
                let _ = self.evidence.write(&denial);
                return denial;
            }
            tracing::warn!("pimatika evidence: allowed-egress write failed (non-strict): {e}");
        }

        self.record_drift(req, contract, &request_id, missing, &active_overlay_id);

        d
    }

    /// Pick the usage contract that authorizes this request.
    ///
    /// A single destination may carry *several* usage contracts (same resolved
    /// target, different purpose/data_class/method envelopes). Evaluate every
    /// candidate before denying: the first that fully matches wins; only if none
    /// match do we deny, deriving the reason from the best-progressed candidate
    /// (the one that failed on the latest check).
    fn select_contract<'a>(
        &'a self,
        req: &EgressRequest,
        resolved: &crate::types::ResolvedTarget,
    ) -> Result<&'a UsageContract, (DecisionReason, String)> {
        let candidates: Vec<&UsageContract> = self
            .permit
            .intent_profile
            .usage_contracts
            .iter()
            .filter(|uc| uc.resolved_target.as_ref() == Some(resolved))
            .collect();

        if candidates.is_empty() {
            return Err((
                DecisionReason::TargetNotInUsageContracts,
                format!("no usage contract matches target {}", req.target),
            ));
        }

        let mut best_fail: Option<(u8, DecisionReason, String)> = None;
        for uc in &candidates {
            match evaluate_contract(uc, req, &resolved.scheme) {
                Ok(()) => return Ok(*uc),
                Err((rank, reason, detail)) => {
                    if best_fail
                        .as_ref()
                        .map(|(r, _, _)| rank > *r)
                        .unwrap_or(true)
                    {
                        best_fail = Some((rank, reason, detail));
                    }
                }
            }
        }

        // Non-empty candidate set always yields at least one failure.
        let (_, reason, detail) =
            best_fail.expect("non-empty candidate set yields a failing evaluation");
        Err((reason, detail))
    }

    /// What a live overlay refuses on a request the contract already authorized:
    /// destination allow-list, payload size, then rate. `None` means it passes.
    fn overlay_refusal(
        &self,
        ov: &Overlay,
        req: &EgressRequest,
        contract: &UsageContract,
    ) -> Option<(DecisionReason, String)> {
        if !ov.resolved_restricted.is_empty()
            && !ov
                .resolved_restricted
                .iter()
                .any(|t| Some(t) == contract.resolved_target.as_ref())
        {
            return Some((
                DecisionReason::OverlayRestrictedDestination,
                format!(
                    "overlay '{}' restricts destinations; '{}' not in allow-list",
                    ov.overlay_id, contract.target
                ),
            ));
        }
        if let Some(max_kb) = ov.max_payload_kb {
            if req.payload_kb > max_kb {
                return Some((
                    DecisionReason::PayloadExceedsLimit,
                    format!(
                        "overlay '{}' max_payload_kb {} exceeded by {}",
                        ov.overlay_id, max_kb, req.payload_kb
                    ),
                ));
            }
        }
        if let Some(max_rate) = ov.max_rate_per_min {
            let key = contract
                .resolved_target
                .as_ref()
                .map(target::canonical_key)
                .unwrap_or_else(|| req.target.clone());
            let detail = match self.overlay_rate.charge(&ov.overlay_id, &key, max_rate) {
                RateOutcome::Allowed => None,
                RateOutcome::Exceeded(observed) => Some(format!(
                    "overlay '{}' rate limit exceeded for target '{}': observed {} req/min > limit {}",
                    ov.overlay_id, key, observed, max_rate
                )),
                RateOutcome::Contended => Some(format!(
                    "overlay '{}' rate-limit shard contended for target '{}'; failing closed (limit {})",
                    ov.overlay_id, key, max_rate
                )),
            };
            if let Some(detail) = detail {
                return Some((DecisionReason::OverlayRateLimited, detail));
            }
        }
        None
    }

    /// Record an allowed egress against the drift baseline, and emit the two
    /// evidence events an anomaly produces. Does nothing when drift tracking is
    /// not configured.
    fn record_drift(
        &self,
        req: &EgressRequest,
        contract: &UsageContract,
        request_id: &str,
        missing: bool,
        active_overlay_id: &Option<String>,
    ) {
        let (Some(drift), Some(baseline)) = (&self.drift, &self.drift_baseline) else {
            return;
        };
        let drift_key = contract
            .resolved_target
            .as_ref()
            .map(target::canonical_key)
            .unwrap_or_else(|| req.target.clone());
        drift.record_allowed(&drift_key, req.payload_kb);
        let Some(proposal) = drift.check_anomaly(&drift_key, baseline) else {
            return;
        };
        let proposal_json = serde_json::to_string(&proposal).unwrap_or_else(|_| "{}".to_string());

        let drift_event = EgressDecision {
            event_type: "ASYNC_DRIFT_DETECTED".to_string(),
            timestamp: now_iso(),
            workload: req.workload_id.clone(),
            target: proposal.target.clone(),
            method: req.method.clone(),
            payload_kb: req.payload_kb,
            data_class: Some(req.data_class.clone()),
            permit_digest: self.permit_digest(),
            overlay_id: active_overlay_id.clone(),
            decision_reason: None,
            decision_detail: proposal_json.clone(),
            request_id: request_id.to_string(),
            request_id_missing_warning: missing,
            run_id: req.run_id.clone().unwrap_or_default(),
            idempotency_key: blake3::hash(
                format!(
                    "{}||{}||DRIFT_{}||{}",
                    req.workload_id,
                    proposal.target,
                    proposal.level.as_str(),
                    request_id
                )
                .as_bytes(),
            )
            .to_hex()
            .to_string(),
            event_id: Uuid::now_v7().to_string(),
            purpose: req.purpose.clone(),
        };
        let _ = self.evidence.write(&drift_event);

        let jaq_event = EgressDecision {
            event_type: "JAQ_PROPOSAL".to_string(),
            timestamp: now_iso(),
            workload: req.workload_id.clone(),
            target: proposal.target.clone(),
            method: req.method.clone(),
            payload_kb: req.payload_kb,
            data_class: Some(req.data_class.clone()),
            permit_digest: self.permit_digest(),
            overlay_id: active_overlay_id.clone(),
            decision_reason: None,
            decision_detail: proposal_json,
            request_id: request_id.to_string(),
            request_id_missing_warning: missing,
            run_id: req.run_id.clone().unwrap_or_default(),
            idempotency_key: blake3::hash(
                format!(
                    "{}||{}||JAQ_{}||{}",
                    req.workload_id,
                    proposal.target,
                    proposal.level.as_str(),
                    request_id
                )
                .as_bytes(),
            )
            .to_hex()
            .to_string(),
            event_id: Uuid::now_v7().to_string(),
            purpose: req.purpose.clone(),
        };
        let _ = self.evidence.write(&jaq_event);

        self.proposals.emit(&proposal);

        let Some(containment) = &self.containment else {
            return;
        };
        let Some(event) = containment.observe(&req.workload_id, &proposal) else {
            return;
        };
        let contained = EgressDecision {
            event_type: event.event_type.clone(),
            timestamp: now_iso(),
            workload: req.workload_id.clone(),
            target: proposal.target.clone(),
            method: req.method.clone(),
            payload_kb: req.payload_kb,
            data_class: Some(req.data_class.clone()),
            permit_digest: self.permit_digest(),
            overlay_id: active_overlay_id.clone(),
            decision_reason: None,
            decision_detail: event.detail,
            request_id: request_id.to_string(),
            request_id_missing_warning: missing,
            run_id: req.run_id.clone().unwrap_or_default(),
            idempotency_key: blake3::hash(
                format!(
                    "{}||{}||{}||{}",
                    req.workload_id, proposal.target, event.event_type, request_id
                )
                .as_bytes(),
            )
            .to_hex()
            .to_string(),
            event_id: Uuid::now_v7().to_string(),
            purpose: req.purpose.clone(),
        };
        // Containment changes what the next requests get; a record of it that
        // could not be written is logged, and the containment still holds.
        if let Err(e) = self.evidence.write(&contained) {
            tracing::warn!("pimatika evidence: containment event write failed: {e}");
        }
    }
}

// ----------------------------------------------------------------------------
// Tests
// ----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canon;
    use crate::permit::WorkloadPermit;
    use crate::types::{Overlay, PimatikaError};
    use litatoli_core::hasher::SigningKey;

    /// Sign an arbitrary permit YAML template (with `PERMIT_DIGEST_PLACEHOLDER` and
    /// `signature: "placeholder"`) and load it into a verified `WorkloadPermit`.
    fn sign_and_load(yaml_template: &str, key: &SigningKey) -> (String, WorkloadPermit) {
        let probe = yaml_template.replace("PERMIT_DIGEST_PLACEHOLDER", "blake3:0");
        let canonical = canon::canonicalize_for_signing(&probe).unwrap();
        let correct = format!("blake3:{}", blake3::hash(&canonical).to_hex());
        let with_digest = yaml_template.replace("PERMIT_DIGEST_PLACEHOLDER", &correct);
        let signature = key.sign(&canonical);
        let yaml_signed = with_digest.replace(
            "signature: \"placeholder\"",
            &format!("signature: \"{}\"", signature),
        );
        let permit = WorkloadPermit::load_and_verify(&yaml_signed, key).unwrap();
        (yaml_signed, permit)
    }

    fn build_signed_permit(key: &SigningKey) -> (String, WorkloadPermit) {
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
"#;
        sign_and_load(yaml_template, key)
    }

    fn test_key() -> SigningKey {
        SigningKey::from_bytes([0xAA; 32])
    }

    fn ok_req() -> EgressRequest {
        EgressRequest {
            request_id: Some("r".into()),
            run_id: None,
            workload_id: "test-service".into(),
            target: "https://api.example.com".into(),
            method: "GET".into(),
            payload_kb: 10,
            purpose: "fetch reference data".into(),
            data_class: "public".into(),
        }
    }

    #[test]
    fn allow_on_matching_contract() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let enf = Enforcer::new(permit);
        let req = ok_req();
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_ALLOWED");
        assert!(d.decision_reason.is_none());
        assert!(!d.idempotency_key.is_empty());
        assert!(!d.event_id.is_empty());
    }

    #[test]
    fn evidence_always_carries_verified_digest() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let expected = permit.permit_digest().to_string();
        let enf = Enforcer::new(permit);
        let d = enf.check(&ok_req());
        assert_eq!(d.permit_digest, expected);
    }

    #[test]
    fn run_id_is_copied_from_request_to_decision() {
        // The run's correlation id must survive onto EVERY decision — allow and
        // deny — so a run is traceable across naZelo, PimaTika and Litatoli by one
        // key (ADR-0005, nazelo-critical).
        let key = test_key();

        let (_y, permit) = build_signed_permit(&key);
        let enf = Enforcer::new(permit);
        let mut req = ok_req();
        req.run_id = Some("run-abc".into());
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_ALLOWED");
        assert_eq!(d.run_id, "run-abc");

        // A refusal carries it too.
        let (_y2, permit2) = build_signed_permit(&key);
        let enf2 = Enforcer::new(permit2);
        let mut bad = ok_req();
        bad.run_id = Some("run-xyz".into());
        bad.target = "https://evil.example.com".into();
        bad.payload_kb = 1;
        let dd = enf2.check(&bad);
        assert_eq!(dd.event_type, "EGRESS_DENIED");
        assert_eq!(dd.run_id, "run-xyz");

        // None supplied → empty (absent, never fabricated).
        let (_y3, permit3) = build_signed_permit(&key);
        let enf3 = Enforcer::new(permit3);
        assert_eq!(enf3.check(&ok_req()).run_id, "");
    }

    #[test]
    fn deny_unknown_target() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let enf = Enforcer::new(permit);
        let mut req = ok_req();
        req.request_id = Some("r2".into());
        req.target = "https://evil.example.com".into();
        req.payload_kb = 1;
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_DENIED");
        assert_eq!(
            d.decision_reason,
            Some(DecisionReason::TargetNotInUsageContracts)
        );
    }

    #[test]
    fn deny_another_workload_under_this_permit() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let enf = Enforcer::new(permit);
        let mut req = ok_req();
        req.workload_id = "other-service".into();
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_DENIED");
        assert_eq!(d.decision_reason, Some(DecisionReason::PermitScopeMismatch));
        assert_eq!(d.workload, "other-service");
    }

    #[test]
    fn deny_oversized_payload() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let enf = Enforcer::new(permit);
        let mut req = ok_req();
        req.payload_kb = 9999;
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_DENIED");
        assert_eq!(d.decision_reason, Some(DecisionReason::PayloadExceedsLimit));
    }

    #[test]
    fn deny_wrong_method() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let enf = Enforcer::new(permit);
        let mut req = ok_req();
        req.method = "DELETE".into();
        req.payload_kb = 1;
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_DENIED");
        assert_eq!(d.decision_reason, Some(DecisionReason::MethodNotAllowed));
    }

    #[test]
    fn deny_invalid_permit_signature() {
        let key = test_key();
        let (yaml, _permit) = build_signed_permit(&key);
        let wrong_key = SigningKey::from_bytes([0xBB; 32]);
        let err = WorkloadPermit::load_and_verify(&yaml, &wrong_key).unwrap_err();
        assert!(matches!(err, PimatikaError::PermitSignatureInvalid));
    }

    #[test]
    fn deny_redirect_attempt() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let enf = Enforcer::new(permit);
        let mut req = ok_req();
        req.target = "https://api.example.com/redirect-to/evil".into();
        req.payload_kb = 1;
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_DENIED");
        assert_eq!(
            d.decision_reason,
            Some(DecisionReason::TargetNotInUsageContracts)
        );
    }

    #[test]
    fn deny_on_purpose_mismatch() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let enf = Enforcer::new(permit);
        let mut req = ok_req();
        req.purpose = "wrong".into();
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_DENIED");
        assert_eq!(d.decision_reason, Some(DecisionReason::PurposeMismatch));
    }

    #[test]
    fn deny_on_data_class_mismatch() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let enf = Enforcer::new(permit);
        let mut req = ok_req();
        req.data_class = "secret".into();
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_DENIED");
        assert_eq!(d.decision_reason, Some(DecisionReason::DataClassMismatch));
    }

    #[test]
    fn deny_missing_fields_defaults_to_deny() {
        let json = r#"{"workload_id":"w","target":"https://x","method":"GET","payload_kb":1}"#;
        assert!(serde_json::from_str::<EgressRequest>(json).is_err());
    }

    #[test]
    fn request_id_generated_when_missing() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let enf = Enforcer::new(permit);
        let mut req = ok_req();
        req.request_id = None;
        req.payload_kb = 1;
        let d = enf.check(&req);
        assert!(d.request_id_missing_warning);
        assert!(!d.request_id.is_empty());
    }

    #[test]
    fn idempotency_key_stable_on_retry() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let enf = Enforcer::new(permit);
        let mut req = ok_req();
        req.request_id = Some("r-stable".into());
        req.payload_kb = 5;
        let d1 = enf.check(&req);
        let d2 = enf.check(&req);
        assert_eq!(d1.idempotency_key, d2.idempotency_key);
    }

    #[test]
    fn drift_emits_structured_jaq_proposal() {
        use crate::drift::{DriftAccumulator, DriftBaseline, JaqProposal};
        use std::sync::Mutex;

        struct CapturingWriter(Mutex<Vec<EgressDecision>>);
        impl EvidenceWriter for CapturingWriter {
            fn write(&self, d: &EgressDecision) -> Result<(), PimatikaError> {
                self.0.lock().unwrap().push(d.clone());
                Ok(())
            }
        }
        struct CapturingEmitter(Mutex<Vec<JaqProposal>>);
        impl ProposalEmitter for CapturingEmitter {
            fn emit(&self, p: &JaqProposal) {
                self.0.lock().unwrap().push(p.clone());
            }
        }

        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let writer = Arc::new(CapturingWriter(Mutex::new(vec![])));
        let emitter = Arc::new(CapturingEmitter(Mutex::new(vec![])));
        let drift = Arc::new(DriftAccumulator::new());
        let baseline = DriftBaseline {
            max_rate_per_min: 1,
            max_volume_kb_per_min: 1,
            max_payload_kb: 64,
        };
        let evidence: Arc<dyn EvidenceWriter> = writer.clone();
        let proposals: Arc<dyn ProposalEmitter> = emitter.clone();
        let enf = Enforcer::with_drift_and_proposals(permit, evidence, drift, baseline, proposals);
        let req = ok_req();
        for _ in 0..5 {
            let _ = enf.check(&req);
        }

        let writes = writer.0.lock().unwrap();
        let jaq_events: Vec<_> = writes
            .iter()
            .filter(|d| d.event_type == "JAQ_PROPOSAL")
            .collect();
        assert!(!jaq_events.is_empty());
        let parsed: JaqProposal =
            serde_json::from_str(&jaq_events[0].decision_detail).expect("structured payload");
        assert_eq!(parsed.target, "https://api.example.com:443");
        assert!(!parsed.reason.is_empty());

        let emitted = emitter.0.lock().unwrap();
        assert!(!emitted.is_empty());

        let allowed = writes
            .iter()
            .filter(|d| d.event_type == "EGRESS_ALLOWED")
            .count();
        assert!(allowed >= 1);
    }

    #[test]
    fn event_id_unique_per_write() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let enf = Enforcer::new(permit);
        let mut req = ok_req();
        req.request_id = Some("r-uniq".into());
        req.payload_kb = 5;
        let d1 = enf.check(&req);
        let d2 = enf.check(&req);
        assert_ne!(d1.event_id, d2.event_id);
    }

    /// Build a fully-signed overlay bound to `permit_digest`, signed with `key`.
    fn signed_overlay(
        id: &str,
        expires_at: &str,
        restricted: Vec<String>,
        permit_digest: &str,
        key: &SigningKey,
    ) -> Overlay {
        let mut o = Overlay {
            overlay_id: id.to_string(),
            expires_at: expires_at.to_string(),
            restricted_targets: restricted,
            max_rate_per_min: None,
            max_payload_kb: None,
            signature: String::new(),
            key_id: Some(key.key_id().to_string()),
            base_permit_digest: permit_digest.to_string(),
            run_id: None,
            resolved_restricted: Vec::new(),
            expires_at_epoch: None,
        };
        sign_overlay(&mut o, key);
        o
    }

    #[test]
    fn overlay_cannot_widen() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let digest = permit.permit_digest().to_string();
        let mut enf = Enforcer::new(permit);
        enf.set_overlay(
            signed_overlay(
                "ov1",
                "9999-12-31T00:00:00Z",
                vec!["https://new.example.com".to_string()],
                &digest,
                &key,
            ),
            &key,
        )
        .unwrap();
        let mut req = ok_req();
        req.target = "https://new.example.com".into();
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_DENIED");
        assert_eq!(
            d.decision_reason,
            Some(DecisionReason::TargetNotInUsageContracts)
        );
    }

    #[test]
    fn overlay_restricts_destinations() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let digest = permit.permit_digest().to_string();
        let mut enf = Enforcer::new(permit);
        enf.set_overlay(
            signed_overlay(
                "ov1",
                "9999-12-31T00:00:00Z",
                vec!["https://other.example.com".to_string()],
                &digest,
                &key,
            ),
            &key,
        )
        .unwrap();
        let d = enf.check(&ok_req());
        assert_eq!(d.event_type, "EGRESS_DENIED");
        assert_eq!(
            d.decision_reason,
            Some(DecisionReason::OverlayRestrictedDestination)
        );
    }

    #[test]
    fn overlay_renew_event_emitted() {
        use std::sync::Mutex;
        struct W(Mutex<Vec<EgressDecision>>);
        impl EvidenceWriter for W {
            fn write(&self, d: &EgressDecision) -> Result<(), PimatikaError> {
                self.0.lock().unwrap().push(d.clone());
                Ok(())
            }
        }
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let digest = permit.permit_digest().to_string();
        let writer = Arc::new(W(Mutex::new(vec![])));
        let evidence: Arc<dyn EvidenceWriter> = writer.clone();
        let mut enf = Enforcer::with_evidence(permit, evidence);
        enf.set_overlay(
            signed_overlay("ov1", "9999-12-31T00:00:00Z", vec![], &digest, &key),
            &key,
        )
        .unwrap();
        enf.renew_overlay(
            signed_overlay("ov1", "9999-12-31T00:00:00Z", vec![], &digest, &key),
            &key,
        )
        .unwrap();
        let events = writer.0.lock().unwrap();
        assert!(events.iter().any(|e| e.event_type == "OVERLAY_RENEWED"));
    }

    /// Every OVERLAY_* event names the run the overlay contains, and that run
    /// is under the overlay's signature.
    #[test]
    fn overlay_events_carry_the_run_they_contain() {
        use std::sync::Mutex;
        struct W(Mutex<Vec<EgressDecision>>);
        impl EvidenceWriter for W {
            fn write(&self, d: &EgressDecision) -> Result<(), PimatikaError> {
                self.0.lock().unwrap().push(d.clone());
                Ok(())
            }
        }
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let digest = permit.permit_digest().to_string();
        let writer = Arc::new(W(Mutex::new(vec![])));
        let evidence: Arc<dyn EvidenceWriter> = writer.clone();
        let mut enf = Enforcer::with_evidence(permit, evidence);
        let for_run = |id: &str| {
            let mut o = signed_overlay(id, "9999-12-31T00:00:00Z", vec![], &digest, &key);
            o.run_id = Some("RUN-A".to_string());
            sign_overlay(&mut o, &key);
            o
        };
        enf.set_overlay(for_run("ov1"), &key).unwrap();
        enf.renew_overlay(for_run("ov1"), &key).unwrap();
        enf.clear_overlay();
        let events = writer.0.lock().unwrap();
        let kinds: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
        assert_eq!(
            kinds,
            ["OVERLAY_APPLIED", "OVERLAY_RENEWED", "OVERLAY_EXPIRED"]
        );
        assert!(events.iter().all(|e| e.run_id == "RUN-A"), "{events:?}");
        drop(events);

        // The run is signed: moving the overlay to another run breaks it.
        let mut moved = for_run("ov2");
        moved.run_id = Some("RUN-B".to_string());
        assert!(matches!(
            enf.set_overlay(moved, &key),
            Err(PimatikaError::OverlaySignatureInvalid)
        ));
    }

    #[test]
    fn overlay_invalid_signature_rejected() {
        let key = test_key();
        let wrong = SigningKey::from_bytes([0xBB; 32]);
        let (_yaml, permit) = build_signed_permit(&key);
        let digest = permit.permit_digest().to_string();
        let mut enf = Enforcer::new(permit);
        let ov = signed_overlay("ov1", "9999-12-31T00:00:00Z", vec![], &digest, &key);
        let err = enf.set_overlay(ov, &wrong).unwrap_err();
        assert!(
            matches!(err, PimatikaError::OverlaySignatureInvalid),
            "{err:?}"
        );
    }

    #[test]
    fn overlay_wrong_base_permit_digest_rejected() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let mut enf = Enforcer::new(permit);
        let ov = signed_overlay(
            "ov1",
            "9999-12-31T00:00:00Z",
            vec![],
            "blake3:not-the-active-permit",
            &key,
        );
        let err = enf.set_overlay(ov, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::OverlayInvalid(ref m) if m.contains("base_permit_digest")),
            "{err:?}"
        );
    }

    #[test]
    fn overlay_equivalent_target_forms_cannot_bypass_restriction() {
        // Restriction allow-list uses the explicit-port form; the contract
        // resolves to the default-port form. They must compare equal.
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let digest = permit.permit_digest().to_string();
        let mut enf = Enforcer::new(permit);
        enf.set_overlay(
            signed_overlay(
                "ov1",
                "9999-12-31T00:00:00Z",
                vec!["https://api.example.com:443".to_string()],
                &digest,
                &key,
            ),
            &key,
        )
        .unwrap();
        let d = enf.check(&ok_req());
        assert_eq!(d.event_type, "EGRESS_ALLOWED");
    }

    #[test]
    fn overlay_expired_at_activation_rejected() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let digest = permit.permit_digest().to_string();
        let mut enf = Enforcer::new(permit);
        let ov = signed_overlay("ov1", "2000-01-01T00:00:00Z", vec![], &digest, &key);
        let err = enf.set_overlay(ov, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::OverlayInvalid(ref m) if m.contains("future")),
            "{err:?}"
        );
    }

    #[test]
    fn overlay_malformed_expires_at_rejected() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let digest = permit.permit_digest().to_string();
        let mut enf = Enforcer::new(permit);
        let ov = signed_overlay("ov1", "not-a-timestamp", vec![], &digest, &key);
        let err = enf.set_overlay(ov, &key).unwrap_err();
        assert!(
            matches!(err, PimatikaError::OverlayInvalid(ref m) if m.contains("expires_at")),
            "{err:?}"
        );
    }

    #[test]
    fn denied_decision_carries_purpose() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let enf = Enforcer::new(permit);
        let mut req = ok_req();
        req.target = "https://evil.example.com".into();
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_DENIED");
        assert_eq!(d.purpose, req.purpose);
    }

    #[test]
    fn overlay_rate_limit_denies_excess() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let digest = permit.permit_digest().to_string();
        let mut enf = Enforcer::new(permit);
        let mut ov = Overlay {
            overlay_id: "rate-ov".into(),
            expires_at: "9999-12-31T00:00:00Z".into(),
            restricted_targets: vec![],
            max_rate_per_min: Some(3),
            max_payload_kb: None,
            signature: String::new(),
            key_id: None,
            base_permit_digest: digest.clone(),
            run_id: None,
            resolved_restricted: vec![],
            expires_at_epoch: None,
        };
        sign_overlay(&mut ov, &key);
        enf.set_overlay(ov, &key).unwrap();

        let req = ok_req();
        for _ in 0..3 {
            let d = enf.check(&req);
            assert_eq!(d.event_type, "EGRESS_ALLOWED", "first 3 must pass");
        }
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_DENIED");
        assert_eq!(d.decision_reason, Some(DecisionReason::OverlayRateLimited));
        assert!(d.decision_detail.contains("rate limit exceeded"));
        assert!(d.decision_detail.contains("4"));
    }

    #[test]
    fn overlay_rate_limit_clears_after_expiry() {
        // Two overlays: a low-rate one that we then let expire, then a fresh
        // overlay with a high rate. The new overlay must not inherit the
        // exhausted counter from the old one.
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let digest = permit.permit_digest().to_string();
        let mut enf = Enforcer::new(permit);

        let mut tight = Overlay {
            overlay_id: "tight".into(),
            expires_at: "9999-12-31T00:00:00Z".into(),
            restricted_targets: vec![],
            max_rate_per_min: Some(2),
            max_payload_kb: None,
            signature: String::new(),
            key_id: None,
            base_permit_digest: digest.clone(),
            run_id: None,
            resolved_restricted: vec![],
            expires_at_epoch: None,
        };
        sign_overlay(&mut tight, &key);
        enf.set_overlay(tight, &key).unwrap();

        let req = ok_req();
        // Saturate the tight limit.
        for _ in 0..2 {
            assert_eq!(enf.check(&req).event_type, "EGRESS_ALLOWED");
        }
        assert_eq!(enf.check(&req).event_type, "EGRESS_DENIED");

        // Clearing the overlay (equivalent to expiry path: same
        // limiter-reset) returns to baseline: same traffic must be allowed.
        enf.clear_overlay();
        for _ in 0..5 {
            let d = enf.check(&req);
            assert_eq!(
                d.event_type, "EGRESS_ALLOWED",
                "after overlay expiry, contract limits apply not the overlay"
            );
        }
    }

    #[test]
    fn sign_overlay_helper_round_trips_through_set_overlay() {
        // Producers should be able to construct an unsigned overlay,
        // sign it via the public helper, and have `set_overlay` accept it.
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let digest = permit.permit_digest().to_string();
        let mut enf = Enforcer::new(permit);
        let mut ov = Overlay {
            overlay_id: "ov-helper".into(),
            expires_at: "9999-12-31T00:00:00Z".into(),
            restricted_targets: vec!["https://api.example.com".to_string()],
            max_rate_per_min: Some(60),
            max_payload_kb: Some(64),
            signature: String::new(),
            key_id: None,
            base_permit_digest: digest,
            run_id: None,
            resolved_restricted: vec![],
            expires_at_epoch: None,
        };
        sign_overlay(&mut ov, &key);
        assert_eq!(ov.key_id.as_deref(), Some(key.key_id()));
        assert!(!ov.signature.is_empty());
        enf.set_overlay(ov, &key)
            .expect("helper-signed overlay must verify");
        let d = enf.check(&ok_req());
        assert_eq!(d.event_type, "EGRESS_ALLOWED");
    }

    #[test]
    fn overlay_rate_limit_fails_closed_on_contention() {
        // Hold a shard lock and confirm the limiter surfaces Contended
        // (which the enforcer maps to OverlayRateLimited deny).
        let limiter = OverlayRateLimiter::new();
        let key = "ov-x||https://api.example.com:443";
        let idx = OverlayRateLimiter::shard_idx(key);
        let _held = limiter.shards[idx].lock().unwrap();
        let outcome = limiter.charge("ov-x", "https://api.example.com:443", 1_000);
        assert!(matches!(outcome, RateOutcome::Contended));
    }

    #[test]
    fn overlay_rate_limit_reset_is_deterministic_under_contention() {
        // Reset is an atomic generation bump — it must succeed even when
        // every shard lock is held by another thread. After reset, all
        // pre-existing slots are logically invalidated and the next
        // `max_per_min` charges for a key must each return Allowed.
        use std::sync::Barrier;
        use std::thread;

        let limiter = Arc::new(OverlayRateLimiter::new());
        let max = 3u64;
        let key = ("ov-renew", "https://api.example.com:443");

        // Saturate the limiter so the slot exists and is at the cap.
        for _ in 0..max {
            assert!(matches!(
                limiter.charge(key.0, key.1, max),
                RateOutcome::Allowed
            ));
        }
        assert!(matches!(
            limiter.charge(key.0, key.1, max),
            RateOutcome::Exceeded(_)
        ));

        // Spawn a thread that grabs every shard lock and holds them past
        // the moment we call reset. A barrier coordinates "locks held"
        // and "main thread is done with reset".
        let acquired = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let limiter_t = limiter.clone();
        let acquired_t = acquired.clone();
        let release_t = release.clone();
        let holder = thread::spawn(move || {
            let _guards: Vec<_> = limiter_t.shards.iter().map(|s| s.lock().unwrap()).collect();
            acquired_t.wait();
            release_t.wait();
        });

        acquired.wait();
        // All shards are locked. Reset must still take effect.
        limiter.reset();
        release.wait();
        holder.join().unwrap();

        // After reset the slot's generation is stale — first `max` charges
        // for the same key must each return Allowed (fresh window).
        for i in 0..max {
            let outcome = limiter.charge(key.0, key.1, max);
            assert!(
                matches!(outcome, RateOutcome::Allowed),
                "charge {i} after reset must be Allowed (fresh window)"
            );
        }
        assert!(matches!(
            limiter.charge(key.0, key.1, max),
            RateOutcome::Exceeded(_)
        ));
    }

    #[test]
    fn overlay_rate_limit_reclaims_stale_entries() {
        // After many distinct keys are charged and the limiter is reset
        // (bumping generation), the next charge that pushes a shard over
        // SHARD_RECLAIM_THRESHOLD must drop the now-stale slots so the
        // map cannot grow without bound across overlay churn.
        let limiter = OverlayRateLimiter::new();
        // Pick a known shard and feed it >threshold unique keys whose
        // hashes land on that shard. Cheaper: insert across all shards
        // and then verify each shard's len falls back below threshold.
        for i in 0..(SHARD_RECLAIM_THRESHOLD * RATE_SHARDS * 2) {
            let _ = limiter.charge("ov-old", &format!("https://t{i}.example.com:443"), 1_000);
        }
        let total_before: usize = limiter.shards.iter().map(|s| s.lock().unwrap().len()).sum();
        assert!(total_before > 0);

        // Bump generation — every existing slot is now stale.
        limiter.reset();

        // Push enough new keys through to trip reclamation in each shard.
        for i in 0..(SHARD_RECLAIM_THRESHOLD * RATE_SHARDS * 2) {
            let _ = limiter.charge("ov-new", &format!("https://n{i}.example.com:443"), 1_000);
        }

        // Every shard must be bounded — stale-generation slots are gone,
        // current-generation entries respect the per-shard distribution.
        for (idx, shard) in limiter.shards.iter().enumerate() {
            let g = shard.lock().unwrap();
            // No slots from the old generation may survive.
            assert!(
                g.values()
                    .all(|s| s.generation == limiter.generation.load(Ordering::SeqCst)),
                "shard {idx} retained stale-generation entries"
            );
        }
    }

    #[test]
    fn overlay_renewal_keeps_the_rate_window_and_a_new_overlay_starts_one() {
        // Saturate under one overlay. Renewing it must not hand the workload a
        // fresh minute; a different overlay replacing it starts its own window.
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let digest = permit.permit_digest().to_string();
        let mut enf = Enforcer::new(permit);
        let max = 3u64;
        let build = |id: &str| {
            let mut ov = Overlay {
                overlay_id: id.into(),
                expires_at: "9999-12-31T00:00:00Z".into(),
                restricted_targets: vec![],
                max_rate_per_min: Some(max),
                max_payload_kb: None,
                signature: String::new(),
                key_id: None,
                base_permit_digest: digest.clone(),
                run_id: None,
                resolved_restricted: vec![],
                expires_at_epoch: None,
            };
            sign_overlay(&mut ov, &key);
            ov
        };
        enf.set_overlay(build("ov-1"), &key).unwrap();
        let req = ok_req();
        for _ in 0..max {
            assert_eq!(enf.check(&req).event_type, "EGRESS_ALLOWED");
        }
        assert_eq!(enf.check(&req).event_type, "EGRESS_DENIED");

        enf.renew_overlay(build("ov-1"), &key).unwrap();
        assert_eq!(
            enf.check(&req).event_type,
            "EGRESS_DENIED",
            "a renewal must not reset the rate window"
        );

        enf.set_overlay(build("ov-2"), &key).unwrap();
        for i in 0..max {
            assert_eq!(
                enf.check(&req).event_type,
                "EGRESS_ALLOWED",
                "request {i} under the new overlay must be allowed"
            );
        }
        assert_eq!(enf.check(&req).event_type, "EGRESS_DENIED");

        // ov-1 was replaced: it cannot be set over ov-2 again.
        assert!(enf.set_overlay(build("ov-1"), &key).is_err());
    }

    #[test]
    fn overlay_rate_limit_concurrent_stress_never_overruns() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::thread;

        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let digest = permit.permit_digest().to_string();
        let mut enf = Enforcer::new(permit);
        let max = 50u64;
        let mut ov = Overlay {
            overlay_id: "stress".into(),
            expires_at: "9999-12-31T00:00:00Z".into(),
            restricted_targets: vec![],
            max_rate_per_min: Some(max),
            max_payload_kb: None,
            signature: String::new(),
            key_id: None,
            base_permit_digest: digest,
            run_id: None,
            resolved_restricted: vec![],
            expires_at_epoch: None,
        };
        sign_overlay(&mut ov, &key);
        enf.set_overlay(ov, &key).unwrap();

        let enf = Arc::new(enf);
        let allowed = Arc::new(AtomicU64::new(0));
        let mut handles = vec![];
        for _ in 0..8 {
            let enf = enf.clone();
            let allowed = allowed.clone();
            handles.push(thread::spawn(move || {
                let req = ok_req();
                for _ in 0..50 {
                    if enf.check(&req).event_type == "EGRESS_ALLOWED" {
                        allowed.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let total_allowed = allowed.load(Ordering::Relaxed);
        assert!(
            total_allowed <= max,
            "fail-closed limiter must never allow more than max ({total_allowed} > {max})"
        );
    }

    #[test]
    fn drift_key_canonicalizes_equivalent_targets() {
        use crate::drift::{DriftAccumulator, DriftBaseline};
        use std::sync::Mutex;

        struct W(Mutex<Vec<EgressDecision>>);
        impl EvidenceWriter for W {
            fn write(&self, d: &EgressDecision) -> Result<(), PimatikaError> {
                self.0.lock().unwrap().push(d.clone());
                Ok(())
            }
        }

        // permit contract uses default-port form; requests below hit both
        // default-port and explicit-port forms — they must collapse to the
        // same drift key so the accumulator sees both as one destination.
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let writer = Arc::new(W(Mutex::new(vec![])));
        let drift = Arc::new(DriftAccumulator::new());
        let baseline = DriftBaseline {
            max_rate_per_min: 10_000,
            max_volume_kb_per_min: 10_000,
            max_payload_kb: 10_000,
        };
        let evidence: Arc<dyn EvidenceWriter> = writer.clone();
        let enf = Enforcer::with_drift(permit, evidence, drift.clone(), baseline);

        let mut r1 = ok_req();
        r1.target = "https://api.example.com".into();
        r1.payload_kb = 1;
        let mut r2 = ok_req();
        r2.target = "https://api.example.com:443".into();
        r2.payload_kb = 1;
        enf.check(&r1);
        enf.check(&r2);

        // Both records must collapse under one canonical key.
        let canonical = "https://api.example.com:443";
        let other = "https://api.example.com";
        let merged = drift.debug_request_count(canonical);
        let split = drift.debug_request_count(other);
        assert_eq!(merged + split, 2, "two requests recorded total");
        assert!(
            merged == 2 || split == 2,
            "both requests must land on a single key (merged={merged}, split={split})"
        );
    }

    // -----------------------------------------------------------------------
    // Multiple usage contracts sharing one target (Comment 1)
    // -----------------------------------------------------------------------

    /// Two contracts on the SAME target with different purpose/data_class/
    /// method envelopes. The first (listed first) only accepts a read
    /// envelope; the second only a write envelope.
    fn multi_contract_yaml() -> &'static str {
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
    - name: "api-read"
      target: "https://api.example.com"
      purpose: "fetch reference data"
      data_class: "public"
      allowed_methods: ["GET"]
      max_payload_kb: 8
    - name: "api-write"
      target: "https://api.example.com"
      purpose: "write telemetry"
      data_class: "telemetry"
      allowed_methods: ["POST"]
      max_payload_kb: 128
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

    #[test]
    fn second_contract_for_same_target_is_honored() {
        // A write request matches ONLY the second contract. The first contract
        // (same target, read-only) must not shadow it into a denial.
        let key = test_key();
        let (_yaml, permit) = sign_and_load(multi_contract_yaml(), &key);
        let enf = Enforcer::new(permit);
        let req = EgressRequest {
            request_id: Some("r".into()),
            run_id: None,
            workload_id: "test-service".into(),
            target: "https://api.example.com".into(),
            method: "POST".into(),
            payload_kb: 100,
            purpose: "write telemetry".into(),
            data_class: "telemetry".into(),
        };
        let d = enf.check(&req);
        assert_eq!(
            d.event_type, "EGRESS_ALLOWED",
            "detail: {}",
            d.decision_detail
        );
        assert!(d.decision_detail.contains("api-write"));
    }

    #[test]
    fn first_contract_for_same_target_still_honored() {
        let key = test_key();
        let (_yaml, permit) = sign_and_load(multi_contract_yaml(), &key);
        let enf = Enforcer::new(permit);
        let req = EgressRequest {
            request_id: Some("r".into()),
            run_id: None,
            workload_id: "test-service".into(),
            target: "https://api.example.com".into(),
            method: "GET".into(),
            payload_kb: 4,
            purpose: "fetch reference data".into(),
            data_class: "public".into(),
        };
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_ALLOWED");
        assert!(d.decision_detail.contains("api-read"));
    }

    #[test]
    fn multi_contract_purpose_mismatch_denies_all() {
        // Neither contract accepts this purpose → deny; both fail at the
        // purpose check, so the reported reason is PurposeMismatch.
        let key = test_key();
        let (_yaml, permit) = sign_and_load(multi_contract_yaml(), &key);
        let enf = Enforcer::new(permit);
        let req = EgressRequest {
            request_id: Some("r".into()),
            run_id: None,
            workload_id: "test-service".into(),
            target: "https://api.example.com".into(),
            method: "GET".into(),
            payload_kb: 4,
            purpose: "unlisted purpose".into(),
            data_class: "public".into(),
        };
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_DENIED");
        assert_eq!(d.decision_reason, Some(DecisionReason::PurposeMismatch));
    }

    #[test]
    fn multi_contract_reports_best_progressed_failure() {
        // Matches the write contract on purpose+data_class but uses a method
        // neither contract allows. The read contract fails early (purpose),
        // the write contract progresses to the method check — the denial must
        // surface the more specific MethodNotAllowed, not PurposeMismatch.
        let key = test_key();
        let (_yaml, permit) = sign_and_load(multi_contract_yaml(), &key);
        let enf = Enforcer::new(permit);
        let req = EgressRequest {
            request_id: Some("r".into()),
            run_id: None,
            workload_id: "test-service".into(),
            target: "https://api.example.com".into(),
            method: "DELETE".into(),
            payload_kb: 4,
            purpose: "write telemetry".into(),
            data_class: "telemetry".into(),
        };
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_DENIED");
        assert_eq!(d.decision_reason, Some(DecisionReason::MethodNotAllowed));
    }

    // -----------------------------------------------------------------------
    // gRPC scheme-aware method handling (Comment 5)
    // -----------------------------------------------------------------------

    fn grpc_permit_yaml() -> &'static str {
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
    - name: "grpc-primary"
      target: "grpc://svc/DoThing"
      purpose: "rpc"
      data_class: "public"
      allowed_methods: []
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

    #[test]
    fn grpc_request_allowed_via_target_method() {
        // For gRPC the RPC method rides in the target path; allowed_methods is
        // empty yet a request to the exact grpc target is allowed.
        let key = test_key();
        let (_yaml, permit) = sign_and_load(grpc_permit_yaml(), &key);
        let enf = Enforcer::new(permit);
        let req = EgressRequest {
            request_id: Some("r".into()),
            run_id: None,
            workload_id: "test-service".into(),
            target: "grpc://svc/DoThing".into(),
            method: "POST".into(),
            payload_kb: 1,
            purpose: "rpc".into(),
            data_class: "public".into(),
        };
        let d = enf.check(&req);
        assert_eq!(
            d.event_type, "EGRESS_ALLOWED",
            "detail: {}",
            d.decision_detail
        );
    }

    #[test]
    fn grpc_request_to_wrong_method_denied() {
        // A different RPC method resolves to a different target and matches no
        // contract → denied on target, proving the method is enforced through
        // target resolution rather than allowed_methods.
        let key = test_key();
        let (_yaml, permit) = sign_and_load(grpc_permit_yaml(), &key);
        let enf = Enforcer::new(permit);
        let req = EgressRequest {
            request_id: Some("r".into()),
            run_id: None,
            workload_id: "test-service".into(),
            target: "grpc://svc/OtherMethod".into(),
            method: "POST".into(),
            payload_kb: 1,
            purpose: "rpc".into(),
            data_class: "public".into(),
        };
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_DENIED");
        assert_eq!(
            d.decision_reason,
            Some(DecisionReason::TargetNotInUsageContracts)
        );
    }

    // -----------------------------------------------------------------------
    // Credential-bearing targets never allowed (Comment 2)
    // -----------------------------------------------------------------------

    #[test]
    fn credential_bearing_request_target_denied() {
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let enf = Enforcer::new(permit);
        let mut req = ok_req();
        req.target = "https://user:pass@api.example.com".into();
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_DENIED");
        assert_ne!(d.event_type, "EGRESS_ALLOWED");
    }

    #[test]
    fn credential_target_never_written_to_decision_or_evidence() {
        use std::sync::Mutex as StdMutex;
        struct W(StdMutex<Vec<EgressDecision>>);
        impl EvidenceWriter for W {
            fn write(&self, d: &EgressDecision) -> Result<(), PimatikaError> {
                self.0.lock().unwrap().push(d.clone());
                Ok(())
            }
        }
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let writer = Arc::new(W(StdMutex::new(vec![])));
        let evidence: Arc<dyn EvidenceWriter> = writer.clone();
        let enf = Enforcer::with_evidence(permit, evidence);

        let mut req = ok_req();
        req.target = "https://alice:s3cr3t@api.example.com/x?token=abc123#frag".into();
        let d = enf.check(&req);
        assert_eq!(d.event_type, "EGRESS_DENIED");

        // Neither the returned decision nor the captured evidence may contain
        // the username, password, query token, or the raw credential URL.
        let secrets = ["alice", "s3cr3t", "abc123", "alice:s3cr3t@"];
        let decision_json = serde_json::to_string(&d).unwrap();
        let events = writer.0.lock().unwrap();
        assert_eq!(events.len(), 1, "exactly one evidence record");
        let evidence_json = serde_json::to_string(&events[0]).unwrap();
        for s in secrets {
            assert!(
                !decision_json.contains(s),
                "decision leaked secret '{s}': {decision_json}"
            );
            assert!(
                !evidence_json.contains(s),
                "evidence leaked secret '{s}': {evidence_json}"
            );
        }
        // The redacted target is retained (host survives; secrets do not).
        assert!(d.target.starts_with("https://api.example.com"));
    }

    #[test]
    fn overlay_restricted_target_error_is_redacted() {
        // An overlay restricted_target carrying credentials AND a query token
        // must fail validation without the error echoing the secret material.
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let digest = permit.permit_digest().to_string();
        let mut enf = Enforcer::new(permit);
        let ov = signed_overlay(
            "ov-cred",
            "9999-12-31T00:00:00Z",
            vec!["https://alice:s3cr3t@api.example.com/?token=abc123".to_string()],
            &digest,
            &key,
        );
        let err = enf.set_overlay(ov, &key).unwrap_err();
        let msg = format!("{err}");
        for secret in ["alice", "s3cr3t", "abc123", "alice:s3cr3t@"] {
            assert!(!msg.contains(secret), "error leaked '{secret}': {msg}");
        }
        assert!(
            matches!(err, PimatikaError::OverlayInvalid(_)),
            "got: {err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Strict evidence failure fails an allowed egress closed (Comment 3)
    // -----------------------------------------------------------------------

    #[test]
    fn strict_evidence_failure_denies_allowed_egress() {
        struct FailingWriter;
        impl EvidenceWriter for FailingWriter {
            fn write(&self, _d: &EgressDecision) -> Result<(), PimatikaError> {
                Err(PimatikaError::EvidenceWrite("disk full".into()))
            }
            fn is_strict(&self) -> bool {
                true
            }
        }
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let evidence: Arc<dyn EvidenceWriter> = Arc::new(FailingWriter);
        let enf = Enforcer::with_evidence(permit, evidence);
        // ok_req() would otherwise be ALLOWED; the strict writer failure must
        // downgrade it to a denial so the host does not proceed.
        let d = enf.check(&ok_req());
        assert_eq!(d.event_type, "EGRESS_DENIED");
        // Distinguishable without parsing free-form decision_detail.
        assert_eq!(d.decision_reason, Some(DecisionReason::EvidenceWriteFailed));
        assert!(d.decision_detail.contains("fail-closed"));
    }

    #[test]
    fn fail_closed_denial_has_distinct_idempotency_from_allowed() {
        struct FailingWriter;
        impl EvidenceWriter for FailingWriter {
            fn write(&self, _d: &EgressDecision) -> Result<(), PimatikaError> {
                Err(PimatikaError::EvidenceWrite("disk full".into()))
            }
            fn is_strict(&self) -> bool {
                true
            }
        }
        let key = test_key();
        let req = ok_req();

        // Allowed decision for the request (succeeding Noop writer).
        let (_y1, permit1) = build_signed_permit(&key);
        let allowed = Enforcer::new(permit1).check(&req);
        assert_eq!(allowed.event_type, "EGRESS_ALLOWED");
        assert!(allowed.decision_reason.is_none());

        // Fail-closed denial for the SAME request (failing strict writer). The
        // permit is deterministic, so both enforcers judge the identical request.
        let (_y2, permit2) = build_signed_permit(&key);
        let evidence: Arc<dyn EvidenceWriter> = Arc::new(FailingWriter);
        let denied = Enforcer::with_evidence(permit2, evidence).check(&req);
        assert_eq!(denied.event_type, "EGRESS_DENIED");
        assert_eq!(
            denied.decision_reason,
            Some(DecisionReason::EvidenceWriteFailed)
        );

        // The two outcomes for one request MUST NOT share an idempotency key.
        assert_ne!(
            allowed.idempotency_key, denied.idempotency_key,
            "fail-closed denial must not reuse the allowed decision's idempotency key"
        );
    }

    #[test]
    fn nonstrict_evidence_failure_still_allows() {
        struct FailingNonStrict;
        impl EvidenceWriter for FailingNonStrict {
            fn write(&self, _d: &EgressDecision) -> Result<(), PimatikaError> {
                Err(PimatikaError::EvidenceWrite("transient".into()))
            }
            // is_strict() defaults to false — dev/test posture.
        }
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let evidence: Arc<dyn EvidenceWriter> = Arc::new(FailingNonStrict);
        let enf = Enforcer::with_evidence(permit, evidence);
        let d = enf.check(&ok_req());
        assert_eq!(d.event_type, "EGRESS_ALLOWED");
    }

    // -----------------------------------------------------------------------
    // Expired overlay leaves no stale id and emits OVERLAY_EXPIRED (Comment 4)
    // -----------------------------------------------------------------------

    #[test]
    fn overlay_expiring_between_checks_leaves_no_stale_id() {
        use std::sync::Mutex as StdMutex;
        struct W(StdMutex<Vec<EgressDecision>>);
        impl EvidenceWriter for W {
            fn write(&self, d: &EgressDecision) -> Result<(), PimatikaError> {
                self.0.lock().unwrap().push(d.clone());
                Ok(())
            }
        }
        let key = test_key();
        let (_yaml, permit) = build_signed_permit(&key);
        let digest = permit.permit_digest().to_string();
        let writer = Arc::new(W(StdMutex::new(vec![])));
        let evidence: Arc<dyn EvidenceWriter> = writer.clone();
        let mut enf = Enforcer::with_evidence(permit, evidence);
        enf.set_overlay(
            signed_overlay("ov-exp", "9999-12-31T00:00:00Z", vec![], &digest, &key),
            &key,
        )
        .unwrap();

        // Force the stored overlay to be already-expired (bypassing the
        // activation-time future check). Same-module test → private field
        // access is permitted.
        {
            let mut g = enf.overlay.lock().unwrap();
            if let Some(o) = g.as_mut() {
                o.expires_at_epoch = Some(0);
            }
        }

        let d = enf.check(&ok_req());
        assert_eq!(d.event_type, "EGRESS_ALLOWED");
        assert!(
            d.overlay_id.is_none(),
            "expired overlay must not stamp its id onto the decision"
        );

        let events = writer.0.lock().unwrap();
        let expired_events = events
            .iter()
            .filter(|e| e.event_type == "OVERLAY_EXPIRED")
            .count();
        assert_eq!(
            expired_events, 1,
            "OVERLAY_EXPIRED must be emitted exactly once"
        );
    }
}
