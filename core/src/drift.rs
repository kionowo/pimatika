//! Async drift accumulator for Pimatika.
//!
//! Tracks per-destination volume/rate after EGRESS_ALLOWED decisions using a
//! rolling time-bucketed window per destination.  Anomalies are computed by
//! comparing the current (active) window against a recent baseline derived
//! from the most recent prior windows — not against lifetime aggregates.
//!
//! The accumulator takes its lock on every call. It used `try_lock()` and
//! skipped on contention, so that it never blocked enforcement: under 16
//! parallel callers that dropped 43% of allowed egress from the count, and
//! with it the detections and the containment built on them — an agent that
//! parallelised its exfiltration went partly unseen. The critical section is
//! a map lookup and three additions.  Detections yield structured `JaqProposal` payloads intended
//! for downstream JAQ L1/L2 proposal ingestion (kill actions are never taken
//! at this layer).

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Duration of a single rolling window, in seconds.
pub const BUCKET_DURATION_SECS: u64 = 60;

/// Maximum number of buckets kept per destination (1 current + N prior
/// buckets used as the recent-baseline source).
pub const BUCKET_HISTORY: usize = 6;

// NOTE: pimatika-core exposes L1 and L2 only. L3 and L4 escalation thresholds
// live in PimaTika Critical (proprietary).
// Do NOT add L3/L4 here; they are the commercial differentiator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum JaqLevel {
    L1,
    L2,
}

impl JaqLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            JaqLevel::L1 => "L1",
            JaqLevel::L2 => "L2",
        }
    }
}

/// Per-window metrics snapshot, normalized per minute where applicable.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub rate_per_min: f64,
    pub volume_kb_per_min: f64,
    pub max_payload_kb: u64,
}

/// Structured JAQ L1/L2 proposal payload.
///
/// This is the machine-consumable contract emitted when drift is detected.
/// It intentionally carries both the observed window and the baseline used
/// for comparison so downstream JAQ consumers do not need to recompute them.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JaqProposal {
    pub level: JaqLevel,
    pub target: String,
    pub reason: String,
    pub baseline: MetricsSnapshot,
    pub observed: MetricsSnapshot,
}

/// Backwards-compatible alias — older call sites referred to the payload
/// as `DriftSignal`.  New code should prefer `JaqProposal`.
pub type DriftSignal = JaqProposal;

/// Static baseline floor.  Used when no prior window history exists yet
/// (e.g. the very first bucket for a destination) to preserve early
/// detection of egregious absolute violations.
#[derive(Debug, Clone, Copy)]
pub struct DriftBaseline {
    pub max_rate_per_min: u64,
    pub max_volume_kb_per_min: u64,
    pub max_payload_kb: u64,
}

#[derive(Debug)]
struct Bucket {
    start: Instant,
    volume_kb: u64,
    request_count: u64,
    max_payload_kb: u64,
}

impl Bucket {
    fn new(start: Instant) -> Self {
        Self {
            start,
            volume_kb: 0,
            request_count: 0,
            max_payload_kb: 0,
        }
    }

    fn elapsed_minutes(&self, now: Instant) -> f64 {
        let secs = now.saturating_duration_since(self.start).as_secs_f64();
        (secs / 60.0).max(1.0 / 60.0)
    }

    fn to_snapshot(&self, now: Instant) -> MetricsSnapshot {
        let minutes = self.elapsed_minutes(now);
        MetricsSnapshot {
            rate_per_min: self.request_count as f64 / minutes,
            volume_kb_per_min: self.volume_kb as f64 / minutes,
            max_payload_kb: self.max_payload_kb,
        }
    }

    fn to_full_minute_snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            rate_per_min: self.request_count as f64,
            volume_kb_per_min: self.volume_kb as f64,
            max_payload_kb: self.max_payload_kb,
        }
    }
}

#[derive(Debug, Default)]
struct TargetState {
    buckets: VecDeque<Bucket>,
}

impl TargetState {
    fn ensure_current_bucket(&mut self, now: Instant) -> &mut Bucket {
        let need_new = match self.buckets.back() {
            None => true,
            Some(b) => {
                now.saturating_duration_since(b.start) >= Duration::from_secs(BUCKET_DURATION_SECS)
            }
        };
        if need_new {
            self.buckets.push_back(Bucket::new(now));
            while self.buckets.len() > BUCKET_HISTORY {
                self.buckets.pop_front();
            }
        }
        self.buckets.back_mut().expect("bucket just pushed")
    }

    /// Average per-minute metrics over all prior (non-current) buckets.
    /// Returns `None` when no prior history exists.
    fn recent_baseline(&self) -> Option<MetricsSnapshot> {
        let n = self.buckets.len();
        if n < 2 {
            return None;
        }
        let priors = self.buckets.iter().take(n - 1);
        let count = (n - 1) as f64;
        let mut rate = 0.0;
        let mut vol = 0.0;
        let mut max_payload: u64 = 0;
        for b in priors {
            let s = b.to_full_minute_snapshot();
            rate += s.rate_per_min;
            vol += s.volume_kb_per_min;
            if s.max_payload_kb > max_payload {
                max_payload = s.max_payload_kb;
            }
        }
        Some(MetricsSnapshot {
            rate_per_min: rate / count,
            volume_kb_per_min: vol / count,
            max_payload_kb: max_payload,
        })
    }
}

// pimatika-core exposes DriftAccumulator with L1/L2 detection.
// L3/L4 escalation and tuned production thresholds live in PimaTika Critical.
pub struct DriftAccumulator {
    inner: Mutex<HashMap<String, TargetState>>,
}

impl Default for DriftAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl DriftAccumulator {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// A panic elsewhere while holding the lock leaves counters that are still
    /// counters: keep counting rather than stop detecting.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, TargetState>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn record_allowed(&self, target: &str, payload_kb: u64) {
        let mut map = self.lock();
        let state = map.entry(target.to_string()).or_default();
        let bucket = state.ensure_current_bucket(Instant::now());
        bucket.volume_kb = bucket.volume_kb.saturating_add(payload_kb);
        bucket.request_count = bucket.request_count.saturating_add(1);
        if payload_kb > bucket.max_payload_kb {
            bucket.max_payload_kb = payload_kb;
        }
    }

    /// Test-only: total request count recorded for `target` across all
    /// retained buckets.  Returns 0 when the target has no entry.
    #[doc(hidden)]
    pub fn debug_request_count(&self, target: &str) -> u64 {
        let map = self.inner.lock().unwrap();
        map.get(target)
            .map(|s| s.buckets.iter().map(|b| b.request_count).sum())
            .unwrap_or(0)
    }

    pub fn check_anomaly(&self, target: &str, baseline: &DriftBaseline) -> Option<JaqProposal> {
        let map = self.lock();
        let state = map.get(target)?;
        let current = state.buckets.back()?;

        // The static floor is an ABSOLUTE ceiling (the configured production
        // threshold). It is evaluated on every check, even once prior-window
        // history exists — otherwise sustained exfiltration silently becomes the
        // recent baseline and the relative check stops firing, so downstream
        // escalation (PimaTika Critical's L4) goes dark for as long as the abuse holds
        // steady. The static-floor snapshot uses extrapolated-per-minute so a
        // partial current window still trips an egregious absolute breach.
        let static_snapshot = MetricsSnapshot {
            rate_per_min: baseline.max_rate_per_min as f64,
            volume_kb_per_min: baseline.max_volume_kb_per_min as f64,
            max_payload_kb: baseline.max_payload_kb,
        };
        let static_observed = current.to_snapshot(Instant::now());
        let static_proposal = Self::evaluate(
            target,
            &static_snapshot,
            baseline.max_payload_kb,
            &static_observed,
        );

        // The relative check (vs the recent-window baseline) catches a burst
        // that is anomalous *for this workload* even while below the absolute
        // floor. Only meaningful once we have ≥2 windows of history; compares
        // raw counts against prior raw counts (apples-to-apples).
        let relative_proposal = match state.recent_baseline() {
            Some(recent) => {
                let observed = current.to_full_minute_snapshot();
                Self::evaluate(target, &recent, baseline.max_payload_kb, &observed)
            }
            None => None,
        };

        // Return the more severe of the two signals (L2 > L1); prefer the
        // absolute-floor breach when the two tie, since it reflects a hard
        // policy ceiling rather than a workload-relative anomaly.
        match (static_proposal, relative_proposal) {
            (Some(s), Some(r)) => {
                if severity(r.level) > severity(s.level) {
                    Some(r)
                } else {
                    Some(s)
                }
            }
            (Some(s), None) => Some(s),
            (None, Some(r)) => Some(r),
            (None, None) => None,
        }
    }

    /// Evaluate one rule set: compare `observed` against a reference snapshot
    /// (`ref_snapshot`) and absolute payload ceiling, returning the highest
    /// proposal it trips (or `None`). Shared by the absolute-floor and
    /// recent-baseline checks so both use identical thresholds.
    fn evaluate(
        target: &str,
        ref_snapshot: &MetricsSnapshot,
        payload_ref: u64,
        observed: &MetricsSnapshot,
    ) -> Option<JaqProposal> {
        let volume_ref = ref_snapshot.volume_kb_per_min;
        let rate_ref = ref_snapshot.rate_per_min;

        let mk = |level: JaqLevel, reason: String| JaqProposal {
            level,
            target: target.to_string(),
            reason,
            baseline: ref_snapshot.clone(),
            observed: observed.clone(),
        };

        if observed.volume_kb_per_min > volume_ref * 2.0 {
            return Some(mk(
                JaqLevel::L2,
                format!(
                    "volume_kb_per_min={:.1} exceeds 2x baseline {:.1}",
                    observed.volume_kb_per_min, volume_ref
                ),
            ));
        }
        if observed.max_payload_kb > payload_ref.saturating_mul(2) {
            return Some(mk(
                JaqLevel::L2,
                format!(
                    "payload_kb={} exceeds 2x baseline {}",
                    observed.max_payload_kb, payload_ref
                ),
            ));
        }
        if observed.rate_per_min > rate_ref {
            return Some(mk(
                JaqLevel::L1,
                format!(
                    "rate_per_min={:.1} exceeds baseline {:.1}",
                    observed.rate_per_min, rate_ref
                ),
            ));
        }
        if observed.volume_kb_per_min > volume_ref {
            return Some(mk(
                JaqLevel::L1,
                format!(
                    "volume_kb_per_min={:.1} exceeds baseline {:.1}",
                    observed.volume_kb_per_min, volume_ref
                ),
            ));
        }
        None
    }
}

/// Numeric severity for proposal comparison (higher = more severe).
fn severity(level: JaqLevel) -> u8 {
    match level {
        JaqLevel::L1 => 1,
        JaqLevel::L2 => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drift_no_signal_within_baseline() {
        let acc = DriftAccumulator::new();
        acc.record_allowed("https://api.example.com", 1);
        let baseline = DriftBaseline {
            max_rate_per_min: 10_000,
            max_volume_kb_per_min: 10_000,
            max_payload_kb: 1024,
        };
        assert!(acc
            .check_anomaly("https://api.example.com", &baseline)
            .is_none());
    }

    #[test]
    fn drift_l1_triggered_on_rate_excess() {
        let acc = DriftAccumulator::new();
        for _ in 0..500 {
            acc.record_allowed("t1", 1);
        }
        let baseline = DriftBaseline {
            max_rate_per_min: 10,
            max_volume_kb_per_min: 10_000_000,
            max_payload_kb: 10_000_000,
        };
        let sig = acc.check_anomaly("t1", &baseline).expect("signal");
        assert_eq!(sig.level, JaqLevel::L1);
        assert!(sig.observed.rate_per_min > sig.baseline.rate_per_min.max(0.0));
    }

    #[test]
    fn drift_l2_triggered_on_volume_excess() {
        let acc = DriftAccumulator::new();
        for _ in 0..10 {
            acc.record_allowed("t2", 10_000);
        }
        let baseline = DriftBaseline {
            max_rate_per_min: 10_000,
            max_volume_kb_per_min: 100,
            max_payload_kb: 10_000_000,
        };
        let sig = acc.check_anomaly("t2", &baseline).expect("signal");
        assert_eq!(sig.level, JaqLevel::L2);
    }

    /// Simulates "burst after steady state": several prior windows of quiet
    /// traffic followed by a sudden burst in the current window.  With a
    /// lifetime-aggregate implementation, the quiet history would dilute the
    /// burst average; with rolling windows + recent baseline the burst is
    /// detected.
    #[test]
    fn drift_burst_after_steady_state_triggers_signal() {
        let acc = DriftAccumulator::new();
        let target = "burst-target";

        // Seed prior windows manually so the test does not need to sleep
        // for minutes.  Each prior bucket represents a quiet 1-req minute.
        {
            let mut map = acc.inner.lock().unwrap();
            let state = map.entry(target.to_string()).or_default();
            let now = Instant::now();
            for i in 0..5u64 {
                let age = Duration::from_secs(BUCKET_DURATION_SECS * (5 - i) + 1);
                let start = now.checked_sub(age).unwrap_or(now);
                let mut b = Bucket::new(start);
                b.request_count = 1;
                b.volume_kb = 1;
                b.max_payload_kb = 1;
                state.buckets.push_back(b);
            }
        }

        // Burst in the current window.
        for _ in 0..200 {
            acc.record_allowed(target, 1);
        }

        let baseline = DriftBaseline {
            // High static floor so only the recent-baseline comparison can
            // trigger the signal.
            max_rate_per_min: 10_000,
            max_volume_kb_per_min: 10_000,
            max_payload_kb: 10_000,
        };
        let sig = acc
            .check_anomaly(target, &baseline)
            .expect("burst must be detected against recent quiet baseline");
        assert!(matches!(sig.level, JaqLevel::L1 | JaqLevel::L2));
        assert!(sig.observed.rate_per_min > sig.baseline.rate_per_min);
        assert!(sig.baseline.rate_per_min > 0.0); // recent-baseline path, not static fallback
    }

    /// Sustained exfiltration: many prior windows ALL well over the absolute
    /// static floor (so the recent-window baseline is itself hot) must KEEP
    /// producing a proposal. This is the case that previously went dark —
    /// once the abuse became the recent baseline the relative check stopped
    /// firing and PimaTika Critical's L4 fell silent. The absolute floor now trips
    /// on every check regardless of the drifted-up baseline.
    #[test]
    fn drift_sustained_over_floor_keeps_signalling() {
        let acc = DriftAccumulator::new();
        let target = "exfil-target";

        // Seed prior windows that are ALL 100 req/min — far over the floor.
        {
            let mut map = acc.inner.lock().unwrap();
            let state = map.entry(target.to_string()).or_default();
            let now = Instant::now();
            for i in 0..5u64 {
                let age = Duration::from_secs(BUCKET_DURATION_SECS * (5 - i) + 1);
                let start = now.checked_sub(age).unwrap_or(now);
                let mut b = Bucket::new(start);
                b.request_count = 100;
                b.volume_kb = 100;
                b.max_payload_kb = 1;
                state.buckets.push_back(b);
            }
        }

        // Current window: same sustained-hot rate as the recent baseline, so
        // the RELATIVE check sees nothing anomalous.
        for _ in 0..100 {
            acc.record_allowed(target, 1);
        }

        // Static floor is LOW — the sustained traffic is 10x over it.
        let baseline = DriftBaseline {
            max_rate_per_min: 10,
            max_volume_kb_per_min: 10,
            max_payload_kb: 1024,
        };
        let sig = acc.check_anomaly(target, &baseline).expect(
            "sustained traffic over the absolute floor must keep signalling even \
             once it becomes the recent baseline",
        );
        // The observed rate carried to PimaTika Critical is the real (hot) rate so
        // its 5x-over-configured-baseline L4 math still works.
        assert!(sig.observed.rate_per_min >= 100.0);
    }

    /// Long-running service: steady traffic across many windows must not
    /// trigger a signal.  With lifetime aggregates this could under- or
    /// over-trigger depending on elapsed time; with rolling windows the
    /// current window stays close to the recent baseline.
    #[test]
    fn drift_long_running_steady_service_no_signal() {
        let acc = DriftAccumulator::new();
        let target = "steady-target";

        {
            let mut map = acc.inner.lock().unwrap();
            let state = map.entry(target.to_string()).or_default();
            let now = Instant::now();
            for i in 0..5u64 {
                let age = Duration::from_secs(BUCKET_DURATION_SECS * (5 - i) + 1);
                let start = now.checked_sub(age).unwrap_or(now);
                let mut b = Bucket::new(start);
                b.request_count = 30;
                b.volume_kb = 30;
                b.max_payload_kb = 1;
                state.buckets.push_back(b);
            }
        }

        // Current window: similar rate to the recent baseline.
        for _ in 0..30 {
            acc.record_allowed(target, 1);
        }

        let baseline = DriftBaseline {
            max_rate_per_min: 10_000,
            max_volume_kb_per_min: 10_000,
            max_payload_kb: 10_000,
        };
        let sig = acc.check_anomaly(target, &baseline);
        assert!(
            sig.is_none(),
            "steady state must not produce a drift proposal, got {:?}",
            sig
        );
    }
}
