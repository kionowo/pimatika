//! What the drift accumulator promises besides its thresholds.
//!
//! The module's own tests cover the rules — L1 on rate, L2 on volume, a burst
//! after steady state, a sustained breach of the absolute floor. Those are the
//! decisions. These are the promises the decisions rest on, none of which was
//! pinned:
//!
//!   - it never blocks the enforcement path, and says what that costs
//!   - it does not grow without bound
//!   - a fresh window does not read as an infinite rate
//!   - a tie between the absolute floor and the workload-relative check goes to
//!     the floor
//!   - this crate escalates to L2 and no further
//!
//! Drift sits on the hot path of a deny-by-default judge. A promise about the
//! hot path that nothing checks is a promise about nothing.

use std::sync::Arc;
use std::thread;

use pimatika_core::drift::{DriftAccumulator, DriftBaseline, JaqLevel, BUCKET_HISTORY};

fn baseline(rate: u64, volume: u64, payload: u64) -> DriftBaseline {
    DriftBaseline {
        max_rate_per_min: rate,
        max_volume_kb_per_min: volume,
        max_payload_kb: payload,
    }
}

// ── It must never block enforcement ─────────────────────────────────────────

#[test]
fn recording_from_many_threads_at_once_never_deadlocks() {
    // `record_allowed` and `check_anomaly` both use `try_lock`, so a contended
    // accumulator drops a sample rather than making a caller wait. The caller
    // is an egress decision: a lock held here would stall the request the judge
    // is deciding on.
    //
    // What this test can prove is that contention resolves — if `try_lock` were
    // swapped for `lock`, a panicking holder would poison it and this would
    // wedge or panic rather than finish.
    let acc = Arc::new(DriftAccumulator::new());
    let mut handles = Vec::new();
    for t in 0..8 {
        let acc = Arc::clone(&acc);
        handles.push(thread::spawn(move || {
            for _ in 0..200 {
                acc.record_allowed("https://api.example.com", 1);
                let _ = acc.check_anomaly("https://api.example.com", &baseline(10, 10, 10));
            }
            t
        }));
    }
    for h in handles {
        h.join()
            .expect("a drift thread panicked — the hot path must not");
    }
}

#[test]
fn contention_costs_samples_not_stalls() {
    // The honest statement of the trade: under contention some records are
    // dropped, so the count is a lower bound, never more than what was offered.
    // A test asserting an exact count here would be asserting that contention
    // never happens, which is not what the code claims.
    let acc = Arc::new(DriftAccumulator::new());
    let offered = 8 * 200u64;
    let mut handles = Vec::new();
    for _ in 0..8 {
        let acc = Arc::clone(&acc);
        handles.push(thread::spawn(move || {
            for _ in 0..200 {
                acc.record_allowed("https://api.example.com", 1);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let seen = acc.debug_request_count("https://api.example.com");
    assert!(
        seen <= offered,
        "recorded {seen} of {offered} offered — more than were made"
    );
    assert!(
        seen > 0,
        "every single record was dropped; the accumulator recorded nothing at all"
    );
}

// ── It must not grow without bound ──────────────────────────────────────────

#[test]
fn an_unknown_target_is_not_created_by_asking_about_it() {
    // `check_anomaly` on a target never seen must not allocate an entry for it.
    // Otherwise every denied destination an attacker probes would add a row, and
    // the accumulator becomes the memory-growth vector it is meant to bound.
    let acc = DriftAccumulator::new();
    for i in 0..1000 {
        let target = format!("https://probe-{i}.example.com");
        assert!(acc.check_anomaly(&target, &baseline(10, 10, 10)).is_none());
        assert_eq!(
            acc.debug_request_count(&target),
            0,
            "asking about a target created state for it"
        );
    }
}

#[test]
// The assertions are on a constant on purpose: the constant IS the guarantee,
// and the test exists so changing it has to be deliberate.
#[allow(clippy::assertions_on_constants)]
fn the_history_bound_is_small_and_declared() {
    // The constant is public and the code trims to it. If it grew silently,
    // memory per destination would grow with it — the reason it exists.
    assert!(
        BUCKET_HISTORY >= 2,
        "a relative baseline needs at least one prior window besides the current"
    );
    assert!(
        BUCKET_HISTORY <= 16,
        "BUCKET_HISTORY is a per-destination memory bound; {BUCKET_HISTORY} is not a bound"
    );
}

// ── A fresh window is not an infinite rate ──────────────────────────────────

#[test]
fn the_first_request_in_a_window_does_not_read_as_an_infinite_rate() {
    // Rate is count divided by elapsed minutes. The first request lands
    // microseconds into its window, so without a floor on the divisor the rate
    // is astronomically large and every workload trips L2 on its first call.
    let acc = DriftAccumulator::new();
    acc.record_allowed("https://api.example.com", 1);

    // A single 1 KB request against a generous baseline must be quiet.
    let p = acc.check_anomaly("https://api.example.com", &baseline(1_000, 1_000, 1_000));
    assert!(
        p.is_none(),
        "one small request tripped the detector: {p:?} — the elapsed-time \
         divisor has no floor, so a fresh window reads as an infinite rate"
    );
}

#[test]
fn an_oversized_payload_is_caught_on_the_very_first_request() {
    // The control for the test above: the quiet path must not be quiet about
    // everything. A payload over the absolute ceiling is a breach immediately,
    // with no history to compare against.
    let acc = DriftAccumulator::new();
    acc.record_allowed("https://api.example.com", 10_000);
    let p = acc.check_anomaly("https://api.example.com", &baseline(1_000, 1_000, 8));
    assert!(
        p.is_some(),
        "a 10 MB payload against an 8 KB ceiling raised nothing"
    );
}

// ── The commercial boundary is a boundary ───────────────────────────────────

#[test]
fn this_crate_escalates_no_further_than_l2() {
    // L3 and L4 live in PimaTika Critical. The comment in drift.rs says "Do NOT add
    // L3/L4 here; they are the commercial differentiator" — which is a rule
    // about the proprietary edition's boundary, enforced until now by nothing but
    // that comment.
    //
    // Adding a variant makes this fail to compile, which is the point: the
    // reminder arrives at the moment of the change, not at review time.
    let all = [JaqLevel::L1, JaqLevel::L2];
    for level in all {
        match level {
            JaqLevel::L1 => assert_eq!(level.as_str(), "L1"),
            JaqLevel::L2 => assert_eq!(level.as_str(), "L2"),
        }
    }
    assert_eq!(
        all.len(),
        2,
        "pimatika-core ships exactly two escalation levels"
    );
}

// ── Severity ordering ───────────────────────────────────────────────────────

#[test]
fn a_volume_breach_outranks_a_rate_breach() {
    // Both can trip at once. L2 (volume) is the more severe and must be the one
    // reported, or a large exfiltration would be described as a chatty client.
    let acc = DriftAccumulator::new();
    for _ in 0..50 {
        acc.record_allowed("https://api.example.com", 500);
    }
    let p = acc
        .check_anomaly("https://api.example.com", &baseline(1, 1, 100_000))
        .expect("50 requests of 500 KB against a baseline of 1/1 must signal");
    assert_eq!(
        p.level,
        JaqLevel::L2,
        "rate and volume both breached; the report named the lesser one: {}",
        p.reason
    );
}
