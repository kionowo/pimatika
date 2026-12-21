//! What the evidence writer must guarantee about the file it leaves behind.
//!
//! The enforcer's own tests use mock writers, so they prove the enforcer's
//! logic and nothing about the log on disk. The two tests in `evidence_writer`
//! check that two entries were appended and that a drift event appears. The
//! guarantees the module claims in its doc comment — a `Mutex` "so that
//! `Enforcer` can write from multiple threads", entries that are "chain-linked,
//! BLAKE3-signed" — were never exercised.
//!
//! The log is the deliverable. If it can lose an entry under concurrency,
//! restart its numbering after a process restart, or accept an edit without
//! complaint, then every decision the enforcer got right is unprovable
//! afterwards.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

use litatoli_core::evidence_log::{
    read_entries_raw, verify_entry_signature_with_key, AppendOnlyLog, LogKeys,
};
use litatoli_core::hasher::SigningKey;

use pimatika_core::enforcer::EvidenceWriter;
use pimatika_core::types::{DecisionReason, EgressDecision};
use pimatika_core::LitatoliEvidenceWriter;

const KEY: [u8; 32] = [0xCC; 32];

fn key() -> SigningKey {
    SigningKey::from_bytes(KEY)
}

/// A temp directory that removes itself, so a failing test cannot leave state
/// behind that makes the NEXT run pass for the wrong reason.
struct Work(PathBuf);

impl Work {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("pimatika_evidence_{name}"));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Work(d)
    }
    fn log(&self) -> PathBuf {
        self.0.join("pimatika.jsonl")
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn decision(event_type: &str, request_id: &str, reason: Option<DecisionReason>) -> EgressDecision {
    EgressDecision {
        event_type: event_type.into(),
        timestamp: "2026-08-04T00:00:00Z".into(),
        workload: "w".into(),
        target: "https://api.example.com".into(),
        method: "GET".into(),
        payload_kb: 1,
        data_class: Some("public".into()),
        permit_digest: "blake3:abc".into(),
        overlay_id: None,
        decision_reason: reason,
        decision_detail: "detail".into(),
        request_id: request_id.into(),
        request_id_missing_warning: false,
        run_id: String::new(),
        idempotency_key: format!("idem-{request_id}"),
        event_id: format!("evt-{request_id}"),
        purpose: "fetch".into(),
    }
}

/// Check the two structural invariants of an append-only chain: strictly
/// increasing 1-based sequence, and every entry pointing at the previous
/// entry's signature.
#[track_caller]
fn assert_unbroken_chain(path: &Path, expected_len: usize) {
    let entries = read_entries_raw(path).expect("the log must be readable");
    assert_eq!(
        entries.len(),
        expected_len,
        "the log holds {} entries, not the {expected_len} that were written",
        entries.len()
    );
    for (i, e) in entries.iter().enumerate() {
        assert_eq!(
            e.seq,
            (i as u64) + 1,
            "entry at position {i} carries seq {} — a gap or a repeat means a lost write",
            e.seq
        );
        match i {
            0 => assert!(
                e.prev_hash.is_none(),
                "the first entry links to something before it"
            ),
            _ => assert_eq!(
                e.prev_hash.as_deref(),
                entries[i - 1].mac(),
                "entry {} does not link to entry {}; the chain is cut there",
                i + 1,
                i
            ),
        }
        assert!(
            verify_entry_signature_with_key(e, &LogKeys::default_mac(key())),
            "entry {} does not verify under the writer's key",
            i + 1
        );
    }
}

// ── The file it leaves behind ───────────────────────────────────────────────

#[test]
fn every_entry_it_writes_is_signed_and_linked() {
    let work = Work::new("chain");
    let writer = LitatoliEvidenceWriter::new_with_key(&work.log(), key()).unwrap();
    for i in 0..5 {
        writer
            .write(&decision("EGRESS_ALLOWED", &i.to_string(), None))
            .unwrap();
    }
    drop(writer);
    assert_unbroken_chain(&work.log(), 5);
}

#[test]
fn one_edited_character_makes_its_entry_stop_verifying() {
    // The point of signing each entry: an auditor can name WHICH record was
    // touched, not merely that the file changed. Without that, a tampered log
    // is indistinguishable from a corrupted one.
    let work = Work::new("tamper");
    let writer = LitatoliEvidenceWriter::new_with_key(&work.log(), key()).unwrap();
    for i in 0..3 {
        writer
            .write(&decision("EGRESS_ALLOWED", &i.to_string(), None))
            .unwrap();
    }
    drop(writer);

    let text = std::fs::read_to_string(work.log()).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    lines[1] = lines[1].replace("\"payload_kb\":1", "\"payload_kb\":9999");
    std::fs::write(work.log(), lines.join("\n") + "\n").unwrap();

    let entries = read_entries_raw(&work.log()).unwrap();
    let verified: Vec<bool> = entries
        .iter()
        .map(|e| verify_entry_signature_with_key(e, &LogKeys::default_mac(key())))
        .collect();
    assert_eq!(
        verified,
        vec![true, false, true],
        "an edit to the second record was not localised to it: {verified:?}"
    );
}

#[test]
fn a_denied_decision_is_recorded_as_fully_as_an_allowed_one() {
    // A log of successes only would be worse than no log: it would look
    // complete while hiding every attempt that was blocked, which is the part
    // an investigation needs.
    let work = Work::new("denied");
    let writer = LitatoliEvidenceWriter::new_with_key(&work.log(), key()).unwrap();
    writer
        .write(&decision(
            "EGRESS_DENIED",
            "d1",
            Some(DecisionReason::TargetNotInUsageContracts),
        ))
        .unwrap();
    drop(writer);

    let entries = read_entries_raw(&work.log()).unwrap();
    assert_eq!(entries.len(), 1, "the denial was not written at all");
    let e = &entries[0];
    assert_eq!(e.evidence_type, "PIMATIKA_EGRESS_DECISION");
    assert_eq!(
        e.payload.get("event_type").and_then(|v| v.as_str()),
        Some("EGRESS_DENIED"),
        "the record does not say the egress was denied"
    );
    assert_eq!(
        e.payload.get("decision_reason").and_then(|v| v.as_str()),
        Some("TARGET_NOT_IN_USAGE_CONTRACTS"),
        "the record does not say WHY it was denied: {}",
        e.payload
    );
}

#[test]
fn a_drift_signal_keeps_its_own_evidence_type() {
    // Drift is detected after the fact, on a different clock from the decision
    // it follows. Filing it under the decision type would make "show me every
    // egress decision" return records that were never decisions, and force
    // every consumer to re-parse payloads to tell them apart.
    let work = Work::new("types");
    let writer = LitatoliEvidenceWriter::new_with_key(&work.log(), key()).unwrap();
    writer
        .write(&decision("EGRESS_ALLOWED", "a", None))
        .unwrap();
    writer
        .write(&decision("ASYNC_DRIFT_DETECTED", "b", None))
        .unwrap();
    writer.write(&decision("EGRESS_DENIED", "c", None)).unwrap();
    drop(writer);

    let types: Vec<String> = read_entries_raw(&work.log())
        .unwrap()
        .iter()
        .map(|e| e.evidence_type.clone())
        .collect();
    assert_eq!(
        types,
        vec![
            "PIMATIKA_EGRESS_DECISION",
            "ASYNC_DRIFT_DETECTED",
            "PIMATIKA_EGRESS_DECISION"
        ],
        "evidence types are not what a consumer would filter on"
    );
}

// ── Under concurrency, and across a restart ─────────────────────────────────

#[test]
fn concurrent_writes_lose_nothing_and_break_nothing() {
    // The module doc gives the Mutex a purpose: "so that `Enforcer` can write
    // chain-linked, BLAKE3-signed evidence entries from multiple threads". A
    // hash chain is order-dependent, so two writers racing would not merely
    // interleave — they would produce entries whose prev_hash points at a
    // record that is no longer the previous one.
    //
    // Unlike the drift accumulator, this path may NOT drop samples under
    // contention: a missing evidence record is a missing audit record.
    let work = Work::new("threads");
    let writer = Arc::new(LitatoliEvidenceWriter::new_with_key(&work.log(), key()).unwrap());

    let threads = 8;
    let per_thread = 25;
    let mut handles = Vec::new();
    for t in 0..threads {
        let writer = Arc::clone(&writer);
        handles.push(thread::spawn(move || {
            for i in 0..per_thread {
                writer
                    .write(&decision("EGRESS_ALLOWED", &format!("{t}-{i}"), None))
                    .expect("a concurrent write was refused");
            }
        }));
    }
    for h in handles {
        h.join().expect("a writer thread panicked");
    }
    drop(writer);

    assert_unbroken_chain(&work.log(), threads * per_thread);

    // Every request that was written is present exactly once.
    let entries = read_entries_raw(&work.log()).unwrap();
    let mut ids: Vec<String> = entries
        .iter()
        .filter_map(|e| {
            e.payload
                .get("request_id")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .collect();
    ids.sort();
    ids.dedup();
    assert_eq!(
        ids.len(),
        threads * per_thread,
        "{} distinct request_ids survived out of {}",
        ids.len(),
        threads * per_thread
    );
}

#[test]
fn reopening_the_log_continues_the_chain_instead_of_restarting_it() {
    // A restart is the ordinary case, not the exception. If the writer began a
    // new chain at seq 1 on reopen, the log would contain two chains and a
    // verifier walking it would report the restart as tampering — or worse,
    // an attacker could truncate everything before the restart and leave
    // something that still verifies.
    let work = Work::new("reopen");
    {
        let writer = LitatoliEvidenceWriter::new_with_key(&work.log(), key()).unwrap();
        writer
            .write(&decision("EGRESS_ALLOWED", "before-1", None))
            .unwrap();
        writer
            .write(&decision("EGRESS_ALLOWED", "before-2", None))
            .unwrap();
    }
    {
        let writer = LitatoliEvidenceWriter::new_with_key(&work.log(), key()).unwrap();
        writer
            .write(&decision("EGRESS_ALLOWED", "after-1", None))
            .unwrap();
    }

    assert_unbroken_chain(&work.log(), 3);
    let ids: Vec<String> = read_entries_raw(&work.log())
        .unwrap()
        .iter()
        .map(|e| e.payload["request_id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        ids,
        vec!["before-1", "before-2", "after-1"],
        "reopening the log did not append after what was already there"
    );
}

#[test]
fn the_log_a_writer_produces_is_readable_by_a_plain_litatoli_reader() {
    // Pimatika writes the log; auditors read it with litatoli's own tooling.
    // If the writer ever wrapped or nested the payload, everything above would
    // still pass and every external reader would break.
    let work = Work::new("interop");
    let writer = LitatoliEvidenceWriter::new_with_key(&work.log(), key()).unwrap();
    writer
        .write(&decision("EGRESS_ALLOWED", "r1", None))
        .unwrap();
    drop(writer);

    let log = AppendOnlyLog::open_with_key(&work.log(), key()).unwrap();
    let entries = log.read_entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].payload.get("target").and_then(|v| v.as_str()),
        Some("https://api.example.com"),
        "the decision fields are not at the top level of the payload: {}",
        entries[0].payload
    );
}

// ── The posture it declares ─────────────────────────────────────────────────

#[test]
fn this_writer_declares_itself_audit_grade() {
    // `is_strict()` is what makes the enforcer downgrade an allowed egress to
    // a denial when the record cannot be persisted. The trait defaults it to
    // false, so the production writer overriding it is the only thing standing
    // between "audited" and "audited when convenient".
    let work = Work::new("strict");
    let writer = LitatoliEvidenceWriter::new_with_key(&work.log(), key()).unwrap();
    assert!(
        writer.is_strict(),
        "the production evidence writer is not strict: an allowed egress whose \
         evidence cannot be written would proceed unrecorded"
    );
}

#[test]
fn the_run_id_is_sealed_into_the_chain_payload() {
    // The join key across naZelo, PimaTika and the Litatoli chain (ADR-0005,
    // nazelo-critical). An auditor asks "everything for this run"; the run_id must
    // be readable in the SEALED entry, not merely live in the enforcer's memory.
    // It rides in the payload (the whole decision is serialised), so it is
    // queryable without a dedicated chain-level field.
    let work = Work::new("run_id_sealed");
    let writer = LitatoliEvidenceWriter::new_with_key(&work.log(), key()).unwrap();

    let mut allowed = decision("EGRESS_ALLOWED", "a1", None);
    allowed.run_id = "run-42".into();
    writer.write(&allowed).unwrap();

    // A blocked egress of the SAME run must carry the same key — an auditor
    // needs the refusals, not just the allows.
    let mut blocked = decision(
        "EGRESS_DENIED",
        "d1",
        Some(DecisionReason::TargetNotInUsageContracts),
    );
    blocked.run_id = "run-42".into();
    writer.write(&blocked).unwrap();
    drop(writer);

    let entries = read_entries_raw(&work.log()).unwrap();
    assert_eq!(entries.len(), 2);
    for e in &entries {
        assert_eq!(
            e.payload.get("run_id").and_then(|v| v.as_str()),
            Some("run-42"),
            "an auditor querying the chain by run_id must find every decision of the run: {}",
            e.payload
        );
    }
}
