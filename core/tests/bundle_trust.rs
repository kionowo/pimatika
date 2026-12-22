//! What a proof bundle must refuse.
//!
//! `bundle.rs` opens with a claim: "The trust anchor is supplied by the CALLER,
//! never taken from inside the bundle — a bundle that vouches for its own anchor
//! proves nothing." Nothing checked it. The two module tests build one honest
//! bundle each and tamper with it twice; every other way a bundle can lie was
//! unmeasured.
//!
//! These tests are written from the attacker's side. Each one produces a bundle
//! that is internally perfect — every signature verifies, the chain is
//! continuous, the checkpoint covers the log — and differs from an honest bundle
//! only in who signed it or what it describes. A verifier that reads its anchor
//! from the bundle accepts every one of them.
//!
//! They also pin the one thing an offline bundle cannot close on its own:
//! rollback to an earlier checkpoint. That case is asserted as ACCEPTED without
//! a pinned head, because the module documents it as a residual. If someone
//! closes it, the test fails and the documentation gets corrected with the code.

use std::path::{Path, PathBuf};

use litatoli_core::evidence_log::{read_entries_raw, AppendOnlyLog};
use litatoli_core::hasher::{Ed25519SigningKey, SigningKey};
use litatoli_core::trust::{
    KeyRegistryPayload, SignedKeyRegistry, SignerKey, REGISTRY_VERSION, ROLE_EVIDENCE, ROLE_PERMIT,
};
use litatoli_core::verify::checkpoint_root;

use pimatika_core::bundle::{
    create_bundle, load_manifest, verify_bundle, BundleReport, BundleTrust,
};
use pimatika_core::permit::WorkloadPermit;

/// The keyed-BLAKE3 key. Shared by everyone here on purpose: the MAC proves
/// nothing to a third party, so an attacker holding it must still fail.
const MAC: [u8; 32] = [0xAA; 32];

const HONEST_PERMIT_SEED: [u8; 32] = [0x0b; 32];
const HONEST_EV_SEED: [u8; 32] = [0x0e; 32];
const ATTACKER_SEED: [u8; 32] = [0x66; 32];

fn pubkey_of(seed: [u8; 32]) -> String {
    Ed25519SigningKey::from_seed(seed).public_key_hex()
}

// ── Building bundles ────────────────────────────────────────────────────────

struct Spec<'a> {
    name: &'a str,
    permit_seed: [u8; 32],
    ev_seed: [u8; 32],
    registry: Option<&'a SignedKeyRegistry>,
    /// Each round appends one `ai_inference` entry followed by a checkpoint
    /// covering everything so far. Two rounds give a log with an EARLIER valid
    /// checkpoint to roll back to.
    rounds: usize,
    model: &'a [u8],
    /// Distinguishes two permits that describe the SAME model — so a test can
    /// isolate the permit-digest binding from the model-digest one.
    service: &'a str,
}

impl<'a> Spec<'a> {
    fn new(name: &'a str) -> Self {
        Spec {
            name,
            permit_seed: HONEST_PERMIT_SEED,
            ev_seed: HONEST_EV_SEED,
            registry: None,
            rounds: 1,
            model: b"fake-model-bytes",
            service: "bundle-trust-test",
        }
    }
    fn signed_by(mut self, permit: [u8; 32], ev: [u8; 32]) -> Self {
        self.permit_seed = permit;
        self.ev_seed = ev;
        self
    }
    fn with_registry(mut self, reg: &'a SignedKeyRegistry) -> Self {
        self.registry = Some(reg);
        self
    }
    fn rounds(mut self, n: usize) -> Self {
        self.rounds = n;
        self
    }
    fn service(mut self, name: &'a str) -> Self {
        self.service = name;
        self
    }
}

/// A built bundle plus everything a caller would have obtained out of band.
struct Fixture {
    work: PathBuf,
    dir: PathBuf,
    permit_pubkey: String,
    evidence_pubkey: String,
    /// `merkle_root` of the terminal checkpoint — what `--expect-head` pins.
    head_merkle: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.work);
    }
}

impl Fixture {
    /// Pin both leaf keys the way an auditor who was handed them would.
    fn honest_leaf_trust(&self) -> BundleTrust {
        BundleTrust::Leaf {
            permit_pubkey: self.permit_pubkey.clone(),
            evidence_pubkey: self.evidence_pubkey.clone(),
        }
    }
    fn evidence(&self) -> PathBuf {
        self.dir.join("evidence.jsonl")
    }
}

fn permit_yaml(model_digest: &str, service: &str, ed: &Ed25519SigningKey) -> String {
    let yaml = format!(
        r#"
permit_version: "0.1"
runtime_identity:
  runtime_type: "onnxruntime"
  runtime_version: "1.x"
  sandbox: "none"
  runtime_digest: "blake3:0"
workload_identity:
  service_name: "{service}"
  code_digest: "blake3:0"
  dependency_digest: "blake3:0"
  config_digest: "blake3:0"
  model_digest: "{model_digest}"
policy_identity:
  permit_digest: "unsigned"
  signer_id: "test"
  trust_anchor: "test"
  signature: "unsigned"
component_scope:
  owner: "t"
  environment: "test"
  trust_tier: 1
  criticality: "high"
intent_profile:
  usage_contracts:
    - name: "t"
      target: "https://x.example"
      purpose: "fleet_evidence"
      data_class: "telemetry"
      allowed_methods: ["POST"]
      max_payload_kb: 8
runtime_capabilities:
  network_egress:
    default_policy: "DENY"
attestation_proof:
  muundo_digest: "blake3:0"
  merkle_root: "blake3:0"
  evidence_ref: "t"
  signed_at: "1970-01-01T00:00:00Z"
"#
    );
    WorkloadPermit::sign_yaml(&yaml, &SigningKey::from_bytes(MAC), Some(ed)).unwrap()
}

fn build(spec: Spec<'_>) -> Fixture {
    let work = std::env::temp_dir().join(format!("pimatika_bundle_trust_{}", spec.name));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();

    let model_path = work.join("model.bin");
    std::fs::write(&model_path, spec.model).unwrap();
    let model_digest = format!("blake3:{}", blake3::hash(spec.model).to_hex());

    let permit_ed = Ed25519SigningKey::from_seed(spec.permit_seed);
    let permit_path = work.join("permit.yaml");
    std::fs::write(
        &permit_path,
        permit_yaml(&model_digest, spec.service, &permit_ed),
    )
    .unwrap();
    let permit_digest = WorkloadPermit::load_and_verify(
        &std::fs::read_to_string(&permit_path).unwrap(),
        &SigningKey::from_bytes(MAC),
    )
    .unwrap()
    .permit_digest()
    .to_string();

    let ev_path = work.join("evidence.jsonl");
    {
        let mut log = AppendOnlyLog::open_with_keys(
            &ev_path,
            SigningKey::from_bytes(MAC),
            Some(Ed25519SigningKey::from_seed(spec.ev_seed)),
        )
        .unwrap();
        let seal = |log: &mut AppendOnlyLog| {
            let entries = log.read_entries();
            let root = checkpoint_root(&entries);
            let through_seq = entries.last().map(|e| e.seq).unwrap_or(0);
            log.append_evidence(
                "checkpoint",
                serde_json::json!({
                    "merkle_root": root,
                    "through_seq": through_seq,
                    "entry_count": entries.len() as u64,
                }),
            )
            .unwrap();
        };
        for i in 0..spec.rounds {
            log.append_evidence(
                "ai_inference",
                serde_json::json!({
                    "permit_digest": permit_digest,
                    "model_digest": model_digest,
                    "input_hash": format!("blake3:in{i}"),
                    "output_hash": format!("blake3:out{i}"),
                    "output_summary": {},
                    "latency_ms": 1.0
                }),
            )
            .unwrap();
            seal(&mut log);
        }
        // A log with no inference at all still ends with a checkpoint: the
        // bundle must be rejected for having nothing to prove, not for being
        // structurally broken.
        if spec.rounds == 0 {
            seal(&mut log);
        }
    }

    let reg_path = spec.registry.map(|reg| {
        let p = work.join("registry.json");
        std::fs::write(&p, serde_json::to_string(reg).unwrap()).unwrap();
        p
    });

    let dir = work.join("bundle");
    create_bundle(
        &dir,
        &permit_path,
        &ev_path,
        reg_path.as_deref(),
        Some(&model_path),
        "2026-08-04T00:00:00Z".into(),
    )
    .unwrap();

    let head_merkle = read_entries_raw(&dir.join("evidence.jsonl"))
        .unwrap()
        .last()
        .and_then(|e| e.payload.get("merkle_root").and_then(|v| v.as_str()))
        .unwrap_or_default()
        .to_string();

    Fixture {
        work,
        dir,
        permit_pubkey: permit_ed.public_key_hex(),
        evidence_pubkey: pubkey_of(spec.ev_seed),
        head_merkle,
    }
}

fn registry_signed_by(
    root: &Ed25519SigningKey,
    permit_pubkey: &str,
    evidence_pubkey: &str,
) -> SignedKeyRegistry {
    let key = |pubkey: &str, role: &str| SignerKey {
        pubkey: pubkey.to_string(),
        role: role.to_string(),
        not_before: "2020-01-01T00:00:00Z".to_string(),
        not_after: None,
        revoked_at: None,
    };
    SignedKeyRegistry::sign(
        KeyRegistryPayload {
            registry_version: REGISTRY_VERSION.to_string(),
            root_pubkey: root.public_key_hex(),
            issued_at: "2020-01-01T00:00:00Z".to_string(),
            keys: vec![
                key(permit_pubkey, ROLE_PERMIT),
                key(evidence_pubkey, ROLE_EVIDENCE),
            ],
        },
        root,
    )
    .unwrap()
}

// ── Reading a report ────────────────────────────────────────────────────────

#[track_caller]
fn check(report: &BundleReport, name: &str) -> bool {
    report
        .checks
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| {
            panic!(
                "no '{name}' check in the report; it ran {:?}",
                report.checks.iter().map(|c| &c.name).collect::<Vec<_>>()
            )
        })
        .ok
}

#[track_caller]
fn detail(report: &BundleReport, name: &str) -> String {
    report
        .checks
        .iter()
        .find(|c| c.name == name)
        .map(|c| c.detail.to_string())
        .unwrap_or_default()
}

/// Overwrite one line of the bundle's evidence log, keeping every other byte.
fn rewrite_line(path: &Path, index: usize, f: impl Fn(String) -> String) {
    let mut lines: Vec<String> = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    lines[index] = f(lines[index].clone());
    std::fs::write(path, lines.join("\n") + "\n").unwrap();
}

// ── The anchor comes from the caller ────────────────────────────────────────

#[test]
fn a_bundle_signed_by_the_wrong_key_is_refused_however_consistent_it_is() {
    // The attacker signs a whole bundle with their own key. The permit embeds
    // THEIR public key, the signature verifies against it, the chain is theirs
    // end to end. Nothing inside the bundle is wrong; the bundle is simply not
    // the one the auditor was told to expect.
    let forged = build(Spec::new("forged").signed_by(ATTACKER_SEED, ATTACKER_SEED));

    // Sanity: it verifies perfectly against its own key. That is what makes it
    // dangerous — a verifier reading the anchor out of the permit would stop here.
    let self_vouched = verify_bundle(&forged.dir, &forged.honest_leaf_trust(), None).unwrap();
    assert!(
        self_vouched.ok,
        "the forged bundle is not self-consistent, so the test proves nothing: {:#?}",
        self_vouched.checks
    );

    // The auditor pins the keys they were given out of band.
    let report = verify_bundle(
        &forged.dir,
        &BundleTrust::Leaf {
            permit_pubkey: pubkey_of(HONEST_PERMIT_SEED),
            evidence_pubkey: pubkey_of(HONEST_EV_SEED),
        },
        None,
    )
    .unwrap();
    assert!(!report.ok, "a bundle signed by an unknown key was accepted");
    assert!(
        !check(&report, "permit"),
        "the permit check trusted the key the permit names for itself"
    );
    assert!(
        !check(&report, "chain"),
        "the chain check trusted the key the entries name for themselves"
    );
}

#[test]
fn a_registry_signed_by_the_attackers_own_root_is_not_a_registry() {
    // Root mode's whole point: the bundle carries the key list. So the attacker
    // ships a key list of their own, signed by a root they control, authorizing
    // the keys they used. Every internal check passes. Only the pinned root —
    // which never came from the bundle — separates it from the real thing.
    let attacker_root = Ed25519SigningKey::from_seed([0x99; 32]);
    let forged_registry = registry_signed_by(
        &attacker_root,
        &pubkey_of(ATTACKER_SEED),
        &pubkey_of(ATTACKER_SEED),
    );
    let fx = build(
        Spec::new("forged_registry")
            .signed_by(ATTACKER_SEED, ATTACKER_SEED)
            .with_registry(&forged_registry),
    );

    // Against the attacker's root it is a flawless bundle.
    assert!(
        verify_bundle(
            &fx.dir,
            &BundleTrust::Root(attacker_root.public_key_hex()),
            None
        )
        .unwrap()
        .ok,
        "the forged root-mode bundle is not self-consistent, so the test proves nothing"
    );

    let real_root = Ed25519SigningKey::from_seed([0x01; 32]).public_key_hex();
    let report = verify_bundle(&fx.dir, &BundleTrust::Root(real_root), None).unwrap();
    assert!(
        !report.ok,
        "a registry signed by an unknown root was accepted"
    );
    assert!(!check(&report, "registry"));
    // The registry gates everything after it, so verification stops there. A
    // report that went on to say "permit: ok" would be describing keys it has no
    // reason to believe in.
    assert_eq!(
        report.checks.len(),
        1,
        "verification continued past an untrusted registry: {:#?}",
        report.checks
    );
}

#[test]
fn root_mode_refuses_a_bundle_that_carries_no_registry() {
    // Fail-closed on absence. Falling back to leaf behaviour here would let a
    // bundle downgrade the caller's chosen trust model by omitting a file.
    let fx = build(Spec::new("no_registry"));
    let root = Ed25519SigningKey::from_seed([0x01; 32]).public_key_hex();
    let report = verify_bundle(&fx.dir, &BundleTrust::Root(root), None).unwrap();
    assert!(
        !report.ok,
        "root mode accepted a bundle with no key registry"
    );
    assert!(!check(&report, "registry"));
}

#[test]
fn one_failed_check_condemns_the_whole_report() {
    // `BundleReport::push` clears `ok` and never restores it. If it assigned
    // instead of clearing, a bundle whose LAST check passes would report ok
    // while an earlier check failed — the worst possible failure mode for a
    // verifier, because the summary line would say yes.
    let fx = build(Spec::new("sticky"));
    let report = verify_bundle(
        &fx.dir,
        &BundleTrust::Leaf {
            permit_pubkey: pubkey_of(ATTACKER_SEED), // only the permit pin is wrong
            evidence_pubkey: fx.evidence_pubkey.clone(),
        },
        None,
    )
    .unwrap();

    assert!(
        !check(&report, "permit"),
        "the wrong permit pin was accepted"
    );
    assert!(
        check(&report, "chain"),
        "the chain should still be fine: {}",
        detail(&report, "chain")
    );
    assert!(
        check(&report, "head_checkpoint"),
        "the head checkpoint should still be fine"
    );
    assert!(
        !report.ok,
        "checks after the failure reset the verdict to ok — the report says yes while 'permit' says no"
    );
}

// ── Each check fails closed on its own ──────────────────────────────────────

#[test]
fn a_single_edited_byte_in_the_log_fails_the_chain() {
    // Change one field of one entry's payload. The stored hashes and the
    // checkpoint still line up — only the Ed25519 signature over the entry
    // no longer does.
    let fx = build(Spec::new("edited_entry"));
    rewrite_line(&fx.evidence(), 0, |l| {
        l.replace("blake3:in0", "blake3:in-tampered")
    });

    let report = verify_bundle(&fx.dir, &fx.honest_leaf_trust(), None).unwrap();
    assert!(!report.ok, "an edited evidence entry was accepted");
    assert!(
        !check(&report, "chain"),
        "the edit did not break the chain check"
    );
}

#[test]
fn evidence_signed_by_an_untrusted_key_fails_even_with_a_valid_permit() {
    // The permit is genuine; the log that is supposed to back it was written by
    // someone else. Whoever signs the evidence is as load-bearing as whoever
    // signs the manifest of intent.
    let fx = build(Spec::new("other_ev_key").signed_by(HONEST_PERMIT_SEED, ATTACKER_SEED));
    let report = verify_bundle(
        &fx.dir,
        &BundleTrust::Leaf {
            permit_pubkey: pubkey_of(HONEST_PERMIT_SEED),
            evidence_pubkey: pubkey_of(HONEST_EV_SEED),
        },
        None,
    )
    .unwrap();
    assert!(
        check(&report, "permit"),
        "the genuine permit was rejected: {}",
        detail(&report, "permit")
    );
    assert!(
        !check(&report, "chain"),
        "evidence from an unpinned key was accepted"
    );
    assert!(!report.ok);
}

#[test]
fn a_valid_log_about_a_different_workload_does_not_back_this_permit() {
    // Both halves are authentic and signed by the right keys — they just do not
    // belong together. This is the cheapest real attack on a bundle: keep your
    // own signatures, swap in the evidence of a run that went well.
    //
    // The two workloads run the SAME model, so the model digest matches
    // everywhere and only the permit digest recorded in each entry can tell them
    // apart. That isolates the binding under test.
    let mine = build(Spec::new("swap_mine").service("the-audited-service"));
    let other = build(Spec::new("swap_other").service("some-other-service"));
    std::fs::copy(other.evidence(), mine.evidence()).unwrap();

    let report = verify_bundle(&mine.dir, &mine.honest_leaf_trust(), None).unwrap();
    assert!(
        check(&report, "chain"),
        "the swapped log is genuinely signed; the chain check should pass: {}",
        detail(&report, "chain")
    );
    assert!(
        !check(&report, "cross_anchor"),
        "a log describing another permit was accepted as this bundle's evidence: {}",
        detail(&report, "cross_anchor")
    );
    assert!(!report.ok);
}

#[test]
fn a_bundle_with_no_inference_entries_proves_nothing() {
    // An empty-but-perfect log must not read as "all clear". Absence of
    // evidence is the easiest thing to produce, so it has to be the loudest
    // thing to reject.
    let fx = build(Spec::new("no_inference").rounds(0));
    let report = verify_bundle(&fx.dir, &fx.honest_leaf_trust(), None).unwrap();
    assert!(
        check(&report, "chain"),
        "the empty log is structurally fine: {}",
        detail(&report, "chain")
    );
    assert!(
        !check(&report, "cross_anchor"),
        "a bundle containing no ai_inference entry verified as good"
    );
    assert!(!report.ok);
}

#[test]
fn the_manifest_cannot_name_a_model_the_permit_never_declared() {
    // The manifest is the only unsigned file in the bundle, so it is the first
    // thing an attacker edits. Its model_digest is cross-checked against the
    // signed permit, the entries, and the artifact on disk.
    let fx = build(Spec::new("manifest_lie"));
    let manifest_path = fx.dir.join("manifest.json");
    let text = std::fs::read_to_string(&manifest_path).unwrap();
    let mut json: serde_json::Value = serde_json::from_str(&text).unwrap();
    json["model_digest"] = serde_json::json!("blake3:0000000000000000");
    std::fs::write(&manifest_path, serde_json::to_string_pretty(&json).unwrap()).unwrap();

    let report = verify_bundle(&fx.dir, &fx.honest_leaf_trust(), None).unwrap();
    assert!(
        !check(&report, "cross_anchor"),
        "an edited manifest.model_digest went unnoticed"
    );
    assert!(!report.ok);
}

#[test]
fn a_manifest_from_an_unknown_bundle_version_is_refused_before_anything_else() {
    // Forward-compatibility fails closed: a future bundle format may attach
    // meaning to fields this verifier ignores, so it must decline to judge it
    // rather than judge it partially.
    let fx = build(Spec::new("future_version"));
    let manifest_path = fx.dir.join("manifest.json");
    let mut json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    json["bundle_version"] = serde_json::json!("2");
    std::fs::write(&manifest_path, serde_json::to_string_pretty(&json).unwrap()).unwrap();

    assert!(
        load_manifest(&fx.dir).is_err(),
        "a bundle_version this verifier does not implement was loaded anyway"
    );
    assert!(
        verify_bundle(&fx.dir, &fx.honest_leaf_trust(), None).is_err(),
        "verification proceeded on an unknown bundle version"
    );
}

// ── Rollback: the residual, and the pin that closes it ──────────────────────

#[test]
fn rollback_to_an_earlier_checkpoint_survives_an_unpinned_verification() {
    // This test asserts a WEAKNESS, deliberately. Truncating the log back to a
    // previous checkpoint leaves a bundle that is complete and consistent by
    // every offline measure: the chain is continuous, the terminal entry is a
    // checkpoint, and that checkpoint covers exactly the entries still present.
    // Nothing inside the bundle records that more had happened.
    //
    // The module says so ("Without --expect-head, this residual stands"). Now
    // the claim is measured: if this ever fails, the gap was closed and the
    // documentation needs to say so.
    let fx = build(Spec::new("rollback").rounds(2));
    let lines: Vec<String> = std::fs::read_to_string(fx.evidence())
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        lines.len(),
        4,
        "expected inference, checkpoint, inference, checkpoint"
    );
    std::fs::write(fx.evidence(), lines[..2].join("\n") + "\n").unwrap();

    let report = verify_bundle(&fx.dir, &fx.honest_leaf_trust(), None).unwrap();
    assert!(
        report.ok,
        "the rolled-back bundle was rejected offline. If that is intentional, this \
         residual is closed and the note in bundle.rs about --expect-head is stale: {:#?}",
        report.checks
    );
}

#[test]
fn pinning_the_head_merkle_root_catches_the_rollback() {
    // The same truncation, against a caller who knows what the head should be.
    // The pinned value is out-of-band data — the counterpart of the pinned key:
    // the bundle cannot supply what it is being measured against.
    let fx = build(Spec::new("rollback_pinned").rounds(2));
    let real_head = fx.head_merkle.clone();
    let lines: Vec<String> = std::fs::read_to_string(fx.evidence())
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    std::fs::write(fx.evidence(), lines[..2].join("\n") + "\n").unwrap();

    let report = verify_bundle(&fx.dir, &fx.honest_leaf_trust(), Some(&real_head)).unwrap();
    assert!(!report.ok, "the pinned head did not reject a truncated log");
    assert!(
        !check(&report, "head_checkpoint"),
        "the rollback was not attributed to the head checkpoint: {:#?}",
        report.checks
    );
}

#[test]
fn a_pinned_head_that_matches_is_accepted() {
    // The control. A pin that rejects everything would pass the test above
    // while making the option useless.
    let fx = build(Spec::new("head_ok").rounds(2));
    let head = fx.head_merkle.clone();
    assert!(
        !head.is_empty(),
        "the terminal checkpoint carries no merkle_root"
    );
    let report = verify_bundle(&fx.dir, &fx.honest_leaf_trust(), Some(&head)).unwrap();
    assert!(
        report.ok,
        "an intact bundle was rejected by its own head pin: {:#?}",
        report.checks
    );
}
