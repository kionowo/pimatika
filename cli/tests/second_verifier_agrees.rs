//! The Rust verifier and the Python one must reach the same verdict.
//!
//! `tools/verify_bundle.py` is a deliberate second implementation: 928 lines
//! that re-verify a bundle with no litatoli and no pimatika code, so an auditor
//! does not have to trust the tooling that produced the evidence. Its own
//! docstring says "if the CLI and this script disagree on a genuine bundle,
//! that is a bug".
//!
//! Nothing checked that. Two verifiers that were never compared are one
//! verifier and one unverified claim — and the failure mode is silent in the
//! worst direction: the Python script accepting something the Rust one rejects
//! is exactly the tool an auditor would be holding.
//!
//! So each case below is verified twice, through both public interfaces, and
//! the two verdicts are compared per check — not only overall. A pair that
//! agrees on "bad" for different reasons is still a disagreement about what the
//! format means.

use std::path::{Path, PathBuf};
use std::process::Command;

use litatoli_core::evidence_log::AppendOnlyLog;
use litatoli_core::hasher::{Ed25519SigningKey, SigningKey};
use litatoli_core::trust::{
    KeyRegistryPayload, SignedKeyRegistry, SignerKey, REGISTRY_VERSION, ROLE_EVIDENCE, ROLE_PERMIT,
};
use litatoli_core::verify::checkpoint_root;
use pimatika_core::WorkloadPermit;

const MAC: [u8; 32] = [0xAA; 32];
const ROOT_SEED: [u8; 32] = [0x01; 32];
const PERMIT_SEED: [u8; 32] = [0x0b; 32];
const EV_SEED: [u8; 32] = [0x0e; 32];

/// The independent verifier, as an auditor would invoke it.
fn python_verifier() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("tools")
        .join("verify_bundle.py")
}

/// Refuse to be silent about not having run. A skipped differential test looks
/// exactly like a passing one in the summary, and this is the test whose whole
/// value is that it ran.
fn require_python() {
    let out = Command::new("python3")
        .args(["-c", "import blake3, cryptography, yaml"])
        .output();
    let ok = matches!(&out, Ok(o) if o.status.success());
    assert!(
        ok,
        "the independent verifier cannot run, so this comparison proves nothing.\n\
         Install its dependencies:  pip install blake3 cryptography pyyaml\n\
         (python3 said: {})",
        out.map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
            .unwrap_or_else(|e| e.to_string())
    );
    assert!(
        python_verifier().exists(),
        "tools/verify_bundle.py is missing at {}",
        python_verifier().display()
    );
}

struct Work(PathBuf);

impl Work {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("pimatika_xverify_{name}"));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Work(d)
    }
    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What both verifiers must agree on: the overall verdict, and which checks
/// failed.
#[derive(Debug, PartialEq, Eq)]
struct Verdict {
    ok: bool,
    failed: Vec<String>,
}

fn rust_verdict(bundle: &Path, root: &str, expect_head: Option<&str>) -> Verdict {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pimatika-cli"));
    c.env_remove("LITATOLI_SIGNING_KEY")
        .env_remove("LITATOLI_ED25519_KEY")
        .arg("verify-bundle")
        .arg("--bundle")
        .arg(bundle)
        .args(["--trust-anchor", root]);
    if let Some(h) = expect_head {
        c.args(["--expect-head", h]);
    }
    let out = c.output().expect("run pimatika-cli");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let report: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("pimatika-cli stdout is not JSON ({e}): {stdout}"));
    let mut failed: Vec<String> = report["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .filter(|c| c["ok"] == serde_json::json!(false))
        .map(|c| c["name"].as_str().unwrap().to_string())
        .collect();
    failed.sort();
    // The exit code must track the verdict; that is what a script reads.
    assert_eq!(
        out.status.success(),
        report["ok"] == serde_json::json!(true),
        "pimatika-cli exit code and report verdict disagree: {stdout}"
    );
    Verdict {
        ok: report["ok"] == serde_json::json!(true),
        failed,
    }
}

fn python_verdict(bundle: &Path, root: &str, expect_head: Option<&str>) -> Verdict {
    let mut c = Command::new("python3");
    c.arg(python_verifier()).arg(bundle).args(["--root", root]);
    if let Some(h) = expect_head {
        c.args(["--expect-head", h]);
    }
    python_verdict_of(c.output().expect("run verify_bundle.py"))
}

/// Both modes of the script report the same shape, so they are read the same
/// way. An exit code that disagrees with the report is itself a failure: a
/// script reads the code, a person reads the JSON, and they must not differ.
fn python_verdict_of(out: std::process::Output) -> Verdict {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "verify_bundle.py stdout is not JSON ({e}): {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    let ok = report["overall_ok"] == serde_json::json!(true);
    let mut failed: Vec<String> = report["checks"]
        .as_object()
        .expect("checks object")
        .iter()
        .filter(|(_, v)| v["ok"] == serde_json::json!(false))
        .map(|(k, _)| k.clone())
        .collect();
    failed.sort();
    assert_eq!(
        out.status.code(),
        Some(if ok { 0 } else { 1 }),
        "verify_bundle.py exit code and report verdict disagree: {stdout}"
    );
    Verdict { ok, failed }
}

/// The whole point of this file.
#[track_caller]
fn assert_both_agree(case: &str, bundle: &Path, root: &str, expect_head: Option<&str>) -> Verdict {
    let rust = rust_verdict(bundle, root, expect_head);
    let python = python_verdict(bundle, root, expect_head);
    assert_eq!(
        rust, python,
        "the two verifiers disagree about '{case}'.\n  \
         pimatika-cli:      {rust:?}\n  \
         verify_bundle.py:  {python:?}\n\
         One of them is wrong about the bundle format; read docs/BUNDLE-FORMAT.md."
    );
    rust
}

// ── Building root-mode bundles ──────────────────────────────────────────────

fn registry_json() -> (SignedKeyRegistry, String) {
    let root = Ed25519SigningKey::from_seed(ROOT_SEED);
    let key = |pubkey: String, role: &str| SignerKey {
        pubkey,
        role: role.to_string(),
        not_before: "2020-01-01T00:00:00Z".to_string(),
        not_after: None,
        revoked_at: None,
    };
    let reg = SignedKeyRegistry::sign(
        KeyRegistryPayload {
            registry_version: REGISTRY_VERSION.to_string(),
            root_pubkey: root.public_key_hex(),
            issued_at: "2020-01-01T00:00:00Z".to_string(),
            keys: vec![
                key(
                    Ed25519SigningKey::from_seed(PERMIT_SEED).public_key_hex(),
                    ROLE_PERMIT,
                ),
                key(
                    Ed25519SigningKey::from_seed(EV_SEED).public_key_hex(),
                    ROLE_EVIDENCE,
                ),
            ],
        },
        &root,
    )
    .unwrap();
    (reg, root.public_key_hex())
}

fn permit_source(model_digest: &str, service: &str) -> String {
    format!(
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
    )
}

struct Bundle {
    dir: PathBuf,
    root_pubkey: String,
    /// merkle_root of the terminal checkpoint.
    head: String,
    permit_digest: String,
    model_digest: String,
}

/// `rounds` = how many (ai_inference, checkpoint) pairs. Two rounds leave an
/// earlier valid checkpoint to roll back to.
fn build(work: &Work, sub: &str, service: &str, rounds: usize) -> Bundle {
    build_full(
        work,
        sub,
        service,
        rounds,
        b"the-model-bytes",
        b"the-model-bytes",
    )
}

/// `permit_model` is what the SIGNED permit declares; `real_model` is what the
/// bundle actually ships and what the entries name. Passing two different
/// values produces a bundle where the only disagreement is between the manifest
/// and the permit — which is how that one comparison gets tested on its own,
/// instead of behind two others that would catch the same tampering.
fn build_full(
    work: &Work,
    sub: &str,
    service: &str,
    rounds: usize,
    permit_model: &[u8],
    real_model: &[u8],
) -> Bundle {
    build_with(
        work,
        sub,
        service,
        permit_model,
        real_model,
        &|ev_path, permit, model| write_rounds(ev_path, permit, model, rounds),
    )
}

/// A bundle whose evidence log is written by `write_log(path, permit_digest,
/// model_digest)`; everything else as [`build_full`] makes it.
fn build_with(
    work: &Work,
    sub: &str,
    service: &str,
    permit_model: &[u8],
    real_model: &[u8],
    write_log: &dyn Fn(&Path, &str, &str),
) -> Bundle {
    build_with_registry(
        work,
        sub,
        service,
        permit_model,
        real_model,
        write_log,
        registry_json(),
    )
}

/// [`build_with`], under a registry of the caller's.
fn build_with_registry(
    work: &Work,
    sub: &str,
    service: &str,
    permit_model: &[u8],
    real_model: &[u8],
    write_log: &dyn Fn(&Path, &str, &str),
    registry: (SignedKeyRegistry, String),
) -> Bundle {
    let (reg, root_pubkey) = registry;
    let base = work.path(sub);
    std::fs::create_dir_all(&base).unwrap();

    let model = base.join("model.bin");
    std::fs::write(&model, real_model).unwrap();
    let model_digest = format!("blake3:{}", blake3::hash(real_model).to_hex());
    let declared_digest = format!("blake3:{}", blake3::hash(permit_model).to_hex());

    let permit_path = base.join("permit.yaml");
    // Not `sign_yaml`: it stamps `signed_at` with the current second, so two
    // bundles built for the same service could carry two permit digests, and a
    // test that swaps entries between them failed whenever the builds
    // straddled a second boundary. The loader still checks the result below.
    std::fs::write(
        &permit_path,
        sign_whatever_it_says(&permit_source(&declared_digest, service)).0,
    )
    .unwrap();
    let permit_digest = WorkloadPermit::load_and_verify(
        &std::fs::read_to_string(&permit_path).unwrap(),
        &SigningKey::from_bytes(MAC),
    )
    .unwrap()
    .permit_digest()
    .to_string();

    let ev_path = base.join("evidence.jsonl");
    write_log(&ev_path, &permit_digest, &model_digest);

    let reg_path = base.join("registry.json");
    std::fs::write(&reg_path, serde_json::to_string(&reg).unwrap()).unwrap();

    let dir = base.join("bundle");
    pimatika_core::bundle::create_bundle(
        &dir,
        &permit_path,
        &ev_path,
        Some(&reg_path),
        Some(&model),
        "2026-08-04T00:00:00Z".into(),
    )
    .unwrap();

    let head = litatoli_core::evidence_log::read_entries_raw(&dir.join("evidence.jsonl"))
        .unwrap()
        .last()
        .and_then(|e| e.payload.get("merkle_root").and_then(|v| v.as_str()))
        .unwrap_or_default()
        .to_string();

    Bundle {
        dir,
        root_pubkey,
        head,
        permit_digest,
        model_digest,
    }
}

/// The authorized key signing `source` as it stands. `sign_yaml` refuses a
/// permit the loader would refuse; a signer is not obliged to use it, so these
/// are the same bytes without that courtesy. Returns (permit, permit_digest).
fn sign_whatever_it_says(source: &str) -> (String, String) {
    use pimatika_core::canon::{canonical_bytes, parse_value, signing_view};

    let key = Ed25519SigningKey::from_seed(PERMIT_SEED);
    let mut value = parse_value(source).unwrap();
    value["attestation_proof"]["signed_at"] = serde_json::json!("2021-01-01T00:00:00Z");
    let identity = &mut value["policy_identity"];
    identity["signature_algorithm"] = serde_json::json!("blake3-keyed");
    identity["signature_key_id"] = serde_json::json!(SigningKey::from_bytes(MAC).key_id());
    identity["ed25519_pubkey"] = serde_json::json!(key.public_key_hex());
    identity["ed25519_signature"] = serde_json::json!("");

    let canonical = canonical_bytes(&signing_view(&value)).unwrap();
    let digest = format!("blake3:{}", blake3::hash(&canonical).to_hex());
    let identity = &mut value["policy_identity"];
    identity["permit_digest"] = serde_json::json!(digest);
    identity["signature"] = serde_json::json!(SigningKey::from_bytes(MAC).sign(&canonical));
    identity["ed25519_signature"] = serde_json::json!(key.sign(&canonical));
    (serde_json::to_string_pretty(&value).unwrap(), digest)
}

/// A bundle whose permit, once `edit` has changed its source, is SIGNED by the
/// authorized key, under a log bound to that very permit: nothing is forged, so
/// only what the permit says can fail it.
fn build_signed_edit(work: &Work, sub: &str, edit: &dyn Fn(String) -> String) -> Bundle {
    let bundle = build(work, sub, "edited", 1);
    let (signed, permit_digest) =
        sign_whatever_it_says(&edit(permit_source(&bundle.model_digest, "edited")));
    std::fs::write(bundle.dir.join("permit.yaml"), &signed).unwrap();
    let ev_path = bundle.dir.join("evidence.jsonl");
    std::fs::remove_file(&ev_path).unwrap();
    write_rounds(&ev_path, &permit_digest, &bundle.model_digest, 1);
    Bundle {
        permit_digest,
        ..bundle
    }
}

/// The ordinary evidence log: `rounds` pairs of (ai_inference, checkpoint).
fn write_rounds(ev_path: &Path, permit_digest: &str, model_digest: &str, rounds: usize) {
    let mut log = AppendOnlyLog::open_with_keys(
        ev_path,
        SigningKey::from_bytes(MAC),
        Some(Ed25519SigningKey::from_seed(EV_SEED)),
    )
    .unwrap();
    // rounds == 0: a log that is structurally perfect and proves nothing.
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
    if rounds == 0 {
        seal(&mut log);
    }
    for i in 0..rounds {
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
}

/// A signed log of two `ai_inference` entries and NO checkpoint. `marker` makes
/// the payloads differ between two otherwise identical logs, so their entry
/// hashes differ and one can be spliced into the other.
fn write_spliceable_log(path: &Path, permit_digest: &str, model_digest: &str, marker: &str) {
    let mut log = AppendOnlyLog::open_with_keys(
        path,
        SigningKey::from_bytes(MAC),
        Some(Ed25519SigningKey::from_seed(EV_SEED)),
    )
    .unwrap();
    for i in 0..2 {
        log.append_evidence(
            "ai_inference",
            serde_json::json!({
                "permit_digest": permit_digest,
                "model_digest": model_digest,
                "input_hash": format!("blake3:{marker}{i}"),
                "output_hash": format!("blake3:out{marker}{i}"),
                "output_summary": {},
                "latency_ms": 1.0
            }),
        )
        .unwrap();
    }
}

fn lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

fn write_lines(path: &Path, l: &[String]) {
    std::fs::write(path, l.join("\n") + "\n").unwrap();
}

// ── The cases ───────────────────────────────────────────────────────────────

#[test]
fn both_verifiers_accept_the_same_good_bundle() {
    require_python();
    let work = Work::new("good");
    let b = build(&work, "a", "svc", 1);
    let v = assert_both_agree("an intact bundle", &b.dir, &b.root_pubkey, None);
    assert!(v.ok, "both verifiers rejected a good bundle: {v:?}");
}

/// The evidence key listed twice for its role: once valid, once revoked
/// before anything was signed. A verifier that stops at the first row whose
/// window holds accepts it; the revocation must win in both.
#[test]
fn both_verifiers_reject_a_revoked_key_listed_twice() {
    require_python();
    let work = Work::new("revoked_twice");
    let (reg, root_pubkey) = registry_json();
    let mut payload = reg.payload.clone();
    payload.keys.push(SignerKey {
        pubkey: Ed25519SigningKey::from_seed(EV_SEED).public_key_hex(),
        role: ROLE_EVIDENCE.to_string(),
        not_before: "2020-01-01T00:00:00Z".to_string(),
        not_after: None,
        revoked_at: Some("2020-01-02T00:00:00Z".to_string()),
    });
    let reg = SignedKeyRegistry::sign(payload, &Ed25519SigningKey::from_seed(ROOT_SEED)).unwrap();
    let b = build_with_registry(
        &work,
        "a",
        "svc",
        b"model",
        b"model",
        &|ev_path, permit, model| write_rounds(ev_path, permit, model, 1),
        (reg, root_pubkey.clone()),
    );
    let v = assert_both_agree("a revoked key listed twice", &b.dir, &root_pubkey, None);
    assert!(!v.failed.is_empty(), "a revoked signer was accepted: {v:?}");
}

#[test]
fn both_verifiers_reject_the_wrong_root() {
    require_python();
    let work = Work::new("wrong_root");
    let b = build(&work, "a", "svc", 1);
    let other = Ed25519SigningKey::from_seed([0x77; 32]).public_key_hex();
    let v = assert_both_agree("a registry signed by another root", &b.dir, &other, None);
    assert_eq!(v.failed, vec!["registry"], "{v:?}");
}

#[test]
fn both_verifiers_reject_an_edited_entry() {
    require_python();
    let work = Work::new("edited");
    let b = build(&work, "a", "svc", 1);
    let ev = b.dir.join("evidence.jsonl");
    let mut l = lines(&ev);
    l[0] = l[0].replace("blake3:in0", "blake3:in-edited");
    write_lines(&ev, &l);

    let v = assert_both_agree("one edited byte in the log", &b.dir, &b.root_pubkey, None);
    assert!(!v.ok);
    assert!(v.failed.contains(&"chain".to_string()), "{v:?}");
}

#[test]
fn both_verifiers_reject_a_truncated_log() {
    require_python();
    let work = Work::new("truncated");
    let b = build(&work, "a", "svc", 1);
    let ev = b.dir.join("evidence.jsonl");
    let l = lines(&ev);
    write_lines(&ev, &l[..l.len() - 1]); // drop the terminal checkpoint

    let v = assert_both_agree(
        "the terminal checkpoint dropped",
        &b.dir,
        &b.root_pubkey,
        None,
    );
    assert!(!v.ok);
    assert!(v.failed.contains(&"head_checkpoint".to_string()), "{v:?}");
}

#[test]
fn both_verifiers_reject_a_swapped_model_artifact() {
    require_python();
    let work = Work::new("swapped_model");
    let b = build(&work, "a", "svc", 1);
    std::fs::write(b.dir.join("model.bin"), b"a-different-model").unwrap();

    let v = assert_both_agree("the bundled model replaced", &b.dir, &b.root_pubkey, None);
    assert_eq!(v.failed, vec!["cross_anchor"], "{v:?}");
}

#[test]
fn both_verifiers_reject_an_edited_manifest() {
    require_python();
    let work = Work::new("edited_manifest");
    let b = build(&work, "a", "svc", 1);
    let mp = b.dir.join("manifest.json");
    let mut json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&mp).unwrap()).unwrap();
    json["model_digest"] = serde_json::json!("blake3:00");
    std::fs::write(&mp, serde_json::to_string_pretty(&json).unwrap()).unwrap();

    let v = assert_both_agree("manifest.model_digest edited", &b.dir, &b.root_pubkey, None);
    assert_eq!(v.failed, vec!["cross_anchor"], "{v:?}");
}

#[test]
fn both_verifiers_reject_a_log_belonging_to_another_workload() {
    require_python();
    // Same keys, same registry, same model — only the permit differs. Both halves
    // are genuine; they are simply not each other's.
    let work = Work::new("swapped_log");
    let mine = build(&work, "mine", "the-audited-service", 1);
    let other = build(&work, "other", "some-other-service", 1);
    std::fs::copy(
        other.dir.join("evidence.jsonl"),
        mine.dir.join("evidence.jsonl"),
    )
    .unwrap();

    let v = assert_both_agree(
        "a genuine log from another workload",
        &mine.dir,
        &mine.root_pubkey,
        None,
    );
    assert_eq!(v.failed, vec!["cross_anchor"], "{v:?}");
}

#[test]
fn both_verifiers_reject_a_bundle_that_proves_nothing() {
    require_python();
    // A bundle whose log holds only a checkpoint: signed, chained, terminated
    // correctly, and empty of any inference it could be evidence of. Absence is
    // the cheapest thing to fabricate, so both verifiers have to reject it, and
    // for the same reason.
    let work = Work::new("empty_log");
    let b = build(&work, "a", "svc", 0);
    let v = assert_both_agree(
        "a log with no inference at all",
        &b.dir,
        &b.root_pubkey,
        None,
    );
    assert_eq!(v.failed, vec!["cross_anchor"], "{v:?}");
}

#[test]
fn both_verifiers_notice_a_manifest_that_agrees_with_everything_but_the_permit() {
    require_python();
    // The isolating case. The bundle ships model Y: the artifact is Y, the
    // manifest says Y, every entry names Y. Only the SIGNED permit declares X.
    // Every cross-anchor comparison passes except the one under test — the one
    // that ties the unsigned manifest back to the signed document.
    //
    // Written this way because a manifest edited to a nonsense digest is caught
    // three times over, so dropping any single comparison would go unnoticed.
    let work = Work::new("permit_only_mismatch");
    let b = build_full(
        &work,
        "a",
        "svc",
        1,
        b"model-X-declared",
        b"model-Y-shipped",
    );

    let mp = b.dir.join("manifest.json");
    let mut json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&mp).unwrap()).unwrap();
    json["model_digest"] = serde_json::json!(b.model_digest);
    std::fs::write(&mp, serde_json::to_string_pretty(&json).unwrap()).unwrap();

    let v = assert_both_agree(
        "a manifest consistent with everything except the signed permit",
        &b.dir,
        &b.root_pubkey,
        None,
    );
    assert_eq!(
        v.failed,
        vec!["cross_anchor"],
        "the manifest disagrees with the permit and nothing else; \
         only cross_anchor should fail: {v:?}"
    );
}

#[test]
fn both_verifiers_notice_a_log_spliced_from_two_genuine_ones() {
    require_python();
    // Every entry here is authentic and correctly signed, in the right order,
    // with the right sequence numbers, naming the right permit and model. The
    // second one simply came from a different run: its prev_hash points at a
    // record that is not the one now in front of it.
    //
    // This is the only case that isolates prev_hash. Editing an entry breaks
    // its signature; deleting one breaks the sequence; splicing breaks neither.
    let work = Work::new("spliced");
    let b = build(&work, "a", "svc", 1);
    let a_log = work.path("log-a.jsonl");
    let b_log = work.path("log-b.jsonl");
    write_spliceable_log(&a_log, &b.permit_digest, &b.model_digest, "a");
    write_spliceable_log(&b_log, &b.permit_digest, &b.model_digest, "b");

    let spliced = vec![lines(&a_log)[0].clone(), lines(&b_log)[1].clone()];
    write_lines(&b.dir.join("evidence.jsonl"), &spliced);

    let v = assert_both_agree(
        "two genuine entries from different runs",
        &b.dir,
        &b.root_pubkey,
        None,
    );
    assert_eq!(
        v.failed,
        vec!["chain", "head_checkpoint"],
        "a spliced log must fail on the broken link (and on the checkpoint it \
         no longer has): {v:?}"
    );
}

#[test]
fn both_verifiers_treat_rollback_the_same_way() {
    require_python();
    // Truncated back to an earlier valid checkpoint. Offline and unpinned, the
    // result is indistinguishable from a shorter honest run — both verifiers
    // must say so, and both must reject it once the head is pinned. A verifier
    // that closed this gap alone would make the pair disagree, which is why
    // this is asserted on both sides rather than assumed.
    let work = Work::new("rollback");
    let b = build(&work, "a", "svc", 2);
    let ev = b.dir.join("evidence.jsonl");
    let l = lines(&ev);
    assert_eq!(l.len(), 4, "expected two inference/checkpoint pairs");
    write_lines(&ev, &l[..2]);

    let unpinned = assert_both_agree("rollback, no head pinned", &b.dir, &b.root_pubkey, None);
    assert!(
        unpinned.ok,
        "rollback was detected offline — if that is intentional, both verifiers \
         and the docs need updating together: {unpinned:?}"
    );

    let pinned = assert_both_agree(
        "rollback, head pinned",
        &b.dir,
        &b.root_pubkey,
        Some(&b.head),
    );
    assert_eq!(pinned.failed, vec!["head_checkpoint"], "{pinned:?}");
}

// ── Chain mode: a bare litatoli log, with no bundle around it ───────────────
//
// A litatoli customer ships a JSONL log and nothing else: no manifest, no permit,
// no key registry, and a leaf key pinned out of band instead of a root. Until
// 2026-09-01 this script could only read a bundle, so the second implementation
// litatoli's FORMAT.md points at rejected every artefact litatoli produces —
// on three counts that had nothing to do with the evidence. The cases below are
// the ones a reader of that page actually runs.

/// The trust anchor an auditor supplies out of band.
enum ChainTrust {
    Pinned(String),
    Unpinned,
}

/// A signed log of `n` entries under `seed`, with no checkpoint — the ordinary
/// shape of a log somebody sends you.
fn bare_log(path: &Path, seed: [u8; 32], marker: &str, n: usize) {
    let mut log = AppendOnlyLog::open_with_keys(
        path,
        SigningKey::from_bytes(MAC),
        Some(Ed25519SigningKey::from_seed(seed)),
    )
    .unwrap();
    for i in 0..n {
        log.append_evidence(
            "command_attest",
            serde_json::json!({
                "command": format!("echo {marker}{i}"),
                "exit_code": 0,
                "stdout": "",
                "stderr": ""
            }),
        )
        .unwrap();
    }
}

fn head_of(path: &Path) -> String {
    litatoli_core::evidence_log::read_entries_raw(path)
        .unwrap()
        .last()
        .map(|e| e.mac_or_empty().to_ascii_lowercase())
        .unwrap_or_default()
}

/// The Rust side of chain mode. litatoli's CLI is not a dependency of this
/// crate, so this drives the library its `verify-chain` calls; what the command
/// adds on top is argument parsing and the head comparison repeated here.
fn rust_chain_verdict(log: &Path, trust: &ChainTrust, expected_head: Option<&str>) -> Verdict {
    let entries = litatoli_core::evidence_log::read_entries_raw(log).unwrap();
    let policy = match trust {
        ChainTrust::Pinned(k) => litatoli_core::verify::TrustPolicy::Pinned(k.to_ascii_lowercase()),
        ChainTrust::Unpinned => litatoli_core::verify::TrustPolicy::Unpinned,
    };
    let report = litatoli_core::verify::verify_chain(&entries, &policy);
    let mut failed = Vec::new();
    if !report.ok {
        failed.push("chain".to_string());
    }
    // As `verify-chain` does: a matching head counts only when the last
    // entry's signature covers it (FORMAT.md §2.1).
    if let Some(want) = expected_head {
        if head_of(log) != want.to_ascii_lowercase() || (report.ok && !report.head_authenticated) {
            failed.push("head".to_string());
        }
    }
    failed.sort();
    Verdict {
        ok: failed.is_empty(),
        failed,
    }
}

fn python_chain_verdict(log: &Path, trust: &ChainTrust, expected_head: Option<&str>) -> Verdict {
    let mut c = Command::new("python3");
    c.arg(python_verifier()).arg("--chain").arg(log);
    match trust {
        ChainTrust::Pinned(k) => {
            c.args(["--expected-pubkey", k]);
        }
        ChainTrust::Unpinned => {
            c.arg("--allow-unpinned");
        }
    }
    if let Some(h) = expected_head {
        c.args(["--expected-head", h]);
    }
    python_verdict_of(c.output().expect("run verify_bundle.py"))
}

#[track_caller]
fn assert_both_agree_on_chain(
    case: &str,
    log: &Path,
    trust: &ChainTrust,
    expected_head: Option<&str>,
) -> Verdict {
    let rust = rust_chain_verdict(log, trust, expected_head);
    let python = python_chain_verdict(log, trust, expected_head);
    assert_eq!(
        rust, python,
        "the two verifiers disagree about '{case}'.\n  \
         litatoli_core:     {rust:?}\n  \
         verify_bundle.py:  {python:?}\n\
         One of them is wrong about the evidence format; read litatoli's docs/FORMAT.md."
    );
    rust
}

fn ev_pubkey() -> String {
    Ed25519SigningKey::from_seed(EV_SEED).public_key_hex()
}

#[test]
fn both_verifiers_accept_a_bare_chain() {
    require_python();
    let work = Work::new("chain_ok");
    let log = work.path("evidence.jsonl");
    bare_log(&log, EV_SEED, "a", 3);
    let head = head_of(&log);

    let v = assert_both_agree_on_chain(
        "a genuine log, key and head pinned",
        &log,
        &ChainTrust::Pinned(ev_pubkey()),
        Some(&head),
    );
    assert!(v.ok, "a genuine chain must verify: {v:?}");
}

#[test]
fn both_verifiers_reject_a_tampered_chain() {
    require_python();
    let work = Work::new("chain_tampered");
    let log = work.path("evidence.jsonl");
    bare_log(&log, EV_SEED, "a", 3);
    let head = head_of(&log);

    let mut l = lines(&log);
    l[1] = l[1].replace("echo a1", "echo a9");
    write_lines(&log, &l);

    let v = assert_both_agree_on_chain(
        "one edited byte in the middle",
        &log,
        &ChainTrust::Pinned(ev_pubkey()),
        Some(&head),
    );
    assert_eq!(v.failed, vec!["chain"], "{v:?}");
}

#[test]
fn both_verifiers_need_the_pinned_head_to_see_a_truncation() {
    require_python();
    let work = Work::new("chain_truncated");
    let log = work.path("evidence.jsonl");
    bare_log(&log, EV_SEED, "a", 3);
    let head = head_of(&log);

    let l = lines(&log);
    write_lines(&log, &l[..2]);

    // Without the pin the cut is invisible to both: what remains runs 1..n,
    // every prev_hash matches, nothing was forged.
    let blind = assert_both_agree_on_chain(
        "entries cut from the end, no head pinned",
        &log,
        &ChainTrust::Pinned(ev_pubkey()),
        None,
    );
    assert!(blind.ok, "{blind:?}");

    let pinned = assert_both_agree_on_chain(
        "entries cut from the end, head pinned",
        &log,
        &ChainTrust::Pinned(ev_pubkey()),
        Some(&head),
    );
    assert_eq!(pinned.failed, vec!["head"], "{pinned:?}");
}

#[test]
fn both_verifiers_reject_a_log_signed_by_another_key() {
    require_python();
    let work = Work::new("chain_wrongkey");
    let log = work.path("evidence.jsonl");
    bare_log(&log, PERMIT_SEED, "a", 2);
    let head = head_of(&log);

    let v = assert_both_agree_on_chain(
        "a perfectly self-consistent log signed by somebody else",
        &log,
        &ChainTrust::Pinned(ev_pubkey()),
        Some(&head),
    );
    assert_eq!(
        v.failed,
        vec!["chain"],
        "the pinned key is the whole point: {v:?}"
    );
}

#[test]
fn both_verifiers_reject_a_key_switch_mid_log() {
    require_python();
    // Two keys, one continuous chain: every prev_hash matches and every
    // signature is genuine, which is exactly what a forger who cannot recover
    // the first key produces. Unpinned, only the singular-signer rule catches
    // it — and a second implementation that skipped that rule would accept
    // what the first rejects, silently, in the auditor's hands.
    let work = Work::new("chain_keyswitch");
    let log = work.path("evidence.jsonl");
    bare_log(&log, EV_SEED, "a", 2);
    bare_log(&log, PERMIT_SEED, "b", 1);

    let v = assert_both_agree_on_chain(
        "a key switch mid-log, verified without a pin",
        &log,
        &ChainTrust::Unpinned,
        None,
    );
    assert_eq!(v.failed, vec!["chain"], "{v:?}");
}

#[test]
fn both_verifiers_agree_on_the_chain_the_docs_publish() {
    require_python();
    // `litatoli/docs/first-chain/` ships a real chain and invites the reader to
    // verify it — since 2026-09-01 with this script as well as with the binary.
    // That sentence is a promise about these four files specifically, so it is
    // checked against these four files and not against a synthetic stand-in.
    //
    // They are in a litatoli checkout, beside this one or one folder away.
    let beside = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let away = std::fs::read_dir(beside.join(".."))
        .into_iter()
        .flatten()
        .flatten();
    let dir = std::iter::once(beside.clone())
        .chain(away.map(|folder| folder.path()))
        .map(|folder| folder.join("litatoli/docs/first-chain"))
        .find(|dir| dir.join("chain.jsonl").exists())
        .unwrap_or_else(|| beside.join("litatoli/docs/first-chain"));
    if !dir.join("chain.jsonl").exists() {
        panic!(
            "the published specimen is missing at {} — the docs page invites a \
             reader to verify it, so this comparison must not be skipped",
            dir.display()
        );
    }
    const PUBKEY: &str = "0bde8de79e0482febf0dfb8efc59aee9cf38211c3091061a622313a652217c08";
    const HEAD: &str = "3375787ac3ea17c51b545271bae4c3e61e8439c6ff4b8f37ca9e03b43be2138c";
    let trust = ChainTrust::Pinned(PUBKEY.to_string());

    let good = assert_both_agree_on_chain(
        "the published chain",
        &dir.join("chain.jsonl"),
        &trust,
        Some(HEAD),
    );
    assert!(good.ok, "the specimen the docs hand a prospect: {good:?}");

    for (file, expect) in [
        ("tampered.jsonl", vec!["chain"]),
        ("deleted.jsonl", vec!["chain"]),
        ("truncated.jsonl", vec!["head"]),
    ] {
        let v = assert_both_agree_on_chain(file, &dir.join(file), &trust, Some(HEAD));
        assert_eq!(
            v.failed, expect,
            "{file} must fail its own way, in both verifiers: {v:?}"
        );
    }
}

// ── Bundles whose log starts with format-1 entries ──────────────────────────

/// Two `ai_inference` entries in signature format 1 — the canonical payload
/// signed, the MAC not — then, when `sealed`, a legacy commitment, then a
/// format-2 checkpoint. `marker` makes two such logs differ in content only.
fn write_legacy(
    ev_path: &Path,
    permit_digest: &str,
    model_digest: &str,
    marker: &str,
    sealed: bool,
) {
    use litatoli_core::evidence_log::entry_signing_payload;
    let mac = SigningKey::from_bytes(MAC);
    let signer = Ed25519SigningKey::from_seed(EV_SEED);
    let mut prev: Option<String> = None;
    let mut out = Vec::new();
    for seq in 1..=2u64 {
        let mut e = litatoli_core::types::EvidenceEntry {
            seq,
            prev_hash: prev.clone(),
            timestamp: "2026-08-04T00:00:00Z".to_string(),
            evidence_type: "ai_inference".to_string(),
            payload: serde_json::json!({
                "permit_digest": permit_digest,
                "model_digest": model_digest,
                "input_hash": format!("blake3:in-{marker}{seq}"),
                "output_hash": format!("blake3:out-{marker}{seq}"),
                "output_summary": {},
                "latency_ms": 1.0
            }),
            blake3_signature: None,
            sm3_signature: None,
            key_id: mac.key_id().to_string(),
            algorithm: "blake3-keyed".to_string(),
            // Placeholder: the canonical payload names the key only beside a
            // signature.
            ed25519_signature: Some(String::new()),
            ed25519_pubkey: Some(signer.public_key_hex()),
            sm2_signature: None,
            sm2_pubkey: None,
            run_id: None,
            sig_version: None,
        };
        let canonical = entry_signing_payload(&e);
        e.ed25519_signature = Some(signer.sign(canonical.as_bytes()));
        let m = mac.sign(canonical.as_bytes());
        e.blake3_signature = Some(m.clone());
        prev = Some(m);
        out.push(serde_json::to_string(&e).unwrap());
    }
    std::fs::write(ev_path, out.join("\n") + "\n").unwrap();

    let mut log = AppendOnlyLog::open_with_keys(ev_path, mac, Some(signer)).unwrap();
    if sealed {
        log.append_legacy_commitment().unwrap();
    }
    let entries = log.read_entries();
    log.append_evidence(
        "checkpoint",
        serde_json::json!({
            "merkle_root": checkpoint_root(&entries),
            "through_seq": entries.last().map(|e| e.seq).unwrap_or(0),
            "entry_count": entries.len() as u64,
        }),
    )
    .unwrap();
}

fn legacy_bundle(work: &Work, sub: &str, marker: &str, sealed: bool) -> Bundle {
    build_with(
        work,
        sub,
        "svc",
        b"the-model-bytes",
        b"the-model-bytes",
        &|ev, permit, model| write_legacy(ev, permit, model, marker, sealed),
    )
}

/// Bundle B's first entry replaced by bundle A's, under B's original MAC. Both
/// bundles share signer, permit and model, so every reference still matches.
fn substitute_first_entry(into: &Bundle, from: &Bundle) {
    let target = into.dir.join("evidence.jsonl");
    let mut l = lines(&target);
    let original: serde_json::Value = serde_json::from_str(&l[0]).unwrap();
    let mut swapped: serde_json::Value =
        serde_json::from_str(&lines(&from.dir.join("evidence.jsonl"))[0]).unwrap();
    assert_ne!(original["payload"], swapped["payload"]);
    swapped["blake3_signature"] = original["blake3_signature"].clone();
    l[0] = serde_json::to_string(&swapped).unwrap();
    write_lines(&target, &l);
}

/// The Python report, in full.
fn python_report(b: &Bundle) -> serde_json::Value {
    let out = Command::new("python3")
        .arg(python_verifier())
        .arg(&b.dir)
        .args(["--root", &b.root_pubkey, "--expect-head", &b.head])
        .output()
        .unwrap();
    serde_json::from_slice(&out.stdout).unwrap()
}

/// The Rust report's chain check detail.
fn rust_chain_detail(b: &Bundle) -> serde_json::Value {
    let out = Command::new(env!("CARGO_BIN_EXE_pimatika-cli"))
        .env_remove("LITATOLI_SIGNING_KEY")
        .env_remove("LITATOLI_ED25519_KEY")
        .args(["verify-bundle", "--bundle"])
        .arg(&b.dir)
        .args(["--trust-anchor", &b.root_pubkey, "--expect-head", &b.head])
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "chain")
        .unwrap()["detail"]
        .clone()
}

#[test]
fn a_substituted_legacy_entry_leaves_a_bundle_explicitly_limited() {
    // Unsealed: the substitution cannot be seen — every signature is genuine,
    // every reference matches, the pinned checkpoint root is over MAC strings
    // the substitution kept. What both verifiers must do is refuse to call it
    // chain integrity, and the passing head check must not change that.
    require_python();
    let work = Work::new("legacy_unsealed");
    let a = legacy_bundle(&work, "a", "a", false);
    let b = legacy_bundle(&work, "b", "b", false);
    substitute_first_entry(&b, &a);

    let v = assert_both_agree(
        "legacy entry substituted, unsealed",
        &b.dir,
        &b.root_pubkey,
        Some(&b.head),
    );
    assert!(v.ok, "nothing here can detect it: {v:?}");
    let py = python_report(&b);
    assert_eq!(py["integrity"], "limited", "{py}");
    assert_eq!(py["positions_bound"], false, "{py}");
    assert_eq!(py["unbound_seqs"], serde_json::json!([1, 2]), "{py}");
    assert!(
        py["proves"]
            .as_str()
            .unwrap()
            .starts_with("LIMITED chain integrity"),
        "{py}"
    );
    let rust = rust_chain_detail(&b);
    assert_eq!(rust["integrity"], "limited", "{rust}");
    assert_eq!(rust["unbound_seqs"], serde_json::json!([1, 2]), "{rust}");
}

#[test]
fn a_sealed_legacy_bundle_has_full_integrity_until_an_entry_is_substituted() {
    require_python();
    let work = Work::new("legacy_sealed");
    let a = legacy_bundle(&work, "a", "a", true);
    let b = legacy_bundle(&work, "b", "b", true);

    let v = assert_both_agree(
        "legacy, sealed, intact",
        &b.dir,
        &b.root_pubkey,
        Some(&b.head),
    );
    assert!(v.ok, "{v:?}");
    let py = python_report(&b);
    assert_eq!(py["integrity"], "full", "{py}");
    assert_eq!(py["positions_bound"], true, "{py}");
    assert_eq!(rust_chain_detail(&b)["positions_bound"], true);

    substitute_first_entry(&b, &a);
    let v = assert_both_agree(
        "legacy, sealed, substituted",
        &b.dir,
        &b.root_pubkey,
        Some(&b.head),
    );
    assert!(!v.ok);
    assert_eq!(v.failed, vec!["chain".to_string()], "{v:?}");
}

/// A signature proves who wrote a permit, not that it is one. Each of these is
/// signed by the authorized key and refused by the loader, and the script
/// accepted the first three: the tool an auditor holds said valid.
#[test]
fn a_signed_permit_the_loader_refuses_is_refused_by_both() {
    require_python();
    let work = Work::new("signed_but_invalid");
    let replace = |from: &'static str, to: &'static str| {
        move |source: String| {
            assert!(source.contains(from), "{from} is not in the source");
            source.replace(from, to)
        }
    };
    let cases: [(&str, &dyn Fn(String) -> String); 9] = [
        (
            "default_policy",
            &replace(r#"default_policy: "DENY""#, r#"default_policy: "ALLOW""#),
        ),
        (
            "permit_version",
            &replace(r#"permit_version: "0.1""#, r#"permit_version: "99.0""#),
        ),
        (
            "unknown_field",
            &replace(
                r#"permit_version: "0.1""#,
                "permit_version: \"0.1\"\nsmuggled: 1",
            ),
        ),
        ("missing_section_field", &replace(r#"  owner: "t""#, "")),
        (
            "placeholder_identity",
            &replace(
                r#"code_digest: "blake3:0""#,
                r#"code_digest: "blake3:PLACEHOLDER""#,
            ),
        ),
        (
            "human_required",
            &replace(
                r#"purpose: "fleet_evidence""#,
                r#"purpose: "HUMAN_REQUIRED""#,
            ),
        ),
        (
            "lowercase_verb",
            &replace(
                r#"allowed_methods: ["POST"]"#,
                r#"allowed_methods: ["post"]"#,
            ),
        ),
        (
            "no_payload_ceiling",
            &replace("      max_payload_kb: 8\n", ""),
        ),
        (
            "invalid_target",
            &replace("https://x.example", "https://x.example/a/path"),
        ),
    ];
    for (name, edit) in cases {
        let b = build_signed_edit(&work, name, edit);
        let v = assert_both_agree(name, &b.dir, &b.root_pubkey, None);
        assert!(!v.ok, "{name} was accepted");
        assert!(v.failed.contains(&"permit".to_string()), "{name}: {v:?}");
    }
}

/// A permit that declares no model digest binds the evidence to no model. The
/// permit itself is valid, so the one failing check is the cross-anchor.
#[test]
fn a_permit_without_a_model_digest_fails_the_cross_anchor_in_both() {
    require_python();
    let work = Work::new("no_model_digest");
    let b = build_signed_edit(&work, "bundle", &|source| {
        let line = source
            .lines()
            .find(|l| l.contains("model_digest"))
            .unwrap()
            .to_string();
        source.replace(&format!("{line}\n"), "")
    });
    let v = assert_both_agree("no model digest", &b.dir, &b.root_pubkey, None);
    assert_eq!(v.failed, ["cross_anchor"], "{v:?}");
}
