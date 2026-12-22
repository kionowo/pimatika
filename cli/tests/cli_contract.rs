//! What the CLI promises to whoever runs it, checked by running it.
//!
//! `pimatika-cli` is how an operator signs a permit and how an auditor verifies a
//! bundle. Everything below drives the built binary as a subprocess — no
//! internal calls — because the things that break here are the things only a
//! process has: the exit code, the environment it reads, what it prints.
//!
//! The two existing tests cover the RFC 3161 gate. These cover the rest:
//!
//!   - the exit code. A verifier that prints `"ok": false` and exits 0 is worse
//!     than no verifier: every script that runs it reports success.
//!   - refusing to verify with no trust anchor, and refusing two at once.
//!   - the auditor path working with NO secret in the environment. That is the
//!     product claim of the whole bundle format; adding one `load_mac_key()?`
//!     to the wrong arm would quietly end it, and nothing would have noticed.

use std::path::{Path, PathBuf};
use std::process::Command;

use litatoli_core::evidence_log::AppendOnlyLog;
use litatoli_core::hasher::{Ed25519SigningKey, SigningKey};
use litatoli_core::verify::checkpoint_root;
use pimatika_core::WorkloadPermit;

const MAC_HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MAC_BYTES: [u8; 32] = [0xAA; 32];
const ED_SEED: [u8; 32] = [0x42; 32];

/// A temp directory that cleans itself up.
struct Work(PathBuf);

impl Work {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("pimatika_cli_{name}"));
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

/// The binary with an environment that holds NO keys, whatever the machine
/// running the test has provisioned. `HOME` and the key-file variable both
/// point somewhere empty, so the "no key" tests cannot pass or fail because of
/// a developer's `~/.config/litatoli/ed25519.key`.
fn cli(work: &Work) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pimatika-cli"));
    c.env_remove("LITATOLI_SIGNING_KEY");
    c.env_remove("LITATOLI_ED25519_KEY");
    c.env("HOME", work.0.display().to_string());
    c.env("LITATOLI_ED25519_KEY_FILE", work.path("no-such.key"));
    c
}

fn ed_env_value() -> String {
    let ed = Ed25519SigningKey::from_seed(ED_SEED);
    format!("{}{}", hex_of(&ED_SEED), ed.public_key_hex())
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Run {
    ok: bool,
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.stdout)
            .unwrap_or_else(|e| panic!("stdout is not JSON ({e}): {}", self.stdout))
    }
}

fn run(mut c: Command) -> Run {
    let out = c.output().expect("run pimatika-cli");
    Run {
        ok: out.status.success(),
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn unsigned_permit(model_digest: &str) -> String {
    format!(
        r#"
permit_version: "0.1"
runtime_identity:
  runtime_type: "onnxruntime"
  runtime_version: "1.x"
  sandbox: "none"
  runtime_digest: "blake3:0"
workload_identity:
  service_name: "cli-contract-test"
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

/// Sign a permit THROUGH THE CLI, then assemble a bundle around it THROUGH THE
/// CLI. Only the evidence log is written directly, because pimatika has no
/// subcommand that emits `ai_inference` entries — those come from the sealed
/// inference integration.
fn build_bundle(work: &Work) -> (PathBuf, String) {
    let model = work.path("model.bin");
    std::fs::write(&model, b"the-model-bytes").unwrap();
    let model_digest = format!("blake3:{}", blake3::hash(b"the-model-bytes").to_hex());

    let src = work.path("permit.src.yaml");
    std::fs::write(&src, unsigned_permit(&model_digest)).unwrap();
    let signed = work.path("permit.yaml");

    let mut c = cli(work);
    c.env("LITATOLI_SIGNING_KEY", MAC_HEX)
        .env("LITATOLI_ED25519_KEY", ed_env_value())
        .args(["sign-permit", "--require-ed25519"])
        .arg("--permit")
        .arg(&src)
        .arg("--out")
        .arg(&signed);
    let r = run(c);
    assert!(r.ok, "sign-permit failed: {}", r.stderr);

    let permit = WorkloadPermit::load_and_verify(
        &std::fs::read_to_string(&signed).unwrap(),
        &SigningKey::from_bytes(MAC_BYTES),
    )
    .unwrap();
    let permit_digest = permit.permit_digest().to_string();

    let evidence = work.path("evidence.jsonl");
    {
        let mut log = AppendOnlyLog::open_with_keys(
            &evidence,
            SigningKey::from_bytes(MAC_BYTES),
            Some(Ed25519SigningKey::from_seed(ED_SEED)),
        )
        .unwrap();
        log.append_evidence(
            "ai_inference",
            serde_json::json!({
                "permit_digest": permit_digest,
                "model_digest": model_digest,
                "input_hash": "blake3:1",
                "output_hash": "blake3:2",
                "output_summary": {},
                "latency_ms": 1.0
            }),
        )
        .unwrap();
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
    }

    let bundle = work.path("bundle");
    let mut c = cli(work);
    c.env("LITATOLI_SIGNING_KEY", MAC_HEX)
        .arg("bundle-create")
        .arg("--permit")
        .arg(&signed)
        .arg("--evidence")
        .arg(&evidence)
        .arg("--model")
        .arg(&model)
        .arg("--out")
        .arg(&bundle)
        .args(["--created-at", "2026-08-04T00:00:00Z"]);
    let r = run(c);
    assert!(r.ok, "bundle-create failed: {}", r.stderr);

    (
        bundle,
        Ed25519SigningKey::from_seed(ED_SEED).public_key_hex(),
    )
}

fn verify_bundle(work: &Work, bundle: &Path, pubkey: &str) -> Run {
    let mut c = cli(work);
    c.arg("verify-bundle")
        .arg("--bundle")
        .arg(bundle)
        .args(["--permit-pubkey", pubkey]);
    run(c)
}

// ── Which binary ran ────────────────────────────────────────────────────────

#[test]
fn version_prints_the_cargo_version_and_exits_zero() {
    // A bug report, a Homebrew `test do` block and a CI log all start with
    // "which version is this". It used to exit 2 with an unknown-argument error.
    let work = Work::new("version");
    for flag in ["--version", "-V"] {
        let mut c = cli(&work);
        c.arg(flag);
        let r = run(c);
        assert!(r.ok, "{flag} exited {:?}: {}", r.code, r.stderr);
        assert_eq!(
            r.stdout.trim(),
            format!("pimatika-cli {}", env!("CARGO_PKG_VERSION")),
            "{flag}"
        );
    }
}

// ── Where `check` writes by default ─────────────────────────────────────────

#[test]
fn check_writes_its_evidence_under_dot_pimatika_by_default() {
    // The default used to be a directory named after another product,
    // created in every project that ran `check`.
    use std::io::Write;
    use std::process::Stdio;

    let work = Work::new("default_log");
    let src = work.path("permit.src.yaml");
    std::fs::write(&src, unsigned_permit("blake3:0")).unwrap();
    let signed = work.path("permit.yaml");
    let mut c = cli(&work);
    c.env("LITATOLI_SIGNING_KEY", MAC_HEX)
        .arg("sign-permit")
        .arg("--permit")
        .arg(&src)
        .arg("--out")
        .arg(&signed);
    let r = run(c);
    assert!(r.ok, "sign-permit failed: {}", r.stderr);

    let mut child = cli(&work)
        .env("LITATOLI_SIGNING_KEY", MAC_HEX)
        .current_dir(&work.0)
        .arg("check")
        .arg("--permit")
        .arg(&signed)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run pimatika-cli check");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"{"workload_id":"cli-contract-test","target":"https://x.example","method":"POST","payload_kb":1,"purpose":"fleet_evidence","data_class":"telemetry"}"#,
        )
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let log = work.path(".pimatika/evidence/pimatika-egress.jsonl");
    assert!(log.is_file(), "no evidence log at {}", log.display());
    assert_eq!(std::fs::read_to_string(&log).unwrap().lines().count(), 1);
}

// ── The auditor path ────────────────────────────────────────────────────────

#[test]
fn an_auditor_verifies_a_bundle_with_no_secret_in_the_environment() {
    // The whole reason the bundle format exists. `verify-bundle` runs with the
    // MAC key removed and no Ed25519 key reachable: the only thing it is given
    // is the public key the auditor was handed out of band.
    let work = Work::new("auditor_ok");
    let (bundle, pubkey) = build_bundle(&work);

    let r = verify_bundle(&work, &bundle, &pubkey);
    assert!(
        r.ok,
        "verification failed with exit {:?}\nstdout: {}\nstderr: {}",
        r.code, r.stdout, r.stderr
    );
    let report = r.json();
    assert_eq!(report["ok"], serde_json::json!(true), "{report:#}");
    let names: Vec<&str> = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"permit") && names.contains(&"chain") && names.contains(&"cross_anchor"),
        "the report skipped a check: {names:?}"
    );
}

#[test]
fn a_tampered_bundle_makes_the_command_exit_non_zero() {
    // The exit code is what CI, cron and shell scripts read. A verifier that
    // reports the failure only in its JSON would be trusted by every one of
    // them.
    let work = Work::new("auditor_bad");
    let (bundle, pubkey) = build_bundle(&work);
    std::fs::write(bundle.join("model.bin"), b"swapped-model").unwrap();

    let r = verify_bundle(&work, &bundle, &pubkey);
    assert!(
        !r.ok,
        "a bundle whose model was swapped exited 0:\n{}",
        r.stdout
    );
    assert_eq!(r.code, Some(1), "expected exit 1, got {:?}", r.code);
    assert_eq!(r.json()["ok"], serde_json::json!(false));
}

#[test]
fn verifying_a_bundle_needs_an_anchor_and_refuses_to_guess() {
    // With no anchor there is nothing to verify AGAINST, and the honest answer
    // is to refuse rather than to check the bundle against itself.
    let work = Work::new("no_anchor");
    let (bundle, _) = build_bundle(&work);

    let mut c = cli(&work);
    c.arg("verify-bundle").arg("--bundle").arg(&bundle);
    let r = run(c);
    assert!(
        !r.ok,
        "verify-bundle ran with no trust anchor: {}",
        r.stdout
    );
    assert!(
        r.stderr.contains("no trust anchor"),
        "unexpected stderr: {}",
        r.stderr
    );
}

#[test]
fn two_trust_anchors_are_a_refusal_not_a_preference() {
    // Root mode and leaf mode answer different questions. Silently picking one
    // would give an auditor a verdict about a trust model they did not choose.
    let work = Work::new("two_anchors");
    let (bundle, pubkey) = build_bundle(&work);

    let mut c = cli(&work);
    c.arg("verify-bundle")
        .arg("--bundle")
        .arg(&bundle)
        .args(["--permit-pubkey", &pubkey])
        .args(["--trust-anchor", &pubkey]);
    let r = run(c);
    assert!(!r.ok, "both anchors were accepted: {}", r.stdout);
    assert!(
        r.stderr.contains("EITHER"),
        "unexpected stderr: {}",
        r.stderr
    );
}

// ── Pinning is not optional by accident ─────────────────────────────────────

#[test]
fn verify_permit_ed25519_will_not_verify_unpinned_unless_told_to() {
    // Verifying a signature against the key the document itself carries proves
    // only that the document is internally consistent. The CLI must make that
    // an explicit choice, not the default that happens when a flag is
    // forgotten.
    let work = Work::new("unpinned");
    let (bundle, pubkey) = build_bundle(&work);
    let permit = bundle.join("permit.yaml");

    let mut c = cli(&work);
    c.arg("verify-permit-ed25519").arg("--permit").arg(&permit);
    let r = run(c);
    assert!(!r.ok, "an unpinned verification succeeded by default");
    assert!(
        r.stderr.contains("refusing unpinned"),
        "unexpected stderr: {}",
        r.stderr
    );

    // The opt-out works, and says out loud that it proves less.
    let mut c = cli(&work);
    c.arg("verify-permit-ed25519")
        .arg("--permit")
        .arg(&permit)
        .arg("--allow-unpinned");
    let r = run(c);
    assert!(r.ok, "--allow-unpinned failed: {}", r.stderr);
    let report = r.json();
    assert_eq!(report["pinned"], serde_json::json!(false));
    assert!(
        report["note"]
            .as_str()
            .unwrap_or_default()
            .contains("NOT checked against a trust anchor"),
        "an unpinned pass reported no caveat: {report:#}"
    );

    // And pinning the real key passes with no caveat.
    let mut c = cli(&work);
    c.arg("verify-permit-ed25519")
        .arg("--permit")
        .arg(&permit)
        .args(["--expected-pubkey", &pubkey]);
    let r = run(c);
    assert!(r.ok, "pinning the correct key failed: {}", r.stderr);
    assert_eq!(r.json()["pinned"], serde_json::json!(true));
}

#[test]
fn verify_permit_ed25519_rejects_the_wrong_pinned_key() {
    // The control for the test above: if pinning accepted everything, the
    // "pinned": true line would be decoration.
    let work = Work::new("wrong_pin");
    let (bundle, _) = build_bundle(&work);
    let other = Ed25519SigningKey::from_seed([0x77; 32]).public_key_hex();

    let mut c = cli(&work);
    c.arg("verify-permit-ed25519")
        .arg("--permit")
        .arg(bundle.join("permit.yaml"))
        .args(["--expected-pubkey", &other]);
    let r = run(c);
    assert!(
        !r.ok,
        "a permit signed by another key verified: {}",
        r.stdout
    );
}

#[test]
fn the_auditor_command_asks_for_no_shared_secret() {
    // `verify-permit-ed25519` is the third-party path. If it ever started loading
    // the MAC key, it would still pass every test that sets the key — and stop
    // working for the only people it is for. Here the variable is removed.
    let work = Work::new("no_secret");
    let (bundle, pubkey) = build_bundle(&work);

    let mut c = cli(&work);
    c.env_remove("LITATOLI_SIGNING_KEY")
        .arg("verify-permit-ed25519")
        .arg("--permit")
        .arg(bundle.join("permit.yaml"))
        .args(["--expected-pubkey", &pubkey]);
    let r = run(c);
    assert!(
        r.ok,
        "the auditor path needed a shared secret: {}\n{}",
        r.stderr, r.stdout
    );
}

// ── Signing says what it produced ───────────────────────────────────────────

#[test]
fn require_ed25519_fails_closed_when_no_key_is_provisioned() {
    // Without this, --require-ed25519 would fall back to a MAC-only signature:
    // a permit that looks signed, that no third party can check, produced by the
    // flag whose entire purpose is to prevent exactly that.
    let work = Work::new("require_ed");
    let src = work.path("permit.src.yaml");
    std::fs::write(&src, unsigned_permit("blake3:0")).unwrap();

    let mut c = cli(&work);
    c.env("LITATOLI_SIGNING_KEY", MAC_HEX)
        .args(["sign-permit", "--require-ed25519"])
        .arg("--permit")
        .arg(&src)
        .arg("--out")
        .arg(work.path("out.yaml"));
    let r = run(c);
    assert!(!r.ok, "sign-permit signed without the required Ed25519 key");
    assert!(
        r.stderr.contains("no Ed25519 key provisioned"),
        "unexpected stderr: {}",
        r.stderr
    );
    assert!(
        !work.path("out.yaml").exists(),
        "a refused signing still wrote a file"
    );
}

#[test]
fn a_mac_only_signature_is_announced_as_not_third_party_verifiable() {
    // It is allowed — it is the dev path — but it must never be mistaken for
    // the auditable one. The warning is the only thing separating them.
    let work = Work::new("mac_only");
    let src = work.path("permit.src.yaml");
    std::fs::write(&src, unsigned_permit("blake3:0")).unwrap();
    let out = work.path("out.yaml");

    let mut c = cli(&work);
    c.env("LITATOLI_SIGNING_KEY", MAC_HEX)
        .arg("sign-permit")
        .arg("--permit")
        .arg(&src)
        .arg("--out")
        .arg(&out);
    let r = run(c);
    assert!(r.ok, "MAC-only signing failed: {}", r.stderr);
    assert!(
        r.stderr.contains("a third party cannot verify"),
        "a MAC-only permit was produced with no warning: {}",
        r.stderr
    );

    // And the resulting permit really does lack the auditor-verifiable half.
    let mut c = cli(&work);
    c.arg("verify-permit-ed25519")
        .arg("--permit")
        .arg(&out)
        .arg("--allow-unpinned");
    let r = run(c);
    assert!(
        !r.ok,
        "a MAC-only permit passed the third-party verification path: {}",
        r.stdout
    );
}

#[test]
fn verify_permit_refuses_to_pin_a_key_a_mac_only_permit_does_not_have() {
    // Passing --expected-pubkey states an expectation. A permit with no Ed25519
    // signature at all does not meet it, and answering "ok" because the MAC
    // checked out would answer a question nobody asked.
    let work = Work::new("pin_mac_only");
    let src = work.path("permit.src.yaml");
    std::fs::write(&src, unsigned_permit("blake3:0")).unwrap();
    let out = work.path("out.yaml");

    let mut c = cli(&work);
    c.env("LITATOLI_SIGNING_KEY", MAC_HEX)
        .arg("sign-permit")
        .arg("--permit")
        .arg(&src)
        .arg("--out")
        .arg(&out);
    assert!(run(c).ok);

    let pubkey = Ed25519SigningKey::from_seed(ED_SEED).public_key_hex();
    let mut c = cli(&work);
    c.env("LITATOLI_SIGNING_KEY", MAC_HEX)
        .arg("verify-permit")
        .arg("--permit")
        .arg(&out)
        .args(["--expected-pubkey", &pubkey]);
    let r = run(c);
    assert!(!r.ok, "verify-permit answered ok: {}", r.stdout);
    assert!(
        r.stderr.contains("MAC-only"),
        "unexpected stderr: {}",
        r.stderr
    );
}
