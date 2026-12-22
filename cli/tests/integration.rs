//! pimatika-cli integration tests (invoke the built binary as a subprocess).

use std::process::Command;

/// Path to the built `pimatika-cli` binary (cargo provides this for integration
/// tests). A deterministic signing key lets key-loading subcommands run.
fn pimatika() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pimatika-cli"));
    c.env("LITATOLI_SIGNING_KEY", "aa".repeat(32));
    c
}

#[test]
fn test_stamp_permit_fails_closed_without_ca_or_ack() {
    // RFC 3161 timestamping: without --tsa-ca (full validation) or
    // --allow-unverified-tsa, the stored token would not be cryptographically
    // validated, so `stamp-permit` must refuse (non-zero exit) before any TSA
    // network call — a partial stamp can't masquerade as a verified timestamp.
    let out = pimatika()
        .args(["stamp-permit", "--permit", "/tmp/does-not-exist.yaml"])
        .output()
        .expect("run pimatika-cli");
    assert!(
        !out.status.success(),
        "stamp-permit without a trust anchor must fail"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("does not cryptographically validate"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn test_stamp_overlay_fails_closed_without_ca_or_ack() {
    // Same fail-closed gate as stamp-permit; it fires before stdin is read.
    let out = pimatika()
        .args(["stamp-overlay", "--out", "/tmp/pimatika-stamp-test.tsr"])
        .output()
        .expect("run pimatika-cli");
    assert!(
        !out.status.success(),
        "stamp-overlay without a trust anchor must fail"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("does not cryptographically validate"),
        "unexpected stderr: {stderr}"
    );
}
