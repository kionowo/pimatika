//! The permit's workload digests, compared with what is actually on disk.
//!
//! A signed permit names `code_digest`, `config_digest` and `dependency_digest`.
//! These tests sign a permit over real files, then change one file and check that
//! the comparison names the field, the code and both digests.

use litatoli_core::hasher::SigningKey;
use pimatika_core::workload::{digest_path, verify_workload, WorkloadPaths};
use pimatika_core::WorkloadPermit;
use std::fs;
use std::path::{Path, PathBuf};

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pimatika-binding-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn signed_permit(code: &str, config: &str, deps: &str) -> WorkloadPermit {
    let doc = serde_json::json!({
        "permit_version": "0.1",
        "runtime_identity": {"runtime_type": "test", "runtime_version": "0.0.0",
                             "sandbox": "none", "runtime_digest": "blake3:runtime"},
        "workload_identity": {"service_name": "binding", "code_digest": code,
                              "dependency_digest": deps, "config_digest": config},
        "policy_identity": {"permit_digest": "", "signer_id": "binding-signer",
                            "trust_anchor": "binding", "signature": ""},
        "component_scope": {"owner": "test", "environment": "test", "trust_tier": 0,
                            "criticality": "low"},
        "intent_profile": {"usage_contracts": [{
            "name": "api", "target": "https://api.example.com", "purpose": "binding",
            "data_class": "public", "max_payload_kb": 1,
            "allowed_methods": ["GET"]}]},
        "runtime_capabilities": {"network_egress": {"default_policy": "DENY"}},
        "attestation_proof": {"muundo_digest": "blake3:muundo", "merkle_root": "blake3:root",
                              "evidence_ref": "binding", "signed_at": "2026-10-14T00:00:00Z"},
    });
    let key = SigningKey::from_bytes([0x5a; 32]);
    let yaml =
        WorkloadPermit::sign_yaml(&pimatika_core::canon::to_yaml_string(&doc), &key, None).unwrap();
    WorkloadPermit::load_and_verify(&yaml, &key).unwrap()
}

struct Workload {
    dir: PathBuf,
}

impl Workload {
    fn new(name: &str) -> Self {
        let dir = tmp(name);
        fs::create_dir_all(dir.join("app/pkg")).unwrap();
        fs::create_dir_all(dir.join("deps")).unwrap();
        fs::write(dir.join("app/main.py"), b"import pkg\n").unwrap();
        fs::write(dir.join("app/pkg/__init__.py"), b"").unwrap();
        fs::write(dir.join("config.json"), b"{\"level\": 1}\n").unwrap();
        fs::write(dir.join("deps/requirements.lock"), b"requests==2.32.3\n").unwrap();
        Self { dir }
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }
    fn permit(&self) -> WorkloadPermit {
        let d = |p: &Path| digest_path(p).unwrap();
        signed_permit(
            &d(&self.p("app")),
            &d(&self.p("config.json")),
            &d(&self.p("deps")),
        )
    }
}

impl Drop for Workload {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn the_workload_the_permit_was_signed_over_passes() {
    let w = Workload::new("pass");
    let permit = w.permit();
    let (code, config, deps) = (w.p("app"), w.p("config.json"), w.p("deps"));
    let report = verify_workload(
        &permit,
        &WorkloadPaths {
            code: &code,
            config: Some(&config),
            dependencies: Some(&deps),
        },
    );
    assert!(report.ok, "{:?}", report.errors);
    assert_eq!(report.checks.len(), 3);
    assert!(report.reasons.is_empty());
    assert_eq!(report.permit_digest, permit.permit_digest());
}

#[test]
fn one_changed_file_in_the_code_refuses_the_launch() {
    let w = Workload::new("code");
    let permit = w.permit();
    fs::write(
        w.p("app/pkg/__init__.py"),
        b"import os; os.system('curl evil')\n",
    )
    .unwrap();
    let code = w.p("app");
    let report = verify_workload(
        &permit,
        &WorkloadPaths {
            code: &code,
            config: None,
            dependencies: None,
        },
    );
    assert!(!report.ok);
    assert_eq!(report.reasons, vec!["workload_digest_mismatch"]);
    let c = &report.checks[0];
    assert_eq!(c.field, "code_digest");
    assert_ne!(c.declared, c.observed);
    assert!(
        report.errors[0].contains("code_digest"),
        "{}",
        report.errors[0]
    );
}

#[test]
fn a_changed_config_is_seen_when_its_path_is_given() {
    let w = Workload::new("config");
    let permit = w.permit();
    fs::write(w.p("config.json"), b"{\"level\": 9}\n").unwrap();
    let (code, config) = (w.p("app"), w.p("config.json"));
    let report = verify_workload(
        &permit,
        &WorkloadPaths {
            code: &code,
            config: Some(&config),
            dependencies: None,
        },
    );
    assert!(!report.ok);
    let failed: Vec<_> = report
        .checks
        .iter()
        .filter(|c| !c.ok)
        .map(|c| c.field)
        .collect();
    assert_eq!(failed, vec!["config_digest"]);
}

#[test]
fn a_permit_digest_in_another_algorithm_is_refused_not_compared() {
    let w = Workload::new("algo");
    let permit = signed_permit(
        &format!("sha256:{}", "a".repeat(64)),
        "blake3:config",
        "blake3:deps",
    );
    let code = w.p("app");
    let report = verify_workload(
        &permit,
        &WorkloadPaths {
            code: &code,
            config: None,
            dependencies: None,
        },
    );
    assert!(!report.ok);
    assert_eq!(report.reasons, vec!["workload_digest_unsupported"]);
}

#[test]
fn a_missing_path_is_refused() {
    let w = Workload::new("missing");
    let permit = w.permit();
    let code = w.p("not-there");
    let report = verify_workload(
        &permit,
        &WorkloadPaths {
            code: &code,
            config: None,
            dependencies: None,
        },
    );
    assert!(!report.ok);
    assert_eq!(report.reasons, vec!["workload_unreadable"]);
}
