use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use litatoli_core::hasher::SigningKey;
use pimatika_core::timestamp::{stamp_overlay_signature, stamp_permit_signature, TimestampToken};
use pimatika_core::types::Overlay;
use pimatika_core::{
    overlay_canonical_for_signing, sign_overlay, EgressRequest, Enforcer, EvidenceWriter,
    LitatoliEvidenceWriter, WorkloadPermit,
};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "pimatika-cli",
    // `--version` / `-V`: the version Cargo built, so a bug report names the binary it ran.
    version,
    about ="Sign and verify Pimatika permits and proof bundles, and judge egress requests"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Verify a permit signature (keyed-BLAKE3 MAC; requires the shared signing
    /// key). When the permit carries an Ed25519 dual signature it is verified
    /// too; pass --expected-pubkey to additionally REQUIRE and pin it.
    VerifyPermit {
        #[arg(long)]
        permit: PathBuf,
        /// Require the Ed25519 dual signature and pin it to this public key
        /// (hex, 64 chars). Fails if the permit is MAC-only or signed by any
        /// other key.
        #[arg(long)]
        expected_pubkey: Option<String>,
    },
    /// Verify ONLY a permit's Ed25519 public-key signature — the third-party
    /// (auditor) path: no shared MAC secret is needed. Fail-closed pinning:
    /// pass --expected-pubkey, or --allow-unpinned to explicitly opt out.
    VerifyPermitEd25519 {
        #[arg(long)]
        permit: PathBuf,
        /// The signer's Ed25519 public key to pin (hex, 64 chars).
        #[arg(long)]
        expected_pubkey: Option<String>,
        /// Verify against the pubkey embedded in the permit without pinning.
        /// Without pinning, any keypair could have produced the document.
        #[arg(long)]
        allow_unpinned: bool,
    },
    /// Sign (or re-sign) a permit: fills permit_digest, the keyed-BLAKE3 MAC
    /// signature and — when an Ed25519 key is provisioned (litatoli key
    /// resolution: LITATOLI_ED25519_KEY / LITATOLI_ED25519_KEY_FILE /
    /// ~/.config/litatoli/ed25519.key) — the non-repudiable Ed25519 dual
    /// signature a third party can verify. Prints the signed YAML to stdout
    /// unless --out is given.
    SignPermit {
        #[arg(long)]
        permit: PathBuf,
        /// Where to write the signed permit (default: stdout).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Fail if no Ed25519 key is provisioned instead of falling back to a
        /// MAC-only signature (which a third party cannot verify).
        #[arg(long)]
        require_ed25519: bool,
    },
    /// Print the `blake3:<hex>` digest of a file or a directory, in the
    /// format `verify-workload` compares — the value a build writes into
    /// `workload_identity.code_digest` (and `config_digest`,
    /// `dependency_digest`) before the permit is signed.
    DigestPath { path: PathBuf },
    /// Before launching a workload: verify the permit, recompute the digests of
    /// the paths given, and compare them with the ones the permit signed. Prints
    /// a JSON report; exits 1 when anything differs or cannot be read.
    VerifyWorkload {
        #[arg(long)]
        permit: PathBuf,
        /// The code that will run (a file or a directory). Required.
        #[arg(long)]
        code: PathBuf,
        /// Its configuration, compared with `config_digest`.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Its dependencies, compared with `dependency_digest`.
        #[arg(long)]
        dependencies: Option<PathBuf>,
    },
    /// Load a permit and run one egress check from stdin (JSON EgressRequest).
    Check {
        #[arg(long)]
        permit: PathBuf,
        /// Path to the append-only evidence log. Defaults to
        /// `.pimatika/evidence/pimatika-egress.jsonl` under the cwd.
        #[arg(long)]
        log_file: Option<PathBuf>,
    },
    /// Sign an overlay payload supplied as JSON on stdin and print the
    /// signed overlay (with `signature` and `key_id` populated) to stdout.
    /// Producers can use this to validate that their canonicalization
    /// matches `pimatika-core`.
    SignOverlay,
    /// Print the canonical bytes that would be fed to the signing key for
    /// the JSON overlay payload supplied on stdin. Use this to debug
    /// signature mismatches.
    OverlayCanonical,
    /// Obtain an RFC 3161 trusted timestamp over a signed permit's signature,
    /// anchoring *when* it was signed to a third-party TSA (pimatika's `signed_at`
    /// is otherwise self-asserted). Writes the DER token as a `.tsr` sidecar.
    StampPermit {
        #[arg(long)]
        permit: PathBuf,
        /// TSA URL (http:// or https://). Requires the `curl` binary at runtime.
        #[arg(long, default_value = "http://timestamp.digicert.com")]
        tsa: String,
        /// TSA trust anchor (issuing CA certificate, PEM). When set, the token
        /// is FULLY validated (imprint + nonce + CMS signature + cert chain, via
        /// `openssl ts -verify`) before being written; a token that fails is
        /// rejected. Requires the `openssl` binary at runtime.
        #[arg(long)]
        tsa_ca: Option<PathBuf>,
        /// Store the token WITHOUT cryptographic validation (only the PKIStatus
        /// is checked). Required when --tsa-ca is not given, so an unvalidated
        /// stamp can't be mistaken for a verified timestamp.
        #[arg(long)]
        allow_unverified_tsa: bool,
        /// Where to write the `.tsr` sidecar (default: `<permit>.tsr`).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Assemble a portable proof bundle directory (permit + evidence log +
    /// optional registry + optional model artifact + manifest) — the
    /// "Sovereign Evidence Plane" package an auditor verifies offline.
    BundleCreate {
        #[arg(long)]
        permit: PathBuf,
        #[arg(long)]
        evidence: PathBuf,
        /// Signed key registry (root-anchor / rotation mode).
        #[arg(long)]
        registry: Option<PathBuf>,
        /// Model artifact to bundle (its digest is cross-checked at verify).
        #[arg(long)]
        model: Option<PathBuf>,
        /// Output bundle directory.
        #[arg(long)]
        out: PathBuf,
        /// Creation timestamp (ISO-8601 UTC). Defaults to now.
        #[arg(long)]
        created_at: Option<String>,
    },

    /// Verify a proof bundle OFFLINE with no shared secret: Permit Ed25519,
    /// full evidence chain, and journal↔permit↔artifact cross-anchoring. The
    /// trust anchor is supplied here (never taken from inside the bundle):
    /// either pin the leaf keys, or pin the ROOT and let the bundle's registry
    /// authorize them (rotation).
    VerifyBundle {
        #[arg(long)]
        bundle: PathBuf,
        /// Root-anchor mode: pin the registry root public key (hex).
        #[arg(long)]
        trust_anchor: Option<String>,
        /// Optional out-of-band head anchor: the expected merkle_root of the
        /// terminal checkpoint. Pinning it closes ROLLBACK (truncation to a
        /// prior valid checkpoint), which an offline bundle cannot otherwise
        /// detect. Obtain it the same way as the root key (out of band).
        #[arg(long)]
        expect_head: Option<String>,
        /// Freshness (tier-2) check via a witness backend: `file:<path>`,
        /// `http(s)://<url>` (self-hosted / managed), or `rekor:[url]` (a public
        /// transparency log). Compares the bundle's terminal checkpoint against
        /// the latest witnessed head to REJECT rollback/truncation.
        #[arg(long)]
        witness: Option<String>,
        /// Pinned key (hex), obtained out of band. For file/http witnesses this
        /// is the witness's Ed25519 public key (required). For `rekor:` it
        /// optionally pins the log's key fingerprint (`logID`).
        #[arg(long)]
        witness_pubkey: Option<String>,
        /// The HTTP witness is public and takes no credential. Otherwise an
        /// `http(s)` witness needs `LITATOLI_WITNESS_TOKEN` (or
        /// `LITATOLI_WITNESS_TOKEN_FILE`), sent as a bearer token.
        #[arg(long)]
        public_witness: bool,
        /// The namespace the witness must have recorded the head in, obtained
        /// out of band — on the managed witness, the producer's tenant id. A
        /// receipt is refused without it, and refused when it names
        /// another namespace: one witness key serves several tenants, and a
        /// head another tenant recorded under the same workload id would
        /// otherwise verify the same way.
        #[arg(long)]
        witness_namespace: Option<String>,
        /// Leaf mode: pin the permit signer key (hex).
        #[arg(long)]
        permit_pubkey: Option<String>,
        /// Leaf mode: pin the evidence signer key (hex). Defaults to
        /// --permit-pubkey when a single key signs both.
        #[arg(long)]
        evidence_pubkey: Option<String>,
    },

    /// Obtain an RFC 3161 trusted timestamp over a signed overlay's signature
    /// (the overlay JSON is read from stdin), anchoring *when* it was
    /// signed/renewed to a third-party TSA. Overlays expire and are renewed, so
    /// this closes the same self-asserted-time gap as stamp-permit.
    StampOverlay {
        /// TSA URL (http:// or https://). Requires the `curl` binary at runtime.
        #[arg(long, default_value = "http://timestamp.digicert.com")]
        tsa: String,
        /// TSA trust anchor (issuing CA certificate, PEM). When set, the token
        /// is FULLY validated before being written; a token that fails is
        /// rejected. Requires the `openssl` binary at runtime.
        #[arg(long)]
        tsa_ca: Option<PathBuf>,
        /// Store the token WITHOUT cryptographic validation (only PKIStatus).
        /// Required when --tsa-ca is not given.
        #[arg(long)]
        allow_unverified_tsa: bool,
        /// Where to write the `.tsr` sidecar.
        #[arg(long)]
        out: PathBuf,
    },
}

/// Fail closed unless a trust anchor (--tsa-ca, full validation) or an explicit
/// unverified acknowledgement (--allow-unverified-tsa) is given.
fn require_tsa_gate(tsa_ca: &Option<PathBuf>, allow_unverified_tsa: bool) -> Result<()> {
    if tsa_ca.is_none() && !allow_unverified_tsa {
        anyhow::bail!(
            "RFC 3161 timestamping without --tsa-ca does not cryptographically validate the \
             token (message imprint, nonce, CMS signature and TSA certificate chain). Pass \
             --tsa-ca <ca.pem> for full validation, or --allow-unverified-tsa to store an \
             unvalidated token and check the .tsr yourself with `openssl ts -verify`."
        );
    }
    Ok(())
}

/// Persist the token and print the result. A stamp validated against a trust
/// anchor is authoritative; a transport-only one is reported non-authoritative
/// (overall_ok=false) and exits non-zero — a partial stamp must not masquerade
/// as a verified RFC 3161 timestamp.
fn emit_stamp(
    source: &str,
    out_path: &Path,
    token: &TimestampToken,
    authoritative: bool,
) -> Result<()> {
    std::fs::write(out_path, &token.token_der)?;
    let report = serde_json::json!({
        "overall_ok": authoritative,
        "authoritative": authoritative,
        "source": source,
        "tsr": out_path.display().to_string(),
        "timestamp": token,
        "note": if authoritative {
            serde_json::Value::Null
        } else {
            serde_json::Value::String(
                "transport-only: token stored but NOT cryptographically validated (no \
                 --tsa-ca); not an authoritative RFC 3161 timestamp"
                    .to_string(),
            )
        },
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    if !authoritative {
        std::process::exit(1);
    }
    Ok(())
}

/// Load the shared keyed-BLAKE3 MAC key. Only the trust-domain commands need
/// it — the auditor path (`verify-permit-ed25519`) must work without any secret.
fn load_mac_key() -> Result<SigningKey> {
    SigningKey::load().context("load signing key")
}

/// Read the whole of stdin — every command that takes a document takes it there.
fn read_stdin() -> Result<String> {
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf)?;
    Ok(buf)
}

// ---------------------------------------------------------------------------
// One function per subcommand
// ---------------------------------------------------------------------------
// `main` used to hold all ten bodies inline, which made it the most complex
// function in the crate by a wide margin: every arm's error handling, every
// branch, in one scope. Each arm is independent of the others, so each is its
// own function and `main` is the dispatch table it always was.

fn cmd_verify_workload(
    permit: PathBuf,
    code: PathBuf,
    config: Option<PathBuf>,
    dependencies: Option<PathBuf>,
) -> Result<()> {
    let key = load_mac_key()?;
    let yaml = std::fs::read_to_string(&permit)?;
    let parsed = WorkloadPermit::load_and_verify(&yaml, &key)?;
    let report = pimatika_core::workload::verify_workload(
        &parsed,
        &pimatika_core::workload::WorkloadPaths {
            code: &code,
            config: config.as_deref(),
            dependencies: dependencies.as_deref(),
        },
    );
    println!("{}", serde_json::to_string_pretty(&report)?);
    if !report.ok {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_verify_permit(permit: PathBuf, expected_pubkey: Option<String>) -> Result<()> {
    let key = load_mac_key()?;
    let yaml = std::fs::read_to_string(&permit)?;
    let parsed = WorkloadPermit::load_and_verify(&yaml, &key)?;
    if let Some(expected) = expected_pubkey {
        // load_and_verify already validated the ed25519 signature when
        // present; here we additionally REQUIRE it and pin the key.
        match parsed.policy_identity.ed25519_pubkey.as_deref() {
            Some(pk) if pk.eq_ignore_ascii_case(expected.trim()) => {}
            Some(_) => {
                anyhow::bail!("permit is Ed25519-signed by a DIFFERENT key than --expected-pubkey")
            }
            None => anyhow::bail!(
                "--expected-pubkey given but the permit carries no Ed25519 dual \
                 signature (MAC-only); re-sign it with `sign-permit --require-ed25519`"
            ),
        }
    }
    println!("ok");
    Ok(())
}

fn cmd_verify_permit_ed25519(
    permit: PathBuf,
    expected_pubkey: Option<String>,
    allow_unpinned: bool,
) -> Result<()> {
    let yaml = std::fs::read_to_string(&permit)?;
    let parsed = WorkloadPermit::verify_ed25519(&yaml, expected_pubkey.as_deref(), allow_unpinned)?;
    let report = serde_json::json!({
        "overall_ok": true,
        "permit_digest": parsed.permit_digest(),
        "ed25519_pubkey": parsed.policy_identity.ed25519_pubkey,
        "pinned": expected_pubkey.is_some(),
        "note": if expected_pubkey.is_some() {
            serde_json::Value::Null
        } else {
            serde_json::Value::String(
                "unpinned: signature is self-consistent but the signer identity \
                 was NOT checked against a trust anchor"
                    .to_string(),
            )
        },
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn cmd_sign_permit(permit: PathBuf, out: Option<PathBuf>, require_ed25519: bool) -> Result<()> {
    let key = load_mac_key()?;
    let ed_key = litatoli_core::hasher::Ed25519SigningKey::load_optional()
        .map_err(|e| anyhow::anyhow!("load Ed25519 key: {e}"))?;
    if require_ed25519 && ed_key.is_none() {
        anyhow::bail!(
            "--require-ed25519: no Ed25519 key provisioned. Generate one explicitly \
             with `litatoli keygen` (or set LITATOLI_ED25519_KEY / \
             LITATOLI_ED25519_KEY_FILE)."
        );
    }
    let yaml = std::fs::read_to_string(&permit)?;
    let signed = WorkloadPermit::sign_yaml(&yaml, &key, ed_key.as_ref())?;
    match &out {
        Some(path) => {
            std::fs::write(path, &signed)?;
            eprintln!(
                "signed ({}) -> {}",
                if ed_key.is_some() {
                    "blake3-keyed + ed25519"
                } else {
                    "blake3-keyed only — NOT third-party verifiable"
                },
                path.display()
            );
        }
        None => print!("{signed}"),
    }
    if ed_key.is_none() {
        eprintln!(
            "warning: MAC-only signature; a third party cannot verify this permit. \
             Provision an Ed25519 key (`litatoli keygen`) for auditor-verifiable signing."
        );
    }
    Ok(())
}

fn cmd_check(permit: PathBuf, log_file: Option<PathBuf>) -> Result<()> {
    let key = load_mac_key()?;
    let yaml = std::fs::read_to_string(&permit)?;
    let parsed = WorkloadPermit::load_and_verify(&yaml, &key)?;

    let log_path =
        log_file.unwrap_or_else(|| PathBuf::from(".pimatika/evidence/pimatika-egress.jsonl"));
    let writer = LitatoliEvidenceWriter::new(&log_path).context("open pimatika evidence log")?;
    let evidence: Arc<dyn EvidenceWriter> = Arc::new(writer);
    let enf = Enforcer::with_evidence(parsed, evidence);

    let req: EgressRequest = serde_json::from_str(&read_stdin()?)?;
    let decision = enf.check(&req);
    println!("{}", serde_json::to_string_pretty(&decision)?);
    Ok(())
}

fn cmd_bundle_create(
    permit: PathBuf,
    evidence: PathBuf,
    registry: Option<PathBuf>,
    model: Option<PathBuf>,
    out: PathBuf,
    created_at: Option<String>,
) -> Result<()> {
    let created = created_at.unwrap_or_else(litatoli_core::utils::now_iso);
    let manifest_path = pimatika_core::bundle::create_bundle(
        &out,
        &permit,
        &evidence,
        registry.as_deref(),
        model.as_deref(),
        created,
    )
    .map_err(|e| anyhow::anyhow!("create bundle: {e}"))?;
    eprintln!("bundle -> {}", out.display());
    println!(
        "{}",
        serde_json::json!({ "ok": true, "bundle": out.display().to_string(),
                            "manifest": manifest_path.display().to_string() })
    );
    Ok(())
}

/// Tier-2 freshness: compare the bundle's terminal checkpoint against the
/// latest witnessed head. Prints the freshness report and returns whether it
/// passed.
fn bundle_freshness(
    bundle: &Path,
    wspec: &str,
    witness_pubkey: Option<&str>,
    public_witness: bool,
    witness_namespace: Option<&str>,
) -> Result<bool> {
    let wpk = witness_pubkey.unwrap_or_default();
    let manifest = pimatika_core::bundle::load_manifest(bundle)?;
    let entries = litatoli_core::evidence_log::read_entries_raw(&bundle.join(&manifest.evidence))
        .map_err(|e| anyhow::anyhow!("read evidence for freshness: {e}"))?;
    let last = entries
        .last()
        .ok_or_else(|| anyhow::anyhow!("empty evidence log"))?;
    let workload_id = entries
        .iter()
        .find(|e| e.evidence_type == "ai_inference")
        .and_then(|e| e.payload.get("permit_digest").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();
    let head = litatoli_core::witness::Head {
        workload_id,
        seq: last.seq,
        merkle_root: last
            .payload
            .get("merkle_root")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        // Whichever suite wrote the chain. A GM log carries `sm3_signature`
        // and `sm2_pubkey` and no BLAKE3 or Ed25519 field at all, so reading
        // those two directly gives an empty head for a log that is perfectly
        // valid — and `.expect()` here would panic on it instead.
        head_hash: last.mac_or_empty().to_string(),
        evidence_pubkey: last.public_key().unwrap_or_default().to_string(),
        timestamp: last.timestamp.clone(),
    };
    // Public transparency log (Rekor) vs the managed/self-hosted witness:
    // different proof model, dispatched separately. For rekor,
    // --witness-pubkey (when given) pins the log's key fingerprint (`logID`),
    // obtained out of band.
    let fresh = if wspec.starts_with("rekor:") {
        let url = litatoli_core::rekor::rekor_url_from_spec(wspec)
            .map_err(|e| anyhow::anyhow!("witness: {e}"))?;
        litatoli_core::rekor::check_freshness(&url, &head, witness_pubkey)
            .map_err(|e| anyhow::anyhow!("rekor freshness: {e}"))?
    } else {
        let auth = litatoli_core::witness::WitnessAuth::from_env(public_witness)
            .map_err(|e| anyhow::anyhow!("witness credential: {e}"))?;
        // A `file:` registry is signed by this reader, under the namespace it
        // is told (FORMAT.md §7.7), so that is also the one to expect. An
        // HTTP witness signs under its own, and only the flag says which.
        let expected = if wspec.starts_with("file:") {
            Some(
                witness_namespace
                    .map(str::to_string)
                    .unwrap_or_else(litatoli_core::witness::file_namespace_from_env),
            )
        } else {
            witness_namespace.map(str::to_string)
        };
        let w = litatoli_core::witness::open_witness_in(wspec, auth, expected.as_deref())
            .map_err(|e| anyhow::anyhow!("witness: {e}"))?;
        let latest = w
            .latest(&head.workload_id)
            .map_err(|e| anyhow::anyhow!("witness latest: {e}"))?;
        litatoli_core::witness::check_freshness(&head, latest.as_ref(), wpk, expected.as_deref())
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "freshness": fresh
        }))?
    );
    Ok(fresh.ok)
}

#[allow(clippy::too_many_arguments)]
fn cmd_verify_bundle(
    bundle: PathBuf,
    trust_anchor: Option<String>,
    permit_pubkey: Option<String>,
    evidence_pubkey: Option<String>,
    expect_head: Option<String>,
    witness: Option<String>,
    witness_pubkey: Option<String>,
    public_witness: bool,
    witness_namespace: Option<String>,
) -> Result<()> {
    let trust = match (trust_anchor, permit_pubkey) {
        (Some(root), None) => pimatika_core::bundle::BundleTrust::Root(root),
        (None, Some(bpk)) => pimatika_core::bundle::BundleTrust::Leaf {
            evidence_pubkey: evidence_pubkey.unwrap_or_else(|| bpk.clone()),
            permit_pubkey: bpk,
        },
        (Some(_), Some(_)) => anyhow::bail!(
            "pass EITHER --trust-anchor (root mode) OR --permit-pubkey (leaf mode), not both"
        ),
        (None, None) => anyhow::bail!(
            "no trust anchor: pass --trust-anchor <root> (rotation) or --permit-pubkey <leaf>"
        ),
    };
    let report = pimatika_core::bundle::verify_bundle(&bundle, &trust, expect_head.as_deref())
        .map_err(|e| anyhow::anyhow!("verify bundle: {e}"))?;
    println!("{}", serde_json::to_string_pretty(&report)?);

    // Tier-2 freshness (optional, needs a witness).
    let fresh_ok = match &witness {
        Some(wspec) => bundle_freshness(
            &bundle,
            wspec,
            witness_pubkey.as_deref(),
            public_witness,
            witness_namespace.as_deref(),
        )?,
        None => true,
    };

    if !report.ok || !fresh_ok {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_sign_overlay() -> Result<()> {
    let key = load_mac_key()?;
    let mut overlay: Overlay =
        serde_json::from_str(&read_stdin()?).context("parse overlay JSON from stdin")?;
    sign_overlay(&mut overlay, &key);
    println!("{}", serde_json::to_string_pretty(&overlay)?);
    Ok(())
}

fn cmd_overlay_canonical() -> Result<()> {
    let overlay: Overlay =
        serde_json::from_str(&read_stdin()?).context("parse overlay JSON from stdin")?;
    let bytes = overlay_canonical_for_signing(&overlay);
    std::io::Write::write_all(&mut std::io::stdout(), &bytes)?;
    Ok(())
}

fn cmd_stamp_permit(
    permit: PathBuf,
    tsa: String,
    tsa_ca: Option<PathBuf>,
    allow_unverified_tsa: bool,
    out: Option<PathBuf>,
) -> Result<()> {
    require_tsa_gate(&tsa_ca, allow_unverified_tsa)?;
    let key = load_mac_key()?;
    let yaml = std::fs::read_to_string(&permit)?;
    let parsed = WorkloadPermit::load_and_verify(&yaml, &key)?;
    let out_path = out.unwrap_or_else(|| permit.with_extension("tsr"));
    let work_dir = out_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let token = stamp_permit_signature(&parsed, &tsa, tsa_ca.as_deref(), &work_dir)?;
    emit_stamp(
        &permit.display().to_string(),
        &out_path,
        &token,
        tsa_ca.is_some(),
    )
}

fn cmd_stamp_overlay(
    tsa: String,
    tsa_ca: Option<PathBuf>,
    allow_unverified_tsa: bool,
    out: PathBuf,
) -> Result<()> {
    require_tsa_gate(&tsa_ca, allow_unverified_tsa)?;
    let overlay: Overlay =
        serde_json::from_str(&read_stdin()?).context("parse signed overlay JSON from stdin")?;
    let work_dir = out
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let token = stamp_overlay_signature(&overlay, &tsa, tsa_ca.as_deref(), &work_dir)?;
    emit_stamp("overlay (stdin)", &out, &token, tsa_ca.is_some())
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.cmd {
        Cmd::VerifyPermit {
            permit,
            expected_pubkey,
        } => cmd_verify_permit(permit, expected_pubkey),
        Cmd::VerifyPermitEd25519 {
            permit,
            expected_pubkey,
            allow_unpinned,
        } => cmd_verify_permit_ed25519(permit, expected_pubkey, allow_unpinned),
        Cmd::SignPermit {
            permit,
            out,
            require_ed25519,
        } => cmd_sign_permit(permit, out, require_ed25519),
        Cmd::Check { permit, log_file } => cmd_check(permit, log_file),
        Cmd::DigestPath { path } => {
            println!("{}", pimatika_core::workload::digest_path(&path)?);
            Ok(())
        }
        Cmd::VerifyWorkload {
            permit,
            code,
            config,
            dependencies,
        } => cmd_verify_workload(permit, code, config, dependencies),
        Cmd::BundleCreate {
            permit,
            evidence,
            registry,
            model,
            out,
            created_at,
        } => cmd_bundle_create(permit, evidence, registry, model, out, created_at),
        Cmd::VerifyBundle {
            bundle,
            trust_anchor,
            permit_pubkey,
            evidence_pubkey,
            expect_head,
            witness,
            witness_pubkey,
            public_witness,
            witness_namespace,
        } => cmd_verify_bundle(
            bundle,
            trust_anchor,
            permit_pubkey,
            evidence_pubkey,
            expect_head,
            witness,
            witness_pubkey,
            public_witness,
            witness_namespace,
        ),
        Cmd::SignOverlay => cmd_sign_overlay(),
        Cmd::OverlayCanonical => cmd_overlay_canonical(),
        Cmd::StampPermit {
            permit,
            tsa,
            tsa_ca,
            allow_unverified_tsa,
            out,
        } => cmd_stamp_permit(permit, tsa, tsa_ca, allow_unverified_tsa, out),
        Cmd::StampOverlay {
            tsa,
            tsa_ca,
            allow_unverified_tsa,
            out,
        } => cmd_stamp_overlay(tsa, tsa_ca, allow_unverified_tsa, out),
    }
}
