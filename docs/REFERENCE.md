# Reference

Operational reference for `pimatika-core` and `pimatika-cli`. For the concepts
and the permit schema, see [`ARCHITECTURE.md`](ARCHITECTURE.md); for the trust
boundary, see [`SECURITY-MODEL.md`](SECURITY-MODEL.md).

## What Pimatika judges

The unit of governance is the **permit** — a YAML file produced at build time,
signed with keyed-BLAKE3, that declares:

- `permit_version` — must be exactly `"0.1"`.
- `intent_profile.usage_contracts` — the named outbound targets the workload is
  allowed to reach (one exact target URL each — no wildcard or pattern — with
  allowed HTTP methods, max payload, data class, purpose). A draft contract that
  still leaves `purpose`, `data_class`,
  or `max_payload_kb` as the literal placeholder `HUMAN_REQUIRED` is **rejected
  at load** (`WorkloadPermit::load_and_verify` fails) — a human must complete these before
  the permit is signed.
- `runtime_capabilities.network_egress.default_policy` — MUST be `DENY`
  (uppercase); permit load fails otherwise.
- `policy_identity` — signer, trust anchor, `permit_digest`, signature,
  `signature_key_id`.
- `workload_identity` — the service name and the digests of the code, its
  configuration and its dependencies (`code_digest`, `config_digest`,
  `dependency_digest`). `verify-workload` recomputes them on the paths about
  to run and refuses a difference — see [Before launching: the workload
  check](#before-launching-the-workload-check).
- `runtime_identity` / `component_scope` / `attestation_proof` — build-side
  attestation that Pimatika checks for shape but does not otherwise interpret.
  Each must be a mapping with its required fields: `runtime_type`,
  `runtime_version`, `sandbox`, `runtime_digest`; `owner`, `environment`,
  `trust_tier`, `criticality`; `muundo_digest`, `merkle_root`, `evidence_ref`,
  `signed_at`. `sign-permit` sets `attestation_proof.signed_at` to the signing
  time; everything else is kept as written. `workload_identity` likewise needs
  `service_name` and the three digests.

At runtime, the host process feeds each candidate outbound action to the
`Enforcer` as an `EgressRequest`. The enforcer:

1. Resolves the request target against the permit's usage contracts (equality
   after normalization — scheme and host lowercased, international names in
   their ASCII form, the scheme's default port filled in, IPv6 in canonical
   form — on scheme/host/port, and the RPC method path for `grpc`; for `http(s)` the
   request `method` must be in `allowed_methods`; payload must be ≤
   `max_payload_kb`; `purpose` and `data_class` must match). Method matching is
   scheme-aware: `http(s)` compares against the `allowed_methods` HTTP verbs,
   `grpc` uses the method path, and every other scheme — the OT/industrial ones
   with a default port (`modbus`, `s7`, `mqtt`, `mqtts`, `opc.tcp`, `coap`,
   `coaps`, `dnp3`, `bacnet`, `enip`, `slmp`, `fins`, `ads`), and any other
   scheme whose target names its port — treats `allowed_methods` as an optional
   string allow-list (empty matches any). A single target may carry several
   usage contracts — every candidate is evaluated before a denial.
2. Returns an `EgressDecision` whose `event_type` is `"EGRESS_ALLOWED"` or
   `"EGRESS_DENIED"`, and (on denials) a `decision_reason` — one of the
   `DecisionReason` variants in `core/src/types.rs`, serialized
   SCREAMING_SNAKE_CASE: `TARGET_NOT_IN_USAGE_CONTRACTS`, `METHOD_NOT_ALLOWED`,
   `PAYLOAD_EXCEEDS_LIMIT`, `PURPOSE_MISMATCH`, `DATA_CLASS_MISMATCH`,
   `OVERLAY_RESTRICTED_DESTINATION`, `OVERLAY_RATE_LIMITED`,
   `EVIDENCE_WRITE_FAILED` (fail-closed: an allowed egress whose audit record
   could not be persisted by a strict writer), `CONTAINED` (a containment policy
   has quarantined the destination or cut the workload off after drift; see
   step 3), `PERMIT_SCOPE_MISMATCH` (the request's `workload_id` is not the
   permit's `workload_identity.service_name`: a permit is issued to one
   workload, and is checked before anything else). The enum also reserves
   `PERMIT_SIGNATURE_INVALID`, which `check` never returns: a permit that does
   not verify is refused when it is loaded, before any request. Every decision
   also carries `timestamp`, `workload`, `target`, `method`, `payload_kb`,
   `permit_digest`, `decision_detail`, `request_id`,
   `request_id_missing_warning`, `run_id` (empty when the request had none),
   `idempotency_key`, `event_id` and `purpose`, plus `data_class` and
   `overlay_id` when they are set. Invalid/credential-bearing targets are redacted (userinfo,
   query, fragment stripped) before they reach `target` or `decision_detail`.
3. Optionally feeds drift signals into a `DriftAccumulator` and emits
   `JaqProposal`s when the workload behaviour diverges from the signed intent.
   Escalation has four levels, and this repository ships **two**: `JaqLevel` in
   `drift.rs` is `L1` and `L2`. A proposal is a record, not a block: what stops
   traffic after drift is a `Containment` installed with
   `Enforcer::with_containment` (`containment.rs`), which sees every proposal
   and is asked before every allow. Its events are sealed beside the decisions.
   The engine ships the seam and no rules; L3 (quarantine a destination) and L4
   (cut the workload off), and thresholds learned from your own traffic, ship
   in PimaTika Critical.
4. Writes the decision to its `EvidenceWriter`. The CLI and the Python binding
   (with `audit=True`, the default) use the `LitatoliEvidenceWriter`, which
   appends a chain-linked entry to `.pimatika/evidence/pimatika-egress.jsonl` via
   `litatoli-core`, the evidence engine — keyed-BLAKE3 always, Ed25519 too when
   an Ed25519 key is provisioned. A library caller chooses: `Enforcer::new`
   installs the `NoopEvidenceWriter`, which records nothing and cannot fail
   closed; `Enforcer::with_evidence` takes the writer.

Pimatika does **not** transport the request itself. It is a judge, not a proxy.
The host process is responsible for honouring or rejecting the decision before
issuing the actual network call.

## Status

| Component                | Status                                                          |
| ------------------------ | --------------------------------------------------------------- |
| permit load + verify        | Implemented (`WorkloadPermit::load_and_verify`)                            |
| Egress check             | Implemented (`Enforcer::check`)                                 |
| Evidence emission        | Implemented (chain-linked via litatoli-core)                    |
| Drift accumulator        | Implemented (`DriftAccumulator` + `L1`/`L2`; `L3`/`L4` in PimaTika Critical) |
| Signed overlays          | Implemented (`sign_overlay`; reduction-only, valid until the `expires_at` the signer sets) |
| DNS pinning              | Out of scope v1 (the target is compared as a name, not an address; inside a naZelo sandbox the name is resolved once, at attach) |
| HTTP redirect handling   | Caller responsibility — Pimatika checks the original target; redirected targets must be re-submitted as fresh `EgressRequest`s |
| Kernel-level enforcement | Destinations only — host, port and transport; method, payload, purpose and data class stay in-process. Inside a naZelo sandbox (`python -m pimatika_nazelo.sandbox` → eBPF allow-list) and in a Kubernetes cluster (`pimatika-kubernetes` → `CiliumNetworkPolicy`, plus a `NetworkPolicy` when every target is an address). On a bare host, cooperative by design |
| Public-key signatures    | Implemented (optional Ed25519 dual signature on the permit: `sign-permit`, auditor-side `verify-permit-ed25519` — no shared secret needed) |

## Install

Release binaries of `pimatika-cli` for Linux, Windows and macOS are published
with a `SHA256SUMS` manifest; see
[Getting Started](GETTING-STARTED.md#1-install-the-cli). On macOS, Homebrew
installs the same binaries: `brew install kionowo/pimatika/pimatika`. The
Python binding is `pip install pimatika` (CPython 3.11, 3.12 or 3.13; see its
[README](https://github.com/kionowo/pimatika/blob/main/python/README.md)).

Building from source needs Rust 1.89 or later. `litatoli-core`, the evidence
engine, is a git dependency on [Litatoli](https://github.com/kionowo/litatoli)
at tag `v0.1.1`, which cargo fetches, so a clone of this repository builds on
its own. From this repository:

```bash
cargo build --release --workspace
```

Binaries land in `target/release/`. The CLI binary is `pimatika-cli`.

## CLI — `pimatika-cli`

Signs and verifies permits and proof bundles, and judges one request at a time.
A workload judging every outbound call should load the permit once through the
library API or the
[Python binding](https://github.com/kionowo/pimatika/blob/main/python/README.md),
not spawn the CLI per call.

```text
pimatika-cli --version
    # print "pimatika-cli <version>", the version the binary was built as (also -V)
pimatika-cli verify-permit --permit <path> [--expected-pubkey <hex>]
    # verify the keyed-BLAKE3 MAC (and the Ed25519 dual signature when present); --expected-pubkey also
    # requires that signature and pins it. Prints "ok" or errors out
pimatika-cli verify-permit-ed25519 --permit <path> (--expected-pubkey <hex> | --allow-unpinned)
    # auditor path: verify ONLY the Ed25519 public-key signature — no shared secret; fails without a pin
pimatika-cli sign-permit --permit <path> [--out <path>] [--require-ed25519]
    # fill permit_digest + the keyed-BLAKE3 MAC, and the Ed25519 dual signature when an Ed25519 key is
    # provisioned; without one it warns and signs MAC-only, unless --require-ed25519 makes that an error
pimatika-cli check --permit <path> [--log-file <path>]
    # load a permit, read one EgressRequest from stdin (JSON), print the EgressDecision
pimatika-cli digest-path <path>
    # print the blake3:<hex> digest of a file or directory — what a build writes into workload_identity
pimatika-cli verify-workload --permit <path> --code <path> [--config <path>] [--dependencies <path>]
    # compare what is about to run with the digests the permit signed; JSON report, exit 1 on any difference
pimatika-cli sign-overlay
    # read an Overlay from stdin (JSON), print it back with `signature` + `key_id` populated
pimatika-cli overlay-canonical
    # print the canonical bytes the signing key sees for the Overlay on stdin (debug aid)
pimatika-cli stamp-permit --permit <path> (--tsa-ca <ca.pem> | --allow-unverified-tsa) [--tsa <url>] [--out <path>]
    # RFC 3161 timestamp over a signed permit's signature; writes a `.tsr` sidecar (default <permit>.tsr)
pimatika-cli stamp-overlay --out <path> (--tsa-ca <ca.pem> | --allow-unverified-tsa) [--tsa <url>]
    # the same over a signed overlay's signature (overlay JSON on stdin)
pimatika-cli bundle-create --permit <path> --evidence <path> --out <dir> [--registry <path>] [--model <path>] [--created-at <iso>]
    # assemble a portable proof bundle (permit + evidence + optional registry/model + manifest)
pimatika-cli verify-bundle --bundle <dir> (--trust-anchor <hex> | --permit-pubkey <hex> [--evidence-pubkey <hex>])
                           [--expect-head <merkle_root>] [--witness <spec> --witness-pubkey <hex> --witness-namespace <ns> [--public-witness]]
    # verify a proof bundle OFFLINE (registry, permit, evidence chain, cross-anchor, head checkpoint);
    # --witness adds the freshness check — see BUNDLE-FORMAT §5
```

`--log-file` defaults to `.pimatika/evidence/pimatika-egress.jsonl` under the
current working directory.

**Exit status.** `check` exits 0 whenever it produced a decision — a denial
included. Branch on the printed `event_type`, never on the exit status:
`check || abort` lets a denied call through. `verify-workload`, the
verifications and `stamp-*` exit non-zero on a failure.

**Timestamps.** `stamp-permit` and `stamp-overlay` need a TSA trust anchor
(`--tsa-ca`, which validates the token fully) or an explicit
`--allow-unverified-tsa`. With the latter the token is written but not
validated, the report says `"authoritative": false`, and the command exits 1 so
that an unvalidated stamp is never mistaken for a verified one; read
`authoritative` to tell it from a failure. The default TSA is
`http://timestamp.digicert.com` (an RFC 3161 token is signed, so it does not
rely on TLS). Fetching the token needs `curl` at runtime, and `--tsa-ca` needs
`openssl`.

**Bundles.** `bundle-create` needs a permit carrying
`workload_identity.model_digest`, and a bundle verifies only if the permit has
the Ed25519 dual signature — sign it with an Ed25519 key provisioned (see
[Signing-key resolution](#signing-key-resolution)), ideally with
`--require-ed25519`. The evidence log must also hold at least one
`ai_inference` entry and end with a `checkpoint` entry
([BUNDLE-FORMAT §3](BUNDLE-FORMAT.md#3-verification-algorithm-rootrotation-mode)).
`check` writes neither: they come from `litatoli attest-ai-inference` and
`litatoli checkpoint`, as in `examples/sealed-inference` and
`examples/robotnav`. A bundle of a log `check` wrote alone is created without
complaint and fails verification on `cross_anchor` and `head_checkpoint`.
Re-creating a bundle in place replaces it as a whole: a
part the new manifest does not name (a registry or model dropped from the
command) is removed with the old generation, and a failed run leaves the old
bundle as it was. Without `--expect-head` or a `--witness`, an offline
verification cannot tell a bundle rolled back to an earlier checkpoint.

### The `check` request format

The `check` sub-command reads a JSON `EgressRequest` on stdin — the exact struct
in `core/src/types.rs` (`request_id?`, `run_id?`, `workload_id`, `target`,
`method`, `payload_kb`, `purpose`, `data_class`). Unknown fields are rejected.
`target` is origin-only for `http(s)` (`scheme://host[:port]`, no path): a
path is not an error, it is a denial (`TARGET_NOT_IN_USAGE_CONTRACTS`, the
detail says why). A request that is not valid JSON for this struct is an error:
`check` prints it and exits 1.

With the permit from [Getting Started](GETTING-STARTED.md):

```bash
pimatika-cli verify-permit --permit ./permit.yaml
echo '{"request_id":"req-001","workload_id":"my-agent","target":"https://api.github.com","method":"GET","payload_kb":2,"purpose":"fetch reference data","data_class":"public"}' \
  | pimatika-cli check --permit ./permit.yaml
```

The printed `EgressDecision` has `event_type` (`"EGRESS_ALLOWED"` /
`"EGRESS_DENIED"`), an optional `decision_reason`, and the correlation fields
listed above.

### Before launching: the workload check

Signing a permit proves who wrote its digests. It does not prove that the program
about to run is the one they describe. `verify-workload` closes that gap: it
verifies the permit, recomputes the digest of each path given, and compares it
with the field the permit signed.

The build fills the fields with the same function, so the two cannot disagree
on the format:

```sh
# at build time, before signing
pimatika-cli digest-path ./app            # → workload_identity.code_digest
pimatika-cli digest-path ./config.json    # → config_digest
pimatika-cli digest-path ./vendor         # → dependency_digest

# at launch time, before starting the workload
pimatika-cli verify-workload --permit permit.signed.yaml \
  --code ./app --config ./config.json --dependencies ./vendor || exit 1
```

**Digest format.** `blake3:<64 lowercase hex>`. A file digests to BLAKE3 of its
bytes, which is what `b3sum` prints. A directory digests to BLAKE3 over the
line `pimatika-tree-v1\n` followed by one record per regular file below it,
sorted by path bytes: `<path>\0<blake3 hex of the file>\n`, with `<path>`
relative to the directory and written with `/`. Nothing in the directory is
skipped, so pass the exact directory that runs. A symbolic link is refused:
following it would digest a file outside the tree, and skipping it would let
an unhashed file run.

`--code` is required. `--config` and `--dependencies` are compared when given.
The report lists each field with `declared`, `observed` and `ok`, and a failed
field carries a stable `reason`:

| `reason` | Meaning |
|---|---|
| `workload_digest_mismatch` | What is on disk is not what the permit signed. |
| `workload_digest_unsupported` | The permit's value is not a `blake3:<64 hex>` digest, so it cannot be compared. |
| `workload_unreadable` | The path is missing, unreadable, a symbolic link, or not UTF-8. |

The Python binding offers the same check on a loaded enforcer,
`PimatikaEnforcer.verify_workload(code, config=None, dependencies=None)`, which
returns the report as JSON, and `pimatika.digest_path(path)`.
`pimatika.resolve_target_host(target)` returns the host the engine resolves a
contract target to (`faß.invalid` → `xn--fa-hia.invalid`), for anything that
projects a contract elsewhere. naZelo Trust runs the workload check before the
sandbox starts (`nazelo-trust run --permit … --code … [--config …]
[--dependencies …]`), refuses to launch on a difference, and seals the result in
the run's chain either way. As here, the configuration and dependencies are
compared only when their paths are given.

### Independent verification

`verify-bundle` has a second, independent implementation —
[`tools/verify_bundle.py`](https://github.com/kionowo/pimatika/blob/main/tools/verify_bundle.py), Python with
no pimatika/litatoli code (`pip install blake3 cryptography pyyaml idna`; `idna`
is needed only for a contract target with an international host, which is
refused without it — as is a host with a code point this Python's Unicode
tables do not assign, so a newer `idna` cannot widen what is accepted; `curl`
for the witness backends) — built from the format
specification in [`docs/BUNDLE-FORMAT.md`](BUNDLE-FORMAT.md). Both verifiers
agree on genuine and tampered bundles, and on a correctly signed permit or
bundle the engine refuses (`default_policy: ALLOW`, an unknown field, a target
the engine would not resolve, a bundle whose permit has no `model_digest`); an
auditor can read or re-implement the whole verification in an afternoon. They
reach the same verdicts, not the same interface: see
[BUNDLE-FORMAT §6](BUNDLE-FORMAT.md#6-two-verifiers).

The same script also seconds `litatoli verify-chain`, for a bare evidence log
with no bundle around it:

```sh
python3 tools/verify_bundle.py --chain evidence.jsonl \
  --expected-pubkey <hex64> --expected-head <hex64>
```

Both modes are compared against the Rust verifiers, check by check, in
`cli/tests/second_verifier_agrees.rs`.

## Library — `pimatika-core`

The Rust crate that everyone else depends on.

```rust
use std::{path::Path, sync::Arc};
use litatoli_core::hasher::SigningKey;
use pimatika_core::{WorkloadPermit, Enforcer, EgressRequest, LitatoliEvidenceWriter};

let key = SigningKey::load()?;                                     // env -> key file
let yaml = std::fs::read_to_string("permit.yaml")?;
let permit = WorkloadPermit::load_and_verify(&yaml, &key)?;        // signature-verified permit

let evidence = Arc::new(LitatoliEvidenceWriter::new(Path::new(".pimatika/evidence/pimatika-egress.jsonl"))?);
let enforcer = Enforcer::with_evidence(permit, evidence);          // ::new records NOTHING (NoopEvidenceWriter)

let decision = enforcer.check(&request);                           // EgressRequest -> EgressDecision
if decision.event_type != "EGRESS_ALLOWED" { /* host process aborts the call */ }
```

With an audit-grade `EvidenceWriter` (e.g. `LitatoliEvidenceWriter`), an
*allowed* egress whose evidence record cannot be persisted is failed closed —
`check` returns an `EGRESS_DENIED` decision instead of letting the call proceed
without its audit trail. `EvidenceWriter::write` returns `Result<(),
PimatikaError>` and `EvidenceWriter::is_strict()` marks such writers.

Public surface (re-exported from `pimatika_core`):

- `WorkloadPermit`, `WorkloadPermit::load_and_verify(yaml, &SigningKey) -> Result<WorkloadPermit>`
- `Enforcer`: `new`, `with_evidence`, `with_drift`, `with_drift_and_proposals`,
  `with_containment`, `set_overlay`, `renew_overlay`, `clear_overlay`,
  `check(&EgressRequest) -> EgressDecision`
- `EgressRequest`, `EgressDecision`, `ResolvedTarget`, `DecisionReason`, `PimatikaError`
- `EvidenceWriter` trait, `NoopEvidenceWriter`, `LitatoliEvidenceWriter`
  (`new`, `new_with_mac_key` — an explicit MAC key, the provisioned Ed25519
  signer beside it — and `new_with_key`, MAC-only)
- `DriftAccumulator`, `DriftBaseline`, `DriftSignal`, `JaqLevel`
- `Containment`, `ContainmentEvent`
- `create_bundle`, `verify_bundle`, `BundleManifest`, `BundleReport`, `BundleTrust`
- `sign_overlay(&mut Overlay, &SigningKey)` + `overlay_canonical_for_signing(&Overlay) -> Vec<u8>`;
  the `Overlay` type itself is `pimatika_core::types::Overlay`
- `litatoli_core`, re-exported so a caller uses the exact evidence engine this crate was built with

The full type definitions live in `core/src/{types,permit,enforcer,drift,containment,bundle}.rs`.

## Signing-key resolution

Pimatika uses the same key resolution as `litatoli-core` (`SigningKey::load`):

1. `LITATOLI_SIGNING_KEY` environment variable (64 hex chars, 32-byte key).
2. File at `LITATOLI_KEY_FILE`, else `$HOME/.config/litatoli/signing.key`, if it
   exists (raw 32 bytes).

**Nothing is generated automatically** — neither the BLAKE3 MAC key nor the
Ed25519 key. If no source yields a MAC key, `SigningKey::load()` returns an
error (a per-host auto-minted key has no rotation or distribution story).
Provision both with `litatoli keygen`, which writes the Ed25519 keypair (`--out`,
default `$HOME/.config/litatoli/ed25519.key`) and the MAC key (`--mac-out`,
default `$HOME/.config/litatoli/signing.key`; not written when
`LITATOLI_SIGNING_KEY` is set) at mode `0600`. `litatoli` is Litatoli's CLI and
is not part of this release: it is published with
[Litatoli's own release](https://github.com/kionowo/litatoli/releases/latest),
under the same platform names.

**In production** (`ENVIRONMENT=production` or `staging`), opening the evidence
log refuses unless the MAC key is configured *explicitly*: `LITATOLI_SIGNING_KEY`
or `LITATOLI_KEY_FILE`. The default-path file is then not enough, and `check`
fails with "open pimatika evidence log". A key passed to the Python binding as
`signing_key_hex` is explicit by definition.

The Ed25519 signer is optional and resolved in this order: `LITATOLI_ED25519_KEY`
(128 hex chars: the 64-byte keypair), else the key file — `LITATOLI_ED25519_KEY_FILE`
if set, otherwise `$HOME/.config/litatoli/ed25519.key` — holding exactly those 64
raw bytes. When none
exists, permits and evidence are MAC-only — `sign-permit` says so — and a third
party cannot verify them. `LITATOLI_SUITE=gm` selects the 国密 suite (SM2 and
HMAC-SM3) instead.

Algorithm: keyed-BLAKE3 (`blake3-keyed`, 32-byte key). Symmetric MAC — provides
integrity and authenticity within a trust domain that shares the key, but is
**not** a public-key signature and is **not** non-repudiable. For non-repudiable
evidence, the `LitatoliEvidenceWriter` adds an Ed25519 signature to each entry —
**only when an Ed25519 key is provisioned**.

## `request_id_missing_warning`

Every `EgressRequest` SHOULD carry a caller-supplied `request_id` for end-to-end
correlation and idempotency. When missing, Pimatika generates a UUIDv7 and
stamps `request_id_missing_warning: true` on the resulting `EgressDecision`.
Downstream idempotency consumers MUST NOT assume Pimatika-generated IDs are
stable across retries.

## Crate layout

```
pimatika/
├── Cargo.toml          # workspace { core, cli }
├── core/               # pimatika-core — library crate (permit, enforcer, drift, evidence)
├── cli/                # pimatika-cli  — permit, bundle and egress-check CLI
├── python/             # in-process judging from Python
├── integrations/
│   ├── nazelo/         # compile a permit into a kernel egress allow-list
│   └── kubernetes/     # write a permit as a Cilium or Kubernetes egress policy
├── tools/              # verify_bundle.py and measurement scripts
├── tests/              # cross-crate integration tests
├── examples/           # runnable end-to-end demos
├── docs/               # everything published; the site is built from here
└── README.md
```

External dep: `litatoli-core` (the evidence engine) — used for the signing key,
the BLAKE3 hasher, and the chain-linked evidence writer.

## Open-core layout

| Crate / product | Licence | What it contains |
|---|---|---|
| `pimatika-core` (this repo) | BUSL-1.1 (→ Apache-2.0 on 2030-12-23) | `WorkloadPermit`, `Enforcer`, `DriftAccumulator` (L1/L2), `Overlay`, `LitatoliEvidenceWriter` |
| `pimatika-cli` (this repo) | BUSL-1.1 (→ Apache-2.0 on 2030-12-23) | The command-line tool (`verify-permit`, `verify-permit-ed25519`, `sign-permit`, `check`, `digest-path`, `verify-workload`, `sign-overlay`, `overlay-canonical`, `stamp-permit`, `stamp-overlay`, `bundle-create`, `verify-bundle`) |
| PimaTika Critical | Proprietary | L3/L4 drift heuristics, tuned production thresholds, industry permit templates |
| Managed signing service | Proprietary | Managed permit signing service, multi-tenant trust anchors |

The `pimatika-core` surface is source-available, and pre-1.0: its API may still
change before 1.0. PimaTika Critical and the managed signing service are
proprietary.
