# Pimatika Architecture

Code-grounded architecture overview for `pimatika-core`. For the trust-boundary
statement see [`SECURITY-MODEL.md`](SECURITY-MODEL.md); for runtime usage see
[`README.md`](https://github.com/kionowo/pimatika/blob/main/README.md).

## Premise

Modern software has a structural gap: the **build** knows what the program
is *supposed* to do; the **runtime** sees what it actually does; the
**audit log** records facts after the fact. No artifact ties these three
together at the moment of action.

Pimatika is the runtime piece of a five-brick chain that closes that gap by
making the build's intent enforceable and the runtime's behaviour
provable:

| Brick | Repo | Role |
|---|---|---|
| **Source analysis** | (upstream tooling) | Extracts egress facts (URLs, hosts, methods, sinks) from source — produces a *draft* permit |
| **permit** (Workload Permit) | `pimatika-core::permit` | Signed YAML constitution — the law of what the workload is allowed to do |
| **Pimatika** | `pimatika-core::enforcer` | In-process judge — checks each runtime action against the permit, returns a decision |
| **JAQ** (adaptive quarantine) | `pimatika-core::drift` | Adaptive containment — when behaviour drifts, restrict before killing |
| **Litatoli** | [`litatoli`](https://github.com/kionowo/litatoli) | Cryptographically chained evidence log — every decision becomes a signed, audit-grade record |

`pimatika-core` ships the middle three (permit, Enforcer, drift accumulator + JAQ
L1/L2). It links to `litatoli-core` for evidence emission and consumes a
permit that a source-analysis tool generated.

## What this MVP is — and isn't

**v1 in scope**

- Semantic egress control (default-deny outbound; allow only declared
  `usage_contracts`).
- Signed permit (keyed-BLAKE3 MAC).
- Signed evidence (chain-linked via `litatoli-core`).
- Adaptive containment — JAQ L1/L2 drift proposals, and signed, reduction-only
  overlays valid until the `expires_at` their signer sets.

**v1 out of scope (for the in-process Enforcer)**

- Filesystem-mediated egress — the `Enforcer` does not constrain disk writes.
  (The permit *can* now DECLARE a signed `filesystem` section; it is carried and
  signed here but enforced downstream by naZelo, not by the Enforcer.)
- Process-spawn / env-var / secrets governance — likewise declare-only:
  the permit `process` and `secrets` sections are signed here, enforced downstream.
- DNS pinning (Pimatika compares the target as a *name* — normalized, never
  resolved; DNS rebinding between Pimatika's check and the actual connection is
  not detected. Inside a naZelo sandbox, naZelo resolves the name once, at
  attach, and the workload uses that same answer).
- Kernel- or network-level impossibility guarantees (see Trust Boundary
  below).

**Declared-capability sections (delivered, declare-model).** The permit schema now
carries optional `filesystem`, `process`, `secrets`, `service_graph`, and
`action_contracts` sections under `runtime_capabilities`, and richer L7 fields on
each usage contract (`max_rate_per_min`, `body_schema`, `allowed_fields`,
`blocked_data_classes`, and for OPC UA `security_policies`,
`client_thumbprints`, `server_thumbprints`, `terminate_channel`). Pimatika signs all of them as part of the canonical permit;
the in-process `Enforcer` still governs egress only (target/purpose/data_class/
method/payload), and the declared capabilities are projected and enforced by
naZelo's L7 stream proxy.

**Post-v1 addition (delivered)**: the permit now supports an optional **Ed25519
dual signature** (`policy_identity.ed25519_signature` + `ed25519_pubkey`) over
the same canonical bytes as the MAC — the non-repudiable, third-party-verifiable
path (`sign-permit` / `verify-permit-ed25519`, no shared secret needed, fail-closed
pubkey pinning). The keyed-BLAKE3 MAC remains the mandatory in-domain signature.

Filesystem is **out of constitutional scope for v1, not out of security
scope** — OS-level hardening (read-only rootfs, gVisor, etc.) remains a
deployment prerequisite.

## Trust Boundary (cooperative model)

> Pimatika v1 is an **in-process cooperative enforcement control**. The host
> process is responsible for submitting each candidate outbound action to
> `Enforcer::check` and honouring the returned `EgressDecision`. A host
> that does not call the API can still emit outbound connections.

This bypass risk is an **explicitly accepted MVP limitation on a bare host**.
Inside a naZelo sandbox it is closed **for destinations**: `pimatika-nazelo`
compiles the permit's targets into naZelo's eBPF allow-list (host, port,
transport; run through `python -m pimatika_nazelo.sandbox`), and the kernel
drops every connection to anything else — the workload cannot decline that.
The rest of a contract — method, payload size, purpose, data class — is not
visible to the kernel and stays cooperative: a process that skips the enforcer
can send any method or payload to a destination it is allowed to reach. The
translation reports that residue instead of hiding it. In a Kubernetes cluster,
`pimatika-kubernetes` writes the same destinations as a `CiliumNetworkPolicy`
(plus a `NetworkPolicy` when every target is an address), and the node's
network plugin enforces it. On a bare host the control stays cooperative, and deliberately so:
filtering egress at the node is a solved problem with mature implementations,
and rebuilding it would put us where they already are. See [`SECURITY-MODEL.md`](SECURITY-MODEL.md) §MVP
Trust Boundary Statement.

The cooperative model was chosen deliberately to prove the permit/judge/
evidence thesis with the smallest engineering footprint before tackling
network-topology interception.

## Permit Schema (v0.1)

A permit is a signed YAML document. Required top-level sections:

```yaml
permit_version: "0.1"  # exactly this; load fails on any other value
runtime_identity:    # runtime_type, runtime_version, sandbox, runtime_digest — required, not interpreted
workload_identity:   # service_name + code/config/dependency digests, checked by verify-workload before launch
policy_identity:
  signer_id:         # human-readable signer identity (struct field `signer_id`)
  trust_anchor:      # trust-anchor identifier
  permit_digest:        # blake3:<hex> of canonicalised permit (sans signature)
  signature:         # keyed-BLAKE3 MAC over the canonical bytes
  signature_algorithm: blake3-keyed   # optional, pinned when present
  signature_key_id: <key-id>          # optional, enables rotation
component_scope:     # owner, environment, trust_tier, criticality — required, not interpreted
attestation_proof:   # muundo_digest, merkle_root, evidence_ref, signed_at (set by sign-permit) — link to build attestation
intent_profile:
  usage_contracts:           # the heart of v0.1
    - name: <handle>
      target: <scheme://host[:port]>   # http(s): origin-only; grpc: grpc://service/Method; OT: host[:port]
      purpose: <string>      # e.g. fetch reference data, ota_metadata, …
      data_class: <string>   # e.g. public, telemetry, …
      allowed_methods: [POST, GET, …]   # http(s): required uppercase HTTP verbs; grpc: ignored; OT: optional string allow-list
      max_payload_kb: 8
      # Optional richer L7 constraints — carried and SIGNED by Pimatika, enforced
      # downstream by naZelo's L7 stream proxy (the Enforcer does not read them):
      max_rate_per_min: 120        # optional request-rate ceiling
      body_schema: "<json-schema>" # optional JSON Schema the request body must satisfy
      allowed_fields: [a.b, c]     # optional dotted field-path allow-list for the body
      blocked_data_classes: [phi]  # optional data classes the body must not carry
                                   # CLOSED set — see the note below `data_class`
      # OPC UA (opc.tcp) only — the secure channel a connection may open:
      security_policies: [Basic256Sha256]   # optional; default: any but Basic128Rsa15, Basic256
      client_thumbprints: [<sha1 hex>]      # optional; SHA-1 of the client's DER certificate
      server_thumbprints: [<sha1 hex>]      # optional; SHA-1 of the server's DER certificate
      terminate_channel: true               # optional; the proxy holds the channel's keys, so
                                            # each request is decided on its service instead of
                                            # being relayed unseen. Needs the server's identity:
                                            # server_thumbprints, or a server certificate
                                            # provisioned at the proxy.
runtime_capabilities:
  network_egress:
    default_policy: DENY     # MUST be "DENY" (uppercase); load fails otherwise
  # Optional declared-capability sections (declare-model): filesystem,
  # process, secrets, service_graph, action_contracts. Pimatika signs them;
  # naZelo projects and enforces them. The Enforcer itself governs egress only.
```

Note: all closed permit structs reject unknown fields (`deny_unknown_fields`),
so a stray/misspelled key fails at load rather than being silently ignored.

**Target grammar** (normative): `usage_contract.target` MUST be
scheme-prefixed and MUST NOT carry userinfo (credentials such as
`user:pass@host` are rejected at resolution across permit, overlay, and runtime).
`http(s)` targets are origin-only (`scheme://host[:port]`, no path); `grpc`
targets are `grpc://service-name/MethodName`. OT/industrial schemes are
supported too — `modbus`, `s7`, `mqtt`, `mqtts`, `opc.tcp`, `coap`, `coaps`,
`dnp3`, `bacnet`, `enip`, `slmp`, `fins`, `ads` — as `scheme://host[:port]`
(host:port only, no path). Each scheme has a well-known default port (`http`
80; `https`/`grpc` 443; `modbus` 502; `s7` 102; `mqtt` 1883; `mqtts` 8883;
`opc.tcp` 4840; `coap` 5683; `coaps` 5684; `dnp3` 20000; `bacnet` 47808; `enip`
44818; `slmp` 5007, the common MELSEC value, as SLMP has no IANA port; `fins`
9600; `ads` 48898), so the port may be omitted. The vocabulary
is a table, not a closed enum: a scheme with no known default is not rejected —
it is valid when the target names a port explicitly. Bare hostnames are rejected
at permit load.

**Method grammar** (scheme-aware): for `http`/`https` contracts,
`allowed_methods` MUST be non-empty uppercase ASCII HTTP verbs and the request
`method` is matched against them. For `grpc` contracts the RPC method is the
`/MethodName` segment of the target and is enforced by exact target
resolution; `allowed_methods` is **not** consulted (it may be empty and its
entries need not be HTTP verbs). For OT/other schemes the operation vocabulary
(function codes, topics) lives at the protocol layer, so `allowed_methods` is
optional — an empty list matches any method; a non-empty list is honoured as a
plain string allow-list and its entries need not be HTTP verbs.

**HUMAN_REQUIRED fields**: any `usage_contract` shipped with `purpose`,
`data_class`, or `max_payload_kb` left as the literal string
`HUMAN_REQUIRED` causes `WorkloadPermit::load_and_verify` to fail — even after signing.
The string fields (`purpose`, `data_class`) are checked (after trimming
whitespace) in `validate_schema`; the numeric `max_payload_kb` rejects the
placeholder earlier, at YAML parse time (a string cannot deserialize into
`u64`). A draft permit from source analysis must be reviewed and completed by a human
before it is signed.

**Unfilled identity `PLACEHOLDER`**: the industry permit templates (and any
draft) ship their identity fields — `signer_id`, `trust_anchor`, the
runtime/workload/attestation digests, `owner`/`environment`, `signed_at` —
as the literal sentinel `PLACEHOLDER` (bare, or the `blake3:PLACEHOLDER`
digest form). `validate_schema` rejects any of these left unfilled, so
signing a template verbatim cannot produce a signature-valid but
unattributable permit. The check is case-sensitive: lowercase `placeholder`
strings are treated as real (filled) values.

**Recommended `data_class` / `purpose` vocabulary (automotive / SDV).**
`data_class` and `purpose` are open strings (`permit.rs`), so a domain may use
any value — but a consistent vocabulary makes the signed evidence comparable
across runs and reports. For Software-Defined-Vehicle workloads the
recommended values are:

| Field | Recommended automotive values |
|---|---|
| `data_class` | `telemetry`, `perception_metadata`, `control_plane_command`, `diagnostic_data` |
| `purpose` | `diagnostics`, `ota_metadata`, `simulation_feedback`, `fleet_evidence` |

**`data_class` and `blocked_data_classes` do not share a vocabulary.** The
singular `data_class` labels what a contract carries: an open string, compared
literally to the request, so any word works. The plural
`blocked_data_classes` names what the enforcer must FIND in a body, so it is
limited to the classes the enforcer can actually detect — `pci`, `phi`,
`secret`, `pii`, `public`, plus whatever the deployment has added. A name
outside that set is a rule that can never fire, and the run is refused before it
starts rather than passing with a silent rule. `diagnostic_data` is a valid
`data_class` and not a valid `blocked_data_classes` entry.

This is a **naming convention, not new enforcement**: it adds no kernel path of
its own — that is `pimatika-nazelo`'s, and unchanged by this — and no hard
real-time safety (see "What this MVP is — and isn't"). The vocabulary only
lets an ISO 26262 / TARA report group egress contracts by automotive data
class; it implies no safety guarantee and no "certified" claim.

**Signature**: `permit.rs` canonicalises the document (stable key order, no
signature field), digests the canonical bytes with BLAKE3, prepends
`blake3:` to the hex, stores that as `permit_digest`, and signs the same
canonical bytes with the keyed-BLAKE3 MAC. Verification recomputes the
digest and the MAC; mismatch on either is fail-closed.

**Ed25519 dual signature (optional, non-repudiable)**: `policy_identity` may
additionally carry `ed25519_signature` + `ed25519_pubkey`, produced by
`WorkloadPermit::sign_yaml` when an Ed25519 key is provisioned (litatoli key resolution;
`litatoli keygen`). Both signatures cover the same canonical bytes; the pubkey
is **inside** the signed content (only the signature fields are zeroed during
canonicalization), so it cannot be re-bound without re-signing. MAC-only permits
keep byte-identical canonical output — full backward compatibility.
`WorkloadPermit::verify_ed25519` is the auditor path: it verifies digest + Ed25519 only,
needs **no shared secret**, and fails closed unless the expected public key is
pinned (or unpinned mode is explicitly allowed). `stamp-permit` timestamps the
Ed25519 signature when present, keeping the whole auditor chain (pubkey →
signature → RFC 3161 time) verifiable without the MAC key.

## Enforcer call-flow

```text
host process
   │
   │ EgressRequest { request_id?, run_id?, workload_id, target, method,
   │                 payload_kb, purpose, data_class }
   ▼
Enforcer::check(&request)                     // &self; check the loaded permit
   ├── 0. Expire the active overlay if due (clear it; emit OVERLAY_EXPIRED once)
   ├── 1. Resolve target → ResolvedTarget (scheme/host/port[/grpc method])
   ├── 2. Collect ALL usage_contracts on that target (candidates)
   ├── 3. For each candidate: purpose, data_class, method (scheme-aware),
   │      payload_kb ≤ max_payload_kb — first full match wins
   ├── 4. Apply overlay if any (overlay ∩ permit — reduction only)
   ├── 5. Ask the Containment, if one is installed, whether the destination or
   │      the workload is contained (→ CONTAINED)
   └── 6. Emit Evidence Event via EvidenceWriter (fail-closed when strict)
   │
   ▼
EgressDecision { event_type, decision_reason?, decision_detail,
                 request_id, request_id_missing_warning, run_id,
                 idempotency_key, event_id, permit_digest, overlay_id?,
                 workload, purpose, target, method, payload_kb,
                 data_class?, timestamp }
   │
   │   event_type   ∈ { EGRESS_ALLOWED, EGRESS_DENIED }
   │   decision_reason (denials only) ∈ {
   │        TARGET_NOT_IN_USAGE_CONTRACTS, METHOD_NOT_ALLOWED,
   │        PAYLOAD_EXCEEDS_LIMIT, PURPOSE_MISMATCH, DATA_CLASS_MISMATCH,
   │        OVERLAY_RESTRICTED_DESTINATION, OVERLAY_RATE_LIMITED,
   │        CONTAINED (a containment refused it),
   │        EVIDENCE_WRITE_FAILED (fail-closed: strict evidence write failed),
   │        PERMIT_SCOPE_MISMATCH (workload_id is not the permit's service_name) }
   │   (PERMIT_SIGNATURE_INVALID exists in the enum but is never returned:
   │    a bad permit is refused at load)
   ▼
host honours (or rejects) the decision and issues — or doesn't — the call
```

When the evidence writer is *strict* (audit-grade, e.g.
`LitatoliEvidenceWriter`), an allowed egress whose evidence record cannot be
persisted is downgraded to `EGRESS_DENIED` — the host never proceeds without
the promised audit record.

Pimatika **never transports the request itself**. It is a judge, not a
proxy. This is what "cooperative" means in practice.

Every `EgressRequest` SHOULD carry a caller-supplied `request_id` for
end-to-end correlation. When missing, Pimatika generates a UUIDv7 and sets
`request_id_missing_warning: true` on the decision — downstream
idempotency must not assume Pimatika-generated IDs are stable across retries.

## Drift accumulator + JAQ overlay

`DriftAccumulator` (`drift.rs`) is fed each allowed egress
(`record_allowed(target, payload_kb)`), keeps per-destination one-minute
windows, and emits a `JaqProposal` — level, target, reason, and the baseline
and observed `MetricsSnapshot`s — when behaviour diverges from the signed
intent. Each `check_anomaly` compares the active
window against **both** the recent-window baseline (a burst that is
anomalous *for this workload*) **and** the absolute `DriftBaseline` floor
(the configured production ceiling), returning the more severe. The
absolute floor is evaluated on every check — not only before window history
exists — so sustained abuse that becomes the recent baseline keeps emitting
proposals carrying the real (hot) observed rate, and downstream L4
escalation does not go silent. Levels:

| Level | When | What happens | Where |
|---|---|---|---|
| L1 | request rate or volume above the reference | a proposal is emitted — nothing is blocked | `pimatika-core` |
| L2 | volume or request size above twice the reference | a proposal is emitted — nothing is blocked | `pimatika-core` |
| L3 | policy-defined | the destination is quarantined: refused with `CONTAINED` for a set time | PimaTika Critical (premium), through the containment seam |
| L4 | policy-defined | the workload is cut off: every egress refused with `CONTAINED` until released | PimaTika Critical (premium), through the containment seam |

`pimatika-core` detects and proposes; it never reduces logging, throughput or
destinations by itself. What restricts traffic is a signed overlay someone
applies in answer to a proposal, or a `Containment` (L3/L4).

**Overlay fusion rule**: the effective policy is

```
P_eff = permit ∩ Overlay_t
```

Overlays can **never widen** rights — only reduce. They are signed
(`sign_overlay`) and time-bound: `expires_at` must be in the future when the
overlay is set or renewed, and the engine imposes **no maximum duration and no
renewal limit** — how long a containment lasts is the overlay signer's
decision, so put the limit in the process that signs. An overlay can also carry
its own rate limit, refused as `OVERLAY_RATE_LIMITED`. On expiry the effective
policy falls back to the unmodified permit.

**An overlay names the run it contains.** `Overlay.run_id` is optional. When it
is set it is covered by the signature, and `OVERLAY_APPLIED`, `OVERLAY_RENEWED`
and `OVERLAY_EXPIRED` carry it in their evidence record. Several runs can share
one chain; the `run_id` is what tells a verifier whose containment a transition
was. An overlay signed without one keeps the same canonical bytes as before, and
its events carry an empty `run_id`: no run can claim them.

**Containment.** Detecting drift is not stopping it. `containment.rs`
defines the seam that does: a `Containment` installed with
`Enforcer::with_containment` sees every proposal, and is asked before every
allow whether the destination or the workload has been contained since. What
it decides is sealed in the same evidence chain, as its own record, and a
request it refuses is an `EGRESS_DENIED` with reason `CONTAINED`. The engine
ships the seam and no rules: with no containment installed, nothing is ever
contained. The L3/L4 rules ship in PimaTika Critical.

## Evidence (Litatoli integration)

The CLI and the Python binding write evidence through `LitatoliEvidenceWriter`,
which appends each decision to `.pimatika/evidence/pimatika-egress.jsonl` via
`litatoli-core::AppendOnlyLog`. A library caller passes it to
`Enforcer::with_evidence`: `Enforcer::new` installs the `NoopEvidenceWriter`,
which records nothing and cannot fail closed. Each entry is:

- canonicalised (stable key order)
- chain-linked (`prev_hash` field → keyed-BLAKE3 hash of the previous
  entry's canonical bytes)
- signed: keyed-BLAKE3 MAC always; an Ed25519 signature too — the one a third
  party can verify — when an Ed25519 key is provisioned
- monotonically sequenced

Verification is litatoli's `verify-chain`, which replays the chain and fails on
any seq, `prev_hash` or signature break. `litatoli` is Litatoli's CLI, published
with [its own release](https://github.com/kionowo/litatoli/releases/latest), not
with this one:

The log path below is `check`'s default (`--log-file` changes it):

```sh
litatoli verify-chain --log-file .pimatika/evidence/pimatika-egress.jsonl \
  --expected-pubkey <ed25519 hex> --expected-head <last entry's blake3_signature>
```

It refuses to conclude without a pinned key (`--expected-pubkey`, or an explicit
`--allow-unpinned`). `--expected-head` is what detects entries cut from the end;
without it, a truncated log still verifies. (`verify-ed25519` checks each line's
signature only, not the chain.) `tools/verify_bundle.py --chain` is the
independent second implementation.

## Open-core layout

| Crate / product | Licence | What it contains |
|---|---|---|
| `pimatika-core` (this repo) | BUSL-1.1 (→ Apache-2.0 on 2030-12-23) | `WorkloadPermit`, `Enforcer`, `DriftAccumulator` (L1/L2), `Overlay`, `LitatoliEvidenceWriter` |
| `pimatika-cli` (this repo) | BUSL-1.1 (→ Apache-2.0 on 2030-12-23) | The command-line tool (`verify-permit`, `verify-permit-ed25519`, `sign-permit`, `check`, `digest-path`, `verify-workload`, `sign-overlay`, `overlay-canonical`, `stamp-permit`, `stamp-overlay`, `bundle-create`, `verify-bundle`) |
| PimaTika Critical | Proprietary | L3/L4 drift heuristics, tuned production thresholds, industry permit templates |
| Managed signing service | Proprietary | Managed permit signing service, multi-tenant trust anchors |

Each tier extends the trust boundary documented in this repo's
`SECURITY-MODEL.md`. The `pimatika-core` surface is source-available (BUSL-1.1,
not open source) and pre-1.0; PimaTika Critical and the managed signing
service are proprietary.

## What is out of scope, and where enforcement lives

The v1 listed above is the *egress-constitutional* tranche, and the
in-process `Enforcer` still judges egress only. The permit already **declares
and signs** the next ones — `filesystem`, `process`, `secrets`, `service_graph`,
`action_contracts` (action classes with HITL gates), and body contracts
(`body_schema`, `allowed_fields`, `blocked_data_classes`) — and naZelo enforces
them downstream (see "Declared-capability sections" above). Still out of scope
here: semantic payload contracts for gRPC/Protobuf, and governance of an agent's
tools and memories.

The *enforcement* axis — closing the cooperative-bypass gap at the kernel —
ships as `integrations/nazelo`, which joins the manifest to naZelo's eBPF
egress filter, and `integrations/kubernetes`, which writes it as the egress
policy a cluster's network plugin reads. It is deliberately scoped to that path: a node-level filter is
something the ecosystem already provides, and what it cannot provide is a
verdict derived from a signed manifest and sealed as evidence.
