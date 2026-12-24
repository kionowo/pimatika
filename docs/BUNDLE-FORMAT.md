# Proof bundle format — specification (v1)

A **bundle** is the portable, auditor-facing artifact: one directory that a
third party verifies **offline**, pinning only a root public key, with **no
shared secret** and no dependency on the tooling that produced it. The chain
and registry semantics inside are specified in Litatoli's
[`docs/FORMAT.md`](https://github.com/kionowo/litatoli/blob/v0.1.1/docs/FORMAT.md); this
document adds the bundle layout, the permit canonicalization, and the
cross-anchoring rules.

An independent reference verifier — no pimatika/litatoli code, Python
(`blake3`, `cryptography`, `pyyaml`, and `idna` for international hosts;
`curl` for the witness backends) — lives at `tools/verify_bundle.py` and
reaches the same verdicts as the Rust one on this document's checks; how the
two differ in use is in [§6](#6-two-verifiers). Its `--chain` mode verifies a
bare litatoli evidence log on its own, with no bundle around it, against
Litatoli's `FORMAT.md`.

## 1. Layout

```
bundle/
  manifest.json      # index + cross-check digest
  permit.yaml           # the signed Workload Permit
  evidence.jsonl     # the chained evidence log (litatoli format)
  registry.json      # root-signed key registry (rotation mode)
  model.<ext>        # optional: the model artifact itself (the source's extension, model.bin without one)
```

`manifest.json`:

```json
{ "bundle_version": "1",
  "permit": "permit.yaml",
  "evidence": "evidence.jsonl",
  "registry": "registry.json",
  "model": "model.onnx",
  "model_digest": "blake3:<hex>",
  "created_at": "YYYY-MM-DDTHH:MM:SSZ" }
```

`registry` and `model` are optional; `model_digest` is always present so the
cross-check runs even when the artifact itself is not shipped. `bundle-create`
takes it from the permit's `workload_identity.model_digest` and refuses a permit
without one.

`bundle-create` writes into an existing bundle directory as one generation: the
parts are assembled aside, nothing is touched until every destination is known
to be replaceable, and a failure puts the previous files back. A part the
previous manifest named and the new one does not (a registry or model dropped)
is removed with it. It is not one atomic swap: a crash between two renames can
leave the directory without a manifest — which fails verification — but never a
manifest naming the parts of another generation.

## 2. permit canonicalization (what the permit's Ed25519 signature signs)

Starting from the YAML text:

1. **Reject anchors and aliases**, as the YAML parser reports them — an
   anchored node or an alias event, never a `&` or `*` found by scanning text.
   The canonical form must be alias-free.
2. Parse as **YAML 1.2** into a JSON-like value (timestamps remain strings).
   **Comments are dropped by the parser and only by the parser.** Text is never
   edited first: a `#` line inside a literal (`|`) or folded (`>`) scalar is part
   of the string, and removing it from the text — as this step once did — let
   that content change after signing without changing the signed bytes, while
   the runtime read the changed value. Signed bytes and runtime fields both
   come from this one parsed value.
3. In `policy_identity`, blank the self-referential fields: `signature` → `""`,
   `permit_digest` → `""`, and `ed25519_signature` → `""` (when present).
   `ed25519_pubkey` is **not** blanked — the signature covers the key binding.
4. **Normalize** recursively: `null` stays a distinct JSON `null` (the canonical
   form is injective — a signature over `field: null` must not verify
   `field: ""`); finite floats are **forbidden** (reject; `.inf`/`.nan` → null);
   strings NFC-normalized; object keys NFC-normalized and sorted. Scalars are
   resolved with **YAML 1.2 core-schema** semantics (e.g. `off`/`yes`/`1_000`/
   `010` are strings, not bool/int) — an independent verifier must match this.
5. Serialize as compact JSON (sorted keys, `,`/`:` separators, UTF-8). Numbers
   render exactly as Rust `serde_json` (see Litatoli's `FORMAT.md` §2); a
   numeric literal that overflows f64 falls back to a **string** (the rule of
   serde_yaml 0.9, which the engine keeps), integers outside [i64::MIN, u64::MAX] are **rejected**, and a **literal
   tab outside quotes is forbidden** (use spaces — a strict YAML scanner rejects
   it). Since 0.1.1 the engine also refuses two keys that are one key once
   written as JSON (`1` and `"1"`), a raw U+0085/U+2028/U+2029 (line breaks to
   a YAML 1.1 reader only) and a BOM inside the document. Duplicate fields in the typed structs (manifest, registry, evidence
   entry top level) are rejected; the registry's canonical bytes come from its
   *schema* (null Options and unknown fields dropped).

Then:
- `permit_digest` = `blake3:<hex of canonical bytes>`;
- `ed25519_signature` (in `policy_identity`) = Ed25519 over the canonical
  bytes by `ed25519_pubkey`;
- the signing time is `attestation_proof.signed_at` (stamped at signing).

## 3. Verification algorithm (root/rotation mode)

Pin: the **root public key**, obtained out of band. Then:

1. **registry** — parse `registry.json`; check its schema
   (`registry_version` == `"1"`, a 64-hex `root_pubkey` and key `pubkey`s, a
   non-empty `role`, ISO-8601 UTC timestamps, `not_before` ≤ `not_after`);
   canonical bytes = sorted-key compact JSON of `payload`; verify `signature`
   with `payload.root_pubkey`; require `payload.root_pubkey` == pinned root.
   A well-signed registry of another version is refused.
2. **permit** — recompute the canonical bytes (§2); verify the embedded
   Ed25519 signature; require the signer key to be registry-authorized for
   role `permit` at `attestation_proof.signed_at` (fallback: registry
   `issued_at`); recompute `permit_digest`; refuse what the loader refuses
   whatever the signature says (`permit_version`, unknown fields, unfilled
   placeholders, invalid contracts, a `network_egress.default_policy` other
   than `DENY`).
3. **chain** — litatoli `FORMAT.md` §1–§4: strict seq, `prev_hash` linkage,
   per-entry Ed25519 over the canonical signing payload, each signer
   registry-authorized for role `evidence` at the entry's `timestamp`,
   any `checkpoint` entry's Merkle root recomputed. The check also reports
   whether every entry is bound to its **position** (`positions_bound`,
   `unbound_seqs`, `integrity: "full" | "limited"`): an entry in litatoli's
   format 1 (no `sig_version`) is signed over its content but not its MAC, so
   unless a verified legacy commitment follows it, another entry signed by the
   same key could stand in for it. Such a chain still passes, with
   `integrity: "limited"` — read that field; `seal-legacy` binds old entries.
4. **head_checkpoint** (anti-truncation) — the log MUST end with a `checkpoint`
   entry covering every preceding entry. This rejects dropping the tail (the last
   entry is then not a checkpoint) and any count/Merkle mismatch (step 3). Freshness
   (no rollback to an earlier checkpoint) is a separate, **witnessed** property —
   see §5. `--expect-head <merkle>` pins the true head out of band and rejects any
   prior-checkpoint head with no service.
5. **cross_anchor** — all of:
   - `manifest.model_digest` == permit `workload_identity.model_digest`, which
     must be present;
   - when the model is bundled: `blake3(model file)` == `manifest.model_digest`;
   - every `ai_inference` entry's `payload.permit_digest` == recomputed permit
     digest **and** `payload.model_digest` == `manifest.model_digest`;
   - at least one `ai_inference` entry exists.

Any failed check ⇒ the bundle is rejected. Every byte that a third party can
verify is signature-bound: flipping one byte anywhere in a signature-covered
field (including an entry's `key_id`/`algorithm`, which the signing payload
covers) breaks the Ed25519 chain; dropping entries after the last checkpoint
breaks `head_checkpoint`. Cutting the log back **to** an earlier checkpoint
does not: that prefix is itself a valid bundle, and only `--expect-head` or a
witness (§5) tells it from the latest.

The numbering above is the order of the argument, not of execution: the Rust
verifier runs the cross-anchor before the head check and stops after a failed
registry, the Python one runs every check — the verdicts are the same (§6).

## 4. What this does and does not prove

**Proves (provenance):** these inferences, on these inputs, produced these
outputs, under this signed build intent, with this exact model artifact,
signed by keys a pinned root authorized at the time — and none of it was
altered afterwards, provided the chain reports `integrity: "full"`. With
`"limited"`, the entries listed in `unbound_seqs` are authentic but not proven
to be in their place (§3, step 3).

**Does not prove:** that the decisions are *correct* or *safe* (provenance ≠
correctness); nor that every inference was recorded (integrity of what was
recorded, not exhaustiveness — the cooperative-host boundary).

## 5. Two verification tiers: integrity/provenance vs freshness

Verification comes in two tiers, by design — the same split every transparency
log makes (Certificate Transparency, Rekor, …):

- **Offline (this document).** With only the bundle + the pinned root, a verifier
  proves **integrity and provenance**: the entries present are authentic,
  consistent, cross-anchored to the signed build, and unaltered. This needs no
  network and no trust in us. It **cannot** prove **freshness** — that no *later*
  evidence was withheld by rolling the log back to an earlier checkpoint. That is
  not a gap in the design; proving the absence of hidden entries is impossible
  from a self-contained file (the truncated prefix is itself a valid state), which
  is exactly why transparency logs rely on an external witness.

- **Monotonic witness (rollback detection).** A managed, self-hosted or local
  head-witness compares the bundle against a stored latest head and rejects a
  rollback. Rekor is described separately below: candidate inclusion is verified,
  but its current search-index query cannot establish freshness. A pinned expected head is
  another option when the value was obtained through a trusted channel.
### 5.1 Witness backends (`--witness`)

Both CLIs and the independent Python verifier accept the same backend specs,
but not always with the same arguments:

| Spec | Backend | Trust for freshness | What the auditor passes |
|---|---|---|---|
| `file:<path>` | append-only JSONL registry on disk | the file (shared channel) | **Rust:** `--witness-pubkey` = the public key of the reader's own Ed25519 key (`LITATOLI_ED25519_KEY` / key file), which signs and checks the registry; the namespace is `--witness-namespace`, else `LITATOLI_WITNESS_NAMESPACE`, else the default. **Python:** no pin — the file is read as raw heads and a supplied `--witness-pubkey` **fails closed**; no namespace is checked |
| `http(s)://<url>` | self-hosted or managed head-witness | the witness operator's key | `--witness-pubkey` (**required**), `--witness-namespace` (**required**), and a credential: `LITATOLI_WITNESS_TOKEN` or `LITATOLI_WITNESS_TOKEN_FILE`, or `--public-witness` for a witness its operator declared public |
| `rekor:[url]` | public Sigstore transparency-log anchor (bare `rekor:` means production) | SET key (pinned or TOFU); index completeness is unauthenticated, so freshness is inconclusive | `--witness-pubkey` = the logID (recommended) |

The producer submits with `litatoli witness-submit --witness <spec> --log-file
<evidence.jsonl>` (after `checkpoint`). The verifiers look the head up under the
bundle's **workload id**, which is the `permit_digest` of its first
`ai_inference` entry: a head submitted under any other `--workload-id` is never
found (`no_record`).

**Head-witness model** (`file:` / `http(s)://`). The witness is a monotonic,
per-workload registry of heads; `latest` returns the recorded [`Head`] plus the
witness's own Ed25519 signature. The auditor pins the witness key and rejects
`witnessed.seq > bundle.seq` (rollback), a differing head at the same seq (fork),
or a missing record (`no_record`).

One witness key may serve several tenants, each with its own timeline. The
receipt therefore signs the `namespace` the head was recorded in — the
producer's tenant on the managed witness — and the auditor names the expected
one with `--witness-namespace` (obtained out of band, like the key). A receipt
from another namespace fails as `wrong_namespace`; an `http(s)` receipt checked
without `--witness-namespace` fails as `namespace_unpinned`. (A `file:` registry
has no tenant: see the table for what each verifier expects of it.)

**Rekor model** (`rekor:`). A Rekor `dsse` entry stores only hashes. Litatoli
verifies each returned candidate's SET, content-addressed id, RFC 6962 inclusion
path, and signed checkpoint against the Rekor key. That proves inclusion at the
checkpoint carried by the candidate. Rekor's search index remains unauthenticated,
so a matching highest returned `logIndex` does not prove that the index returned
every entry or that the checkpoint is latest. Freshness therefore remains
inconclusive:

1. Each head is published as an **in-toto Statement** whose single
   `subject.digest.sha256` is a **stable per-workload anchor** =
   `SHA-256("litatoli-head-witness\0" ‖ workload_id)`, signed into a DSSE envelope
   by the workload's evidence key.
2. Every returned entry is retrieved and its id checked against the body. Its
   **SET** (Signed Entry Timestamp: ECDSA-P256-SHA256 over the canonical
   `{body,integratedTime,logID,logIndex}`), RFC 6962 inclusion path, and signed
   checkpoint are verified with the fetched log key. An optional
   `--witness-pubkey` pin is enforced against that key's DER SHA-256.
3. A head matching the highest returned entry is reported as
   `index_head_match_unconfirmed`; a later entry as
   `index_reports_newer_unconfirmed`; an empty or non-matching result as
   `index_empty_unconfirmed` or `index_miss_unconfirmed`. None is a positive
   freshness verdict. The latter two do not prove non-publication or non-inclusion.

A key pin authenticates the SET and checkpoint key but not the index result's
completeness or checkpoint currency. The query cannot establish that Rekor
returned every entry or that an absent entry is not included. A valid inclusion
proof proves the candidate is in the signed checkpoint it carries; it does not
prove that checkpoint is the newest view. Use a monotonic HTTP/file witness when
the required verdict is rollback detection.

## 6. Two verifiers

`pimatika-cli verify-bundle` and `tools/verify_bundle.py` reach the same
verdict on the same bundle — `cli/tests/second_verifier_agrees.rs` compares
them on genuine and tampered ones — but they are not drop-in replacements:

| | Rust (`pimatika-cli verify-bundle`) | Python (`tools/verify_bundle.py`) |
|---|---|---|
| Invocation | `--bundle <dir> --trust-anchor <hex>` | `<dir> --root <hex>` |
| Leaf mode (`--permit-pubkey`, no registry) | yes | no — root mode only |
| Result | `ok` and an array of checks; with `--witness`, a second JSON block for freshness | `overall_ok` and a mapping of checks |
| Order | stops after a failed registry; cross-anchor before head check | runs every check |
| `file:` witness | pin = the reader's own key | no pin |
| Timestamps | the full ISO-8601 grammar of litatoli's `trust.rs`, `revoked_at` included | the fixed `YYYY-MM-DDTHH:MM:SSZ` form |

Read the field each one names: `ok` for Rust, `overall_ok` for Python, and in
both the chain's `integrity`.
