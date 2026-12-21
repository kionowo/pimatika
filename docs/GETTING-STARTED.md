# Getting Started

This guide takes you from nothing to a working allow and a working deny in a
few minutes. You will write a Workload Permit (permit), sign it, and judge
two outbound requests against it.

## 1. Install the CLI

**Get the binary** from the
[latest release](https://github.com/kionowo/pimatika/releases/latest).
`pimatika-cli-x86_64-linux-static` is statically linked and runs on any x86_64
Linux; `pimatika-cli-x86_64-linux-gnu` is the same program linked dynamically
against glibc. `pimatika-cli-x86_64-windows.exe` runs on 64-bit Windows 10 or
later with nothing else installed. On macOS, use pimatika-cli-aarch64-apple-darwin for
Apple Silicon or pimatika-cli-x86_64-apple-darwin for Intel. The macOS binaries
are not notarized, so Gatekeeper may warn on first launch. Homebrew installs
the same two, checked against the same SHA-256s:
`brew install kionowo/pimatika/pimatika`.

Check what you downloaded against the `SHA256SUMS` published beside it, then put
it on your path. On Linux:

```bash
sha256sum -c SHA256SUMS --ignore-missing
chmod +x pimatika-cli-x86_64-linux-static && sudo mv pimatika-cli-x86_64-linux-static /usr/local/bin/pimatika-cli
```

On Apple Silicon macOS (on Intel, replace the name with
pimatika-cli-x86_64-apple-darwin):

```sh
grep 'pimatika-cli-aarch64-apple-darwin' SHA256SUMS | shasum -a 256 -c -
chmod +x pimatika-cli-aarch64-apple-darwin && sudo mv pimatika-cli-aarch64-apple-darwin /usr/local/bin/pimatika-cli
```

On Windows, in PowerShell, compare the hash with its line in `SHA256SUMS`, then
keep it as `pimatika-cli.exe` in a directory on your `PATH`:

```powershell
(Get-FileHash .\pimatika-cli-x86_64-windows.exe).Hash.ToLower()
Rename-Item .\pimatika-cli-x86_64-windows.exe pimatika-cli.exe
```

The commands below are written for a POSIX shell.

## 2. Provide a signing key

Pimatika signs and verifies the permit with a keyed-BLAKE3 MAC. There is no
auto-generated key — you must supply one. The quickest way for a first run:

```bash
export LITATOLI_SIGNING_KEY=$(python3 -c "print('ab'*32)")   # 64 hex chars = 32 bytes
```

In production, set `LITATOLI_SIGNING_KEY` (or `LITATOLI_KEY_FILE`) to a real
secret. With `ENVIRONMENT=production` or `staging`, `check` refuses to open the
evidence log when the key comes only from the default file
(`~/.config/litatoli/signing.key`); signing and verifying a permit still accept
it.

That MAC key alone makes a permit and its evidence verifiable inside your own
trust domain only. For a signature a third party can check — and a proof bundle
that verifies — also provision an Ed25519 key, which is never generated for you. `litatoli` is
the CLI of Litatoli, the evidence engine Pimatika writes through. It is not in
this release: download it from
[Litatoli's release](https://github.com/kionowo/litatoli/releases/latest)
(same platform names, same `SHA256SUMS` check) or, on macOS, with
`brew install kionowo/litatoli/litatoli`, then:

```bash
litatoli keygen   # writes ~/.config/litatoli/ed25519.key and the MAC key signing.key
                  # (both 0600) and prints the Ed25519 public key; with
                  # LITATOLI_SIGNING_KEY set, it leaves the MAC key alone
```

See [Reference](REFERENCE.md#signing-key-resolution) for the full resolution
order. This guide works with the MAC key alone; `sign-permit` then warns that
the permit is not third-party verifiable.

## 3. Write a draft permit

A permit is a signed YAML document declaring exactly which outbound targets a
workload may reach. Save this as `permit.draft.yaml` — one contract, and a
`default_policy` of `DENY`:

```yaml
permit_version: '0.1'
runtime_identity:
  runtime_type: python
  runtime_version: '3.12'
  runtime_digest: blake3:0000000000000000000000000000000000000000000000000000000000000000
  sandbox: nazelo
workload_identity:
  service_name: my-agent
  code_digest: blake3:0000000000000000000000000000000000000000000000000000000000000000
  config_digest: blake3:0000000000000000000000000000000000000000000000000000000000000000
  dependency_digest: blake3:0000000000000000000000000000000000000000000000000000000000000000
  model_digest: blake3:0000000000000000000000000000000000000000000000000000000000000000
component_scope:
  owner: demo
  environment: test
  criticality: high
  trust_tier: 1
attestation_proof:
  evidence_ref: getting-started
  merkle_root: blake3:0000000000000000000000000000000000000000000000000000000000000000
  muundo_digest: blake3:0000000000000000000000000000000000000000000000000000000000000000
  signed_at: 2026-08-01T00:00:00Z
policy_identity:
  signer_id: getting-started-signer
  trust_anchor: demo-root
intent_profile:
  usage_contracts:
    - name: reference-data
      target: https://api.github.com
      purpose: fetch reference data
      data_class: public
      allowed_methods: [GET]
      max_payload_kb: 8
runtime_capabilities:
  network_egress:
    default_policy: DENY
```

The one contract permits `GET` requests to `https://api.github.com`, up to 8 KB,
for the stated purpose and data class. Nothing else is allowed.

> The digest and identity fields above use placeholder zeros so the guide runs.
> A real permit fills them in — and if you leave `purpose`, `data_class`, or
> `max_payload_kb` as the literal `HUMAN_REQUIRED`, or an identity field as
> `PLACEHOLDER`, the permit is rejected at load. A human must complete a draft
> before it is signed.

## 4. Sign it

`sign-permit` computes the digest and the MAC and writes a signed permit:

```bash
pimatika-cli sign-permit --permit permit.draft.yaml --out permit.yaml
pimatika-cli verify-permit --permit permit.yaml     # prints "ok"
```

## 5. Run an ALLOW

Feed a request that matches the contract on stdin as JSON:

```bash
echo '{"workload_id":"my-agent","target":"https://api.github.com","method":"GET","payload_kb":2,"purpose":"fetch reference data","data_class":"public"}' \
  | pimatika-cli check --permit permit.yaml
```

The printed `EgressDecision` has `event_type: "EGRESS_ALLOWED"`. The host
process would now proceed with the call.

## 6. Run a DENY

Now ask about a target the permit does not name:

```bash
echo '{"workload_id":"my-agent","target":"https://pypi.org","method":"GET","payload_kb":2,"purpose":"fetch reference data","data_class":"public"}' \
  | pimatika-cli check --permit permit.yaml
```

This time `event_type` is `"EGRESS_DENIED"` and `decision_reason` is
`TARGET_NOT_IN_USAGE_CONTRACTS`. The host process would abort the call.

`check` still exits 0: it succeeded in judging. A script must read `event_type`,
never the exit status — `check || abort` would let this call through.

Try other denials by changing one field of the allowed request:

- `"method":"POST"` → `METHOD_NOT_ALLOWED` (only `GET` is declared)
- `"payload_kb":99` → `PAYLOAD_EXCEEDS_LIMIT` (the ceiling is 8)
- `"purpose":"exfiltrate"` → `PURPOSE_MISMATCH`
- `"data_class":"secret"` → `DATA_CLASS_MISMATCH`
- `"workload_id":"other-agent"` → `PERMIT_SCOPE_MISMATCH` (the permit is issued
  to `my-agent`, its `workload_identity.service_name`)

Each decision is also written to a chain-linked evidence log,
`.pimatika/evidence/pimatika-egress.jsonl` under the current directory (override
with `--log-file`). With an Ed25519 key provisioned, a third party verifies it
with `litatoli verify-chain`; see
[Architecture](ARCHITECTURE.md#evidence-litatoli-integration).

## Next steps

- **[Reference](REFERENCE.md)** — every CLI sub-command, the `pimatika-core`
  library API, and signing-key resolution.
- **[Architecture](ARCHITECTURE.md)** — the permit schema in full, the enforcer
  call-flow, all `DecisionReason` values, and drift/JAQ overlays.
- **[Python binding](https://github.com/kionowo/pimatika/blob/main/python/README.md)** — judge egress in-process from
  Python instead of shelling out to the CLI.
