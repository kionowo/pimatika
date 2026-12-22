# Pimatika Security Model

## MVP Trust Boundary Statement

> **Where the workload runs decides what the guarantee is.**
>
> Pimatika is a judge: it returns an allow/deny verdict on a candidate outbound
> action, and something else has to honour it.
>
> **Inside a naZelo sandbox, the kernel enforces the destinations.**
> `pimatika-nazelo` compiles the permit's targets into naZelo's eBPF egress
> allow-list — host, port and transport (run it with
> `python -m pimatika_nazelo.sandbox`) — and the kernel drops every connection
> to anything else. A process that never calls the enforcer reaches no
> destination it was not granted. What the kernel cannot see stays the
> enforcer's: the method, the payload size, the purpose and the data class are
> judged in-process only, so a process that skips the call can still send any
> method or any payload **to a destination it is allowed to reach**. The names
> are resolved once, when the allow-list is attached, and the sandbox resolves
> them from that same answer (its DNS is closed). A contract that cannot be
> compiled faithfully — an unknown scheme, a host whose spelling is ambiguous —
> is left out of the allow-list and reported, never widened.
>
> **In a Kubernetes cluster, the network plugin enforces the destinations.**
> `pimatika-kubernetes` writes the permit's targets as a
> `CiliumNetworkPolicy`, plus a `NetworkPolicy` when they are all addresses;
> the Cilium policy also allows DNS to kube-dns, which `toFQDNs` needs. Once
> applied, the node drops what the permit does not name, whatever the pod does.
> The guarantee is then the plugin's, it covers destinations only as above, and
> it holds while nobody with rights on the namespace changes the policy.
>
> **On a bare host, the host process honours it**, and that is cooperative: a
> process that bypasses the Pimatika call-site can still make outbound
> connections.
>
> **That boundary is deliberate.** Filtering egress at the node is a solved
> problem with mature implementations, and every one of them does it without a
> manifest. What none of them does is derive the verdict from a signed manifest
> and seal it as evidence. So Pimatika does not filter nodes itself: inside a
> naZelo sandbox it programs naZelo's filter, in a cluster it writes the policy
> the cluster's own filter reads, and elsewhere it is a judge whose verdict the
> host honours.

## Which Workload a Permit Is About

A signature proves who wrote the permit's `code_digest`, `config_digest` and
`dependency_digest`. On its own it does not prove that the program being
launched is the one they describe. `verify-workload` recomputes those digests on
the paths about to run and refuses a difference — `code_digest` always,
`config_digest` and `dependency_digest` only when `--config` and
`--dependencies` name their paths (a launcher that omits them gets `ok: true`
with those two never compared). It needs the MAC key, to verify the permit
first. naZelo Trust runs it before the sandbox starts, under the same rule, and
seals the result.

What it covers, and what it does not:

- It compares the **paths the launcher names**, at launch. A file the program
  reads from somewhere else, or one changed after the check, is outside it.
- It is as strong as the launcher that calls it. Inside naZelo Trust the
  comparison happens before anything executes. A host that skips the call
  skips the check, as with the egress verdict itself.
- The digest covers the **files** under the path, their names and their bytes.
  Empty directories and permission bits (an executable bit) are not part of
  it. A symbolic link, a non-UTF-8 name or a special file is refused, and so is
  a file swapped for something else while it is being read.

## What a Request Declares

An `EgressRequest` is the caller's description of the call it is about to make.
Pimatika judges that description; it does not observe the call.

- **`workload_id`** must equal the permit's `workload_identity.service_name`,
  or the request is denied with `PERMIT_SCOPE_MISMATCH`. It is named by the
  caller, not authenticated: it stops a request for one workload being judged —
  and recorded — under another workload's permit, and does not prove which
  process asked. The identity of the process is the runtime's to establish
  (naZelo's sandbox, a cluster's workload identity).
- **`payload_kb`**, **`purpose`** and **`data_class`** are declared too. The
  contract's size ceiling and the drift volume counts are measured against the
  declared size: a caller that declares `0` is judged as sending nothing. Only
  something that carries the bytes — a proxy, the sandbox — can measure them.
- **Overlays are set and cleared by the host.** A signed overlay can only
  narrow a permit, and one that was replaced, cleared or expired is never
  applied again; but clearing one needs no signature, so code running in the
  host process — the Python binding's caller included — is trusted with that.

## Signing Key Resolution

Pimatika uses the same signing-key resolution as `litatoli-core`
(`SigningKey::load`):

1. `LITATOLI_SIGNING_KEY` environment variable (64 hex chars).
2. File at `LITATOLI_KEY_FILE`, else `$HOME/.config/litatoli/signing.key`, **if it exists** (raw 32 bytes).

**Nothing is generated automatically**, neither the BLAKE3 key nor the Ed25519
key: if no source yields a MAC key, `load()` errors, and with no Ed25519 key the
permits and evidence are MAC-only — verifiable inside the trust domain that
shares the MAC key, not by a third party. `litatoli keygen` provisions both, at
mode `0600`. In production (`ENVIRONMENT=production|staging`) the MAC key must
be configured explicitly with `LITATOLI_SIGNING_KEY` or `LITATOLI_KEY_FILE`: the
evidence log refuses to open on the default-path file, since a per-host key has
no rotation or distribution story. The full resolution order, the Ed25519 one
included, is in [REFERENCE](REFERENCE.md#signing-key-resolution).

The signing algorithm is keyed BLAKE3 (`blake3-keyed`, 32-byte key).

## `REQUEST_ID_MISSING` Warning

Every `EgressRequest` SHOULD carry a caller-supplied `request_id` for
end-to-end correlation and idempotency. When missing, Pimatika generates a
UUIDv7 and emits the `request_id_missing_warning: true` flag on the
resulting `EgressDecision`. Absent caller-supplied IDs, downstream
idempotency (the evidence write included) MUST NOT assume the ID is stable
across retries — Pimatika-generated IDs are fresh per call.

## DNS Drift Limitation (v1)

Pimatika v1 compares the request target with the signed `usage_contracts` as a
**name**: equality after normalization (lowercase scheme and host, ASCII form of
an international name, default port, canonical IPv6), never as an address.
It does **not** pin IP addresses, observe DNS TTL
evolution, or detect rebinding attacks where a hostname's A/AAAA records
shift between Pimatika's check and the actual connection. Operators requiring
DNS pinning must combine Pimatika with whatever pins resolution at your node level.
Inside a naZelo sandbox that is naZelo: it resolves each name once, when the
allow-list is attached, and hands the workload that same answer as its
`/etc/hosts`, with DNS itself closed — so the workload and the filter cannot
disagree on an address, and a name that moves after the attach is not followed.

## HTTP Redirects

Pimatika judges the target it is given, and redirect following defeats that. Callers
MUST configure their HTTP client to reject redirects (or handle them by
re-submitting a fresh `EgressRequest` for the redirected target).

## Signature Model

Pimatika's permit signatures and Litatoli's evidence entry signatures always carry a keyed-BLAKE3 MAC (`blake3-keyed`). This is a symmetric authenticator: it provides integrity and authenticity within a trust domain that shares the 32-byte key, but it is NOT a public-key signature and is NOT non-repudiable. Evidence entries also carry an Ed25519 signature when an Ed25519 key is provisioned — with the CLI, and with the Python binding whether or not `signing_key_hex` is passed.

For non-repudiation the permit additionally supports an **Ed25519 dual signature** (`policy_identity.ed25519_signature` + `ed25519_pubkey`, both over the same canonical bytes as the MAC; the pubkey is covered by the signatures so it cannot be swapped without re-signing). `sign-permit` produces it when an Ed25519 key is provisioned (litatoli key resolution; generate with `litatoli keygen`); `verify-permit-ed25519` verifies it **without any shared secret** — the third-party/auditor path. Verification is fail-closed on pinning: the expected public key must be supplied (`--expected-pubkey`) unless unpinned mode is explicitly allowed. The MAC remains mandatory in-domain; Ed25519 is layered on top, mirroring litatoli's evidence-entry model. `stamp-permit` timestamps the Ed25519 signature when present (else the MAC), keeping the auditor chain — pubkey → signature → RFC 3161 time — verifiable end-to-end without the MAC secret.

## Commercial extensions

`pimatika-core` is the source-available trust boundary described in this document. `pimatika-critical` (premium drift heuristics) and `pimatika-saas` (managed permit signing) extend this boundary — their trust models are documented in their respective private repos.
