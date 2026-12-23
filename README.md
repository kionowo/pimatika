# Pimatika

> *Pimatika* — Lingala: *pima* ("refuse / deny") + *tika* ("allow / permit").

Pimatika is a deny-by-default egress judge for AI agents and generated
workloads. It loads a signed **Workload Permit (permit)** at start-up, then
judges every outbound action against it at runtime and emits a
cryptographically-chained evidence record for each decision. It is for teams
that need to prove what a workload was allowed to reach — and what it actually
reached.

Pimatika is a judge, not a proxy: it returns an allow/deny verdict, and
something has to honour it. In a naZelo sandbox the kernel does: the verified
translator compiles the manifest into naZelo's eBPF allow-list, so a program
that never calls Pimatika reaches nothing the manifest did not name. On a bare
host the host process is responsible, and a program that never calls Pimatika
can still open a connection. That boundary is deliberate: filtering egress at
the node is something your platform already does, and deciding from a signed
manifest is what it does not. See
[`SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) for the full trust boundary.

`pimatika-core` and `pimatika-cli` are **source-available** under the Business
Source License 1.1 — readable, buildable, runnable in production, auditable;
not offerable to third parties as a hosted service. They convert to Apache-2.0
on 2030-12-23. See [LICENSE](LICENSE).

## Install

Download `pimatika-cli` for Linux, Windows or macOS from the
[latest release](https://github.com/kionowo/pimatika/releases/latest) and check
it against the `SHA256SUMS` published beside it:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

Per-platform steps are in [Getting Started](docs/GETTING-STARTED.md#1-install-the-cli).
On macOS, Homebrew installs the same binaries:

```bash
brew install kionowo/pimatika/pimatika
```

The [Python binding](python/README.md), for judging in-process, is published
on PyPI with each release, for CPython 3.11, 3.12 and 3.13:

```bash
pip install pimatika
```

## 30-second quickstart

Verify a signed permit, then judge one outbound request against it:

```bash
pimatika-cli verify-permit --permit ./permit.yaml

echo '{"workload_id":"my-agent","target":"https://api.github.com","method":"GET","payload_kb":2,"purpose":"fetch reference data","data_class":"public"}' \
  | pimatika-cli check --permit ./permit.yaml
```

`check` prints an `EgressDecision`. Its `event_type` is `"EGRESS_ALLOWED"` when
the target is a declared contract, or `"EGRESS_DENIED"` with a
`decision_reason` (e.g. `TARGET_NOT_IN_USAGE_CONTRACTS`) when it is not.

The full first-run walkthrough — writing a permit, signing it, and seeing both an
allow and a deny — is in [Getting Started](docs/GETTING-STARTED.md).

## Documentation

- **[Getting Started](docs/GETTING-STARTED.md)** — write and sign a permit, then
  run your first allow and deny decision.
- **[Architecture](docs/ARCHITECTURE.md)** — how it works: the five-brick
  chain, the permit schema, the enforcer call-flow, drift/JAQ overlays, evidence.
- **[Reference](docs/REFERENCE.md)** — the full CLI, the `pimatika-core`
  library API, signing-key resolution, and the crate layout.
- **[Bundle format](docs/BUNDLE-FORMAT.md)** — the portable, offline-verifiable
  proof-bundle specification.
- **[Security model](docs/SECURITY-MODEL.md)** — the trust boundary, the
  signature model, and the DNS / redirect limits.
- **[Python binding](python/README.md)** — in-process judging from Python.
- **[naZelo integration](integrations/nazelo/README.md)** — compile a permit into
  a kernel egress allow-list.
- **[Kubernetes integration](integrations/kubernetes/README.md)** — write a permit
  as a `CiliumNetworkPolicy` or a `NetworkPolicy`. Not on PyPI in 0.1.0: it
  installs from a checkout.

Everything published, as a site: <https://docs.pimatika.dev>

## License

`pimatika-core` and `pimatika-cli` are released under the Business Source
License 1.1 (see [LICENSE](LICENSE)). Premium drift heuristics and industry permit
templates ship in PimaTika Critical, and the managed permit signing service is
a hosted offering. Both are proprietary.
