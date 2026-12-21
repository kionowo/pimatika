# Sealed inference — runtime evidence anchored to a signed build

End-to-end example of the pimatika/litatoli evidence chain applied to an AI
workload:

> A model runs on a target. Every inference is sealed into an append-only,
> chained, signed journal, anchored to the exact build manifest (permit) that was
> Ed25519-signed and RFC 3161-timestampable. On a third machine, **with no
> secret**, an open-source verifier answers TRUE or FALSE. Change one byte of
> the model, one line of the journal, or the order of entries: it answers
> FALSE.

## Pieces

| File | Role |
|---|---|
| `make_model.py` | builds a tiny deterministic ONNX classifier (the workload) |
| `make_permit.py` | drafts a permit whose `workload_identity` digests the real artifacts (model/code/config) |
| `seal_infer.py` | the cooperative host: refuses a model the permit does not name, seals every inference via `litatoli attest-ai-inference` (one long-lived sealer, JSONL streaming, per-record ack) |
| `audit_verify.py` | the auditor: Permit Ed25519 (pinned) + `verify-chain` (pinned) + journal↔permit↔artifact cross-anchoring — env scrubbed of any `LITATOLI_*` secret |
| `run_demo.sh` | dev-machine → target → auditor, plus a basic tamper check |
| `attacks.sh` | the four attack demos: model byte-flip, journal edit, entry deletion, entry reordering |
| `bench_overhead.sh` | sealing overhead: baseline vs group-commit vs strict per-record durability |

## Run

```bash
export PIMATIKA_CLI=/path/to/pimatika-cli LITATOLI_BIN=/path/to/litatoli
./run_demo.sh                 # full flow, 1000 inferences (N=... to change), into demo-out/
./attacks.sh                  # every attack must be REJECTED
./bench_overhead.sh           # p50/p99 with and without sealing
```

The scripts take `pimatika-cli` and `litatoli` from `PIMATIKA_CLI` and
`LITATOLI_BIN`, else from `target/release` (then `target/debug`) of this
repository and of a litatoli checkout beside it
(`../../../../_LITATOLI/litatoli` from here), else from `PATH`. The release
binaries of both work. `run_demo.sh` and `attacks.sh` take another output
directory as their first argument.

Python deps, for the `python3` on `PATH`: `numpy onnx onnxruntime blake3 pyyaml`.

## What the numbers mean

Sealing one inference costs hashing (input/output/BLAKE3), one chained MAC +
Ed25519 signature, one append, and — at each `--sync-every` boundary — one
`fsync`. The crypto+chaining cost is tens of microseconds; **fsync dominates
everything** and is a platform property, which is why the sealer exposes
group commit (`--sync-every N`, default 1 = every record durable before its
ack). Durability semantics are explicit either way: acks between boundaries
confirm chaining+signing; the end-of-stream sync is unconditional.

## Trust boundary (inherited from pimatika v1)

The journal proves the **integrity of what was recorded, not the
exhaustiveness of recording** — the wrapper is the cooperative host; a host
that bypasses the sealer is out of scope here. Closing that is the enforcement
axis: run the workload inside a naZelo sandbox, where the manifest becomes the
kernel's egress allow-list and bypassing is not on offer.
