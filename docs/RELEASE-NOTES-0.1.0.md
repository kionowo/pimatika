# Pimatika 0.1.0

This is the first pre-1.0 release of Pimatika. The proof-bundle format is specified (`docs/BUNDLE-FORMAT.md`); CLI flags and Rust APIs may still change before 1.0.

## What is included

- `pimatika-cli`: sign and verify Workload Permits (keyed-BLAKE3 MAC, plus an optional Ed25519 signature a third party can verify), judge an egress request against a permit, verify workload digests before launch, and create and verify offline proof bundles.
- `pimatika-core`, the Rust library the CLI is built on: deny-by-default egress checks against a permit's usage contracts, a chain-linked evidence record for every decision, signed reduction-only overlays, and drift accumulation.
- The `pimatika` Python binding, for judging in-process: wheels for Python 3.11, 3.12 and 3.13 on x86_64 Linux (manylinux), x86_64 Windows, and macOS on Apple Silicon and Intel, listed in the same `SHA256SUMS` and published to PyPI as `pimatika`. See `python/README.md`.
- `pimatika-nazelo`, which compiles a signed permit's targets into naZelo's eBPF egress allow-list: one pure-Python wheel for CPython 3.12, listed in the same `SHA256SUMS` and published to PyPI as `pimatika-nazelo`. It depends on `pimatika` and on `nazelo`.
- RFC 3161 timestamps over permit and overlay signatures.
- x86_64 Linux binaries, one statically linked (musl) and one dynamically linked against glibc, a native x86_64 Windows binary, and native macOS binaries for Apple Silicon (arm64) and Intel (x86_64). Each download is accompanied by a SHA-256 checksum. The macOS binaries are not Developer ID signed or notarized; macOS Gatekeeper may warn when they are first opened.

## What a decision establishes

Pimatika is a judge, not a proxy: it returns an allow or deny verdict, and something has to honour it. Inside a naZelo sandbox the kernel does, through the eBPF allow-list compiled from the permit. On a bare host the calling process is responsible, and a program that never calls Pimatika can still open a connection. Targets are compared as names, not resolved addresses, and a redirected request must be submitted again. See `docs/SECURITY-MODEL.md`.

A permit is issued to one workload: a request whose `workload_id` is not the permit's `workload_identity.service_name` is denied with `PERMIT_SCOPE_MISMATCH`.

`check` exits 0 whenever it succeeds in judging, including for a deny: read `event_type`, never the exit status.

## License

The `pimatika-core` and `pimatika-cli` source is available under BUSL-1.1 with the parameters in `LICENSE`; the Change Date is 2030-12-23, when it converts to Apache-2.0. Read the license before using or redistributing the software.

## Verify a download

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

On Apple Silicon macOS, run grep 'pimatika-cli-aarch64-apple-darwin' SHA256SUMS | shasum -a 256 -c -. Use pimatika-cli-x86_64-apple-darwin in the check on Intel Macs.

For Windows, compare the executable with its SHA-256 line in `SHA256SUMS` using `Get-FileHash`.
