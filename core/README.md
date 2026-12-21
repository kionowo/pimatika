# pimatika-core

A deny-by-default egress judge, decided from a signed permit.

It loads a signed Workload Permit, judges each outbound request a workload is
about to make against the permit's usage contracts — target, method, payload
size, purpose and data class — and records every decision as a chain-linked,
signed evidence entry through `litatoli-core`.

Most people want the command-line tool, `pimatika-cli`, or the Python binding
(`pip install pimatika`), rather than this crate. Reach for the library when you
are judging egress from inside your own Rust program.

- **Documentation** — <https://docs.pimatika.dev>
- **Security model** — what a decision establishes and where it stops:
  <https://docs.pimatika.dev/SECURITY-MODEL/>

## Licence

Business Source License 1.1, converting to Apache-2.0 on 2030-12-23. See
`LICENSE` for the exact terms.
