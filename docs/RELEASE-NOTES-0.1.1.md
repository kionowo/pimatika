# Pimatika 0.1.1

A security update of 0.1.0. Commands, the permit and proof-bundle formats and the
Rust API are unchanged; the Python API is unchanged.

## Security fixes

- The Python binding moves to PyO3 0.29 (GHSA-36hh-v3qg-5jq4,
  GHSA-chgr-c6px-7xpp, GHSA-pph8-gcv7-4qj5). Pimatika called none of the
  affected functions; the binding no longer links them.
- Litatoli moves to 0.1.1: `curve25519-dalek` 5.1 (RUSTSEC-2026-0620) and no
  more `crypto-bigint` 0.5 (RUSTSEC-2026-0387). Evidence records are
  byte-identical to those of 0.1.0.
- `url` 2.5.9 (RUSTSEC-2026-0592) and `crossbeam-epoch` 0.9.21
  (RUSTSEC-2026-0204).
- YAML is read with `saphyr-parser`, in pure Rust, instead of the unmaintained
  `serde_yaml` and its C port `unsafe-libyaml` (RUSTSEC-2024-0449).

## Reading YAML

Every permit, contract and overlay that 0.1.0 accepted is read to the same values
and the same canonical bytes, so existing signatures still verify. This was
checked on every YAML document in the repository, on generated edge cases and on
400,000 random documents, against 0.1.0's reader. A test now holds the expected
reading of 1,433 cases.

Some inputs that 0.1.0 accepted are now refused, because their meaning depends
on which YAML reader looks at them:

- raw NEL, LS and PS characters (U+0085, U+2028, U+2029); their escapes are
  still accepted;
- two keys that are the same once converted to JSON, such as `1` and `"1"`;
- a byte-order mark inside a document;
- a block scalar that ends the file without a final newline;
- a few spellings YAML 1.2 forbids, such as a comment written right after a
  quoted scalar (`"x"# c`) or a bare `-` inside `[...]`;
- anchors, aliases, tags and tab indentation in what `sign-permit` signs, as
  loading already refused them.

The permit `sign-permit` writes may look different: strings that a YAML 1.1 and
a YAML 1.2 reader could read differently are now double-quoted. Any YAML reader
reads the same values from it.

## Packages

The same downloads as 0.1.0: `pimatika-cli` for x86_64 Linux (static musl and
glibc), x86_64 Windows and macOS (Apple Silicon and Intel); the `pimatika` wheels
for Python 3.11 to 3.13; and `pimatika-nazelo`, also at 0.1.1. On PyPI:

```sh
pip install --upgrade pimatika pimatika-nazelo
```

## Verify a download

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

On Apple Silicon macOS, run grep 'pimatika-cli-aarch64-apple-darwin' SHA256SUMS | shasum -a 256 -c -. Use pimatika-cli-x86_64-apple-darwin in the check on Intel Macs.

For Windows, compare the executable with its SHA-256 line in `SHA256SUMS` using `Get-FileHash`.
