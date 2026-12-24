# pimatika (Python binding)

In-process Python binding for the [pimatika](https://github.com/kionowo/pimatika)
egress enforcer (Rust). Load a signed Workload Permit (permit) ONCE and judge
egress in-process — no subprocess per call, no re-implementation of the enforcer.

## Install

```bash
pip install pimatika
```

There are wheels for CPython 3.11, 3.12 and 3.13 on x86_64 Linux (manylinux,
glibc 2.17 or later), x86_64 Windows, and macOS on Apple Silicon and Intel, and
no source distribution: on any other platform or interpreter pip finds no
matching distribution.

The same twelve wheels are attached to each
[release](https://github.com/kionowo/pimatika/releases/latest) and listed in its
`SHA256SUMS`. To install one from there, download the file whose name matches
your interpreter (`cp312` for Python 3.12) and platform, check it, and install
it:

```bash
sha256sum -c SHA256SUMS --ignore-missing
# macOS: grep 'pimatika-0.1.1-cp312-cp312-macosx_11_0_arm64.whl' SHA256SUMS | shasum -a 256 -c -
python -m pip install ./pimatika-0.1.1-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl
python -c "import pimatika"
```

To let pip pick the right file, put the downloaded wheels in one directory and
run `python -m pip install --no-index --find-links ./wheels pimatika`.

## Judge a request

Signing a permit is done with `pimatika-cli`
([Getting Started](https://docs.pimatika.dev/GETTING-STARTED/)); the binding
loads and judges a signed one. The example below uses the permit that guide
signs: one contract, `GET https://api.github.com` for `my-agent`.

```python
import json

from pimatika import PimatikaEnforcer

# The MAC key comes from LITATOLI_SIGNING_KEY (or the key file), or pass
# signing_key_hex=... . audit=True (the default) writes the same signed
# evidence log the CLI writes: every check() persists a record, and an allowed
# egress whose evidence cannot be written is downgraded to EGRESS_DENIED
# (fail-closed, as in the CLI).
enf = PimatikaEnforcer(open("permit.yaml").read())

decision = enf.check(json.dumps({
    "workload_id": "my-agent",
    "target": "https://api.github.com",
    "method": "GET",
    "payload_kb": 2,
    "purpose": "fetch reference data",
    "data_class": "public",
}))

# `decision` is a typed verdict — branch on `.allowed` (or its truthiness),
# never on "did check() raise". A bare-string return for both allow and deny
# would make `try: enf.check(req) except: block` treat EGRESS_DENIED as allow.
if not decision.allowed:
    raise RuntimeError(decision.decision_reason)   # e.g. "TARGET_NOT_IN_USAGE_CONTRACTS"

# The full EgressDecision stays available:
full = json.loads(decision.json)
```

With `"target": "https://pypi.org"` the same call returns `allowed == False`
and `decision_reason == "TARGET_NOT_IN_USAGE_CONTRACTS"`. A permit that does not
verify, a missing key, or a request that is not a valid `EgressRequest` (an
unknown field included) raises `ValueError`: that is an error, not a verdict.

The Rust `Enforcer` is the single source of truth; the CLI and this binding both
wrap it. Use the binding (not the CLI) for **per-call dynamic** judging where a
subprocess fork per outbound call would be prohibitive.

## What the module exports

- `PimatikaEnforcer(permit_yaml, signing_key_hex=None, audit=True, evidence_log_path=None)`
  - `check(request_json) -> EgressDecision`
  - `permit_digest` — the digest of the permit it judges with
  - `verify_workload(code, config=None, dependencies=None) -> str` — the
    `verify-workload` report as JSON; it does not raise on a mismatch, so
    refuse to launch unless its `ok` is true
  - `set_overlay_json(signed_overlay_json)`, `clear_overlay()`,
    `expire_overlay_if_due() -> bool` — apply and retire a signed,
    reduction-only overlay
- `EgressDecision`: `allowed: bool`, `event_type: str`,
  `decision_reason: str | None`, `json: str` (the complete `EgressDecision`).
  `bool(decision)` is `decision.allowed`.
- `sign_overlay_json(overlay_json, signing_key_hex=None) -> str`
- `DriftAccumulator()`: `record_allowed(target, payload_kb)`,
  `check_anomaly(target, max_rate_per_min, max_volume_kb_per_min, max_payload_kb) -> str | None`
  (a JAQ proposal as JSON, level `L1` or `L2`)
- `digest_path(path) -> str` — the `blake3:<hex>` digest `verify-workload`
  compares
- `resolve_target_host(target) -> str` — the host the engine resolves a
  contract target to

The fields of a request and a decision, and every `decision_reason`, are in the
[Reference](https://docs.pimatika.dev/REFERENCE/).

### Audit trail

By default the binding writes the CLI's evidence log,
`.pimatika/evidence/pimatika-egress.jsonl` under the current directory (override
with `evidence_log_path=...`). This keeps in-process judging auditable and
fail-closed. With `ENVIRONMENT=production` or `staging`, opening that log needs
an explicit key: `LITATOLI_SIGNING_KEY`, `LITATOLI_KEY_FILE` or
`signing_key_hex`. For dev/test only, pass `audit=False` to run with no
evidence writer — the enforcer then records nothing and can no longer fail
closed on evidence loss, so a CLI check may DENY (evidence lost) where the
unaudited binding would ALLOW. Do not ship `audit=False`.

### What it does not do

`PimatikaEnforcer` judges and records; it does not track drift. The
`DriftAccumulator` class is a separate tool you feed yourself: it counts the
targets you give it, every one of them, so give it the canonical targets of
allowed decisions rather than raw input. Code in the same interpreter can call
`clear_overlay()`: the binding trusts its own process, as the host does (see
[*What a Request Declares*](https://docs.pimatika.dev/SECURITY-MODEL/#what-a-request-declares)).

It does not sign permits: that is `pimatika-cli sign-permit`.

## Licence

Business Source License 1.1, converting to Apache-2.0 on 2030-12-23; see
[LICENSE](https://github.com/kionowo/pimatika/blob/main/LICENSE).
