"""The second implementation must sign the same bytes as the first.

`tools/verify_bundle.py` exists to check a proof bundle without running any
litatoli code. That only works while both sides build the signing payload from
the same fields, in the same order. When litatoli added the signed `run_id`
field and this file did not, the verifier reported EVERY entry carrying one as
`ed25519 signature invalid` — a forgery alarm on a genuine log, which is the
worst thing an audit tool can say.

The fixture is a real entry, produced by the litatoli CLI, carrying its real
Ed25519 signature. Nothing here recomputes a signature: the check is that this
implementation reconstructs bytes the recorded signature accepts.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib

import pytest

FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "litatoli_entry_with_run_id.json"
VERIFIER = pathlib.Path(__file__).resolve().parents[1] / "tools" / "verify_bundle.py"


def _verifier():
    spec = importlib.util.spec_from_file_location("verify_bundle", VERIFIER)
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except ImportError as exc:  # blake3 / cryptography absent
        pytest.skip(f"verifier dependencies missing: {exc}")
    return module


def test_a_real_entry_with_a_run_id_still_verifies():
    vb = _verifier()
    entry = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert entry["run_id"], "the fixture is pointless without a run_id"

    payload = vb.entry_signing_payload(entry)
    assert vb.ed25519_ok(payload, entry["ed25519_signature"], entry["ed25519_pubkey"]), (
        "the recorded signature rejects the bytes this implementation built"
    )


def test_run_id_comes_last_and_only_when_present():
    # Order is the contract: the payload is a struct, not a map. And an entry
    # without a run_id must sign to exactly the bytes it signed to before the
    # field existed, or every older chain stops verifying.
    vb = _verifier()
    entry = json.loads(FIXTURE.read_text(encoding="utf-8"))

    with_id = vb.entry_signing_payload(entry).decode()
    assert with_id.endswith('"run_id":"run-abc-123"}'), with_id[-80:]

    without = dict(entry)
    without.pop("run_id")
    assert vb.entry_signing_payload(without).decode().endswith(
        '"ed25519_pubkey":"' + entry["ed25519_pubkey"] + '"}'
    ), "an entry with no run_id must end where it always ended"


def test_an_edited_run_id_breaks_the_signature():
    # The field is authenticated, not free-floating metadata: it is read from
    # the entry's own top level, so changing it must break verification. If it
    # did not, a correlation id could be rewritten after the fact.
    vb = _verifier()
    entry = json.loads(FIXTURE.read_text(encoding="utf-8"))
    tampered = dict(entry, run_id="run-somebody-elses")

    assert not vb.ed25519_ok(
        vb.entry_signing_payload(tampered),
        entry["ed25519_signature"],
        entry["ed25519_pubkey"],
    )
