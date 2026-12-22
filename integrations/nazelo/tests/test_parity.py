"""The translation's side of pimatika's tests/fixtures/contract_parity.json.

The same cases are checked against the Rust contract (the authority) and the
SaaS signer. Here: a contract the authority accepts compiles to the port it
resolves to and the transport its protocol runs over — CoAP and BACnet/IP are
UDP — or, for a bespoke scheme on an explicit port, is refused as
untranslatable rather than guessed; a contract it rejects compiles to nothing.
"""

from __future__ import annotations

import json
import pathlib

import pytest

from pimatika_nazelo import contracts_to_targets

FIXTURE = pathlib.Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "contract_parity.json"
CASES = json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_each_case_translates_as_the_fixture_says(case):
    contract = {"name": case["name"], "target": case["target"]}
    if "allowed_methods" in case:
        contract["allowed_methods"] = case["allowed_methods"]
    t = contracts_to_targets([contract])

    if case["nazelo"] == "compile":
        assert len(t.targets) == 1, t.skipped
        if case["accept"]:
            target = t.targets[0]
            assert (target.port, target.transport) == (case["port"], case["transport"])
    elif case["nazelo"] == "unsupported":
        assert t.targets == ()
        assert "transport" in t.skipped[0] and "in-process" in t.skipped[0]
    else:
        assert t.targets == ()
        assert t.skipped, "a rejected contract is reported, not dropped"
