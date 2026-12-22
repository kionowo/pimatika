"""`repr(EgressDecision)` reads as Python, not as Rust.

It printed `decision_reason=Some("TARGET_NOT_IN_USAGE_CONTRACTS")` and
`event_type="EGRESS_ALLOWED"`: Rust's Debug form, in a Python REPL.
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
DRAFT = REPO / "examples" / "two-layer-demo" / "permit.draft.yaml"
MAC_KEY = "cc" * 32

pytestmark = pytest.mark.skipif(
    importlib.util.find_spec("pimatika") is None
    and not os.environ.get("PIMATIKA_REQUIRE_BINDING"),
    reason="the pimatika binding is not built here (maturin build in python/)",
)


def _request(target: str) -> str:
    return json.dumps({"target": target, "method": "POST", "purpose": "model_call",
                       "data_class": "prompt", "payload_kb": 1, "request_id": "r1",
                       "workload_id": "two-layer-demo"})


def test_the_repr_uses_python_literals(tmp_path, binaries):
    from pimatika import PimatikaEnforcer

    permit = tmp_path / "permit.yaml"
    signed = subprocess.run(
        [binaries["pimatika"], "sign-permit", "--permit", str(DRAFT), "--out", str(permit)],
        capture_output=True, text=True, env=dict(os.environ, LITATOLI_SIGNING_KEY=MAC_KEY),
    )
    assert signed.returncode == 0, signed.stderr
    enf = PimatikaEnforcer(permit.read_text(encoding="utf-8"), MAC_KEY, False, None)

    allowed = enf.check(_request("https://api.anthropic.com"))
    assert repr(allowed) == (
        "EgressDecision(allowed=True, event_type='EGRESS_ALLOWED', decision_reason=None)")

    denied = enf.check(_request("https://pypi.org"))
    assert repr(denied) == (
        "EgressDecision(allowed=False, event_type='EGRESS_DENIED', "
        "decision_reason='TARGET_NOT_IN_USAGE_CONTRACTS')")
