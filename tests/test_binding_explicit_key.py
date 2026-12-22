"""`PimatikaEnforcer(signing_key_hex=...)` is enough on its own, audit included.

The explicit key verified the permit, but the evidence writer reloaded a key
from the environment: with none there, `audit=True` — the default — failed
with "No signing key configured" while `audit=False` worked.
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
DRAFT = REPO / "examples" / "two-layer-demo" / "permit.draft.yaml"
MAC_KEY = "cc" * 32

pytestmark = pytest.mark.skipif(
    importlib.util.find_spec("pimatika") is None
    and not os.environ.get("PIMATIKA_REQUIRE_BINDING"),
    reason="the pimatika binding is not built here (maturin build in python/)",
)

_ENFORCE = """
import json, sys
from pimatika import PimatikaEnforcer
enf = PimatikaEnforcer(open(sys.argv[1]).read(), sys.argv[2], True, sys.argv[3])
d = enf.check(json.dumps({"target": "https://api.anthropic.com", "method": "POST",
    "purpose": "model_call", "data_class": "prompt", "payload_kb": 1,
    "request_id": "r1", "workload_id": "two-layer-demo"}))
print(d.event_type)
"""


def test_an_explicit_key_signs_the_evidence_with_no_ambient_key(tmp_path, binaries):
    permit = tmp_path / "permit.yaml"
    signed = subprocess.run(
        [binaries["pimatika"], "sign-permit", "--permit", str(DRAFT), "--out", str(permit)],
        capture_output=True, text=True, env=dict(os.environ, LITATOLI_SIGNING_KEY=MAC_KEY),
    )
    assert signed.returncode == 0, signed.stderr

    # No key in the environment, and no key file where one is looked for.
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("LITATOLI_")}
    env["HOME"] = str(tmp_path)
    log = tmp_path / "evidence.jsonl"
    p = subprocess.run(
        [sys.executable, "-c", _ENFORCE, str(permit), MAC_KEY, str(log)],
        capture_output=True, text=True, env=env, cwd=str(tmp_path),
    )
    assert p.returncode == 0, p.stderr
    assert p.stdout.strip() == "EGRESS_ALLOWED", p.stdout
    entries = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert [e["payload"]["event_type"] for e in entries] == ["EGRESS_ALLOWED"]


def test_an_explicit_mac_key_keeps_the_provisioned_ed25519_signature(tmp_path, binaries):
    """The explicit key used to open the log MAC-only, so a deployment with an
    Ed25519 key provisioned lost the one signature a third party can check."""
    permit = tmp_path / "permit.yaml"
    signed = subprocess.run(
        [binaries["pimatika"], "sign-permit", "--permit", str(DRAFT), "--out", str(permit)],
        capture_output=True, text=True, env=dict(os.environ, LITATOLI_SIGNING_KEY=MAC_KEY),
    )
    assert signed.returncode == 0, signed.stderr
    ed_key = tmp_path / "ed25519.key"
    # keygen writes a MAC key too: both stay in tmp_path, never in the real HOME.
    made = subprocess.run(
        [binaries["litatoli"], "keygen", "--out", str(ed_key),
         "--mac-out", str(tmp_path / "unused-mac.key")],
        capture_output=True, text=True,
        env={**{k: v for k, v in os.environ.items() if not k.startswith("LITATOLI_")},
             "HOME": str(tmp_path)})
    assert made.returncode == 0, made.stdout + made.stderr

    env = {k: v for k, v in os.environ.items()
           if not k.startswith("LITATOLI_")}
    env["HOME"] = str(tmp_path)
    env["LITATOLI_ED25519_KEY_FILE"] = str(ed_key)
    log = tmp_path / "evidence.jsonl"
    p = subprocess.run(
        [sys.executable, "-c", _ENFORCE, str(permit), MAC_KEY, str(log)],
        capture_output=True, text=True, env=env, cwd=str(tmp_path),
    )
    assert p.returncode == 0, p.stderr
    entries = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert entries and all(e.get("ed25519_signature") and e.get("ed25519_pubkey")
                           for e in entries), entries
