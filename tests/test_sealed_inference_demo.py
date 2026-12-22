"""The sealed-inference demo's headline claim, run instead of narrated.

The README promises: "Change one byte of the model, one line of the journal, or
the order of entries: it answers FALSE." `attacks.sh` performs exactly those
four attacks — and nothing runs `attacks.sh`. The claim on the front page of the
example was the only thing asserting it.

This runs the same four attacks through the same auditor script
(`examples/sealed-inference/audit_verify.py`) against a session sealed by the
real `litatoli attest-ai-inference`, one record at a time, waiting for each ack
— which is what `seal_infer.py` does.

The only thing left out here is ONNX. The model is a file whose bytes are
hashed; nothing in the evidence chain cares what produced them, so these
attacks can be checked on any machine rather than only on one with onnxruntime
installed. `test_sealed_inference_e2e.py` runs the real model through the real
runtime; `run_demo.sh` remains the shell version of the same flow.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess

import blake3
import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

_REPO = pathlib.Path(__file__).resolve().parent.parent
_DEMO = _REPO / "examples" / "sealed-inference"
_AUDIT = _DEMO / "audit_verify.py"
_MAKE_PERMIT = _DEMO / "make_permit.py"

# Deterministic operator keys. The auditor never sees them.
MAC_KEY = "aa" * 32
ED_SEED = bytes([0x42]) * 32


def _ed_env_value() -> tuple[str, str]:
    """(LITATOLI_ED25519_KEY value, public key hex) — 64-byte keypair, hex."""
    sk = Ed25519PrivateKey.from_private_bytes(ED_SEED)
    pub = sk.public_key().public_bytes_raw()
    return (ED_SEED + pub).hex(), pub.hex()


def _make_draft(work: pathlib.Path, model: pathlib.Path) -> pathlib.Path:
    """The draft permit, produced by the demo's own `make_permit.py`.

    Writing the YAML here instead would test a document the demo never emits.
    """
    code = work / "wrapper.py"
    code.write_text("# the inference wrapper\n", encoding="utf-8")
    config = work / "run.json"
    config.write_text('{"threads": 1}\n', encoding="utf-8")
    out = work / "permit.draft.yaml"
    p = subprocess.run(
        ["python3", str(_MAKE_PERMIT), "--model", str(model), "--code", str(code),
         "--config", str(config), "--out", str(out)],
        capture_output=True, text=True,
    )
    assert p.returncode == 0, f"make_permit.py failed: {p.stderr}"
    return out


class Session:
    """A sealed session: signed permit, model artifact, journal, pinned key."""

    def __init__(self, permit, model, log, pubkey, binaries):
        self.permit, self.model, self.log = permit, model, log
        self.pubkey, self.binaries = pubkey, binaries

    def audit(self, extra_env: dict | None = None) -> tuple[int, dict]:
        env = dict(os.environ)
        env.update(extra_env or {})
        p = subprocess.run(
            [
                "python3", str(_AUDIT),
                "--permit", str(self.permit),
                "--log", str(self.log),
                "--model", str(self.model),
                "--expected-pubkey", self.pubkey,
                "--pimatika-cli", self.binaries["pimatika"],
                "--litatoli", self.binaries["litatoli"],
            ],
            capture_output=True, text=True, env=env,
        )
        assert p.stdout.strip(), f"audit_verify.py printed nothing; stderr:\n{p.stderr}"
        return p.returncode, json.loads(p.stdout)

    def journal_lines(self) -> list[str]:
        return self.log.read_text(encoding="utf-8").splitlines()

    def rewrite_journal(self, lines: list[str]) -> None:
        self.log.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _seal(
    work: pathlib.Path, binaries, records: int, declared_bytes: bytes | None = None
) -> Session:
    """Seal a session.

    `declared_bytes`, when given, is what the permit CERTIFIES while the model on
    disk — and every journal entry — stays the real one. That produces a session
    where the only broken link is manifest-to-artifact, which is the only way to
    test that comparison on its own: tampering with the model file instead
    breaks the entry-to-artifact comparison at the same time.
    """
    ed_value, pubkey = _ed_env_value()
    operator_env = dict(os.environ)
    operator_env["LITATOLI_SIGNING_KEY"] = MAC_KEY
    operator_env["LITATOLI_ED25519_KEY"] = ed_value

    model = work / "model.onnx"
    model.write_bytes(b"deterministic-model-weights")
    model_digest = "blake3:" + blake3.blake3(model.read_bytes()).hexdigest()

    # The permit certifies whatever make_permit.py is pointed at — normally the model
    # that will be served. The mismatch case points it at a different artifact,
    # which leaves the journal and the served file in agreement with each other.
    certified = model
    if declared_bytes is not None:
        certified = work / "certified-model.onnx"
        certified.write_bytes(declared_bytes)

    draft = _make_draft(work, certified)
    permit = work / "permit.yaml"
    signed = subprocess.run(
        [binaries["pimatika"], "sign-permit", "--require-ed25519",
         "--permit", str(draft), "--out", str(permit)],
        capture_output=True, text=True, env=operator_env,
    )
    assert signed.returncode == 0, f"sign-permit failed: {signed.stderr}"
    permit_digest = yaml.safe_load(permit.read_text(encoding="utf-8"))["policy_identity"]["permit_digest"]

    # The sealer, driven exactly as seal_infer.py drives it: one long-lived
    # process, one record at a time, each ack awaited before the next.
    log = work / "evidence.jsonl"
    sealer = subprocess.Popen(
        [binaries["litatoli"], "attest-ai-inference",
         "--permit-digest", permit_digest, "--model-digest", model_digest,
         "--log-file", str(log), "--sync-every", "1"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=operator_env,
    )
    for i in range(records):
        sealer.stdin.write(json.dumps({
            "permit_digest": permit_digest,
            "model_digest": model_digest,
            "input_hash": "blake3:" + blake3.blake3(f"in{i}".encode()).hexdigest(),
            "output_hash": "blake3:" + blake3.blake3(f"out{i}".encode()).hexdigest(),
            "output_summary": {"class": "obstacle", "score": 0.5 + i / 100},
            "latency_ms": 1.0,
            "request_id": f"req-{i:06d}",
        }) + "\n")
        sealer.stdin.flush()
        ack = json.loads(sealer.stdout.readline())
        assert ack.get("sealed"), f"the sealer refused record {i}: {ack}"
    sealer.stdin.close()
    tail = sealer.stdout.read()
    assert sealer.wait() == 0, f"sealer exited non-zero: {tail}"

    return Session(permit, model, log, pubkey, binaries)


@pytest.fixture
def session(tmp_path, binaries):
    return _seal(tmp_path, binaries, records=4)


def _check(report: dict, name: str) -> dict:
    for c in report["checks"]:
        if c["check"] == name:
            return c
    raise AssertionError(f"no '{name}' check in {[c['check'] for c in report['checks']]}")


# ── The session as sealed ───────────────────────────────────────────────────


def test_an_untouched_session_verifies(session):
    rc, report = session.audit()
    assert rc == 0, json.dumps(report, indent=2)
    assert report["overall_ok"] is True
    assert _check(report, "cross_anchor")["detail"]["ai_inference_entries"] == 4


def test_the_auditor_does_not_use_the_operators_secret(session):
    # The demo's premise is that verification needs no secret. Handing the
    # auditor a WRONG signing key must change nothing: if the result moved, the
    # secret was load-bearing and the third machine was never independent.
    rc, report = session.audit(extra_env={"LITATOLI_SIGNING_KEY": "bb" * 32})
    assert rc == 0, json.dumps(report, indent=2)
    assert report["overall_ok"] is True


def test_verification_is_pinned_to_the_signers_key(session):
    # Pinning the wrong public key must fail both signature checks. Without
    # this, "verified" would mean "internally consistent", which any forger can
    # produce.
    other = Ed25519PrivateKey.from_private_bytes(bytes([0x77]) * 32)
    session.pubkey = other.public_key().public_bytes_raw().hex()
    rc, report = session.audit()
    assert rc == 1
    assert _check(report, "permit_ed25519")["ok"] is False
    assert _check(report, "chain")["ok"] is False


# ── The four attacks the README names ───────────────────────────────────────


def test_one_flipped_byte_in_the_model_is_caught(session):
    original = session.model.read_bytes()
    flipped = bytearray(original)
    flipped[0] ^= 0x01
    session.model.write_bytes(bytes(flipped))

    rc, report = session.audit()
    assert rc == 1, "a model that is not the one the permit certifies was accepted"
    anchor = _check(report, "cross_anchor")
    assert anchor["ok"] is False
    assert anchor["detail"]["model_digest_permit"] != anchor["detail"]["model_digest_disk"]
    # The signatures are untouched, so the other two checks must still pass:
    # the report has to say WHICH link broke.
    assert _check(report, "permit_ed25519")["ok"] is True
    assert _check(report, "chain")["ok"] is True


def test_a_model_the_manifest_never_named_is_caught(tmp_path, binaries):
    # The isolating case, and the demo's first rule: "a runtime never runs a
    # model its certified manifest does not name". Here the journal and the
    # model on disk agree perfectly — every entry names the file that is
    # actually there. Only the signed permit certifies something else.
    #
    # Written this way because flipping a byte of the model breaks the
    # entry-to-artifact comparison at the same time, so dropping the
    # manifest-to-artifact one would go unnoticed.
    session = _seal(tmp_path, binaries, records=2, declared_bytes=b"a-different-model")
    rc, report = session.audit()
    assert rc == 1, "a model the signed manifest never named was accepted"
    anchor = _check(report, "cross_anchor")
    assert anchor["ok"] is False
    assert anchor["detail"]["mismatches"] == [], (
        "the journal should agree with the model on disk; only the permit should "
        f"disagree: {anchor['detail']}"
    )
    assert _check(report, "permit_ed25519")["ok"] is True
    assert _check(report, "chain")["ok"] is True


def test_one_edited_line_in_the_journal_is_caught(session):
    lines = session.journal_lines()
    lines[1] = lines[1].replace('"score":0.51', '"score":0.99').replace(
        '"score": 0.51', '"score": 0.99'
    )
    assert lines != session.journal_lines(), "the edit did not change anything"
    session.rewrite_journal(lines)

    rc, report = session.audit()
    assert rc == 1, "an edited journal entry was accepted"
    assert _check(report, "chain")["ok"] is False


def test_a_deleted_entry_is_caught(session):
    lines = session.journal_lines()
    del lines[1]
    session.rewrite_journal(lines)

    rc, report = session.audit()
    assert rc == 1, "a journal with an entry removed was accepted"
    assert _check(report, "chain")["ok"] is False


def test_reordered_entries_are_caught(session):
    # Every entry is authentic and unmodified here — only their order changed.
    # A signature scheme without chaining would accept this without noticing.
    lines = session.journal_lines()
    lines[1], lines[2] = lines[2], lines[1]
    session.rewrite_journal(lines)

    rc, report = session.audit()
    assert rc == 1, "reordered entries were accepted"
    assert _check(report, "chain")["ok"] is False


def test_a_journal_with_no_inference_proves_nothing(session):
    # Truncating to nothing leaves a file that is trivially consistent. The
    # auditor must refuse it rather than report a clean chain.
    session.log.write_text("", encoding="utf-8")
    rc, report = session.audit()
    assert rc == 1, "an empty journal was accepted"
    assert _check(report, "cross_anchor")["detail"]["ai_inference_entries"] == 0


# ── The draft the demo starts from ──────────────────────────────────────────


def test_the_draft_digests_each_artifact_into_its_own_field(tmp_path):
    # make_permit.py fills three digests from three files. Nothing downstream can
    # tell them apart: a code digest written into the config field would sign
    # cleanly, verify cleanly, and certify the wrong thing forever.
    model = tmp_path / "m.onnx"
    code = tmp_path / "w.py"
    config = tmp_path / "c.json"
    model.write_bytes(b"MODEL")
    code.write_text("CODE\n", encoding="utf-8")
    config.write_text("CONFIG\n", encoding="utf-8")
    out = tmp_path / "draft.yaml"

    p = subprocess.run(
        ["python3", str(_MAKE_PERMIT), "--model", str(model), "--code", str(code),
         "--config", str(config), "--out", str(out)],
        capture_output=True, text=True,
    )
    assert p.returncode == 0, p.stderr

    def d(path: pathlib.Path) -> str:
        return "blake3:" + blake3.blake3(path.read_bytes()).hexdigest()

    workload = yaml.safe_load(out.read_text(encoding="utf-8"))["workload_identity"]
    assert workload["model_digest"] == d(model)
    assert workload["code_digest"] == d(code)
    assert workload["config_digest"] == d(config)
    assert len({workload["model_digest"], workload["code_digest"],
                workload["config_digest"]}) == 3, "two fields got the same digest"

    # The draft is a DRAFT: it must not claim to be signed.
    doc = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert doc["policy_identity"]["signature"] == "unsigned"
    assert doc["policy_identity"]["permit_digest"] == "unsigned"
    # And it reports the model digest on stdout, which run_demo.sh reads.
    assert json.loads(p.stdout)["model_digest"] == d(model)


# ── The environment the auditor builds for its subprocesses ─────────────────


def test_clean_env_drops_every_litatoli_variable_and_keeps_the_rest(monkeypatch):
    import importlib.util

    spec = importlib.util.spec_from_file_location("audit_verify", _AUDIT)
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)

    monkeypatch.setenv("LITATOLI_SIGNING_KEY", "secret")
    monkeypatch.setenv("LITATOLI_ED25519_KEY", "secret")
    monkeypatch.setenv("LITATOLI_ED25519_KEY_FILE", "/tmp/k")
    monkeypatch.setenv("PATH", "/usr/bin:/bin")

    env = audit.clean_env()
    leaked = [k for k in env if k.startswith("LITATOLI_")]
    assert not leaked, f"signing material reached the auditor's subprocesses: {leaked}"
    assert env.get("PATH") == "/usr/bin:/bin", (
        "PATH was dropped along with the secrets; the auditor could no longer "
        "find the verifier binaries"
    )
