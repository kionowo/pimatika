"""The sealed-inference demo with the real model and the real runtime.

`test_sealed_inference_demo.py` covers the attacks without ONNX, so they can be
checked anywhere. This is the other half: `run_demo.sh` end to end, in process
— build the model, draft the permit from it, sign it, run onnxruntime, seal every
inference, verify with no secret.

What only this can catch is everything between the model and the journal: the
host serving a model its manifest does not name, a wrapper hashing the wrong
buffer, a rebuild that silently changes the model's digest. None of it is
visible when the "model" is a string of test bytes.

It needs numpy, onnx and onnxruntime — the deps the demo's README already
declares — and the two verifier binaries. Missing any of them is a skip that
names it, not a pass.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

_DEMO = pathlib.Path(__file__).resolve().parent.parent / "examples" / "sealed-inference"
_MAKE_MODEL = _DEMO / "make_model.py"
_MAKE_PERMIT = _DEMO / "make_permit.py"
_SEAL = _DEMO / "seal_infer.py"
_AUDIT = _DEMO / "audit_verify.py"

MAC_KEY = "aa" * 32
ED_SEED = bytes([0x42]) * 32


@pytest.fixture(scope="session", autouse=True)
def onnx_stack():
    missing = []
    for module in ("numpy", "onnx", "onnxruntime"):
        try:
            __import__(module)
        except ImportError:
            missing.append(module)
    if missing:
        pytest.skip(f"the demo's Python deps are missing: pip install {' '.join(missing)}")


def operator_env() -> tuple[dict, str]:
    """(environment holding the signing keys, the public key to pin)."""
    sk = Ed25519PrivateKey.from_private_bytes(ED_SEED)
    pub = sk.public_key().public_bytes_raw()
    env = dict(os.environ)
    env["LITATOLI_SIGNING_KEY"] = MAC_KEY
    env["LITATOLI_ED25519_KEY"] = (ED_SEED + pub).hex()
    return env, pub.hex()


def run(cmd: list[str], env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


def build_model(out: pathlib.Path, seed: int = 7) -> pathlib.Path:
    p = run(["python3", str(_MAKE_MODEL), "--out", str(out), "--seed", str(seed)])
    assert p.returncode == 0, f"make_model.py failed: {p.stderr}"
    return out


def sign_permit(work: pathlib.Path, model: pathlib.Path, binaries, env) -> pathlib.Path:
    config = work / "run-config.json"
    config.write_text('{"n": 5, "seed": 11}\n', encoding="utf-8")
    draft = work / "permit-draft.yaml"
    p = run(["python3", str(_MAKE_PERMIT), "--model", str(model), "--code", str(_SEAL),
             "--config", str(config), "--out", str(draft)])
    assert p.returncode == 0, f"make_permit.py failed: {p.stderr}"

    signed = work / "permit-signed.yaml"
    p = run([binaries["pimatika"], "sign-permit", "--require-ed25519",
             "--permit", str(draft), "--out", str(signed)], env=env)
    assert p.returncode == 0, f"sign-permit failed: {p.stderr}"
    return signed


def seal(work: pathlib.Path, model, permit, binaries, env, n=5, extra=()):
    log = work / "ai-inference.jsonl"
    return log, run(
        ["python3", str(_SEAL), "--model", str(model), "--permit", str(permit),
         "--log", str(log), "--n", str(n), "--litatoli", binaries["litatoli"],
         "--sync-every", "1", *extra],
        env=env,
    )


def audit(model, permit, log, pubkey, binaries):
    p = run(["python3", str(_AUDIT), "--permit", str(permit), "--log", str(log),
             "--model", str(model), "--expected-pubkey", pubkey,
             "--pimatika-cli", binaries["pimatika"], "--litatoli", binaries["litatoli"]])
    assert p.stdout.strip(), f"audit_verify.py printed nothing:\n{p.stderr}"
    return p.returncode, json.loads(p.stdout)


def entries(log: pathlib.Path) -> list[dict]:
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]


# ── The model artifact ──────────────────────────────────────────────────────


def test_the_same_seed_builds_the_same_model_byte_for_byte(tmp_path):
    # The permit certifies the model by digest. If a rebuild produced different
    # bytes, the signed manifest would stop matching its own model and the
    # demo would be unreproducible — the cause would look like tampering.
    a = build_model(tmp_path / "a.onnx", seed=7)
    b = build_model(tmp_path / "b.onnx", seed=7)
    assert a.read_bytes() == b.read_bytes(), "two builds with the same seed differ"

    c = build_model(tmp_path / "c.onnx", seed=8)
    assert c.read_bytes() != a.read_bytes(), "the seed does not affect the weights"


def test_the_model_is_a_runnable_onnx_graph(tmp_path):
    import numpy as np
    import onnxruntime as ort

    model = build_model(tmp_path / "m.onnx")
    session = ort.InferenceSession(str(model), providers=["CPUExecutionProvider"])
    name = session.get_inputs()[0].name
    dim = session.get_inputs()[0].shape[1]
    probs = session.run(None, {name: np.zeros((1, dim), dtype=np.float32)})[0]
    assert probs.shape == (1, 2)
    assert abs(float(probs.sum()) - 1.0) < 1e-5, "the outputs are not a distribution"


# ── The full run ────────────────────────────────────────────────────────────


def test_a_real_run_seals_and_verifies_with_no_secret(tmp_path, binaries):
    env, pubkey = operator_env()
    model = build_model(tmp_path / "model.onnx")
    permit = sign_permit(tmp_path, model, binaries, env)

    log, p = seal(tmp_path, model, permit, binaries, env, n=5)
    assert p.returncode == 0, f"seal_infer.py failed:\n{p.stderr}"
    report = json.loads(p.stdout)
    assert report["n"] == 5 and report["sealed"] is True

    rc, audit_report = audit(model, permit, log, pubkey, binaries)
    assert rc == 0, json.dumps(audit_report, indent=2)
    assert audit_report["overall_ok"] is True


def test_every_inference_leaves_exactly_one_entry(tmp_path, binaries):
    env, _ = operator_env()
    model = build_model(tmp_path / "model.onnx")
    permit = sign_permit(tmp_path, model, binaries, env)
    log, p = seal(tmp_path, model, permit, binaries, env, n=7)
    assert p.returncode == 0, p.stderr

    sealed = [e for e in entries(log) if e["evidence_type"] == "ai_inference"]
    assert len(sealed) == 7, f"7 inferences produced {len(sealed)} records"
    assert [e["payload"]["request_id"] for e in sealed] == [f"req-{i:06d}" for i in range(7)]


def test_each_record_hashes_its_own_input_and_output(tmp_path, binaries):
    # The wrapper hashes the array it fed to the model and the array it got
    # back. Hashing a fixed buffer instead — an easy slip, since the shapes are
    # the same every time — would make every record identical and the chain
    # would prove nothing about any particular inference.
    env, _ = operator_env()
    model = build_model(tmp_path / "model.onnx")
    permit = sign_permit(tmp_path, model, binaries, env)
    log, p = seal(tmp_path, model, permit, binaries, env, n=6)
    assert p.returncode == 0, p.stderr

    payloads = [e["payload"] for e in entries(log) if e["evidence_type"] == "ai_inference"]
    inputs = [p_["input_hash"] for p_ in payloads]
    outputs = [p_["output_hash"] for p_ in payloads]
    assert len(set(inputs)) == len(inputs), "two inferences recorded the same input hash"
    assert len(set(outputs)) == len(outputs), "two inferences recorded the same output hash"
    for p_ in payloads:
        assert p_["output_summary"]["class"] in ("no_obstacle", "obstacle")
        assert 0.0 <= p_["output_summary"]["score"] <= 1.0


def test_the_journal_names_the_model_that_actually_ran(tmp_path, binaries):
    import blake3

    env, _ = operator_env()
    model = build_model(tmp_path / "model.onnx")
    permit = sign_permit(tmp_path, model, binaries, env)
    log, p = seal(tmp_path, model, permit, binaries, env, n=3)
    assert p.returncode == 0, p.stderr

    on_disk = "blake3:" + blake3.blake3(model.read_bytes()).hexdigest()
    declared = yaml.safe_load(permit.read_text(encoding="utf-8"))["workload_identity"]["model_digest"]
    assert declared == on_disk
    for e in entries(log):
        if e["evidence_type"] == "ai_inference":
            assert e["payload"]["model_digest"] == on_disk


# ── What the host refuses to do ─────────────────────────────────────────────


def test_the_host_refuses_to_serve_a_model_the_permit_does_not_name(tmp_path, binaries):
    # The demo's first rule. The permit is signed over model A; model B is put in
    # its place before serving. Nothing may be sealed — a journal of inferences
    # from an uncertified model is worse than none, because it looks certified.
    env, _ = operator_env()
    model = build_model(tmp_path / "model.onnx", seed=7)
    permit = sign_permit(tmp_path, model, binaries, env)
    build_model(tmp_path / "model.onnx", seed=8)  # swapped after signing

    log, p = seal(tmp_path, model, permit, binaries, env, n=3)
    assert p.returncode == 3, f"expected the refusal exit code 3, got {p.returncode}"
    assert "REFUSING TO SERVE" in p.stderr
    assert not log.exists(), "a refused run still opened an evidence log"


def test_a_permit_that_names_no_model_at_all_is_refused(tmp_path, binaries):
    # Fail-closed on absence, not just on mismatch: a manifest that certifies
    # nothing must not be read as certifying anything.
    env, _ = operator_env()
    model = build_model(tmp_path / "model.onnx")
    permit = sign_permit(tmp_path, model, binaries, env)

    doc = yaml.safe_load(permit.read_text(encoding="utf-8"))
    del doc["workload_identity"]["model_digest"]
    stripped = tmp_path / "permit-no-model.yaml"
    stripped.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")

    log, p = seal(tmp_path, model, stripped, binaries, env, n=1)
    assert p.returncode == 2, f"expected exit 2, got {p.returncode}: {p.stderr}"
    assert "model_digest" in p.stderr
    assert not log.exists()


def test_the_baseline_mode_seals_nothing_and_says_so(tmp_path, binaries):
    # `--no-seal` measures inference without sealing. If it quietly sealed
    # anyway, the overhead figure in the README would be the difference between
    # two sealed runs — that is, roughly zero, and wrong.
    env, _ = operator_env()
    model = build_model(tmp_path / "model.onnx")
    permit = sign_permit(tmp_path, model, binaries, env)

    log, p = seal(tmp_path, model, permit, binaries, env, n=4, extra=("--no-seal",))
    assert p.returncode == 0, p.stderr
    report = json.loads(p.stdout)
    assert report["sealed"] is False
    assert report["sync_every"] is None
    assert not log.exists(), "the baseline run wrote an evidence log"
    assert report["inference_ms"]["p50"] > 0
