"""The robotnav perception engine, run over real frames with the real detector.

`perceive_seal.py` is the largest untested file in the demo: it replays frames
through SSD-MobileNet, decides AVOID or CLEAR, seals each perception into the
evidence chain, and writes both an annotated image and a UI event.

Two of its outputs are read by different audiences, and nothing checked that
they agree: `events.jsonl` is what the web UI shows a viewer, `evidence.jsonl`
is what an auditor verifies. A UI showing a decision the sealed chain does not
back would be the one failure this demo cannot afford, and it would look
perfectly normal on screen.

Needs the assets `fetch_assets.py` pulls (29 MB detector + frames) and the two
verifier binaries. Missing either is a skip that names it. One full replay of
the folder takes about ten seconds, so the runs are shared.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

_ROBOTNAV = pathlib.Path(__file__).resolve().parent.parent / "examples" / "robotnav"
_ENGINE = _ROBOTNAV / "perceive_seal.py"
_MAKE_PERMIT = _ROBOTNAV / "make_permit.py"
_MODEL = _ROBOTNAV / "assets" / "ssd_mobilenet.onnx"
_FRAMES = _ROBOTNAV / "frames"

MAC_KEY = "aa" * 32
ED_SEED = bytes([0x42]) * 32


@pytest.fixture(scope="session")
def assets():
    missing = []
    if not _MODEL.exists():
        missing.append(str(_MODEL.relative_to(_ROBOTNAV.parent.parent)))
    if not any(_FRAMES.glob("*.jpg")):
        missing.append(str(_FRAMES.relative_to(_ROBOTNAV.parent.parent)) + "/*.jpg")
    if missing:
        pytest.skip(
            "the robotnav assets are not present ("
            + ", ".join(missing)
            + "). Fetch them: python3 examples/robotnav/fetch_assets.py"
        )
    try:
        import onnxruntime  # noqa: F401
    except ImportError:
        pytest.skip("onnxruntime is not installed; the detector cannot run")
    return {"model": _MODEL, "frames": _FRAMES}


def operator_env() -> tuple[dict, str]:
    sk = Ed25519PrivateKey.from_private_bytes(ED_SEED)
    pub = sk.public_key().public_bytes_raw()
    env = dict(os.environ)
    env["LITATOLI_SIGNING_KEY"] = MAC_KEY
    env["LITATOLI_ED25519_KEY"] = (ED_SEED + pub).hex()
    return env, pub.hex()


def sign_permit(work: pathlib.Path, model: pathlib.Path, binaries, env) -> pathlib.Path:
    config = work / "config.json"
    config.write_text('{"loops": 1, "score_thresh": 0.5}\n', encoding="utf-8")
    draft = work / "permit-draft.yaml"
    p = subprocess.run(
        ["python3", str(_MAKE_PERMIT), "--model", str(model), "--code", str(_ENGINE),
         "--config", str(config), "--out", str(draft)],
        capture_output=True, text=True,
    )
    assert p.returncode == 0, f"make_permit.py failed: {p.stderr}"
    signed = work / "permit-signed.yaml"
    p = subprocess.run(
        [binaries["pimatika"], "sign-permit", "--require-ed25519",
         "--permit", str(draft), "--out", str(signed)],
        capture_output=True, text=True, env=env,
    )
    assert p.returncode == 0, f"sign-permit failed: {p.stderr}"
    return signed


def perceive(run_dir, permit, binaries, env, *, frames=None, loops=1, thresh=0.5, model=None):
    return subprocess.run(
        ["python3", str(_ENGINE),
         "--permit", str(permit), "--litatoli", binaries["litatoli"],
         "--model", str(model or _MODEL),
         "--frames-dir", str(frames or _FRAMES),
         "--run-dir", str(run_dir),
         "--score-thresh", str(thresh), "--loops", str(loops)],
        capture_output=True, text=True, env=env, timeout=600,
    )


class Run:
    def __init__(self, run_dir: pathlib.Path, summary: dict, pubkey: str):
        self.dir, self.summary, self.pubkey = run_dir, summary, pubkey

    @property
    def sealed(self) -> list[dict]:
        lines = (self.dir / "evidence.jsonl").read_text(encoding="utf-8").splitlines()
        entries = [json.loads(x) for x in lines if x.strip()]
        return [e for e in entries if e["evidence_type"] == "ai_inference"]

    @property
    def events(self) -> list[dict]:
        lines = (self.dir / "events.jsonl").read_text(encoding="utf-8").splitlines()
        return [json.loads(x) for x in lines if x.strip()]


@pytest.fixture(scope="session")
def replay(tmp_path_factory, assets, binaries):
    """One replay of the folder, twice over — shared by most tests here.

    Two loops on purpose: the second pass sees the same frames again, which is
    what makes the determinism check possible without a second run.
    """
    work = tmp_path_factory.mktemp("robotnav")
    env, pubkey = operator_env()
    permit = sign_permit(work, _MODEL, binaries, env)
    run_dir = work / "run"
    p = perceive(run_dir, permit, binaries, env, loops=2)
    assert p.returncode == 0, f"perceive_seal.py failed:\n{p.stdout}\n{p.stderr}"
    return Run(run_dir, json.loads(p.stdout), pubkey)


# ── The two obstacle lists ──────────────────────────────────────────────────


def test_the_decision_and_the_drawing_agree_on_what_an_obstacle_is():
    # The AVOID decision is taken on COCO class IDS; the box colour is chosen
    # on class NAMES, from a second list. Nothing tied them together. If they
    # drifted, the annotated frame would draw a calm blue box around the very
    # object that caused the AVOID — a picture contradicting the sealed
    # decision, and no test or type would notice.
    import importlib.util

    spec = importlib.util.spec_from_file_location("perceive_seal_consts", _ENGINE)
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except ImportError:
        pytest.skip("perceive_seal.py's imports are unavailable (numpy/onnxruntime/PIL)")

    by_id = {module.COCO[c] for c in module.OBSTACLE_CLASSES}
    assert by_id == module.OBSTACLE_NAMES, (
        "the obstacle list used for the decision and the one used for the "
        f"drawing disagree: only in ids {sorted(by_id - module.OBSTACLE_NAMES)}, "
        f"only in names {sorted(module.OBSTACLE_NAMES - by_id)}"
    )


# ── What one replay produces ────────────────────────────────────────────────


def test_every_frame_is_sealed_exactly_once(replay):
    frames = replay.summary["frames"]
    assert frames == 2 * len(list(_FRAMES.glob("*.jpg"))), replay.summary
    assert len(replay.sealed) == frames
    assert [e["payload"]["request_id"] for e in replay.sealed] == [
        f"frame-{i:05d}" for i in range(frames)
    ]


def test_the_ui_events_match_the_sealed_records(replay):
    # The UI reads events.jsonl; the auditor reads evidence.jsonl. They are
    # written side by side and never compared. A viewer being shown a decision
    # the chain does not back is the one failure this demo cannot afford, and
    # it would look entirely normal on screen.
    assert len(replay.events) == len(replay.sealed)
    for event, entry in zip(replay.events, replay.sealed):
        payload = entry["payload"]
        assert event["seq"] == entry["seq"], f"{event} vs seq {entry['seq']}"
        assert event["input_hash"] == payload["input_hash"]
        assert event["output_hash"] == payload["output_hash"]
        assert event["model_digest"] == payload["model_digest"]
        assert event["decision"] == payload["output_summary"]["decision"]
        assert event["detections"] == payload["output_summary"]["detections"]
        assert event["sealed"] is True


def test_an_annotated_frame_exists_for_every_event(replay):
    # The UI asks for /run/frames/<frame_id>.jpg for each event it lists. A
    # missing file is a broken image in the middle of the evidence story.
    for event in replay.events:
        image = replay.dir / "frames" / f"{event['frame_id']}.jpg"
        assert image.is_file() and image.stat().st_size > 0, f"missing {image.name}"


def test_replaying_a_frame_gives_the_same_hashes(replay):
    # The second loop sees the same images. Same bytes in, same detector, same
    # tensors out — so both hashes must repeat exactly. If they did not, the
    # evidence would not be reproducible and an auditor re-running the model
    # could never confirm anything.
    half = len(replay.sealed) // 2
    first, second = replay.sealed[:half], replay.sealed[half:]
    assert half > 0
    for a, b in zip(first, second):
        assert a["payload"]["input_hash"] == b["payload"]["input_hash"]
        assert a["payload"]["output_hash"] == b["payload"]["output_hash"], (
            "the same frame produced a different detector output on the second pass"
        )
        assert a["payload"]["output_summary"]["decision"] == b["payload"]["output_summary"]["decision"]

    # And repeatable is not the same as meaningful: a constant would satisfy
    # everything above. Different frames must hash differently, or the chain
    # commits to nothing about any particular perception.
    hashes = [e["payload"]["output_hash"] for e in first]
    assert len(set(hashes)) == len(hashes), (
        "two different frames recorded the same output hash — it does not "
        "cover what the detector actually returned"
    )
    inputs = [e["payload"]["input_hash"] for e in first]
    assert len(set(inputs)) == len(inputs), "two different frames hashed alike"


def test_the_summary_is_consistent_with_what_was_sealed(replay):
    s = replay.summary
    assert s["avoid"] + s["clear"] == s["frames"], s
    assert s["signer_pubkey"] == replay.pubkey, "the summary names the wrong signer"
    decisions = [e["payload"]["output_summary"]["decision"] for e in replay.sealed]
    assert decisions.count("AVOID") == s["avoid"]
    assert decisions.count("CLEAR") == s["clear"]
    assert {"AVOID", "CLEAR"} == set(decisions), (
        "every frame got the same verdict; the demo shows no contrast and the "
        f"threshold may be wrong: {s}"
    )


def test_every_record_names_the_permit_and_the_model_it_ran(replay):
    for entry in replay.sealed:
        assert entry["payload"]["permit_digest"] == replay.summary["permit_digest"]
        assert entry["payload"]["model_digest"] == replay.summary["model_digest"]


# ── Configuration that must behave ──────────────────────────────────────────


def test_raising_the_threshold_never_adds_detections(tmp_path, assets, binaries, replay):
    # Monotonicity. A comparison flipped somewhere would make the threshold
    # gain detections as it rises, and the AVOID/CLEAR call with it.
    env, _ = operator_env()
    permit = sign_permit(tmp_path, _MODEL, binaries, env)
    p = perceive(tmp_path / "strict", permit, binaries, env, loops=1, thresh=0.95)
    assert p.returncode == 0, p.stderr
    strict = Run(tmp_path / "strict", json.loads(p.stdout), "")

    lenient_first_pass = replay.sealed[: len(strict.sealed)]
    for tight, loose in zip(strict.sealed, lenient_first_pass):
        n_tight = len(tight["payload"]["output_summary"]["detections"])
        n_loose = len(loose["payload"]["output_summary"]["detections"])
        assert n_tight <= n_loose, (
            f"score-thresh 0.95 found {n_tight} detections where 0.5 found {n_loose}"
        )
    assert strict.summary["avoid"] <= replay.summary["avoid"] / 2 + 1


# ── What it refuses ─────────────────────────────────────────────────────────


def test_the_engine_refuses_a_model_the_permit_does_not_name(tmp_path, assets, binaries):
    # Same rule as the sealed-inference host: a perception sealed from an
    # uncertified model would be evidence of nothing, dressed as evidence.
    env, _ = operator_env()
    other = tmp_path / "other-model.onnx"
    other.write_bytes(b"not the detector")
    permit = sign_permit(tmp_path, other, binaries, env)  # permit certifies `other`

    p = perceive(tmp_path / "run", permit, binaries, env, model=_MODEL)
    assert p.returncode == 3, f"expected exit 3, got {p.returncode}: {p.stderr}"
    assert "REFUSING" in p.stderr
    assert not (tmp_path / "run" / "evidence.jsonl").exists()


def test_an_empty_frames_directory_is_an_error_not_an_empty_run(
    tmp_path, assets, binaries
):
    # A run over zero frames would otherwise finish happily, write a summary
    # saying "frames": 0, and produce a bundle proving nothing.
    env, _ = operator_env()
    permit = sign_permit(tmp_path, _MODEL, binaries, env)
    empty = tmp_path / "no-frames"
    empty.mkdir()

    p = perceive(tmp_path / "run", permit, binaries, env, frames=empty)
    assert p.returncode == 2, f"expected exit 2, got {p.returncode}: {p.stderr}"
    assert "no frames" in p.stderr
    assert not (tmp_path / "run" / "summary.json").exists()


# ── The whole demo, as an auditor receives it ───────────────────────────────


def test_the_run_becomes_a_bundle_an_auditor_verifies(tmp_path, assets, binaries, replay):
    # perceive_seal.py's output is the input to the portable bundle. Checking
    # the pieces separately would leave the join untested — and the join is
    # what the demo hands to a third party.
    env, pubkey = operator_env()
    log = replay.dir / "evidence.jsonl"
    work = tmp_path / "bundle-src"
    work.mkdir()
    evidence = work / "evidence.jsonl"
    evidence.write_bytes(log.read_bytes())

    # A covering checkpoint, as run.sh appends before bundling: without it the
    # bundle is rejected for being truncatable.
    p = subprocess.run(
        [binaries["litatoli"], "checkpoint", "--log-file", str(evidence)],
        capture_output=True, text=True, env=env,
    )
    assert p.returncode == 0, f"checkpoint failed: {p.stderr}"

    # The permit the run was sealed under, not a fresh one: every entry carries
    # that permit's digest, and re-signing would produce a different document
    # describing the same model.
    permit = replay.dir.parent / "permit-signed.yaml"
    bundle = tmp_path / "bundle"
    p = subprocess.run(
        [binaries["pimatika"], "bundle-create", "--permit", str(permit),
         "--evidence", str(evidence), "--model", str(_MODEL), "--out", str(bundle)],
        capture_output=True, text=True, env=env,
    )
    assert p.returncode == 0, f"bundle-create failed: {p.stderr}"

    auditor_env = {k: v for k, v in os.environ.items() if not k.startswith("LITATOLI_")}
    p = subprocess.run(
        [binaries["pimatika"], "verify-bundle", "--bundle", str(bundle),
         "--permit-pubkey", pubkey],
        capture_output=True, text=True, env=auditor_env,
    )
    report = json.loads(p.stdout)
    assert p.returncode == 0, json.dumps(report, indent=2)
    assert report["ok"] is True
    anchor = next(c for c in report["checks"] if c["name"] == "cross_anchor")
    assert anchor["detail"]["ai_inference_entries"] == len(replay.sealed)


def test_the_signed_permit_binds_the_detector_that_ran(replay, binaries):
    # The engine's model_digest, the permit's declaration and the file on disk are
    # three separate values that must be one.
    import blake3

    on_disk = "blake3:" + blake3.blake3(_MODEL.read_bytes()).hexdigest()
    assert replay.summary["model_digest"] == on_disk
    permit = yaml.safe_load(
        (replay.dir.parent / "permit-signed.yaml").read_text(encoding="utf-8")
    )
    assert permit["workload_identity"]["model_digest"] == on_disk
