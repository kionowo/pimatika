"""The demo's asset fetcher, asked to accept the wrong bytes.

`examples/robotnav/fetch_assets.py` downloads the ONNX detector that the whole
robotnav demo then certifies, signs and audits. It must verify what comes back
— digest, size, and a secure transport for the frames. A demo whose thesis is
"a runtime never runs a model its certified manifest does not name" cannot
start by trusting an unauthenticated download.

The network is stubbed at the standard-library boundary (`urllib.request`),
never inside the fetcher — these tests must run offline and must not depend on
what a remote host is serving today.

The pins themselves are checked against upstream by
`test_the_model_pin_matches_what_upstream_publishes`, which is the one test
here that needs the network and skips without it.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import pathlib
import urllib.error
import urllib.request

import pytest

_FETCH = (
    pathlib.Path(__file__).resolve().parent.parent
    / "examples"
    / "robotnav"
    / "fetch_assets.py"
)


@pytest.fixture
def fetch():
    spec = importlib.util.spec_from_file_location("fetch_assets", _FETCH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _serve(monkeypatch, payload: bytes, calls: list | None = None):
    """Replace the network with a fixed answer, counting the requests."""

    def fake_urlopen(req, timeout=None):
        if calls is not None:
            calls.append(req.full_url)
        return io.BytesIO(payload)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ── What arrives has to be what was pinned ──────────────────────────────────


def test_bytes_that_do_not_match_the_pin_are_refused(fetch, tmp_path, monkeypatch):
    _serve(monkeypatch, b"a-substituted-model")
    dest = tmp_path / "model.onnx"

    with pytest.raises(fetch.DigestMismatch) as caught:
        fetch.download("https://example.invalid/m.onnx", str(dest), sha(b"the-real-model"))

    assert sha(b"the-real-model") in str(caught.value), "the error does not say what was expected"
    assert not dest.exists(), (
        "the substituted file was left on disk; the next run would report "
        "'have it' about bytes that already failed"
    )


def test_bytes_that_match_the_pin_are_kept(fetch, tmp_path, monkeypatch):
    payload = b"the-real-model"
    _serve(monkeypatch, payload)
    dest = tmp_path / "model.onnx"
    fetch.download("https://example.invalid/m.onnx", str(dest), sha(payload))
    assert dest.read_bytes() == payload


def test_a_truncated_leftover_is_replaced_not_trusted(fetch, tmp_path, monkeypatch):
    # The old check was "exists and non-empty". An interrupted download leaves
    # exactly that, and the demo would have run on half a model forever.
    payload = b"the-real-model"
    dest = tmp_path / "model.onnx"
    dest.write_bytes(payload[:5])

    calls: list[str] = []
    _serve(monkeypatch, payload, calls)
    fetch.download("https://example.invalid/m.onnx", str(dest), sha(payload))

    assert dest.read_bytes() == payload
    assert calls, "the truncated file was accepted without re-fetching"


def test_a_correct_local_copy_is_not_downloaded_again(fetch, tmp_path, monkeypatch):
    payload = b"the-real-model"
    dest = tmp_path / "model.onnx"
    dest.write_bytes(payload)

    calls: list[str] = []
    _serve(monkeypatch, payload, calls)
    fetch.download("https://example.invalid/m.onnx", str(dest), sha(payload))

    assert calls == [], "a file that already matched its pin was fetched again"


def test_the_run_stops_at_the_first_bad_asset(fetch, tmp_path, monkeypatch):
    # main() must fail loudly and non-zero. Continuing past a refused download
    # would leave a frames/ directory that is partly this demo and partly
    # whatever the network handed over.
    _serve(monkeypatch, b"not-the-model")
    monkeypatch.setattr("sys.argv", ["fetch_assets.py", "--out", str(tmp_path)])
    assert fetch.main() == 1
    assert not (tmp_path / "assets" / "ssd_mobilenet.onnx").exists()


# ── The pins as shipped ─────────────────────────────────────────────────────


def test_every_frame_carries_its_own_pin(fetch):
    digests = list(fetch.COCO_FRAMES.values())
    assert len(digests) == len(set(digests)), "two frames share a digest"
    assert len(fetch.COCO_FRAMES) >= 10, "the replayed sequence lost most of its frames"
    for cid, digest in fetch.COCO_FRAMES.items():
        assert len(digest) == 64 and int(digest, 16) >= 0, f"{cid}: not a sha256"
    assert len(fetch.SSD_SHA256) == 64


def test_the_frames_are_fetched_in_a_stable_order(fetch):
    # The engine replays a SORTED folder, and frame_000 must always be the same
    # image, or two runs of the demo tell different stories from the same pins.
    order = list(fetch.COCO_FRAMES)
    assert order == sorted(order), "the frame ids are not in the order they are numbered"


@pytest.mark.parametrize("url_attr", ["SSD_URL"])
def test_the_model_comes_over_tls(fetch, url_attr):
    # The frames cannot: images.cocodataset.org has no certificate for that
    # name, which is exactly why they are pinned. The model has no such excuse.
    assert getattr(fetch, url_attr).startswith("https://")


def test_the_model_pin_matches_what_upstream_publishes(fetch):
    # HuggingFace stores a Git-LFS file's oid, which IS its SHA-256. So the pin
    # can be checked against the publisher instead of against a copy someone
    # once downloaded — including this one.
    api = (
        "https://huggingface.co/api/models/onnxmodelzoo/"
        "ssd_mobilenet_v1_12/tree/main"
    )
    try:
        with urllib.request.urlopen(api, timeout=20) as r:
            tree = json.load(r)
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        pytest.skip(f"no network to check the pin against upstream: {e}")

    entry = next(f for f in tree if f["path"].endswith(".onnx"))
    assert entry["lfs"]["oid"] == fetch.SSD_SHA256, (
        "the pinned model digest is not the one HuggingFace publishes. Either "
        "upstream republished the file, or the pin was wrong all along."
    )
