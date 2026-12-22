"""The two alternative dataset fetchers, asked to accept the wrong bytes.

`fetch_visdrone.py` and `fetch_carla_dataset.py` pull the frames the robotnav
demo replays. Neither checked what it received; the CARLA one considered a
396 MB archive "cached" once the file on disk was bigger than 1 MB, so a
download interrupted at 200 MB was kept forever.

The two are pinned differently on purpose, and the difference is the point:

  CARLA    one fixed archive -> the SHA-256 is COMMITTED HERE, so the bytes are
           checked against this repository, not against the host serving them.

  VisDrone the file set depends on --count / --seq, so there is nothing fixed
           to commit; each frame is checked against the digest the hub
           publishes in the listing the script already fetches. That catches
           truncation, a proxy, and a silently republished file — it does not
           make the hub trusted, and the docstring says so.

The network is stubbed at the standard-library boundary. One test per file
checks the shipped pin against upstream and skips, loudly, without network.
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

_ROBOTNAV = pathlib.Path(__file__).resolve().parent.parent / "examples" / "robotnav"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, _ROBOTNAV / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def visdrone():
    return _load("fetch_visdrone")


@pytest.fixture
def carla():
    return _load("fetch_carla_dataset")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ── VisDrone: verified against what the hub published ───────────────────────


def _tree(entries: dict) -> bytes:
    """A tree listing in the hub's shape: path -> content."""
    return json.dumps([
        {"type": "file", "path": path, "size": len(body),
         "lfs": {"oid": sha(body), "size": len(body)}}
        for path, body in entries.items()
    ]).encode()


def _visdrone_net(monkeypatch, tree_bytes: bytes, files: dict):
    """TREE returns the listing; every RESOLVE returns `files[path]`."""
    def fake_urlopen(req, timeout=None):
        url = req.full_url
        if "/api/datasets/" in url:
            return io.BytesIO(tree_bytes)
        path = url.split("/resolve/main/")[1].split("?")[0]
        return io.BytesIO(files[path])
    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)


def test_visdrone_keeps_frames_that_match_the_published_digest(
    visdrone, tmp_path, monkeypatch
):
    files = {"data/a.jpg": b"frame-a-bytes", "data/b.jpg": b"frame-b-bytes"}
    _visdrone_net(monkeypatch, _tree(files), files)
    monkeypatch.setattr(
        "sys.argv", ["fetch_visdrone.py", "--out", str(tmp_path), "--count", "2"]
    )
    assert visdrone.main() == 0
    assert (tmp_path / "frame_000.jpg").read_bytes() == b"frame-a-bytes"
    assert (tmp_path / "frame_001.jpg").read_bytes() == b"frame-b-bytes"


def test_visdrone_refuses_a_frame_that_does_not_match(visdrone, tmp_path, monkeypatch):
    files = {"data/a.jpg": b"frame-a-bytes"}
    # The listing announces one thing, the download hands over another.
    _visdrone_net(monkeypatch, _tree(files), {"data/a.jpg": b"substituted-bytes"})
    monkeypatch.setattr(
        "sys.argv", ["fetch_visdrone.py", "--out", str(tmp_path), "--count", "1"]
    )
    assert visdrone.main() == 1, "a frame that did not match its digest was accepted"
    assert not (tmp_path / "frame_000.jpg").exists(), "the bad frame was written anyway"


def test_visdrone_reuses_a_correct_local_frame_without_refetching(
    visdrone, tmp_path, monkeypatch
):
    files = {"data/a.jpg": b"frame-a-bytes"}
    (tmp_path / "frame_000.jpg").write_bytes(b"frame-a-bytes")

    fetched = []

    def fake_urlopen(req, timeout=None):
        if "/api/datasets/" in req.full_url:
            return io.BytesIO(_tree(files))
        fetched.append(req.full_url)
        return io.BytesIO(b"frame-a-bytes")

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(
        "sys.argv", ["fetch_visdrone.py", "--out", str(tmp_path), "--count", "1"]
    )
    assert visdrone.main() == 0
    assert fetched == [], "a frame that already matched its digest was fetched again"


def test_visdrone_refetches_a_truncated_local_frame(visdrone, tmp_path, monkeypatch):
    files = {"data/a.jpg": b"frame-a-bytes"}
    (tmp_path / "frame_000.jpg").write_bytes(b"frame")  # non-empty, wrong
    _visdrone_net(monkeypatch, _tree(files), files)
    monkeypatch.setattr(
        "sys.argv", ["fetch_visdrone.py", "--out", str(tmp_path), "--count", "1"]
    )
    assert visdrone.main() == 0
    assert (tmp_path / "frame_000.jpg").read_bytes() == b"frame-a-bytes"


def test_visdrone_ignores_listing_entries_with_no_digest(visdrone):
    # A file the hub publishes no LFS oid for cannot be verified, so it must
    # not be offered at all — quietly downloading it unchecked would be the
    # defect coming back for one file at a time.
    tree = [
        {"path": "data/ok.jpg", "lfs": {"oid": "a" * 64}},
        {"path": "data/unverifiable.jpg"},
        {"path": "data/notes.txt", "lfs": {"oid": "b" * 64}},
    ]
    assert visdrone.published_digests(tree) == {"data/ok.jpg": "a" * 64}


# ── CARLA: verified against a pin committed here ────────────────────────────


def test_carla_refuses_an_archive_that_does_not_match_the_pin(
    carla, tmp_path, monkeypatch
):
    monkeypatch.setattr(
        urllib.request, "urlopen", lambda req, timeout=None: io.BytesIO(b"not-the-archive")
    )
    cache = tmp_path / "carla.tar.gz"
    monkeypatch.setattr(
        "sys.argv",
        ["fetch_carla_dataset.py", "--out", str(tmp_path / "frames"), "--cache", str(cache)],
    )
    assert carla.main() == 1, "an archive that did not match the pin was accepted"
    assert not cache.exists(), (
        "the bad archive was cached; the next run would extract from it "
        "without downloading again"
    )


def test_carla_does_not_treat_a_big_wrong_file_as_cached(carla, tmp_path, monkeypatch):
    # The old rule was "exists and > 1 MB". A 200 MB interrupted download
    # passed it, and nothing ever re-fetched.
    cache = tmp_path / "carla.tar.gz"
    cache.write_bytes(b"x" * 2_000_000)
    monkeypatch.setattr(
        urllib.request, "urlopen", lambda req, timeout=None: io.BytesIO(b"still-not-it")
    )
    monkeypatch.setattr(
        "sys.argv",
        ["fetch_carla_dataset.py", "--out", str(tmp_path / "frames"), "--cache", str(cache)],
    )
    assert carla.main() == 1, "a large but wrong cached file was used as-is"


def test_the_carla_pin_is_a_sha256_and_a_size(carla):
    assert len(carla.TARBALL_SHA256) == 64
    int(carla.TARBALL_SHA256, 16)
    assert carla.TARBALL_SIZE > 100_000_000
    assert carla.URL.startswith("https://")


def test_the_carla_pin_matches_what_upstream_publishes(carla):
    api = (
        "https://huggingface.co/api/datasets/yunusskeete/"
        "Carla-COCO-Object-Detection-Dataset/tree/main"
    )
    try:
        with urllib.request.urlopen(api, timeout=20) as r:
            tree = json.load(r)
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        pytest.skip(f"no network to check the pin against upstream: {e}")

    entry = next(f for f in tree if f["path"].endswith(".tar.gz"))
    assert entry["lfs"]["oid"] == carla.TARBALL_SHA256, (
        "the pinned archive digest is not the one HuggingFace publishes"
    )
    assert entry["size"] == carla.TARBALL_SIZE
