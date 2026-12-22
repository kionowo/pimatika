"""The robotnav demo server, asked for files it should not hand over.

`examples/robotnav/server.py` serves the demo UI and a small JSON API. Its own
help says to run it on a Raspberry Pi and open it from a laptop, and its default
bind is 0.0.0.0 — so everything it serves, it serves to the local network.

It had a path traversal: `GET /web/<file>` joined the request path onto the web
directory with no check, and `/web/../../../../etc/hostname` returned 200 with
the file. Browsers normalise `..` before sending, which is why it survived every
manual click-through; a raw socket does not, and that is what these tests use.

The rest pins the small contracts the UI depends on, including the one that
decides what the demo demonstrates: the tamper button must really tamper.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import socket
import threading
from http.server import ThreadingHTTPServer

import pytest

_REPO = pathlib.Path(__file__).resolve().parent.parent
_SERVER = _REPO / "examples" / "robotnav" / "server.py"
_WEB = _REPO / "examples" / "robotnav" / "web"


@pytest.fixture(scope="session")
def server_module():
    spec = importlib.util.spec_from_file_location("robotnav_server", _SERVER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def server(server_module, tmp_path):
    """A live server on a loopback port, with an empty run directory."""
    server_module.Handler.run_dir = tmp_path / "run"
    srv = ThreadingHTTPServer(("127.0.0.1", 0), server_module.Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv.server_address[1]
    srv.shutdown()
    thread.join(timeout=5)


def get(port: int, raw_path: str) -> tuple[int, bytes]:
    """One GET, sent verbatim.

    http.client would normalise the path, and normalising the attack away is
    how a traversal test passes while the traversal works.
    """
    conn = socket.create_connection(("127.0.0.1", port), timeout=5)
    conn.sendall(f"GET {raw_path} HTTP/1.0\r\nHost: localhost\r\n\r\n".encode())
    chunks = []
    while True:
        block = conn.recv(65536)
        if not block:
            break
        chunks.append(block)
    conn.close()
    response = b"".join(chunks)
    head, _, body = response.partition(b"\r\n\r\n")
    status = int(head.split(b" ")[1])
    return status, body


# ── What it must not hand over ──────────────────────────────────────────────


def test_a_path_climbing_out_of_the_web_directory_is_refused(server):
    secret = pathlib.Path("/etc/hostname").read_bytes()
    status, body = get(server, "/web/../../../../../../etc/hostname")
    assert body != secret, (
        "the server read a file outside its web directory — with the default "
        "0.0.0.0 bind, that is every file the process can read, to the whole "
        "local network"
    )
    assert status == 403, f"expected a refusal, got {status}"


def test_an_absolute_path_is_not_served(server):
    # pathlib joins an absolute right-hand side by REPLACING the left one, so
    # `WEB / "/etc/hostname"` is `/etc/hostname`. Text-matching on ".." would
    # not catch this at all.
    secret = pathlib.Path("/etc/hostname").read_bytes()
    status, body = get(server, "/web//etc/hostname")
    assert body != secret
    assert status == 403


def test_a_frame_id_cannot_climb_out_of_the_run_directory(server):
    secret = pathlib.Path("/etc/hostname").read_bytes()
    status, body = get(server, "/run/frames/../../../../../../etc/hostname")
    assert body != secret
    assert status in (403, 404)


# ── What it must still serve ────────────────────────────────────────────────


def test_the_static_files_the_ui_needs_are_served(server):
    for name, expected_type in (("app.js", b"javascript"), ("style.css", b"css")):
        status, body = get(server, f"/web/{name}")
        assert status == 200, f"/web/{name} returned {status}"
        assert body == (_WEB / name).read_bytes(), f"/web/{name} served other bytes"
        assert expected_type in _content_type(server, f"/web/{name}")


def _content_type(port: int, raw_path: str) -> bytes:
    conn = socket.create_connection(("127.0.0.1", port), timeout=5)
    conn.sendall(f"GET {raw_path} HTTP/1.0\r\nHost: localhost\r\n\r\n".encode())
    head = b""
    while b"\r\n\r\n" not in head:
        block = conn.recv(4096)
        if not block:
            break
        head += block
    conn.close()
    for line in head.split(b"\r\n"):
        if line.lower().startswith(b"content-type:"):
            return line.lower()
    return b""


def test_the_index_is_served_at_the_root(server):
    status, body = get(server, "/")
    assert status == 200
    assert body == (_WEB / "index.html").read_bytes()


def test_an_unknown_path_is_a_404(server):
    status, body = get(server, "/nope")
    assert status == 404
    assert json.loads(body)["error"] == "not found"


# ── What it says when the demo has not been run ─────────────────────────────


def test_the_api_says_there_is_no_run_yet(server):
    # The UI shows this to a user who opened the page before running run.sh.
    # A 500 or a traceback here would read as "the demo is broken".
    status, body = get(server, "/api/run")
    assert status == 409
    assert "run.sh" in json.loads(body)["error"]


def test_the_audit_endpoint_says_there_is_no_bundle_yet(server):
    status, body = get(server, "/api/audit")
    assert status == 409
    assert "bundle" in json.loads(body)["error"]


# ── The two helpers the demo's meaning rests on ─────────────────────────────


def test_the_tamper_button_really_tampers(server_module, tmp_path):
    # `/api/audit?tamper=1` exists to show verification FAILING. If the byte
    # flip were a no-op — too short a file, an off-by-one — the tampered run
    # would verify and the demo would show the opposite of its point, with no
    # error anywhere.
    log = tmp_path / "evidence.jsonl"
    original = (b'{"seq":1,"payload":{"x":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}\n'
                b'{"seq":2,"payload":{"x":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}\n')
    log.write_bytes(original)
    server_module._flip_a_byte(log)
    after = log.read_bytes()
    assert after != original, "the tamper demo changed nothing"
    assert len(after) == len(original), "the flip changed the file's length"
    assert sum(a != b for a, b in zip(original, after)) == 1, "more than one byte moved"


def test_the_audit_subprocess_gets_no_signing_material(server_module, monkeypatch):
    # Same claim as the sealed-inference auditor: the verification the UI shows
    # must be the one a third party could run.
    monkeypatch.setenv("LITATOLI_SIGNING_KEY", "secret")
    monkeypatch.setenv("LITATOLI_ED25519_KEY", "secret")
    env = server_module._scrubbed_env()
    assert not [k for k in env if k.startswith("LITATOLI_")]
    assert "PATH" in env, "PATH went with the secrets; the verifier would not be found"
