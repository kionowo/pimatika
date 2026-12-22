"""Rekor freshness in the independent verifier, against an offline log.

A valid older head, then a newer entry the log fails to hand over: the older
head must never be reported fresh, because the entry that could not be read may
be the head that supersedes it. Mirrors litatoli's `rekor::tests` fixtures.
"""

from __future__ import annotations

import base64
import hashlib
import http.server
import importlib.util
import json
import threading
import time

import pytest

from conftest import REPO

pytest.importorskip("blake3")
pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519  # noqa: E402

_spec = importlib.util.spec_from_file_location("verify_bundle", REPO / "tools" / "verify_bundle.py")
vb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vb)

LOG_KEY = ec.derive_private_key(7, ec.SECP256R1())
FORGER = ec.derive_private_key(9, ec.SECP256R1())
LOG_PEM = LOG_KEY.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def pubkey(seed: int) -> str:
    k = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    return k.public_key().public_bytes(serialization.Encoding.Raw,
                                       serialization.PublicFormat.Raw).hex()


def test_the_payload_hash_is_the_one_litatoli_computes():
    """The other half of litatoli's `payload_hash_matches_independent_python_verifier`.
    That test pins the Rust side only: a drift here would have passed every
    Python test while Rekor freshness quietly stopped matching anything."""
    h = {"workload_id": "blake3:wl", "seq": 7, "merkle_root": "blake3:root7",
         "head_hash": "hash7", "evidence_pubkey": "ab" * 32,
         "timestamp": "2026-07-10T00:00:00Z"}
    assert hashlib.sha256(vb._rekor_head_statement_bytes(h)).hexdigest() == (
        "93df73f92480827d65752e87d69706aa602486f5b662026b3c9ca04b62b94f29")
    assert vb._rekor_anchor("blake3:wl") == (
        "90229a24668be324c2c0c0371788677feec8b169eb8779188c412dca1543742b")


def head(seq: int, key: str) -> dict:
    return {"workload_id": "blake3:fixture", "seq": seq, "merkle_root": f"blake3:root{seq}",
            "head_hash": f"hash{seq}", "evidence_pubkey": key,
            "timestamp": "2026-07-10T00:00:00Z"}


def _tree_root(leaves: list[bytes]) -> bytes:
    if len(leaves) == 1:
        return leaves[0]
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    return vb._rekor_node_hash(_tree_root(leaves[:split]), _tree_root(leaves[split:]))


def _tree_path(leaves: list[bytes], index: int) -> list[bytes]:
    if len(leaves) == 1:
        return []
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    if index < split:
        return _tree_path(leaves[:split], index) + [_tree_root(leaves[split:])]
    return _tree_path(leaves[split:], index - split) + [_tree_root(leaves[:split])]


def _attach_inclusion_proof(e: dict, log_index: int) -> None:
    size = log_index + 1
    leaves = [hashlib.sha256(b"\x00" + f"fixture filler {i}".encode()).digest()
              for i in range(size)]
    body = base64.b64decode(e["body"])
    leaves[log_index] = hashlib.sha256(b"\x00" + body).digest()
    root = _tree_root(leaves)
    note = (f"rekor.sigstore.dev - 1\n{size}\n"
            f"{base64.b64encode(root).decode()}\n")
    raw_sig = LOG_KEY.sign(note.encode(), ec.ECDSA(hashes.SHA256()))
    signed = bytes.fromhex(LOG_ID)[:4] + raw_sig
    checkpoint = f"{note}\n— rekor.sigstore.dev {base64.b64encode(signed).decode()}\n"
    e["verification"]["inclusionProof"] = {
        "logIndex": log_index,
        "rootHash": root.hex(),
        "treeSize": size,
        "hashes": [h.hex() for h in _tree_path(leaves, log_index)],
        "checkpoint": checkpoint,
    }


def entry(h: dict, log_index: int, forge: bool = False) -> dict:
    """A dsse entry for `h`, with a SET from the fixture log — or a forged one."""
    ph = hashlib.sha256(vb._rekor_head_statement_bytes(h)).hexdigest()
    der = vb._ed25519_spki_der(h["evidence_pubkey"])
    pem = ("-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der).decode()
           + "\n-----END PUBLIC KEY-----\n")
    body = base64.b64encode(json.dumps({
        "apiVersion": "0.0.1", "kind": "dsse",
        "spec": {"payloadHash": {"algorithm": "sha256", "value": ph},
                 "signatures": [{"signature": "", "verifier":
                                 base64.b64encode(pem.encode()).decode()}]},
    }).encode()).decode()
    log_id = vb._rekor_log_id_from_pem(LOG_PEM)
    canon = vb.canon({"body": body, "integratedTime": 1760000000,
                      "logID": log_id, "logIndex": log_index}).encode()
    sig = (FORGER if forge else LOG_KEY).sign(canon, ec.ECDSA(hashes.SHA256()))
    result = {"body": body, "integratedTime": 1760000000, "logID": log_id,
              "logIndex": log_index,
              "verification": {"signedEntryTimestamp": base64.b64encode(sig).decode()}}
    _attach_inclusion_proof(result, log_index)
    return result


def id_of(e: dict) -> str:
    """Rekor's id for an entry: the RFC 6962 leaf hash of its body."""
    return hashlib.sha256(b"\x00" + base64.b64decode(e["body"])).hexdigest()


def serve(entries: list) -> str:
    """`entries`: [(uuid, served)], served = dict | (key, dict) | int (status)
    | "silent" | bytes. A (key, dict) is answered under that response key."""
    table = dict(entries)

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def reply(self, code, data: bytes):
            self.send_response(code)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/api/v1/log/publicKey":
                return self.reply(200, LOG_PEM.encode())
            uuid = self.path.rsplit("/", 1)[-1]
            served = table.get(uuid)
            if isinstance(served, tuple):
                return self.reply(200, json.dumps({served[0]: served[1]}).encode())
            if isinstance(served, dict):
                return self.reply(200, json.dumps({uuid: served}).encode())
            if isinstance(served, int):
                return self.reply(served, b"boom")
            if served == "silent":
                time.sleep(6)
                return None
            if isinstance(served, bytes):
                return self.reply(200, served)
            return self.reply(404, b"")

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            return self.reply(200, json.dumps([u for u, _ in entries]).encode())

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f"rekor:http://127.0.0.1:{srv.server_address[1]}"


OURS = pubkey(0x44)


LOG_ID = vb._rekor_log_id_from_pem(LOG_PEM)


def older_then(newer) -> dict:
    vb._CURL_MAX_TIME = 2
    old = head(3, OURS)
    old_e = entry(old, 5)
    newer_id = id_of(newer) if isinstance(newer, dict) else "bb" * 32
    return vb.verify_freshness_rekor(old, serve([(id_of(old_e), old_e), (newer_id, newer)]),
                                     LOG_ID)


def test_an_empty_rekor_index_is_not_evidence_of_freshness():
    vb._CURL_MAX_TIME = 2
    h = head(3, OURS)
    r = vb.verify_freshness_rekor(h, serve([]), LOG_ID)
    assert not r["ok"] and r["status"] == "index_empty_unconfirmed", r


def test_a_rekor_index_miss_does_not_prove_non_inclusion():
    vb._CURL_MAX_TIME = 2
    h = head(3, OURS)
    later = entry(head(4, OURS), 9)
    r = vb.verify_freshness_rekor(h, serve([(id_of(later), later)]), LOG_ID)
    assert not r["ok"] and r["status"] == "index_miss_unconfirmed", r

def test_a_corrupted_inclusion_root_is_rejected():
    vb._CURL_MAX_TIME = 2
    h = head(3, OURS)
    e = entry(h, 5)
    e["verification"]["inclusionProof"]["rootHash"] = "00" * 32
    r = vb.verify_freshness_rekor(h, serve([(id_of(e), e)]), LOG_ID)
    assert not r["ok"] and r["status"] == "witness_error", r
    assert "inclusion proof" in r["detail"]


def test_a_matching_rekor_index_entry_is_not_a_freshness_proof():
    vb._CURL_MAX_TIME = 2
    h = head(3, OURS)
    e = entry(h, 5)
    r = vb.verify_freshness_rekor(h, serve([(id_of(e), e)]), LOG_ID)
    assert not r["ok"] and r["status"] == "index_head_match_unconfirmed", r


def test_a_newer_valid_head_is_only_a_rollback_candidate():
    r = older_then(entry(head(4, OURS), 9))
    assert not r["ok"] and r["status"] == "index_reports_newer_unconfirmed", r


@pytest.mark.parametrize("newer", [500, "silent", b"not json", b"{}", b'{"x":{"logIndex":9}}'],
                         ids=["http-500", "timeout", "not-json", "empty", "no-body"])
def test_a_newer_entry_that_cannot_be_read_is_never_freshness(newer):
    r = older_then(newer)
    assert not r["ok"], r
    assert r["status"] == "witness_error", r


def test_a_timeout_is_reported_as_curl_not_completing():
    assert "curl did not complete" in older_then("silent")["detail"]


def test_an_entry_is_authenticated_before_it_is_set_aside_as_another_signers():
    r = older_then(entry(head(9, pubkey(0x55)), 9, forge=True))
    assert r["status"] == "bad_log_signature", r


def test_a_genuine_entry_by_another_signer_is_set_aside():
    r = older_then(entry(head(9, pubkey(0x55)), 9))
    assert not r["ok"] and r["status"] == "index_head_match_unconfirmed", r


@pytest.mark.parametrize("relabel", [False, True], ids=["own-key", "relabeled-key"])
def test_an_older_entry_served_for_a_newer_id_is_refused(relabel):
    """The older signed entry at the newer one's URL: its SET is genuine, and
    only its id gives it away — whatever key the response map uses."""
    vb._CURL_MAX_TIME = 2
    old = head(3, OURS)
    old_e, new_e = entry(old, 5), entry(head(4, OURS), 9)
    served = (id_of(new_e) if relabel else id_of(old_e), old_e)
    r = vb.verify_freshness_rekor(
        old, serve([(id_of(old_e), old_e), (id_of(new_e), served)]), LOG_ID)
    assert r["status"] == "witness_error", r
    assert ("not the entry its id names" if relabel else "answered with entry") in r["detail"]
