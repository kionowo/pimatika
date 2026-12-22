#!/usr/bin/env python3
"""robotnav demo server — stdlib only (RPi-friendly, zero extra deps).

Serves the 3-panel web UI and a small JSON/image API over the run produced by
perceive_seal.py. Runs on the RPi (open http://<pi-ip>:8080 from a laptop) or
on the laptop itself — same code, switchable by where you point the browser.

Endpoints:
  GET /                     the UI
  GET /web/<file>           static assets
  GET /api/run              { status, events }  (the whole sealed run)
  GET /run/frames/<id>.jpg  an annotated frame
  GET /api/audit?tamper=0|1 run the REAL verifier over the bundle (step 3);
                            tamper=1 flips a byte in a copy and shows it fail
"""

import argparse
import json
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

HERE = Path(__file__).resolve().parent
WEB = HERE / "web"


class Handler(BaseHTTPRequestHandler):
    run_dir = HERE / "run"
    litatoli = "litatoli"
    pimatika = "pimatika-cli"

    def _send(self, code, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):  # quiet
        pass

    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        if path == "/" or path == "/index.html":
            return self._file(WEB / "index.html", "text/html; charset=utf-8")
        if path.startswith("/web/"):
            target = _under(WEB, path[len("/web/"):])
            if target is None:
                return self._send(403, {"error": "forbidden"})
            return self._file(target, self._ctype(path))
        if path.startswith("/run/frames/"):
            target = _under(self.run_dir / "frames", Path(path).name)
            if target is None:
                return self._send(403, {"error": "forbidden"})
            return self._file(target, "image/jpeg")
        if path == "/api/run":
            return self._api_run()
        if path == "/api/audit":
            q = parse_qs(u.query)
            tamper = q.get("tamper", ["0"])[0] == "1"
            return self._api_audit(tamper)
        return self._send(404, {"error": "not found"})

    def _ctype(self, path):
        if path.endswith(".js"):
            return "text/javascript"
        if path.endswith(".css"):
            return "text/css"
        if path.endswith(".html"):
            return "text/html; charset=utf-8"
        return "application/octet-stream"

    def _file(self, p: Path, ctype):
        try:
            self._send(200, p.read_bytes(), ctype)
        except OSError:
            self._send(404, {"error": f"missing {p.name}"})

    def _api_run(self):
        try:
            status = json.loads((self.run_dir / "summary.json").read_text(encoding="utf-8"))
        except OSError:
            return self._send(409, {"error": "no run yet — run run.sh first"})
        events = []
        ep = self.run_dir / "events.jsonl"
        if ep.exists():
            for line in ep.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    events.append(json.loads(line))
        return self._send(200, {"status": status, "events": events})

    def _api_audit(self, tamper: bool):
        """Run the REAL bundle verifier (no secret) over the produced bundle;
        tamper=1 verifies a byte-flipped copy so the UI can show it fail."""
        bundle = self.run_dir / "bundle"
        if not (bundle / "manifest.json").exists():
            return self._send(409, {"error": "no bundle — run.sh must build it"})
        target = bundle
        if tamper:
            target = self.run_dir / "bundle_tampered"
            _copy_tree(bundle, target)
            _flip_a_byte(target / "evidence.jsonl")
        try:
            root = json.loads((self.run_dir / "summary.json").read_text(encoding="utf-8"))["signer_pubkey"]
            # Root-anchor mode when a registry is bundled, else pin the leaf.
            if (target / "registry.json").exists():
                anchor = (self.run_dir / "root_pubkey").read_text(encoding="utf-8").strip()
                args = [self.pimatika, "verify-bundle", "--bundle", str(target),
                        "--trust-anchor", anchor]
            else:
                args = [self.pimatika, "verify-bundle", "--bundle", str(target),
                        "--permit-pubkey", root]
            p = subprocess.run(args, capture_output=True, text=True,
                               env=_scrubbed_env())
            report = json.loads(p.stdout) if p.stdout.strip().startswith("{") else \
                {"ok": False, "raw": (p.stdout + p.stderr)[:800]}
        except Exception as e:  # noqa: BLE001
            report = {"ok": False, "error": str(e)}
        report["tampered"] = tamper
        return self._send(200, report)


def _under(root: Path, requested: str) -> Path | None:
    """The file `requested` names inside `root` — or None if it leaves.

    The check is on the RESOLVED path, never on the text of the request. `..`,
    an absolute path (pathlib joins those by REPLACING the left side) and a
    symlink pointing out of the tree look nothing alike and all end up in the
    same place. The default bind is 0.0.0.0, so "outside" means every file this
    process can read, to the whole local network.
    """
    try:
        candidate = (root / requested).resolve()
        base = root.resolve()
    except OSError:
        return None
    return candidate if candidate == base or base in candidate.parents else None


def _scrubbed_env():
    import os
    return {k: v for k, v in os.environ.items() if not k.startswith("LITATOLI_")}


def _copy_tree(src: Path, dst: Path):
    import shutil
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)


def _flip_a_byte(p: Path):
    data = bytearray(p.read_bytes())
    # Flip a byte inside the middle line's payload (keeps JSON structure-ish;
    # the point is the signature/chain must reject it).
    if len(data) > 40:
        data[len(data) // 2] ^= 0x20
    p.write_bytes(data)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--run-dir", default=str(HERE / "run"))
    ap.add_argument("--litatoli", default="litatoli")
    ap.add_argument("--pimatika", default="pimatika-cli")
    args = ap.parse_args()
    Handler.run_dir = Path(args.run_dir)
    Handler.litatoli = args.litatoli
    Handler.pimatika = args.pimatika
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"robotnav UI on http://{args.host}:{args.port}  (Ctrl-C to stop)")
    print("  open it on the RPi (localhost) or from your laptop (the Pi's IP)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
