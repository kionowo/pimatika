#!/usr/bin/env python3
"""Auditor-side verification of a sealed-inference session — NO secrets.

Runs on a third machine holding only: the two open-source verifier binaries,
the signer's pinned Ed25519 public key, the signed permit, the evidence log,
and the model artifact. Never reads LITATOLI_SIGNING_KEY or any private key.

Checks, all fail-closed:
  1. Permit Ed25519 signature      (pimatika-cli verify-permit-ed25519, pinned)
  2. Evidence chain integrity   (litatoli verify-chain, pinned: Ed25519 per
                                 entry + strict seq + prev_hash continuity)
  3. Cross-anchoring            every ai_inference entry names the permit's
                                 permit_digest AND the model file's recomputed
                                 digest — journal <-> build <-> artifact.
"""

import argparse
import json
import os
import subprocess
import sys

import blake3
import yaml


def clean_env() -> dict:
    """The auditor must not even accidentally hold signing material."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("LITATOLI_")}
    return env


def run(cmd: list[str]) -> tuple[int, str]:
    p = subprocess.run(cmd, capture_output=True, text=True, env=clean_env())
    return p.returncode, p.stdout + p.stderr


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--permit", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--expected-pubkey", required=True)
    ap.add_argument("--pimatika-cli", default="pimatika-cli")
    ap.add_argument("--litatoli", default="litatoli")
    args = ap.parse_args()

    checks = []

    # 1. Permit Ed25519 signature (no MAC secret involved).
    rc, out = run(
        [
            args.pimatika_cli,
            "verify-permit-ed25519",
            "--permit",
            args.permit,
            "--expected-pubkey",
            args.expected_pubkey,
        ]
    )
    checks.append({"check": "permit_ed25519", "ok": rc == 0, "detail": out.strip()[:400]})

    # 2. Evidence chain, pinned to the same trust anchor.
    rc, out = run(
        [
            args.litatoli,
            "verify-chain",
            "--log-file",
            args.log,
            "--expected-pubkey",
            args.expected_pubkey,
        ]
    )
    checks.append({"check": "chain", "ok": rc == 0, "detail": out.strip()[:400]})

    # 3. Cross-anchoring journal <-> permit <-> model artifact.
    with open(args.permit, encoding="utf-8") as f:
        permit = yaml.safe_load(f)
    permit_digest = permit["policy_identity"]["permit_digest"]
    declared_model = permit["workload_identity"].get("model_digest")
    with open(args.model, "rb") as f:
        disk_model = "blake3:" + blake3.blake3(f.read()).hexdigest()

    anchor_ok = declared_model == disk_model
    entries = 0
    mismatches = []
    with open(args.log, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            entry = json.loads(line)
            if entry.get("evidence_type") != "ai_inference":
                continue
            entries += 1
            p = entry["payload"]
            if p.get("permit_digest") != permit_digest:
                mismatches.append(f"line {lineno}: permit_digest != permit")
            if p.get("model_digest") != disk_model:
                mismatches.append(f"line {lineno}: model_digest != model on disk")
    anchor_ok = anchor_ok and entries > 0 and not mismatches
    checks.append(
        {
            "check": "cross_anchor",
            "ok": anchor_ok,
            "detail": {
                "ai_inference_entries": entries,
                "permit_digest": permit_digest,
                "model_digest_permit": declared_model,
                "model_digest_disk": disk_model,
                "mismatches": mismatches[:5],
            },
        }
    )

    overall = all(c["ok"] for c in checks)
    print(json.dumps({"overall_ok": overall, "checks": checks}, indent=2))
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
