#!/usr/bin/env python3
"""Emit a draft permit for the sealed-inference demo, digests filled from disk.

The draft binds the workload identity to the ACTUAL artifacts:
  - workload_identity.model_digest  = blake3 of the .onnx model
  - workload_identity.code_digest   = blake3 of the inference wrapper script
  - workload_identity.config_digest = blake3 of the run configuration
Sign the output with `pimatika-cli sign-permit --require-ed25519` — this script
never signs anything itself.
"""

import argparse
import json

import blake3
import yaml


def digest(path: str) -> str:
    with open(path, "rb") as f:
        return "blake3:" + blake3.blake3(f.read()).hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model", required=True, help=".onnx model artifact")
    ap.add_argument("--code", required=True, help="inference wrapper script")
    ap.add_argument("--config", required=True, help="run configuration file")
    ap.add_argument("--out", default="permit-draft.yaml")
    args = ap.parse_args()

    permit = {
        "permit_version": "0.1",
        "runtime_identity": {
            "runtime_type": "onnxruntime",
            "runtime_version": "1.x",
            "sandbox": "none",
            "runtime_digest": "blake3:0000000000000000000000000000000000000000000000000000000000000000",
        },
        "workload_identity": {
            "service_name": "sealed-inference-demo",
            "code_digest": digest(args.code),
            "dependency_digest": "blake3:0000000000000000000000000000000000000000000000000000000000000000",
            "config_digest": digest(args.config),
            # Demo convention: the model artifact gets its own digest field;
            # the sealer and the auditor both cross-check it.
            "model_digest": digest(args.model),
        },
        "policy_identity": {
            "permit_digest": "unsigned",
            "signer_id": "sealed-inference-demo-signer",
            "trust_anchor": "demo-root",
            "signature": "unsigned",
        },
        "component_scope": {
            "owner": "demo",
            "environment": "test",
            "trust_tier": 1,
            "criticality": "high",
        },
        "intent_profile": {
            "usage_contracts": [
                {
                    "name": "telemetry",
                    "target": "https://telemetry.example.internal",
                    "purpose": "fleet_evidence",
                    "data_class": "telemetry",
                    "allowed_methods": ["POST"],
                    "max_payload_kb": 64,
                }
            ]
        },
        "runtime_capabilities": {"network_egress": {"default_policy": "DENY"}},
        "attestation_proof": {
            "muundo_digest": "blake3:0000000000000000000000000000000000000000000000000000000000000000",
            "merkle_root": "blake3:0000000000000000000000000000000000000000000000000000000000000000",
            "evidence_ref": "sealed-inference-demo",
            "signed_at": "1970-01-01T00:00:00Z",
        },
    }
    with open(args.out, "w", encoding="utf-8") as f:
        yaml.safe_dump(permit, f, sort_keys=False)
    print(json.dumps({"draft": args.out, "model_digest": permit["workload_identity"]["model_digest"]}))


if __name__ == "__main__":
    main()
