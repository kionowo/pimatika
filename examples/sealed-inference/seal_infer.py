#!/usr/bin/env python3
"""Run ONNX inferences and seal each one into a litatoli evidence chain.

The host-side wrapper of the sealed-inference demo:

1. Recomputes the model digest and REFUSES to serve if it does not match the
   signed permit's `workload_identity.model_digest` (a runtime never runs a
   model its certified manifest does not name).
2. Spawns ONE long-lived `litatoli attest-ai-inference` sealer pinned to
   (permit_digest, model_digest).
3. For each inference: hash(input) -> onnxruntime -> hash(output) -> JSONL
   record to the sealer; waits for the {"sealed":true,...} ack before the
   next inference (durable sealing, strict mode).
4. Reports p50/p99 latency for inference alone and for inference+sealing
   (pass --no-seal for the bare baseline).

Trust note: this wrapper IS the cooperative host of pimatika's v1 trust
boundary — the journal proves the integrity of what was recorded, not the
exhaustiveness of recording.
"""

import argparse
import json
import subprocess
import sys
import time

import blake3
import numpy as np
import onnxruntime as ort
import yaml

CLASS_NAMES = ["no_obstacle", "obstacle"]


def file_digest(path: str) -> str:
    with open(path, "rb") as f:
        return "blake3:" + blake3.blake3(f.read()).hexdigest()


def pct(values, p):
    return float(np.percentile(np.asarray(values), p))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model", required=True)
    ap.add_argument("--permit", required=True, help="signed permit YAML")
    ap.add_argument("--log", required=True, help="evidence log (JSONL)")
    ap.add_argument("--n", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=11)
    ap.add_argument("--litatoli", default="litatoli", help="litatoli binary")
    ap.add_argument(
        "--sync-every",
        type=int,
        default=1,
        help="group-commit interval passed to the sealer (1 = every record "
        "durable before its ack; N>1 amortizes fsync cost)",
    )
    ap.add_argument(
        "--no-seal",
        action="store_true",
        help="run the same inferences WITHOUT sealing (overhead baseline)",
    )
    args = ap.parse_args()

    with open(args.permit, encoding="utf-8") as f:
        permit = yaml.safe_load(f)
    permit_digest = permit["policy_identity"]["permit_digest"]
    declared_model_digest = permit["workload_identity"].get("model_digest")
    if not declared_model_digest:
        print("permit has no workload_identity.model_digest — refusing", file=sys.stderr)
        return 2

    model_digest = file_digest(args.model)
    if model_digest != declared_model_digest:
        print(
            "REFUSING TO SERVE: model on disk does not match the signed permit\n"
            f"  disk: {model_digest}\n  permit : {declared_model_digest}",
            file=sys.stderr,
        )
        return 3

    session = ort.InferenceSession(args.model, providers=["CPUExecutionProvider"])
    in_name = session.get_inputs()[0].name
    in_dim = session.get_inputs()[0].shape[1]
    rng = np.random.default_rng(args.seed)

    sealer = None
    if not args.no_seal:
        sealer = subprocess.Popen(
            [
                args.litatoli,
                "attest-ai-inference",
                "--permit-digest",
                permit_digest,
                "--model-digest",
                model_digest,
                "--log-file",
                args.log,
                "--sync-every",
                str(args.sync_every),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )

    infer_ms, total_ms = [], []
    for i in range(args.n):
        x = rng.standard_normal((1, in_dim)).astype(np.float32)
        t0 = time.perf_counter()
        probs = session.run(None, {in_name: x})[0]
        t1 = time.perf_counter()
        infer_ms.append((t1 - t0) * 1e3)

        if sealer is not None:
            cls = int(np.argmax(probs))
            record = {
                "permit_digest": permit_digest,
                "model_digest": model_digest,
                "input_hash": "blake3:" + blake3.blake3(x.tobytes()).hexdigest(),
                "output_hash": "blake3:" + blake3.blake3(probs.tobytes()).hexdigest(),
                "output_summary": {
                    "class": CLASS_NAMES[cls],
                    "score": round(float(probs[0][cls]), 6),
                },
                "latency_ms": round(infer_ms[-1], 3),
                "request_id": f"req-{i:06d}",
            }
            sealer.stdin.write(json.dumps(record) + "\n")
            sealer.stdin.flush()
            ack_line = sealer.stdout.readline()
            try:
                ack = json.loads(ack_line)
            except json.JSONDecodeError:
                # The sealer emits a multi-line error report instead of an
                # ack when it refuses (bad key, broken chain, ...). Surface
                # it whole instead of a JSON parse traceback.
                rest = sealer.stdout.read()
                sealer.wait()
                print(
                    f"sealer refused at inference {i}:\n{ack_line}{rest}",
                    file=sys.stderr,
                )
                return 2
            if not ack.get("sealed"):
                print(f"sealing failed at inference {i}: {ack}", file=sys.stderr)
                return 2
        total_ms.append((time.perf_counter() - t0) * 1e3)

    if sealer is not None:
        sealer.stdin.close()
        final = sealer.stdout.read()
        rc = sealer.wait()
        if rc != 0:
            print(f"sealer exited {rc}: {final}", file=sys.stderr)
            return 2

    print(
        json.dumps(
            {
                "n": args.n,
                "sealed": sealer is not None,
                "sync_every": args.sync_every if sealer is not None else None,
                "permit_digest": permit_digest,
                "model_digest": model_digest,
                "inference_ms": {"p50": pct(infer_ms, 50), "p99": pct(infer_ms, 99)},
                "inference_plus_sealing_ms": {
                    "p50": pct(total_ms, 50),
                    "p99": pct(total_ms, 99),
                },
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
