#!/usr/bin/env python3
"""robotnav perception + sealing engine.

Replays a folder of real frames through a real ONNX detector (SSD-MobileNet,
COCO). For each frame it makes a sense-and-avoid decision (any obstacle-class
object above threshold -> AVOID, else CLEAR) and seals the perception into the
litatoli evidence chain, anchored to the signed permit. It also writes an
annotated frame (boxes + decision banner) and a UI event, both consumed by the
web server.

Honesty note: this proves PROVENANCE — that this exact model, on this exact
frame, produced this exact decision, tied to the signed build. It does NOT
prove the decision is correct or safe.

Trust boundary: this wrapper IS the cooperative host — the chain proves the
integrity of what was recorded, not the exhaustiveness of recording.
"""

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

import blake3
import numpy as np
import onnxruntime as ort
import yaml
from PIL import Image, ImageDraw, ImageFont

# COCO 90-class label map (TF Object Detection SSD-MobileNet indexing).
COCO = {
    1: "person", 2: "bicycle", 3: "car", 4: "motorcycle", 5: "airplane",
    6: "bus", 7: "train", 8: "truck", 9: "boat", 10: "traffic light",
    11: "fire hydrant", 13: "stop sign", 14: "parking meter", 15: "bench",
    16: "bird", 17: "cat", 18: "dog", 19: "horse", 20: "sheep", 21: "cow",
    22: "elephant", 23: "bear", 24: "zebra", 25: "giraffe", 27: "backpack",
    28: "umbrella", 31: "handbag", 32: "tie", 33: "suitcase", 34: "frisbee",
    35: "skis", 36: "snowboard", 37: "sports ball", 38: "kite",
    39: "baseball bat", 40: "baseball glove", 41: "skateboard",
    42: "surfboard", 43: "tennis racket", 44: "bottle", 46: "wine glass",
    47: "cup", 48: "fork", 49: "knife", 50: "spoon", 51: "bowl",
    52: "banana", 53: "apple", 54: "sandwich", 55: "orange", 56: "broccoli",
    57: "carrot", 58: "hot dog", 59: "pizza", 60: "donut", 61: "cake",
    62: "chair", 63: "couch", 64: "potted plant", 65: "bed",
    67: "dining table", 70: "toilet", 72: "tv", 73: "laptop", 74: "mouse",
    75: "remote", 76: "keyboard", 77: "cell phone", 78: "microwave",
    79: "oven", 80: "toaster", 81: "sink", 82: "refrigerator", 84: "book",
    85: "clock", 86: "vase", 87: "scissors", 88: "teddy bear",
    89: "hair drier", 90: "toothbrush",
}
# Classes a ground/air nav loop must treat as obstacles on its path
# (people, vehicles, large animals).
OBSTACLE_CLASSES = {1, 2, 3, 4, 6, 7, 8, 17, 18, 19, 20, 21, 22, 23, 24, 25}

AVOID_COLOR = (200, 40, 40)


def bl(data: bytes) -> str:
    return "blake3:" + blake3.blake3(data).hexdigest()


def load_font(size: int):
    for p in (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ):
        try:
            return ImageFont.truetype(p, size)
        except OSError:
            continue
    return ImageFont.load_default()


OBSTACLE_NAMES = {"person", "car", "bicycle", "motorcycle", "bus", "truck",
                  "train", "dog", "cat", "horse", "cow", "bear", "elephant",
                  "sheep", "zebra", "giraffe"}


def annotate(im: Image.Image, dets, decision: str, out_path: Path) -> None:
    """Draw detection boxes on the frame and save a JPEG. The decision itself
    is shown by the UI badge, so no baked-in banner (avoids clipping and
    redundancy); obstacle boxes are red, others blue."""
    W, H = im.size
    canvas = im.convert("RGB").copy()
    d = ImageDraw.Draw(canvas)
    small = load_font(15)
    for (name, score, box) in dets:
        y1, x1, y2, x2 = box  # SSD returns normalised [ymin,xmin,ymax,xmax]
        px = [x1 * W, y1 * H, x2 * W, y2 * H]
        oc = AVOID_COLOR if name in OBSTACLE_NAMES else (90, 150, 220)
        d.rectangle(px, outline=oc, width=3)
        tag = f"{name} {score:.2f}"
        ty = max(0, px[1] - 16)
        d.rectangle([px[0], ty, px[0] + 8 * len(tag), ty + 15], fill=(0, 0, 0))
        d.text((px[0] + 2, ty), tag, fill=(255, 255, 255), font=small)
    canvas.save(out_path, "JPEG", quality=85)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    here = Path(__file__).resolve().parent
    ap.add_argument("--model", default=str(here / "assets" / "ssd_mobilenet.onnx"))
    ap.add_argument("--permit", required=True, help="signed permit YAML")
    ap.add_argument("--frames-dir", default=str(here / "frames"))
    ap.add_argument("--run-dir", default=str(here / "run"))
    ap.add_argument("--litatoli", default="litatoli")
    ap.add_argument("--score-thresh", type=float, default=0.5)
    ap.add_argument("--loops", type=int, default=1, help="replay the folder N times")
    ap.add_argument("--sync-every", type=int, default=25)
    args = ap.parse_args()

    with open(args.permit, encoding="utf-8") as f:
        permit = yaml.safe_load(f)
    permit_digest = permit["policy_identity"]["permit_digest"]
    declared = permit["workload_identity"].get("model_digest")

    model_bytes = Path(args.model).read_bytes()
    model_digest = bl(model_bytes)
    if declared and declared != model_digest:
        print("REFUSING: model on disk != signed permit model_digest", file=sys.stderr)
        return 3

    run = Path(args.run_dir)
    frames_out = run / "frames"
    frames_out.mkdir(parents=True, exist_ok=True)
    events_path = run / "events.jsonl"
    log_path = run / "evidence.jsonl"
    events_path.write_text("", encoding="utf-8")  # fresh run

    session = ort.InferenceSession(args.model, providers=["CPUExecutionProvider"])
    in_name = session.get_inputs()[0].name

    sealer = subprocess.Popen(
        [args.litatoli, "attest-ai-inference", "--permit-digest", permit_digest,
         "--model-digest", model_digest, "--log-file", str(log_path),
         "--sync-every", str(args.sync_every)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )

    frame_files = sorted(Path(args.frames_dir).glob("*.jpg")) + \
        sorted(Path(args.frames_dir).glob("*.png"))
    if not frame_files:
        print(f"no frames in {args.frames_dir} (run fetch_assets.py)", file=sys.stderr)
        return 2

    seq = 0
    avoid = clear = 0
    ev = events_path.open("a")
    for loop in range(args.loops):
        for src in frame_files:
            raw = src.read_bytes()
            im = Image.open(src).convert("RGB")
            arr = np.array(im, dtype=np.uint8)[None, ...]  # NHWC uint8
            t0 = time.perf_counter()
            boxes, classes, scores, num = session.run(None, {in_name: arr})
            latency = (time.perf_counter() - t0) * 1e3

            n = int(num[0])
            dets = []
            obstacle = False
            for i in range(n):
                sc = float(scores[0][i])
                if sc < args.score_thresh:
                    continue
                cid = int(classes[0][i])
                name = COCO.get(cid, str(cid))
                dets.append((name, sc, [float(x) for x in boxes[0][i]]))
                if cid in OBSTACLE_CLASSES:
                    obstacle = True
            decision = "AVOID" if obstacle else "CLEAR"
            avoid += obstacle
            clear += not obstacle

            # Output hash over the raw detector tensors — commits to exactly
            # what the model produced.
            out_bytes = (boxes.tobytes() + classes.tobytes()
                         + scores.tobytes() + num.tobytes())
            frame_id = f"{seq:05d}"
            record = {
                "permit_digest": permit_digest,
                "model_digest": model_digest,
                "input_hash": bl(raw),
                "output_hash": bl(out_bytes),
                "output_summary": {
                    "decision": decision,
                    "detections": [{"cls": nm, "score": round(s, 3)}
                                   for (nm, s, _) in dets[:8]],
                },
                "latency_ms": round(latency, 3),
                "request_id": f"frame-{frame_id}",
            }
            sealer.stdin.write(json.dumps(record) + "\n")
            sealer.stdin.flush()
            ack_line = sealer.stdout.readline()
            try:
                ack = json.loads(ack_line)
            except json.JSONDecodeError:
                rest = sealer.stdout.read()
                print(f"sealer refused at frame {frame_id}:\n{ack_line}{rest}",
                      file=sys.stderr)
                return 2
            seq_no = ack["seq"]

            annotate(im, dets, decision, frames_out / f"{frame_id}.jpg")
            ev.write(json.dumps({
                "seq": seq_no,
                "frame_id": frame_id,
                "decision": decision,
                "detections": record["output_summary"]["detections"],
                "input_hash": record["input_hash"],
                "output_hash": record["output_hash"],
                "model_digest": model_digest,
                "latency_ms": record["latency_ms"],
                "sealed": True,
            }) + "\n")
            ev.flush()
            seq += 1

    ev.close()
    sealer.stdin.close()
    final = sealer.stdout.read()
    rc = sealer.wait()
    if rc != 0:
        print(f"sealer exited {rc}: {final}", file=sys.stderr)
        return 2

    summary = {
        "frames": seq, "avoid": avoid, "clear": clear,
        "permit_digest": permit_digest, "model_digest": model_digest,
        "signer_pubkey": permit["policy_identity"].get("ed25519_pubkey"),
        "evidence": str(log_path), "events": str(events_path),
        "annotated_frames": str(frames_out),
    }
    (run / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
