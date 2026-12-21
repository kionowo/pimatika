#!/usr/bin/env python3
"""Fetch a short consecutive CARLA sequence — rights-clean synthetic footage.

Source: yunusskeete/Carla-COCO-Object-Detection-Dataset on the Hugging Face
hub, released under the **MIT licence** — CARLA (an open-source driving
simulator) frames, so no third-party photo rights and no GDPR (synthetic
scenes, no real people). Commercial use is permitted; keep the attribution
(see docs/CREDITS.md).

The images are a sequential Town01 drive, so the replayed sequence shows real
motion. Vehicles render as COCO 'car' → real AVOID/CLEAR decisions.

  python3 fetch_carla_dataset.py            # -> frames_carla/ (24 frames)
  FRAMES_DIR=frames_carla RUN_DIR=run-carla SCORE=0.4 ./run.sh
"""

import argparse
import hashlib
import io
import os
import sys
import tarfile
import urllib.request

URL = ("https://huggingface.co/datasets/yunusskeete/"
       "Carla-COCO-Object-Detection-Dataset/resolve/main/"
       "Carla-COCO-Object-Detection-Dataset.tar.gz?download=true")
# Upstream-published: HuggingFace stores a Git-LFS file's oid, which IS its
# SHA-256. From
# https://huggingface.co/api/datasets/yunusskeete/Carla-COCO-Object-Detection-Dataset/tree/main
TARBALL_SHA256 = "e7895ecff0d547599405af91162895c9baedb662044e0229a75cabdc3d23d036"
TARBALL_SIZE = 396708366


class DigestMismatch(Exception):
    """What arrived is not what was pinned."""


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--out", default=os.path.join(here, "frames_carla"))
    ap.add_argument("--count", type=int, default=24)
    ap.add_argument("--town", default="Town01")
    ap.add_argument("--cache", default=os.path.join(here, "assets", "carla-coco.tar.gz"))
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    os.makedirs(os.path.dirname(args.cache), exist_ok=True)

    # The old check was "bigger than 1 MB", which a download interrupted at
    # 200 MB passes — and then the archive is treated as cached forever.
    if not (os.path.exists(args.cache) and sha256_file(args.cache) == TARBALL_SHA256):
        print("downloading CARLA-COCO (MIT, ~396 MB)…")
        req = urllib.request.Request(URL, headers={"User-Agent": "robotnav-demo"})
        with urllib.request.urlopen(req, timeout=900) as r, open(args.cache, "wb") as f:
            f.write(r.read())
        got = sha256_file(args.cache)
        if got != TARBALL_SHA256:
            os.remove(args.cache)
            print(
                "REFUSING THE DOWNLOAD:\n"
                f"  {URL}\n  expected sha256 {TARBALL_SHA256}\n  got      sha256 {got}\n"
                "  Not kept. If upstream legitimately republished the archive, "
                "update the pin in fetch_carla_dataset.py deliberately.",
                file=sys.stderr,
            )
            return 1

    print(f"extracting {args.count} consecutive {args.town} frames…")
    tf = tarfile.open(args.cache, "r:gz")
    picked = []
    for m in tf:
        if m.isfile() and m.name.startswith(f"images/{args.town}_") and m.name.endswith(".png"):
            picked.append(m)
            if len(picked) >= args.count:
                break
    picked.sort(key=lambda m: m.name)
    from PIL import Image
    for i, m in enumerate(picked):
        im = Image.open(io.BytesIO(tf.extractfile(m).read())).convert("RGB")
        im.save(os.path.join(args.out, f"frame_{i:03d}.jpg"), "JPEG", quality=90)
    print(f"done -> {args.out} ({len(picked)} frames)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
