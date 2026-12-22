#!/usr/bin/env python3
"""Fetch a short consecutive VisDrone aerial sequence (real drone footage).

Uses the public Voxel51/VisDrone2019-DET mirror on the Hugging Face hub. The
first files in the tree are consecutive frames of one drone flight, so the
replayed sequence shows real motion. Aerial objects (cars, people) are small,
so use a lower detection threshold: `perceive_seal.py --score-thresh 0.3`.

Every frame is verified against the SHA-256 the hub publishes for it (a
Git-LFS file's `oid` IS its SHA-256), which the tree listing this script
already fetches. That catches a truncated download, a caching proxy, and a
file the dataset silently republished.

It does NOT make the hub trusted: the digest and the bytes come from the same
host over the same session. Where the file set is fixed — the detector in
`fetch_assets.py` — the pin is committed to this repository instead, which is
the stronger form. Here the set depends on --count/--seq, so there is nothing
fixed to commit.
"""

import argparse
import hashlib
import json
import os
import sys
import urllib.request

TREE = "https://huggingface.co/api/datasets/Voxel51/VisDrone2019-DET/tree/main/data"
RESOLVE = "https://huggingface.co/datasets/Voxel51/VisDrone2019-DET/resolve/main/{}?download=true"


class DigestMismatch(Exception):
    """What arrived is not what the hub said it published."""


def get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "robotnav-demo"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def published_digests(tree: list) -> dict:
    """path -> published SHA-256, for every jpg the listing carries one for."""
    out = {}
    for entry in tree:
        path = entry.get("path", "")
        if not path.endswith(".jpg"):
            continue
        oid = (entry.get("lfs") or {}).get("oid")
        if oid:
            out[path] = oid
    return out


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "frames_visdrone"))
    ap.add_argument("--count", type=int, default=16)
    ap.add_argument("--seq", default=None,
                    help="fetch all frames of a specific flight sequence "
                    "(e.g. 0000076, an open scene) instead of the first --count")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    digests = published_digests(json.loads(get(TREE)))
    allpaths = sorted(digests)
    if args.seq:
        paths = [p for p in allpaths if p.split("/")[-1].startswith(args.seq + "_")]
    else:
        paths = allpaths[: args.count]
    print(f"fetching {len(paths)} consecutive VisDrone frames"
          f"{' (seq ' + args.seq + ')' if args.seq else ''}…")
    try:
        for i, p in enumerate(paths):
            dest = os.path.join(args.out, f"frame_{i:03d}.jpg")
            expected = digests[p]
            # Re-hash rather than trust a non-empty file: an interrupted run
            # leaves exactly that, and the demo would replay half an image.
            if os.path.exists(dest) and sha256_file(dest) == expected:
                continue
            data = get(RESOLVE.format(p))
            got = hashlib.sha256(data).hexdigest()
            if got != expected:
                raise DigestMismatch(
                    f"{p}\n  hub published sha256 {expected}\n  received  sha256 {got}"
                )
            with open(dest, "wb") as f:
                f.write(data)
            print(f"  {i:03d} <- {p}")
    except DigestMismatch as e:
        print(f"REFUSING THE DOWNLOAD:\n  {e}", file=sys.stderr)
        return 1
    print(f"done -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
