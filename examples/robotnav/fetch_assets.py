#!/usr/bin/env python3
"""Fetch the robotnav demo assets: a real ONNX detector + real frames.

The repo commits code, not weights or data — same as any ML demo. This pulls:
  - SSD-MobileNet v1 (ONNX Model Zoo, COCO 90 classes, permissive licence),
  - a small set of real street/scene frames (COCO val2017, Flickr-CC).

Point --frames-dir at a VisDrone / KITTI / MOT sequence folder instead for the
aerial or driving look — the engine just replays a sorted folder of images.

**Every download is pinned to a SHA-256 and verified before it is kept.** This
demo exists to argue that a runtime must never run a model its certified
manifest does not name; fetching that model over the network and trusting
whatever comes back would contradict the demo on its own setup line. TLS
authenticates the host, not the bytes: an upstream file that changes, a
caching proxy, a mirror, all pass the certificate check.

It also makes the frames safe over plain HTTP — `images.cocodataset.org` has no
certificate covering that name, so the digest is what integrity rests on, which
is the same argument the demo makes about models.

The model's pin is upstream-published: HuggingFace stores it as the file's
Git-LFS oid, which is its SHA-256
(`https://huggingface.co/api/models/onnxmodelzoo/ssd_mobilenet_v1_12/tree/main`).
The frame pins were recorded from COCO val2017, a frozen dataset.
"""

import argparse
import hashlib
import os
import sys
import urllib.request

SSD_URL = (
    "https://huggingface.co/onnxmodelzoo/ssd_mobilenet_v1_12/"
    "resolve/main/ssd_mobilenet_v1_12.onnx?download=true"
)
SSD_SHA256 = "b8fba5e404077d4048d27fcd1667e85e27e192eb9bf51e696c46a3acd7d21058"

# Real COCO val2017 frames (Flickr-CC). A mix of scenes so the replayed
# sequence shows both CLEAR and AVOID decisions on genuine content.
COCO_FRAMES = {
    "000000000139": "ffe0f0cec3b2e27aab1967229cdf0a0d7751dcdd5800322f0b8ac0dffb3b8a8d",
    "000000000285": "f3a2974ce3686332609124c70e3e6a2e3aca43fccf1cd1bd7c5c03820977f57d",
    "000000000632": "a4cd7f45ac1ce27eaafb254b23af7c0b18a064be08870ceaaf03b2147f2ce550",
    "000000000724": "5c0e559c75d3969c8e3e297b61f61063f78045c9d4802b526ba616361f3823fd",
    "000000000776": "1dd31e9059c491992be2f562624eb4093e17aee08b4f7baf5ff9ea24543b0a33",
    "000000000785": "83981537a7baeafbeb9c8cb67b3484dc26433f574b3685d021fa537e277e4726",
    "000000000802": "d5b79e7fa716f85ca86f46e5f518da9b6c5e26414925624d76e6476861aec495",
    "000000000872": "c2aa138ee3a59b057a7ba6fc5a6a18e62af531aa7dab78a7bfd33c1cd7e55eb6",
    "000000000885": "1c67b783f78b18ddb5dd20aaba4d4aacaf98e5277051688a96da096afa9cdf1f",
    "000000001000": "24bb77a31928404e45a0454b06f6a0bd54a8db103590c9d7917288a1e0269f05",
    "000000001268": "8e85a2e71ee512fe748a3a3be9bb40b8591e8c501c0f3896efcb5be5999ec236",
    "000000001296": "34a98da7c11bc8811e6eec445145bb16f3d5f4338945ba116edcc1fe554d181b",
    "000000001503": "06c721f0a62bcb9fcb2d2d0cc0b9edd63092084a8773a18c4b5a7bd6fb4f095d",
    "000000001584": "77131e2f74aa7e374f951a69157cf7f51e00201f81bacfa8a9ab7309b245553f",
    "000000001761": "c06b1845c54bb886a8fb9f8a6e908b29ceb661ffda1ca8df9a27f123806de648",
}
COCO_URL = "http://images.cocodataset.org/val2017/{}.jpg"


class DigestMismatch(Exception):
    """What arrived is not what was pinned."""


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def download(url: str, dest: str, sha256: str) -> None:
    """Fetch `url` to `dest` unless it is already there AND already correct.

    A file that exists is re-hashed rather than trusted: the previous run may
    have been interrupted mid-write, and a truncated model would otherwise be
    kept forever because it is non-empty.

    A mismatch removes the file and raises. Keeping bad bytes on disk would
    make the next run report "have it" about something that already failed.
    """
    if os.path.exists(dest) and os.path.getsize(dest) > 0:
        if sha256_file(dest) == sha256:
            print(f"  have {dest}")
            return
        print(f"  re-fetch {dest} (on-disk copy does not match its pin)")
    print(f"  fetch {dest} ...")
    req = urllib.request.Request(url, headers={"User-Agent": "robotnav-demo"})
    with urllib.request.urlopen(req, timeout=120) as r, open(dest, "wb") as f:
        f.write(r.read())
    got = sha256_file(dest)
    if got != sha256:
        os.remove(dest)
        raise DigestMismatch(
            f"{url}\n  expected sha256 {sha256}\n  got      sha256 {got}\n"
            "  The bytes served are not the ones this demo was pinned to. Not "
            "kept. If upstream legitimately republished the file, update the "
            "pin in fetch_assets.py deliberately."
        )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=os.path.dirname(os.path.abspath(__file__)))
    args = ap.parse_args()

    assets = os.path.join(args.out, "assets")
    frames = os.path.join(args.out, "frames")
    os.makedirs(assets, exist_ok=True)
    os.makedirs(frames, exist_ok=True)

    try:
        print("== detector ==")
        download(SSD_URL, os.path.join(assets, "ssd_mobilenet.onnx"), SSD_SHA256)

        print("== frames ==")
        for i, (cid, digest) in enumerate(COCO_FRAMES.items()):
            download(COCO_URL.format(cid), os.path.join(frames, f"frame_{i:03d}.jpg"), digest)
    except DigestMismatch as e:
        print(f"REFUSING THE DOWNLOAD:\n  {e}", file=sys.stderr)
        return 1

    print("done. model -> assets/ssd_mobilenet.onnx, frames -> frames/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
