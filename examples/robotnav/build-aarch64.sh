#!/usr/bin/env bash
# Build the fully-static aarch64 (musl) binaries and assemble a deployable
# robotnav archive for a Raspberry Pi (works on an old Pi 3 with 64-bit OS).
#
# Static musl => 0 glibc dependency => runs on any aarch64 Linux regardless of
# the Pi OS glibc version. See docs/RPI-DEPLOY.md.
#
# Usage:  ./build-aarch64.sh            # build + package -> dist/robotnav-aarch64.tar.gz
#         LITATOLI_REPO=/path ./build-aarch64.sh   # if the litatoli sibling repo is elsewhere
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PIMATIKA_REPO="$(cd "$HERE/../.." && pwd)"
LITATOLI_REPO="${LITATOLI_REPO:-$(cd "$HERE/../../../../_LITATOLI/litatoli" 2>/dev/null && pwd || true)}"
TARGET="aarch64-unknown-linux-musl"
DIST="$HERE/dist"
STAGE="$DIST/robotnav-aarch64"

[ -n "$LITATOLI_REPO" ] && [ -d "$LITATOLI_REPO" ] || {
  echo "litatoli sibling repo not found; set LITATOLI_REPO=/path/to/litatoli" >&2; exit 1; }

echo "== toolchain =="
command -v aarch64-linux-gnu-gcc >/dev/null || {
  echo "installing gcc-aarch64-linux-gnu (sudo)…"; sudo apt-get install -y -qq gcc-aarch64-linux-gnu; }
rustup target add "$TARGET" >/dev/null 2>&1 || true
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-gnu-gcc
export CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc

echo "== build static binaries =="
( cd "$LITATOLI_REPO" && cargo build --release -p litatoli-cli --target "$TARGET" )
( cd "$PIMATIKA_REPO" && cargo build --release -p pimatika-cli --target "$TARGET" )
LIT_BIN="$LITATOLI_REPO/target/$TARGET/release/litatoli"
PIM_BIN="$PIMATIKA_REPO/target/$TARGET/release/pimatika-cli"

echo "== verify fully static =="
for b in "$LIT_BIN" "$PIM_BIN"; do
  readelf -l "$b" | grep -q INTERP && { echo "NOT static: $b" >&2; exit 1; }
  [ "$(readelf -d "$b" 2>/dev/null | grep -c NEEDED)" = 0 ] || { echo "has dyn deps: $b" >&2; exit 1; }
done
echo "  both static, 0 glibc deps ✓"

echo "== assemble archive =="
rm -rf "$STAGE" && mkdir -p "$STAGE/bin" "$STAGE/web"
cp "$LIT_BIN" "$STAGE/bin/litatoli"
cp "$PIM_BIN" "$STAGE/bin/pimatika-cli"
chmod +x "$STAGE/bin/"*
for f in perceive_seal.py server.py make_permit.py fetch_assets.py fetch_visdrone.py run.sh README.md; do
  cp "$HERE/$f" "$STAGE/"
done
cp "$HERE/web/"* "$STAGE/web/"
cp "$HERE/docs/RPI-DEPLOY.md" "$STAGE/RPI-DEPLOY.md"
cat > "$STAGE/requirements.txt" <<'REQ'
numpy
onnxruntime
pillow
blake3
pyyaml
REQ
cat > "$STAGE/START_HERE.sh" <<'SH'
#!/usr/bin/env bash
# On the Pi (64-bit OS): install deps, fetch a model + frames, run.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
pip install -r "$HERE/requirements.txt"
python3 "$HERE/fetch_assets.py"          # or: python3 fetch_visdrone.py --seq 0000078 --out frames_visdrone_road
export LITATOLI_BIN="$HERE/bin/litatoli"
export PIMATIKA_CLI="$HERE/bin/pimatika-cli"
"$HERE/run.sh"                            # open http://<pi-ip>:8080 from a laptop
SH
chmod +x "$STAGE/START_HERE.sh"

TARBALL="$DIST/robotnav-aarch64.tar.gz"
tar -C "$DIST" -czf "$TARBALL" robotnav-aarch64
echo
echo "archive -> $TARBALL ($(du -h "$TARBALL" | cut -f1))"
echo "copy to the Pi, extract, then: ./robotnav-aarch64/START_HERE.sh"
