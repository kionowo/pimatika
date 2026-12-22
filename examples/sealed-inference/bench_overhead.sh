#!/usr/bin/env bash
# Sealing overhead benchmark: same inferences (a) unsealed, (b) sealed with
# group commit, (c) sealed with strict per-record durability. fsync dominates
# (c); (b) shows the amortized cost; the crypto+chaining itself is tens of µs.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:-$HERE/demo-out}"
N="${N:-2000}"
N_STRICT="${N_STRICT:-200}"
[ -f "$OUT/permit-signed.yaml" ] || { echo "run ./run_demo.sh first"; exit 2; }

find_bin() {
  if [ -n "${!3:-}" ]; then echo "${!3}"; return; fi
  for profile in release debug; do
    c="$1/target/$profile/$2"; [ -x "$c" ] && { echo "$c"; return; }
  done
  echo "$2"
}
LITATOLI="$(find_bin "$HERE/../../../../_LITATOLI/litatoli" litatoli LITATOLI_BIN)"
B="$OUT/bench"
rm -rf "$B" && mkdir -p "$B"

# Sealing needs signing keys (the demo keys live only inside run_demo.sh's
# process): fresh MAC key per bench run, and the demo's Ed25519 key if it
# still exists so sealed entries stay non-repudiable.
export LITATOLI_SIGNING_KEY="${LITATOLI_SIGNING_KEY:-$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')}"
[ -f "$OUT/ed25519.key" ] && export LITATOLI_ED25519_KEY_FILE="$OUT/ed25519.key"

echo "== baseline: $N inferences, NO sealing =="
python3 "$HERE/seal_infer.py" --model "$OUT/model.onnx" --permit "$OUT/permit-signed.yaml" \
  --log "$B/unused.jsonl" --n "$N" --no-seal | tee "$B/baseline.json"

echo "== sealed, group commit (--sync-every 100): $N inferences =="
python3 "$HERE/seal_infer.py" --model "$OUT/model.onnx" --permit "$OUT/permit-signed.yaml" \
  --log "$B/sealed-100.jsonl" --n "$N" --litatoli "$LITATOLI" --sync-every 100 \
  | tee "$B/sealed-100.json"

echo "== sealed, strict per-record durability (--sync-every 1): $N_STRICT inferences =="
python3 "$HERE/seal_infer.py" --model "$OUT/model.onnx" --permit "$OUT/permit-signed.yaml" \
  --log "$B/sealed-1.jsonl" --n "$N_STRICT" --litatoli "$LITATOLI" --sync-every 1 \
  | tee "$B/sealed-1.json"

echo "== fsync cost of THIS filesystem (context for the strict numbers) =="
T0=$(date +%s%N)
for i in 1 2 3 4 5; do dd if=/dev/zero of="$B/synctest" bs=512 count=1 conv=fsync 2>/dev/null; done
T1=$(date +%s%N); rm -f "$B/synctest"
echo "fsync ~$(( (T1 - T0) / 5000000 )) ms on $(df --output=fstype "$B" | tail -1)"

python3 - "$B" <<'EOF'
import json, sys, pathlib
b = pathlib.Path(sys.argv[1])
rows = []
for name, f in [("no sealing", "baseline.json"),
                ("sealed, sync every 100", "sealed-100.json"),
                ("sealed, sync every 1", "sealed-1.json")]:
    d = json.loads((b / f).read_text())
    rows.append((name, d["n"], d["inference_plus_sealing_ms"]))
print(f"\n{'mode':28} {'n':>6} {'p50 ms':>10} {'p99 ms':>10}")
for name, n, ms in rows:
    print(f"{name:28} {n:>6} {ms['p50']:>10.3f} {ms['p99']:>10.3f}")
EOF
