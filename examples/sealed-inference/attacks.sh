#!/usr/bin/env bash
# The four attack demos. Every attack MUST be rejected by the auditor-side
# verifiers (no secrets involved). Run after run_demo.sh produced demo-out/.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:-$HERE/demo-out}"
[ -f "$OUT/ai-inference.jsonl" ] || { echo "run ./run_demo.sh first"; exit 2; }

find_bin() {
  if [ -n "${!3:-}" ]; then echo "${!3}"; return; fi
  for profile in release debug; do
    c="$1/target/$profile/$2"; [ -x "$c" ] && { echo "$c"; return; }
  done
  echo "$2"
}
PIMATIKA="$(find_bin "$HERE/../.." pimatika-cli PIMATIKA_CLI)"
LITATOLI="$(find_bin "$HERE/../../../../_LITATOLI/litatoli" litatoli LITATOLI_BIN)"

PUBKEY="$(python3 - "$OUT/permit-signed.yaml" <<'EOF'
import sys, yaml
print(yaml.safe_load(open(sys.argv[1]))["policy_identity"]["ed25519_pubkey"])
EOF
)"
A="$OUT/attacks"
rm -rf "$A" && mkdir -p "$A"
pass=0; fail=0

expect_reject() { # $1 label, then command...
  local label="$1"; shift
  if env -i PATH="$PATH" HOME=/nonexistent "$@" >/dev/null 2>&1; then
    echo "FAIL  $label: attack was ACCEPTED"; fail=$((fail+1))
  else
    echo "OK    $label: attack rejected"; pass=$((pass+1))
  fi
}

echo "== attack 1: one byte flipped in the model artifact =="
cp "$OUT/model.onnx" "$A/model-tampered.onnx"
printf '\x42' | dd of="$A/model-tampered.onnx" bs=1 seek=100 count=1 conv=notrunc 2>/dev/null
expect_reject "model byte-flip (cross-anchor)" \
  python3 "$HERE/audit_verify.py" --permit "$OUT/permit-signed.yaml" \
    --log "$OUT/ai-inference.jsonl" --model "$A/model-tampered.onnx" \
    --expected-pubkey "$PUBKEY" --pimatika-cli "$PIMATIKA" --litatoli "$LITATOLI"

echo "== attack 2: one journal entry edited in place =="
sed '5s/"latency_ms":[0-9.]*/"latency_ms":9.999/' "$OUT/ai-inference.jsonl" > "$A/edited.jsonl"
cmp -s "$OUT/ai-inference.jsonl" "$A/edited.jsonl" && { echo "edit produced no change"; exit 2; }
expect_reject "journal edit (verify-chain)" \
  "$LITATOLI" verify-chain --log-file "$A/edited.jsonl" --expected-pubkey "$PUBKEY"

echo "== attack 3: one journal entry deleted =="
sed '7d' "$OUT/ai-inference.jsonl" > "$A/deleted.jsonl"
expect_reject "entry deletion (verify-chain)" \
  "$LITATOLI" verify-chain --log-file "$A/deleted.jsonl" --expected-pubkey "$PUBKEY"

echo "== attack 4: two journal entries reordered =="
awk 'NR==3{h=$0; next} NR==4{print; print h; next} {print}' \
  "$OUT/ai-inference.jsonl" > "$A/reordered.jsonl"
expect_reject "entry reordering (verify-chain)" \
  "$LITATOLI" verify-chain --log-file "$A/reordered.jsonl" --expected-pubkey "$PUBKEY"

echo
echo "attacks rejected: $pass/4"
[ "$fail" -eq 0 ]
