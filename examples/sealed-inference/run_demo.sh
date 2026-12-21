#!/usr/bin/env bash
# Sealed-inference demo, end to end on one machine:
#   build+sign permit -> seal N inferences -> auditor verify (no secrets) ->
#   basic tamper check (edited journal must fail verification).
#
# Binaries: set PIMATIKA_CLI / LITATOLI_BIN, or let the script pick them up
# from the sibling target/ dirs (release preferred, debug fallback).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:-$HERE/demo-out}"
N="${N:-1000}"

find_bin() { # $1 repo dir, $2 bin name, $3 env override
  if [ -n "${!3:-}" ]; then echo "${!3}"; return; fi
  for profile in release debug; do
    c="$1/target/$profile/$2"
    [ -x "$c" ] && { echo "$c"; return; }
  done
  echo "$2" # hope for PATH
}
PIMATIKA="$(find_bin "$HERE/../.." pimatika-cli PIMATIKA_CLI)"
LITATOLI="$(find_bin "$HERE/../../../../_LITATOLI/litatoli" litatoli LITATOLI_BIN)"
echo "pimatika-cli: $PIMATIKA"
echo "litatoli    : $LITATOLI"

rm -rf "$OUT" && mkdir -p "$OUT"

echo "== [dev machine] provision keys =="
export LITATOLI_SIGNING_KEY="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
export LITATOLI_ED25519_KEY_FILE="$OUT/ed25519.key"
"$LITATOLI" keygen --out "$LITATOLI_ED25519_KEY_FILE" >/dev/null
PUBKEY="$("$LITATOLI" export-pubkey | tr -d ' \n')"
echo "signer pubkey: $PUBKEY"

echo "== [dev machine] build model + permit, sign (MAC + Ed25519) =="
printf '{"n": %s, "seed": 11}\n' "$N" > "$OUT/run-config.json"
python3 "$HERE/make_model.py" --out "$OUT/model.onnx"
python3 "$HERE/make_permit.py" --model "$OUT/model.onnx" --code "$HERE/seal_infer.py" \
  --config "$OUT/run-config.json" --out "$OUT/permit-draft.yaml"
"$PIMATIKA" sign-permit --require-ed25519 --permit "$OUT/permit-draft.yaml" --out "$OUT/permit-signed.yaml"

echo "== [target machine] seal $N inferences (group commit every ${SYNC_EVERY:-100}) =="
python3 "$HERE/seal_infer.py" --model "$OUT/model.onnx" --permit "$OUT/permit-signed.yaml" \
  --log "$OUT/ai-inference.jsonl" --n "$N" --litatoli "$LITATOLI" \
  --sync-every "${SYNC_EVERY:-100}" | tee "$OUT/seal-report.json"

echo "== [auditor machine] verify with NO secrets =="
python3 "$HERE/audit_verify.py" --permit "$OUT/permit-signed.yaml" --log "$OUT/ai-inference.jsonl" \
  --model "$OUT/model.onnx" --expected-pubkey "$PUBKEY" \
  --pimatika-cli "$PIMATIKA" --litatoli "$LITATOLI" | tee "$OUT/audit-report.json"

echo "== [auditor machine] tamper check: edited journal must FAIL =="
sed 's/"score":0\.9/"score":0.1/; s/"score": 0\.9/"score": 0.1/' \
  "$OUT/ai-inference.jsonl" > "$OUT/ai-inference-TAMPERED.jsonl"
if cmp -s "$OUT/ai-inference.jsonl" "$OUT/ai-inference-TAMPERED.jsonl"; then
  # No 0.9x score in this run — flip a hash digit instead.
  sed '1s/"input_hash":"blake3:./"input_hash":"blake3:X/' \
    "$OUT/ai-inference.jsonl" > "$OUT/ai-inference-TAMPERED.jsonl"
fi
if env -i PATH="$PATH" "$LITATOLI" verify-chain \
     --log-file "$OUT/ai-inference-TAMPERED.jsonl" --expected-pubkey "$PUBKEY" >/dev/null 2>&1; then
  echo "FAIL: tampered journal passed verification"; exit 1
else
  echo "OK: tampered journal rejected"
fi

echo "== demo complete: artifacts in $OUT =="
