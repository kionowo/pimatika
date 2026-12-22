#!/usr/bin/env bash
# Portable proof bundle demo (P8, with P6/P7 trust anchor + rotation):
#   1. root key signs a registry authorizing the permit + evidence signer keys
#   2. build/sign permit, seal inferences (all under the registry's leaf keys)
#   3. assemble a bundle dir; verify it OFFLINE pinning only the ROOT
#   4. tamper a bundled part -> verification must FAIL
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:-$HERE/bundle-out}"
N="${N:-200}"

find_bin() {
  if [ -n "${!3:-}" ]; then echo "${!3}"; return; fi
  for p in release debug; do c="$1/target/$p/$2"; [ -x "$c" ] && { echo "$c"; return; }; done
  echo "$2"
}
PIMATIKA="$(find_bin "$HERE/../.." pimatika-cli PIMATIKA_CLI)"
LITATOLI="$(find_bin "$HERE/../../../../_LITATOLI/litatoli" litatoli LITATOLI_BIN)"
rm -rf "$OUT" && mkdir -p "$OUT"

echo "== provision keys: root, permit signer, evidence signer =="
export LITATOLI_SIGNING_KEY="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
"$LITATOLI" keygen --out "$OUT/root.key"     >/dev/null
"$LITATOLI" keygen --out "$OUT/permit.key"      >/dev/null
"$LITATOLI" keygen --out "$OUT/evidence.key" >/dev/null
ROOT_PUB=$(LITATOLI_ED25519_KEY_FILE="$OUT/root.key"     "$LITATOLI" export-pubkey)
PERMIT_PUB=$( LITATOLI_ED25519_KEY_FILE="$OUT/permit.key"      "$LITATOLI" export-pubkey)
EV_PUB=$(  LITATOLI_ED25519_KEY_FILE="$OUT/evidence.key" "$LITATOLI" export-pubkey)
echo "root=$ROOT_PUB"; echo "permit=$PERMIT_PUB"; echo "evidence=$EV_PUB"

echo "== root signs a registry authorizing both leaf keys =="
cat > "$OUT/keys.json" <<JSON
[
  {"pubkey":"$PERMIT_PUB","role":"permit","not_before":"2020-01-01T00:00:00Z"},
  {"pubkey":"$EV_PUB","role":"evidence","not_before":"2020-01-01T00:00:00Z"}
]
JSON
LITATOLI_ED25519_KEY_FILE="$OUT/root.key" "$LITATOLI" registry-create \
  --out "$OUT/registry.json" < "$OUT/keys.json"

echo "== build + sign permit (with the permit signer key) =="
printf '{"n": %s}\n' "$N" > "$OUT/run-config.json"
python3 "$HERE/make_model.py" --out "$OUT/model.onnx"
python3 "$HERE/make_permit.py" --model "$OUT/model.onnx" --code "$HERE/seal_infer.py" \
  --config "$OUT/run-config.json" --out "$OUT/permit-draft.yaml"
LITATOLI_ED25519_KEY_FILE="$OUT/permit.key" "$PIMATIKA" sign-permit --require-ed25519 \
  --permit "$OUT/permit-draft.yaml" --out "$OUT/permit-signed.yaml"

echo "== seal $N inferences (with the evidence signer key) =="
LITATOLI_ED25519_KEY_FILE="$OUT/evidence.key" \
  python3 "$HERE/seal_infer.py" --model "$OUT/model.onnx" --permit "$OUT/permit-signed.yaml" \
    --log "$OUT/evidence.jsonl" --n "$N" --litatoli "$LITATOLI" --sync-every 100 >/dev/null

echo "== assemble the portable bundle =="
"$PIMATIKA" bundle-create --permit "$OUT/permit-signed.yaml" --evidence "$OUT/evidence.jsonl" \
  --registry "$OUT/registry.json" --model "$OUT/model.onnx" --out "$OUT/bundle" >/dev/null

echo "== [auditor] verify OFFLINE, pinning ONLY the root (no secret, scrubbed env) =="
env -i PATH="$PATH" "$PIMATIKA" verify-bundle --bundle "$OUT/bundle" --trust-anchor "$ROOT_PUB" \
  | tee "$OUT/bundle-report.json"
grep -q '"ok": true' "$OUT/bundle-report.json" && echo "OK: bundle verified" || { echo "FAIL"; exit 1; }

echo "== [auditor] tamper a bundled inference -> must FAIL =="
sed '3s/"score":[0-9.]*/"score":9.9/' "$OUT/bundle/evidence.jsonl" > "$OUT/bundle/evidence.tmp"
mv "$OUT/bundle/evidence.tmp" "$OUT/bundle/evidence.jsonl"
if env -i PATH="$PATH" "$PIMATIKA" verify-bundle --bundle "$OUT/bundle" --trust-anchor "$ROOT_PUB" >/dev/null 2>&1; then
  echo "FAIL: tampered bundle verified"; exit 1
else
  echo "OK: tampered bundle rejected"
fi

echo "== bundle demo complete: $OUT/bundle =="
