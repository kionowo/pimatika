#!/usr/bin/env bash
# robotnav — full demo build + serve.
#
#   root key signs a registry authorizing a permit-signer key and an
#   evidence-signer key (rotation-ready) → sign permit → perceive+seal real
#   frames → append a Merkle checkpoint → assemble a portable bundle →
#   serve the 3-panel UI. The auditor panel pins ONLY the root.
#
# Env: LOOPS (replay count), PORT (default 8080), --no-serve to build only.
#   FRAMES_DIR (default frames/), RUN_DIR (default run/), SCORE (thresh, 0.5)
#   — the drone variant: FRAMES_DIR=frames_visdrone RUN_DIR=run-visdrone
#     SCORE=0.3 ./run.sh   (aerial objects are small, hence the lower thresh)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN="${RUN_DIR:-$HERE/run}"
FRAMES_DIR="${FRAMES_DIR:-$HERE/frames}"
SCORE="${SCORE:-0.5}"
PORT="${PORT:-8080}"
LOOPS="${LOOPS:-1}"
SERVE=1
[ "${1:-}" = "--no-serve" ] && SERVE=0

find_bin() {
  if [ -n "${!3:-}" ]; then echo "${!3}"; return; fi
  for p in release debug; do c="$1/target/$p/$2"; [ -x "$c" ] && { echo "$c"; return; }; done
  echo "$2"
}
PIMA="$(find_bin "$HERE/../.." pimatika-cli PIMATIKA_CLI)"
LIT="$(find_bin "$HERE/../../../../_LITATOLI/litatoli" litatoli LITATOLI_BIN)"

[ -f "$HERE/assets/ssd_mobilenet.onnx" ] || { echo "fetching assets…"; python3 "$HERE/fetch_assets.py"; }

echo "== fresh run =="
rm -rf "$RUN" && mkdir -p "$RUN"
export LITATOLI_SIGNING_KEY="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"

echo "== provision root + permit + evidence keys =="
"$LIT" keygen --out "$RUN/root.key"     >/dev/null
"$LIT" keygen --out "$RUN/permit.key"      >/dev/null
"$LIT" keygen --out "$RUN/evidence.key" >/dev/null
ROOT_PUB=$(LITATOLI_ED25519_KEY_FILE="$RUN/root.key"     "$LIT" export-pubkey)
PERMIT_PUB=$( LITATOLI_ED25519_KEY_FILE="$RUN/permit.key"      "$LIT" export-pubkey)
EV_PUB=$(  LITATOLI_ED25519_KEY_FILE="$RUN/evidence.key" "$LIT" export-pubkey)
printf '%s' "$ROOT_PUB" > "$RUN/root_pubkey"
echo "root=$ROOT_PUB"

echo "== root signs the key registry (permit + evidence roles) =="
cat > "$RUN/keys.json" <<JSON
[
  {"pubkey":"$PERMIT_PUB","role":"permit","not_before":"2020-01-01T00:00:00Z"},
  {"pubkey":"$EV_PUB","role":"evidence","not_before":"2020-01-01T00:00:00Z"}
]
JSON
LITATOLI_ED25519_KEY_FILE="$RUN/root.key" "$LIT" registry-create \
  --out "$RUN/registry.json" < "$RUN/keys.json"

echo "== sign permit (permit key), model_digest bound to the SSD onnx =="
printf '{"loops":%s,"score_thresh":0.5}\n' "$LOOPS" > "$RUN/config.json"
python3 "$HERE/make_permit.py" --model "$HERE/assets/ssd_mobilenet.onnx" \
  --code "$HERE/perceive_seal.py" --config "$RUN/config.json" --out "$RUN/permit-draft.yaml" >/dev/null
LITATOLI_ED25519_KEY_FILE="$RUN/permit.key" "$PIMA" sign-permit --require-ed25519 \
  --permit "$RUN/permit-draft.yaml" --out "$RUN/permit-signed.yaml" 2>&1 | tail -1

echo "== perceive + seal real frames (evidence key) =="
LITATOLI_ED25519_KEY_FILE="$RUN/evidence.key" \
  python3 "$HERE/perceive_seal.py" --permit "$RUN/permit-signed.yaml" --litatoli "$LIT" \
    --frames-dir "$FRAMES_DIR" --run-dir "$RUN" --score-thresh "$SCORE" \
    --loops "$LOOPS" | grep -E '"frames"|"avoid"|"clear"'

echo "== append a Merkle checkpoint (evidence key) =="
LITATOLI_ED25519_KEY_FILE="$RUN/evidence.key" \
  "$LIT" checkpoint --log-file "$RUN/evidence.jsonl" | grep -E "merkle_root|through_seq" | head -2

# optional tier-2: publish the checkpoint head to a freshness witness so an
# auditor can later detect rollback/truncation. Pick who you trust for freshness:
#   WITNESS=file:<path>            a shared append-only file
#   WITNESS=http(s)://<url>        a self-hosted / managed head-witness
#   WITNESS=rekor:                 the public Sigstore transparency log (prod)
#   WITNESS=rekor:https://<url>    a specific Rekor instance (e.g. staging)
# then the auditor re-runs verify-bundle with the SAME --witness to prove freshness.
if [ -n "${WITNESS:-}" ]; then
  echo "== submit head to freshness witness ($WITNESS) =="
  LITATOLI_ED25519_KEY_FILE="$RUN/evidence.key" "$LIT" witness-submit \
    --witness "$WITNESS" --log-file "$RUN/evidence.jsonl" \
    | grep -E "workload_id|seq|rekor_log_index" | head -3 || true
fi

echo "== assemble the portable bundle =="
"$PIMA" bundle-create --permit "$RUN/permit-signed.yaml" --evidence "$RUN/evidence.jsonl" \
  --registry "$RUN/registry.json" --model "$HERE/assets/ssd_mobilenet.onnx" \
  --out "$RUN/bundle" >/dev/null

echo "== sanity: auditor verifies pinning ONLY the root (no secret) =="
env -i PATH="$PATH" "$PIMA" verify-bundle --bundle "$RUN/bundle" --trust-anchor "$ROOT_PUB" \
  | grep -E '"ok"' | head -1

if [ "$SERVE" = "1" ]; then
  echo "== serve =="
  exec python3 "$HERE/server.py" --port "$PORT" --run-dir "$RUN" \
    --litatoli "$LIT" --pimatika "$PIMA"
fi
echo "built (no serve). run/ ready."
