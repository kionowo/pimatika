#!/usr/bin/env bash
# Both layers, one run, one manifest.
#
#   process layer   pimatika judges every outbound action the workload ASKS about,
#                   and writes a signed, chain-linked record of each decision
#   kernel layer    nazelo drops every packet the same manifest does not name,
#                   including the ones the workload never asked about
#
# The demo is not that each works. It is that the second catches what the first
# structurally cannot: a workload that skips the enforcer.
#
# Needs root — the workload is placed in a network namespace of its own, and
# joining a namespace is privileged.

set -euo pipefail
cd "$(dirname "$0")"

: "${LITATOLI_SIGNING_KEY:?set LITATOLI_SIGNING_KEY (64 hex chars) — it signs the permit and every evidence entry}"
: "${NAZELO_SIGNING_KEY:?set NAZELO_SIGNING_KEY (64 hex chars) — it signs the sandbox capability token}"

PIMATIKA_CLI="${PIMATIKA_CLI:-../../target/release/pimatika-cli}"
# litatoli: LITATOLI_BIN, the name the other examples read; LITATOLI_CLI, the
# name this script read before; a build of a litatoli checkout beside this one;
# then whatever `litatoli` is on PATH (a release binary, a Homebrew install).
LITATOLI="${LITATOLI_BIN:-${LITATOLI_CLI:-}}"
if [ -z "$LITATOLI" ]; then
    LITATOLI=../../../../_LITATOLI/litatoli/target/release/litatoli
    [ -x "$LITATOLI" ] || LITATOLI="$(command -v litatoli || true)"
fi
: "${LITATOLI:?litatoli not found: set LITATOLI_BIN, build ../../../../_LITATOLI/litatoli, or put litatoli on PATH}"

# The Ed25519 keypair is what makes the result auditor-grade: the MAC that
# chains the log is a shared secret, so a log re-signed with an attacker's own
# key would be self-consistent. Only a signature pinned to a public key the
# auditor holds proves WHO wrote it — which is why verify-chain refuses to
# conclude without --expected-pubkey.
export LITATOLI_ED25519_KEY_FILE="${LITATOLI_ED25519_KEY_FILE:-$PWD/keys/ed25519.key}"
KEY_MADE_HERE=
if [ ! -f "$LITATOLI_ED25519_KEY_FILE" ]; then
    mkdir -p "$(dirname "$LITATOLI_ED25519_KEY_FILE")"
    "$LITATOLI" keygen --out "$LITATOLI_ED25519_KEY_FILE" >/dev/null
    KEY_MADE_HERE=1
fi
PUBKEY=$(python3 - <<'PYKEY'
import os, pathlib
raw = pathlib.Path(os.environ["LITATOLI_ED25519_KEY_FILE"]).read_bytes()
text = raw.decode(errors="ignore").strip()
key = bytes.fromhex(text) if len(text) in (64, 128) and all(c in "0123456789abcdef" for c in text.lower()) else raw
print(key[32:64].hex() if len(key) == 64 else "")
PYKEY
)

EVIDENCE="evidence/two-layer.jsonl"

echo "== 1. sign the intent"
"$PIMATIKA_CLI" sign-permit --permit permit.draft.yaml --out permit.yaml 2>&1 | head -1

echo
echo "== 2. compile the same intent into a kernel allow-list"
# Exits 1 when no faithful `nazelo run --allow` line exists, which is every
# manifest with a port or a transport: that refusal is the point, not a failure.
python3 -m pimatika_nazelo permit.yaml --command workload.py || true

echo
echo "== 3. run the workload under both layers"
rm -rf evidence && mkdir -p evidence
# As root, naZelo runs the workload as the user who ran sudo (nobody when no one
# did), not as root. The enforcer inside it writes the evidence and signs it
# with the Ed25519 key, so both are handed to that user: left root's, the
# workload records nothing. A key file this run did not make is not touched.
if [ "$(id -u)" = 0 ]; then
    WORKLOAD_IDS=$(python3 -c 'from nazelo.backends import workload_identity as w; i = w(); print(f"{i.uid}:{i.gid}")' 2>/dev/null \
        || echo "${SUDO_UID:-65534}:${SUDO_GID:-65534}")
    chown "$WORKLOAD_IDS" evidence
    if [ -n "$KEY_MADE_HERE" ]; then chown "$WORKLOAD_IDS" "$LITATOLI_ED25519_KEY_FILE"; fi
fi
# NAZELO_ENV_PASSTHROUGH: the sandbox strips every credential from the
# environment, deliberately. The enforcer inside it needs the signing key to
# verify the permit and to sign what it records, so that ONE name is passed
# through, explicitly, and nothing else is.
#
# Not `nazelo run --allow host`: that grants 80 and 443 over TCP and UDP, so
# a contract signed for 443/TCP would leave the kernel wider than the permit.
# The launcher hands naZelo the compiled rules themselves.
NAZELO_ENV_PASSTHROUGH=LITATOLI_SIGNING_KEY,LITATOLI_ED25519_KEY_FILE,DEMO_EVIDENCE_LOG,DEMO_UNDECLARED_IP \
DEMO_EVIDENCE_LOG="$EVIDENCE" \
DEMO_UNDECLARED_IP="$(python3 -c 'import socket; print(socket.gethostbyname("pypi.org"))')" \
python3 -m pimatika_nazelo.sandbox permit.yaml "python3 $PWD/workload.py $PWD/permit.yaml" \
    -w "$PWD" \
    -c exec -c fs:read:workspace -c fs:write:workspace \
    --timeout 120 | python3 -c 'import json,sys; print(json.load(sys.stdin)["stdout"])'

echo "== 4. what the enforcer recorded"
python3 - <<PY
import json, pathlib
path = pathlib.Path("$EVIDENCE")
if not path.is_file():
    print("no evidence file — the enforcer never ran"); raise SystemExit(1)
for line in path.read_text().splitlines():
    entry = json.loads(line)
    payload = entry.get("payload", entry)
    print(f"  seq={entry.get('seq')} {payload.get('event_type')} "
          f"target={payload.get('target')} reason={payload.get('decision_reason')}")
PY

echo
echo "== 5. verify the chain"
if [ -n "$PUBKEY" ]; then
    echo "   pinned to signer $PUBKEY"
    # The head is pinned too. Without it, entries removed from the END of a log
    # are undetectable: seq still runs 1..n and every signature is genuine. The
    # producer records the head when it closes the log; the auditor pins it.
    HEAD=$(python3 -c 'import json,sys; print(json.loads(open("'"$EVIDENCE"'").read().splitlines()[-1]).get("blake3_signature",""))')
    "$LITATOLI" verify-chain --log-file "$EVIDENCE" \
        --expected-pubkey "$PUBKEY" ${HEAD:+--expected-head "$HEAD"} 2>&1 \
        | sed -n '/^{/,$p' \
        | python3 -c 'import json,sys; d=json.load(sys.stdin); print("   overall_ok:", d.get("overall_ok")); print("   proves:", d.get("proves", "(not reported)"))' || true
else
    echo "   no Ed25519 public key resolved — refusing to claim a verified chain"
fi
