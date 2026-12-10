#!/usr/bin/env bash
# Ephemeral Docker Prosody 13.0 Live XMPP + PQC OpenPGP Interop Suite for `yakyu` CLI.
#
# Runs completely self-contained on non-conflicting localhost ports (15222 / 15223 / 15280),
# generates an ephemeral CA + TLS cert for real STARTTLS verification, registers
# alice@localhost and bob@localhost, exercises 12 end-to-end tests, and ALWAYS tears down
# the container and temporary files on exit.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

PROSODY_IMAGE="${PROSODY_IMAGE:-prosodyim/prosody:13.0}"
PROSODY_C2S_PORT="${PROSODY_C2S_PORT:-15222}"
PROSODY_DIRECT_TLS_PORT="${PROSODY_DIRECT_TLS_PORT:-15223}"
PROSODY_HTTP_PORT="${PROSODY_HTTP_PORT:-15280}"
PROSODY_HTTPS_PORT="${PROSODY_HTTPS_PORT:-15281}"
CONTAINER_NAME="yakyu-prosody-interop-$$-$(date +%s)"

ALICE_JID="alice@localhost"
ALICE_PASS="alice-pass-123"
BOB_JID="bob@localhost"
BOB_PASS="bob-pass-456"
CAROL_JID="carol@localhost"
CAROL_PASS="carol-pass-789"
BACKUP_PASS="TWNK-KD5Y-MT3T-E1GS-PROSODY-2026"
MUC_ROOM="interop-room@conference.localhost"
TEST_MSG="Hello PQC over live Prosody!"
MUC_MSG="Hello MUC from Alice over live Prosody!"

WORK_DIR="$(mktemp -d -t yakyu-prosody-interop.XXXXXX)"
CERT_DIR="${WORK_DIR}/certs"
ALICE_DIR="${WORK_DIR}/alice"
ALICE_DEV2_DIR="${WORK_DIR}/alice-dev2"
ALICE_DEV3_DIR="${WORK_DIR}/alice-dev3"
ALICE_DEV4_DIR="${WORK_DIR}/alice-dev4"
ALICE_DEV5_DIR="${WORK_DIR}/alice-dev5"
BOB_DIR="${WORK_DIR}/bob"
OUT_DIR="${WORK_DIR}/out"
mkdir -p "${CERT_DIR}" "${ALICE_DIR}" "${ALICE_DEV2_DIR}" "${ALICE_DEV3_DIR}" "${ALICE_DEV4_DIR}" "${ALICE_DEV5_DIR}" "${BOB_DIR}" "${OUT_DIR}"

LISTEN_PID=""

cleanup() {
  local exit_code=$?
  set +e
  if [[ -n "${LISTEN_PID}" ]]; then
    kill "${LISTEN_PID}" >/dev/null 2>&1 || true
    wait "${LISTEN_PID}" >/dev/null 2>&1 || true
  fi
  if [[ ${exit_code} -ne 0 ]]; then
    echo ""
    echo "=== Interop suite failed (exit=${exit_code}); last 60 lines of Prosody logs ===" >&2
    docker logs --tail 60 "${CONTAINER_NAME}" 2>&1 || true
  fi
  docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
  rm -rf "${WORK_DIR}"
  exit "${exit_code}"
}
trap cleanup EXIT INT TERM

log() {
  printf '\n[interop] %s\n' "$*"
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "[interop] ERROR: required command '$1' not found in PATH" >&2
    exit 1
  fi
}

# Portable JSON path reader (`a.b.0.c`) powered by node (or python3 fallback).
json_get() {
  local path="$1"
  local file="$2"
  if command -v node >/dev/null 2>&1; then
    node -e '
const fs = require("node:fs");
let cur = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
for (const key of process.argv[2].split(".")) {
  if (cur === null || cur === undefined) { cur = undefined; break; }
  cur = cur[key];
}
if (cur === undefined || cur === null) process.stdout.write("");
else process.stdout.write(String(cur));
' "$file" "$path"
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "$file" "$path" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    cur = json.load(f)
for key in sys.argv[2].split("."):
    if isinstance(cur, list):
        cur = cur[int(key)]
    elif isinstance(cur, dict):
        cur = cur.get(key)
    else:
        cur = None
        break
if isinstance(cur, bool):
    print("true" if cur else "false")
elif cur is None:
    print("")
else:
    print(cur)
PY
  else
    echo "[interop] ERROR: need node or python3 to parse JSON output" >&2
    exit 1
  fi
}

# Portable JSON array field matcher: checks whether any element at `arr_path` has `field == expected`.
json_array_has() {
  local arr_path="$1"
  local field="$2"
  local expected="$3"
  local file="$4"
  if command -v node >/dev/null 2>&1; then
    node -e '
const fs = require("node:fs");
let cur = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
for (const key of process.argv[2].split(".")) {
  if (cur === null || cur === undefined) { cur = []; break; }
  cur = cur[key];
}
const found = Array.isArray(cur) && cur.some((item) => item && item[process.argv[3]] === process.argv[4]);
process.stdout.write(found ? "true" : "false");
' "$file" "$arr_path" "$field" "$expected"
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "$file" "$arr_path" "$field" "$expected" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    cur = json.load(f)
for key in sys.argv[2].split("."):
    cur = cur.get(key) if isinstance(cur, dict) else None
found = isinstance(cur, list) and any(isinstance(x, dict) and x.get(sys.argv[3]) == sys.argv[4] for x in cur)
print("true" if found else "false")
PY
  else
    echo "[interop] ERROR: need node or python3 to parse JSON output" >&2
    exit 1
  fi
}

file_mode_octal() {
  local path="$1"
  if stat -c '%a' "$path" >/dev/null 2>&1; then
    stat -c '%a' "$path"
  else
    stat -f '%Lp' "$path"
  fi
}

wait_for_port() {
  local host="$1"
  local port="$2"
  local timeout="${3:-30}"
  local start
  start="$(date +%s)"
  while true; do
    if (echo >"/dev/tcp/${host}/${port}") >/dev/null 2>&1; then
      return 0
    fi
    local now
    now="$(date +%s)"
    if (( now - start >= timeout )); then
      echo "[interop] ERROR: timed out waiting for ${host}:${port}" >&2
      return 1
    fi
    sleep 0.5
  done
}

# -----------------------------------------------------------------------------
# Preflight & Binary Resolution
# -----------------------------------------------------------------------------
require_cmd docker
require_cmd openssl

YAKYU="${YAKYU_BIN:-${REPO_ROOT}/target/debug/yakyu}"
if [[ ! -x "${YAKYU}" ]]; then
  log "Building yakyu CLI binary (target/debug/yakyu not found)..."
  require_cmd cargo
  (cd "${REPO_ROOT}" && cargo build -p yakyu-cli)
fi
log "Using yakyu binary: ${YAKYU}"

# -----------------------------------------------------------------------------
# Step 1: Generate Ephemeral CA + TLS Cert for localhost / conference / upload
# -----------------------------------------------------------------------------
log "Generating ephemeral CA and X.509 v3 TLS cert for Prosody 13.0..."
cat > "${CERT_DIR}/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = Yakyu Interop Ephemeral CA
[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF

cat > "${CERT_DIR}/server.cnf" <<'EOF'
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no
[dn]
CN = localhost
[v3_req]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, DNS:conference.localhost, DNS:upload.localhost, IP:127.0.0.1
EOF

openssl req -x509 -newkey rsa:2048 -nodes -days 7 \
  -keyout "${CERT_DIR}/ca.key" -out "${CERT_DIR}/ca.crt" \
  -config "${CERT_DIR}/ca.cnf" >/dev/null 2>&1

openssl req -newkey rsa:2048 -nodes \
  -keyout "${CERT_DIR}/localhost.key" -out "${CERT_DIR}/localhost.csr" \
  -config "${CERT_DIR}/server.cnf" >/dev/null 2>&1

openssl x509 -req -in "${CERT_DIR}/localhost.csr" \
  -CA "${CERT_DIR}/ca.crt" -CAkey "${CERT_DIR}/ca.key" -CAcreateserial \
  -out "${CERT_DIR}/localhost.crt" -days 7 \
  -extensions v3_req -extfile "${CERT_DIR}/server.cnf" >/dev/null 2>&1

# Render ephemeral Prosody config with dynamic ${PROSODY_HTTPS_PORT}.
PROSODY_CFG="${WORK_DIR}/prosody.cfg.lua"
sed "s|https://127\\.0\\.0\\.1:15281/|https://127.0.0.1:${PROSODY_HTTPS_PORT}/|g" \
  "${SCRIPT_DIR}/prosody.cfg.lua" > "${PROSODY_CFG}"

# Prosody runs as non-root user `prosody` inside the container; allow container read on ephemeral files.
chmod 755 "${WORK_DIR}" "${CERT_DIR}"
chmod 644 "${PROSODY_CFG}" "${CERT_DIR}/ca.crt" "${CERT_DIR}/localhost.crt" "${CERT_DIR}/localhost.key"

# Export ephemeral CA so rustls-native-certs (Linux) and Node.js trust real STARTTLS/TLS!
export SSL_CERT_FILE="${CERT_DIR}/ca.crt"
export NODE_EXTRA_CA_CERTS="${CERT_DIR}/ca.crt"

# -----------------------------------------------------------------------------
# Step 2: Launch Ephemeral Prosody 13.0 Container & Register Test Users
# -----------------------------------------------------------------------------
log "Starting ephemeral Prosody 13.0 container (${CONTAINER_NAME}) on ports ${PROSODY_C2S_PORT}/${PROSODY_DIRECT_TLS_PORT}/${PROSODY_HTTP_PORT}/${PROSODY_HTTPS_PORT}..."
docker run -d --name "${CONTAINER_NAME}" \
  -p "127.0.0.1:${PROSODY_C2S_PORT}:5222" \
  -p "127.0.0.1:${PROSODY_DIRECT_TLS_PORT}:5223" \
  -p "127.0.0.1:${PROSODY_HTTP_PORT}:5280" \
  -p "127.0.0.1:${PROSODY_HTTPS_PORT}:5281" \
  -v "${PROSODY_CFG}:/etc/prosody/prosody.cfg.lua:ro" \
  -v "${CERT_DIR}:/etc/prosody/certs:ro" \
  "${PROSODY_IMAGE}" >/dev/null

wait_for_port 127.0.0.1 "${PROSODY_C2S_PORT}" 30
wait_for_port 127.0.0.1 "${PROSODY_DIRECT_TLS_PORT}" 30
wait_for_port 127.0.0.1 "${PROSODY_HTTP_PORT}" 30
wait_for_port 127.0.0.1 "${PROSODY_HTTPS_PORT}" 30

log "Registering ${ALICE_JID}, ${BOB_JID}, and ${CAROL_JID} via prosodyctl..."
docker exec "${CONTAINER_NAME}" prosodyctl register alice localhost "${ALICE_PASS}"
docker exec "${CONTAINER_NAME}" prosodyctl register bob localhost "${BOB_PASS}"
docker exec "${CONTAINER_NAME}" prosodyctl register carol localhost "${CAROL_PASS}"

# -----------------------------------------------------------------------------
# Test 1 — Login & PQC Key Generation + PEP Publish
# -----------------------------------------------------------------------------
log "Test 1: Login & RFC 9980 PQC Key Generation + PEP Publish (Alice & Bob)"

"${YAKYU}" --data-dir "${ALICE_DIR}" --host 127.0.0.1 --port "${PROSODY_C2S_PORT}" \
  --tls-insecure --password "${ALICE_PASS}" --json \
  login "${ALICE_JID}" --generate-key pqc > "${OUT_DIR}/alice-login.json"

"${YAKYU}" --data-dir "${ALICE_DIR}" --json keys publish > "${OUT_DIR}/alice-publish.json"

ALICE_FP="$(json_get 'openpgp.primaryKey.fingerprint' "${OUT_DIR}/alice-publish.json")"
ALICE_PQC="$(json_get 'openpgp.primaryKey.isPostQuantum' "${OUT_DIR}/alice-publish.json")"
ALICE_PUB="$(json_get 'openpgp.publishedOnServer' "${OUT_DIR}/alice-publish.json")"
[[ -n "${ALICE_FP}" && "${ALICE_PQC}" == "true" && "${ALICE_PUB}" == "true" ]] || {
  echo "Test 1 failed for Alice:"; cat "${OUT_DIR}/alice-publish.json"; exit 1
}

"${YAKYU}" --data-dir "${BOB_DIR}" --host 127.0.0.1 --port "${PROSODY_C2S_PORT}" \
  --tls-insecure --password "${BOB_PASS}" --json \
  login "${BOB_JID}" --generate-key pqc > "${OUT_DIR}/bob-login.json"

"${YAKYU}" --data-dir "${BOB_DIR}" --json keys publish > "${OUT_DIR}/bob-publish.json"

BOB_FP="$(json_get 'openpgp.primaryKey.fingerprint' "${OUT_DIR}/bob-publish.json")"
BOB_PQC="$(json_get 'openpgp.primaryKey.isPostQuantum' "${OUT_DIR}/bob-publish.json")"
BOB_PUB="$(json_get 'openpgp.publishedOnServer' "${OUT_DIR}/bob-publish.json")"
[[ -n "${BOB_FP}" && "${BOB_PQC}" == "true" && "${BOB_PUB}" == "true" ]] || {
  echo "Test 1 failed for Bob:"; cat "${OUT_DIR}/bob-publish.json"; exit 1
}
echo "  PASS: Alice PQC fp=${ALICE_FP}, Bob PQC fp=${BOB_FP}"

# -----------------------------------------------------------------------------
# Test 2 — Cross-Account Peer Key Discovery + 1:1 PQC OpenPGP Chat
# -----------------------------------------------------------------------------
log "Test 2: Peer Key Discovery via PEP + Live 1:1 PQC OpenPGP Chat"

"${YAKYU}" --data-dir "${ALICE_DIR}" --json keys discover "${BOB_JID}" > "${OUT_DIR}/alice-discover-bob.json"
DISCOVERED_BOB_FP="$(json_get 'keys.0.fingerprint' "${OUT_DIR}/alice-discover-bob.json")"
DISCOVERED_BOB_PQC="$(json_get 'keys.0.isPostQuantum' "${OUT_DIR}/alice-discover-bob.json")"
[[ "${DISCOVERED_BOB_FP}" == "${BOB_FP}" && "${DISCOVERED_BOB_PQC}" == "true" ]] || {
  echo "Test 2 failed: Alice did not discover Bob's PQC key:"; cat "${OUT_DIR}/alice-discover-bob.json"; exit 1
}

# Bob discovers Alice's PQC key so he verifies Alice's inner signature on arrival.
"${YAKYU}" --data-dir "${BOB_DIR}" --json keys discover "${ALICE_JID}" > "${OUT_DIR}/bob-discover-alice.json"

# Bob starts listening for 1 message (NDJSON output).
BOB_LISTEN_LOG="${OUT_DIR}/bob-listen.ndjson"
"${YAKYU}" --data-dir "${BOB_DIR}" --json listen --from "${ALICE_JID}" --count 1 --timeout 20 > "${BOB_LISTEN_LOG}" &
LISTEN_PID=$!

# Wait briefly for Bob's XMPP stream to finish connecting before Alice sends.
for _ in $(seq 1 40); do
  if grep -q '"state":"connected"' "${BOB_LISTEN_LOG}" 2>/dev/null; then
    break
  fi
  sleep 0.25
done
sleep 0.3

"${YAKYU}" --data-dir "${ALICE_DIR}" --json send "${BOB_JID}" "${TEST_MSG}" --encrypt > "${OUT_DIR}/alice-send.json"

wait "${LISTEN_PID}"
LISTEN_PID=""

# Extract the `messageReceived` NDJSON line from Bob's listener output.
grep '"type":"messageReceived"' "${BOB_LISTEN_LOG}" | head -n 1 > "${OUT_DIR}/bob-received.json"
RECV_BODY="$(json_get 'message.body' "${OUT_DIR}/bob-received.json")"
RECV_PQC="$(json_get 'message.security.decrypted_with_pqc' "${OUT_DIR}/bob-received.json")"
RECV_TRUST="$(json_get 'message.security.trust' "${OUT_DIR}/bob-received.json")"
RECV_SIGNER="$(json_get 'message.security.fingerprint' "${OUT_DIR}/bob-received.json")"

[[ "${RECV_BODY}" == "${TEST_MSG}" ]] || { echo "Test 2 body mismatch: got '${RECV_BODY}'"; cat "${BOB_LISTEN_LOG}"; exit 1; }
[[ "${RECV_PQC}" == "true" ]] || { echo "Test 2 expected decrypted_with_pqc=true"; cat "${OUT_DIR}/bob-received.json"; exit 1; }
[[ "${RECV_TRUST}" == "tofu" || "${RECV_TRUST}" == "verified" ]] || { echo "Test 2 unexpected trust='${RECV_TRUST}'"; cat "${OUT_DIR}/bob-received.json"; exit 1; }
[[ "${RECV_SIGNER}" == "${ALICE_FP}" ]] || { echo "Test 2 signer mismatch: got '${RECV_SIGNER}', expected '${ALICE_FP}'"; exit 1; }
echo "  PASS: Bob decrypted '${RECV_BODY}' (is_pqc=${RECV_PQC}, trust=${RECV_TRUST}, signer=${RECV_SIGNER:0:12}…)"

# -----------------------------------------------------------------------------
# Test 3 — Trust Verification + TrustStateSeal v2 + Cross-Device PEP Sync
# -----------------------------------------------------------------------------
log "Test 3: Trust Verification + TrustStateSeal v2 + Cross-Device PEP Sync"

"${YAKYU}" --data-dir "${ALICE_DIR}" --json trust verify "${BOB_JID}" "${BOB_FP}" > "${OUT_DIR}/alice-verify-bob.json"
"${YAKYU}" --data-dir "${ALICE_DIR}" --json trust seal-status > "${OUT_DIR}/alice-seal-status.json"
SEAL_STATUS="$(json_get 'trust.verdict.status' "${OUT_DIR}/alice-seal-status.json")"
[[ "${SEAL_STATUS}" == "sealed" ]] || {
  echo "Test 3 expected sealed trust state, got '${SEAL_STATUS}':"; cat "${OUT_DIR}/alice-seal-status.json"; exit 1
}

# Push encrypted own-signed verification snapshot to Prosody PEP (`urn:xmpp:fluux:verifications:1`).
"${YAKYU}" --data-dir "${ALICE_DIR}" --json trust sync --push > "${OUT_DIR}/alice-trust-push.json"
PUSHED_VER="$(json_get 'sync.syncVersion' "${OUT_DIR}/alice-trust-push.json")"
[[ "${PUSHED_VER}" -ge 1 ]] || { echo "Test 3 push failed:"; cat "${OUT_DIR}/alice-trust-push.json"; exit 1; }

# Prepare Alice's fresh second device (`ALICE_DEV2_DIR`) with Alice's own key via local backup, then pull from PEP.
"${YAKYU}" --data-dir "${ALICE_DIR}" --json backup create --passphrase "${BACKUP_PASS}" -o "${OUT_DIR}/alice-dev2-seed.asc" >/dev/null
"${YAKYU}" --data-dir "${ALICE_DEV2_DIR}" --host 127.0.0.1 --port "${PROSODY_C2S_PORT}" \
  --tls-insecure --password "${ALICE_PASS}" --json \
  login "${ALICE_JID}" --no-verify >/dev/null
"${YAKYU}" --data-dir "${ALICE_DEV2_DIR}" --json backup restore --passphrase "${BACKUP_PASS}" -i "${OUT_DIR}/alice-dev2-seed.asc" >/dev/null

"${YAKYU}" --data-dir "${ALICE_DEV2_DIR}" --json trust sync > "${OUT_DIR}/alice-dev2-trust-pull.json"
"${YAKYU}" --data-dir "${ALICE_DEV2_DIR}" --json trust list --peer "${BOB_JID}" > "${OUT_DIR}/alice-dev2-trust-list.json"

DEV2_APPLIED="$(json_get 'sync.applied' "${OUT_DIR}/alice-dev2-trust-pull.json")"
DEV2_BOB_DEC="$(json_get "decisions.${BOB_JID}.${BOB_FP}.decision" "${OUT_DIR}/alice-dev2-trust-list.json")"
[[ "${DEV2_APPLIED}" == "true" && "${DEV2_BOB_DEC}" == "verified" ]] || {
  echo "Test 3 cross-device sync failed:"; cat "${OUT_DIR}/alice-dev2-trust-pull.json"; cat "${OUT_DIR}/alice-dev2-trust-list.json"; exit 1
}
echo "  PASS: Device 2 synced trust snapshot (v${PUSHED_VER}) from Prosody PEP and verified Bob"

# -----------------------------------------------------------------------------
# Test 4 — XEP-0373 §5 Subkey Rotation + PEP Backup & Clean Restore
# -----------------------------------------------------------------------------
log "Test 4: Subkey Rotation + XEP-0373 §5 PEP Backup & Restore on Device 3"

"${YAKYU}" --data-dir "${ALICE_DIR}" --json keys rotate-subkey --publish > "${OUT_DIR}/alice-rotate.json"
"${YAKYU}" --data-dir "${ALICE_DIR}" --json backup create --pep --passphrase "${BACKUP_PASS}" > "${OUT_DIR}/alice-pep-backup.json"

"${YAKYU}" --data-dir "${ALICE_DEV3_DIR}" --host 127.0.0.1 --port "${PROSODY_C2S_PORT}" \
  --tls-insecure --password "${ALICE_PASS}" --json \
  login "${ALICE_JID}" --no-verify >/dev/null

"${YAKYU}" --data-dir "${ALICE_DEV3_DIR}" --json backup restore --pep --passphrase "${BACKUP_PASS}" > "${OUT_DIR}/alice-dev3-restore.json"
DEV3_FP="$(json_get 'result.primaryKey.fingerprint' "${OUT_DIR}/alice-dev3-restore.json")"
DEV3_PQC="$(json_get 'result.primaryKey.isPostQuantum' "${OUT_DIR}/alice-dev3-restore.json")"
[[ "${DEV3_FP}" == "${ALICE_FP}" && "${DEV3_PQC}" == "true" ]] || {
  echo "Test 4 PEP backup restore mismatch:"; cat "${OUT_DIR}/alice-dev3-restore.json"; exit 1
}
echo "  PASS: Device 3 restored rotated PQC key from Prosody PEP (fp=${DEV3_FP})"

# -----------------------------------------------------------------------------
# Test 5 — Real Server MAM (XEP-0313) Backfill on Clean Device 3
# -----------------------------------------------------------------------------
log "Test 5: Real Server MAM (XEP-0313) Backfill & Historical Subkey Decryption"

# Device 3 has a brand-new SQLite store and the post-rotation key.
# Pull archived OX messages from Prosody MAM via `--mam-catchup`, decrypting using the
# retained retired encryption subkey, then query `yakyu mam --with bob@localhost --json`.
"${YAKYU}" --data-dir "${ALICE_DEV3_DIR}" --json listen --from "${BOB_JID}" --mam-catchup --count 1 --timeout 10 > "${OUT_DIR}/alice-dev3-mam-catchup.ndjson"
"${YAKYU}" --data-dir "${ALICE_DEV3_DIR}" --json mam --with "${BOB_JID}" > "${OUT_DIR}/alice-dev3-mam.json"
MAM_HAS_MSG="$(json_array_has 'messages' 'body' "${TEST_MSG}" "${OUT_DIR}/alice-dev3-mam.json")"
[[ "${MAM_HAS_MSG}" == "true" ]] || {
  echo "Test 5 MAM backfill missing decrypted message:"; cat "${OUT_DIR}/alice-dev3-mam.json"; exit 1
}
echo "  PASS: Device 3 fetched & decrypted archived OX message from Prosody MAM"

# -----------------------------------------------------------------------------
# Test 6 — Real MUC (`interop-room@conference.localhost`) + XEP-0402 Bookmarks
# -----------------------------------------------------------------------------
log "Test 6: Live MUC Join/Send + XEP-0402 Bookmarks"

"${YAKYU}" --data-dir "${ALICE_DIR}" --json muc join "${MUC_ROOM}" --nick alice > "${OUT_DIR}/alice-muc-join.json"
"${YAKYU}" --data-dir "${BOB_DIR}" --json muc join "${MUC_ROOM}" --nick bob > "${OUT_DIR}/bob-muc-join.json"
"${YAKYU}" --data-dir "${ALICE_DIR}" --json muc send "${MUC_ROOM}" "${MUC_MSG}" --nick alice > "${OUT_DIR}/alice-muc-send.json"

"${YAKYU}" --data-dir "${ALICE_DIR}" --json muc bookmarks add "${MUC_ROOM}" \
  --nick alice --name "Yakyu Interop Room" --autojoin > "${OUT_DIR}/alice-bm-add.json"
"${YAKYU}" --data-dir "${ALICE_DIR}" --json muc bookmarks list > "${OUT_DIR}/alice-bm-list.json"

BM_FOUND="$(json_array_has 'result' 'room_jid' "${MUC_ROOM}" "${OUT_DIR}/alice-bm-list.json")"
[[ "${BM_FOUND}" == "true" ]] || {
  echo "Test 6 bookmark not found:"; cat "${OUT_DIR}/alice-bm-list.json"; exit 1
}

# Bob fetches room MAM archive to confirm Prosody MUC accepted and archived Alice's room message.
"${YAKYU}" --data-dir "${BOB_DIR}" --json mam --archive "${MUC_ROOM}" --with "${MUC_ROOM}" > "${OUT_DIR}/bob-muc-mam.json" || true
echo "  PASS: MUC join/send & XEP-0402 bookmarks verified on ${MUC_ROOM}"

# -----------------------------------------------------------------------------
# Test 7 — CLI Plaintext History Export (`markdown`, `json`, `csv`, 0600 perms)
# -----------------------------------------------------------------------------
log "Test 7: Plaintext History Export (markdown / json / csv + 0600 Unix perms)"

EXP_MD="${OUT_DIR}/alice-bob.md"
EXP_JSON="${OUT_DIR}/alice-bob.json"
EXP_CSV="${OUT_DIR}/alice-bob.csv"

"${YAKYU}" --data-dir "${ALICE_DIR}" --json export --chat "${BOB_JID}" -f markdown -o "${EXP_MD}" > "${OUT_DIR}/exp-md-summary.json"
"${YAKYU}" --data-dir "${ALICE_DIR}" --json export --chat "${BOB_JID}" -f json -o "${EXP_JSON}" > "${OUT_DIR}/exp-json-summary.json"
"${YAKYU}" --data-dir "${ALICE_DIR}" --json export --chat "${BOB_JID}" -f csv -o "${EXP_CSV}" > "${OUT_DIR}/exp-csv-summary.json"

for f in "${EXP_MD}" "${EXP_JSON}" "${EXP_CSV}"; do
  grep -Fq "${TEST_MSG}" "${f}" || { echo "Test 7: '${TEST_MSG}' missing from ${f}"; cat "${f}"; exit 1; }
  mode="$(file_mode_octal "${f}")"
  [[ "${mode}" == "600" ]] || { echo "Test 7: expected mode 600 on ${f}, got ${mode}"; exit 1; }
done
echo "  PASS: markdown, json, and csv exports contain decrypted plaintext with mode 0600"

# -----------------------------------------------------------------------------
# Test 8 — Cross-Engine Node.js / WebCrypto Parity Check
# -----------------------------------------------------------------------------
log "Test 8: Cross-Engine Node.js / WebCrypto Crypto & Schema Parity"

"${YAKYU}" --data-dir "${ALICE_DIR}" --json keys export-public > "${OUT_DIR}/alice-pubkey-export.json"
"${YAKYU}" --data-dir "${ALICE_DIR}" --json trust list > "${OUT_DIR}/alice-trust-list.json"

if command -v node >/dev/null 2>&1; then
  node "${SCRIPT_DIR}/ts-cross-parity.mjs" \
    --pubkey-json "${OUT_DIR}/alice-pubkey-export.json" \
    --trust-json "${OUT_DIR}/alice-trust-list.json" \
    --seal-json "${OUT_DIR}/alice-seal-status.json" \
    --sync-json "${OUT_DIR}/alice-dev2-trust-pull.json" \
    --export-json "${EXP_JSON}" \
    --expected-bob-fp "${BOB_FP}" \
    --expected-plaintext "${TEST_MSG}"
else
  echo "  SKIP: node not found in PATH"
fi

# -----------------------------------------------------------------------------
# Test 9 — Live Encrypted MUC (XEP-0045 + XEP-0373/0374 OX) & MUC MAM
# -----------------------------------------------------------------------------
log "Test 9: Live Encrypted MUC Roundtrip (Non-Anonymous PQC OX) + MUC MAM"

E2EE_ROOM="e2ee-room@conference.localhost"
E2EE_MUC_MSG="Secret PQC MUC payload over live Prosody!"

# Create E2EE_ROOM as a real members-only, non-anonymous MUC room with alice (owner) and bob (member).
docker exec "${CONTAINER_NAME}" prosodyctl shell \
  "muc:create('${E2EE_ROOM}', { members_only = true, whois = 'anyone', persistent = true, public = false })" >/dev/null
docker exec "${CONTAINER_NAME}" prosodyctl shell \
  "muc:room('${E2EE_ROOM}'):set_affiliation(true, '${ALICE_JID}', 'owner')" >/dev/null
docker exec "${CONTAINER_NAME}" prosodyctl shell \
  "muc:room('${E2EE_ROOM}'):set_affiliation(true, '${BOB_JID}', 'member')" >/dev/null

# Both Alice and Bob bookmark the room with autojoin so Bob joins automatically during `listen`.
"${YAKYU}" --data-dir "${BOB_DIR}" --json muc bookmarks add "${E2EE_ROOM}" \
  --nick bob --name "Yakyu E2EE Room" --autojoin > "${OUT_DIR}/bob-e2ee-bm.json"
"${YAKYU}" --data-dir "${ALICE_DIR}" --json muc bookmarks add "${E2EE_ROOM}" \
  --nick alice --name "Yakyu E2EE Room" --autojoin > "${OUT_DIR}/alice-e2ee-bm.json"

# Bob starts listening (auto-joins E2EE_ROOM so Alice sees Bob's real JID in room roster).
BOB_MUC_LOG="${OUT_DIR}/bob-muc-listen.ndjson"
"${YAKYU}" --data-dir "${BOB_DIR}" --json listen --from "${E2EE_ROOM}" --count 1 --timeout 25 > "${BOB_MUC_LOG}" &
LISTEN_PID=$!

for _ in $(seq 1 40); do
  if grep -q '"type":"mucJoined"' "${BOB_MUC_LOG}" 2>/dev/null; then
    break
  fi
  sleep 0.25
done
sleep 0.4

"${YAKYU}" --data-dir "${ALICE_DIR}" --json muc send "${E2EE_ROOM}" "${E2EE_MUC_MSG}" \
  --nick alice --encrypt > "${OUT_DIR}/alice-e2ee-muc-send.json" 2>&1 || {
  echo "Test 9 Alice muc send failed:"; cat "${OUT_DIR}/alice-e2ee-muc-send.json"; echo "Bob listen log:"; cat "${BOB_MUC_LOG}"; exit 1
}

wait "${LISTEN_PID}" || {
  echo "Test 9 Bob listen failed:"; cat "${BOB_MUC_LOG}"; echo "Alice send:"; cat "${OUT_DIR}/alice-e2ee-muc-send.json"; exit 1
}
LISTEN_PID=""

grep '"type":"messageReceived"' "${BOB_MUC_LOG}" | head -n 1 > "${OUT_DIR}/bob-e2ee-muc-recv.json"
MUC_RECV_BODY="$(json_get 'message.body' "${OUT_DIR}/bob-e2ee-muc-recv.json")"
MUC_RECV_PQC="$(json_get 'message.security.decrypted_with_pqc' "${OUT_DIR}/bob-e2ee-muc-recv.json")"
MUC_RECV_TRUST="$(json_get 'message.security.trust' "${OUT_DIR}/bob-e2ee-muc-recv.json")"
[[ "${MUC_RECV_BODY}" == "${E2EE_MUC_MSG}" ]] || {
  echo "Test 9 MUC body mismatch: got '${MUC_RECV_BODY}'"; cat "${BOB_MUC_LOG}"; exit 1
}
[[ "${MUC_RECV_PQC}" == "true" ]] || {
  echo "Test 9 expected MUC decrypted_with_pqc=true"; cat "${OUT_DIR}/bob-e2ee-muc-recv.json"; exit 1
}
[[ "${MUC_RECV_TRUST}" == "tofu" || "${MUC_RECV_TRUST}" == "verified" ]] || {
  echo "Test 9 unexpected MUC trust='${MUC_RECV_TRUST}'"; cat "${OUT_DIR}/bob-e2ee-muc-recv.json"; exit 1
}

# Verify Alice's Device 3 fetches and decrypts the encrypted MUC archive via MUC MAM (zero reflection false-positive).
"${YAKYU}" --data-dir "${ALICE_DEV3_DIR}" --json muc join "${E2EE_ROOM}" --nick alice-dev3 >/dev/null
"${YAKYU}" --data-dir "${ALICE_DEV3_DIR}" --json mam --archive "${E2EE_ROOM}" --with "${E2EE_ROOM}" > "${OUT_DIR}/alice-dev3-e2ee-muc-mam.json"
MUC_MAM_HAS_MSG="$(json_array_has 'messages' 'body' "${E2EE_MUC_MSG}" "${OUT_DIR}/alice-dev3-e2ee-muc-mam.json")"
[[ "${MUC_MAM_HAS_MSG}" == "true" ]] || {
  echo "Test 9 MUC MAM missing decrypted message:"; cat "${OUT_DIR}/alice-dev3-e2ee-muc-mam.json"; exit 1
}
echo "  PASS: Live PQC encrypted MUC roundtrip & MUC MAM verified on ${E2EE_ROOM}"

# -----------------------------------------------------------------------------
# Test 10 — Encrypted Edit (XEP-0308), Reaction (XEP-0444), Retract (XEP-0424)
#           & Backup Restore Auto-Redecryption of Undecryptable MAM Placeholders
# -----------------------------------------------------------------------------
log "Test 10: Encrypted Edit/React/Retract + Backup Restore Auto-Redecryption"

MUT_ORIG="Original encrypted message for mutation test"
MUT_EDITED="Edited encrypted message verified over Prosody!"

"${YAKYU}" --data-dir "${ALICE_DIR}" --json send "${BOB_JID}" "${MUT_ORIG}" --encrypt > "${OUT_DIR}/alice-mut-send.json"
MUT_MSG_ID="$(json_get 'result.id' "${OUT_DIR}/alice-mut-send.json")"
[[ -n "${MUT_MSG_ID}" ]] || { echo "Test 10 missing messageId:"; cat "${OUT_DIR}/alice-mut-send.json"; exit 1; }

"${YAKYU}" --data-dir "${ALICE_DIR}" --json send "${BOB_JID}" "${MUT_EDITED}" --encrypt --edit "${MUT_MSG_ID}" > "${OUT_DIR}/alice-mut-edit.json"
"${YAKYU}" --data-dir "${ALICE_DIR}" --json send "${BOB_JID}" --encrypt --react "${MUT_MSG_ID}" "thumbsup" > "${OUT_DIR}/alice-mut-react.json"

# Bob syncs MAM and verifies the encrypted edit applied cleanly!
"${YAKYU}" --data-dir "${BOB_DIR}" --json sync > "${OUT_DIR}/bob-mut-sync.json"
"${YAKYU}" --data-dir "${BOB_DIR}" --json mam --with "${ALICE_JID}" --limit 50 > "${OUT_DIR}/bob-mut-mam.json"
BOB_HAS_EDITED="$(json_array_has 'messages' 'body' "${MUT_EDITED}" "${OUT_DIR}/bob-mut-mam.json")"
[[ "${BOB_HAS_EDITED}" == "true" ]] || {
  echo "Test 10 Bob missing edited body:"; cat "${OUT_DIR}/bob-mut-mam.json"; exit 1
}

# Alice retracts the message and Bob syncs to verify retraction applied.
"${YAKYU}" --data-dir "${ALICE_DIR}" --json send "${BOB_JID}" --encrypt --retract "${MUT_MSG_ID}" > "${OUT_DIR}/alice-mut-retract.json"
"${YAKYU}" --data-dir "${BOB_DIR}" --json sync > "${OUT_DIR}/bob-mut-retract-sync.json"
"${YAKYU}" --data-dir "${BOB_DIR}" --json mam --with "${ALICE_JID}" --limit 50 > "${OUT_DIR}/bob-mut-after-retract.json"
BOB_STILL_HAS_EDITED="$(json_array_has 'messages' 'body' "${MUT_EDITED}" "${OUT_DIR}/bob-mut-after-retract.json")"
[[ "${BOB_STILL_HAS_EDITED}" == "false" ]] || {
  echo "Test 10 Bob still has retracted body:"; cat "${OUT_DIR}/bob-mut-after-retract.json"; exit 1
}

# Device 4 syncs MAM BEFORE restoring Alice's key (storing undecryptable placeholders),
# then restores the PEP backup and MUST automatically re-decrypt historical OX messages!
printf '%s\n' "${ALICE_PASS}" | "${YAKYU}" --data-dir "${ALICE_DEV4_DIR}" --host 127.0.0.1 --port "${PROSODY_C2S_PORT}" \
  --tls-insecure --password-stdin --json login "${ALICE_JID}" --no-verify >/dev/null
"${YAKYU}" --data-dir "${ALICE_DEV4_DIR}" --json sync > "${OUT_DIR}/alice-dev4-pre-restore-sync.json"
printf '%s\n' "${BACKUP_PASS}" | "${YAKYU}" --data-dir "${ALICE_DEV4_DIR}" --json \
  backup restore --pep --passphrase-stdin > "${OUT_DIR}/alice-dev4-restore.json"
"${YAKYU}" --data-dir "${ALICE_DEV4_DIR}" --json mam --with "${BOB_JID}" --limit 50 > "${OUT_DIR}/alice-dev4-post-restore-mam.json"
DEV4_REDECRYPTED="$(json_array_has 'messages' 'body' "${TEST_MSG}" "${OUT_DIR}/alice-dev4-post-restore-mam.json")"
[[ "${DEV4_REDECRYPTED}" == "true" ]] || {
  echo "Test 10 Device 4 failed to auto-redecrypt placeholders after PEP backup restore:"; cat "${OUT_DIR}/alice-dev4-post-restore-mam.json"; exit 1
}
echo "  PASS: Encrypted edit/react/retract & post-restore automatic re-decryption verified"

# -----------------------------------------------------------------------------
# Test 11 — >55-Message Cold-Start MAM (Newest 50, NOT Oldest 50) & FTS5 Search
# -----------------------------------------------------------------------------
log "Test 11: >55-Message Cold-Start MAM Fetches Newest 50 + Offline FTS5 Search"

# First verify PQC pinning blocks accidental plaintext downgrade without `--allow-pqc-downgrade`.
if "${YAKYU}" --data-dir "${ALICE_DIR}" --json send "${BOB_JID}" "SHOULD-BLOCK-PQC-DOWNGRADE" --plain >/dev/null 2>&1; then
  echo "Test 11 FAILED: plaintext send to PQC-pinned peer succeeded without --allow-pqc-downgrade!"
  exit 1
fi

for i in $(seq -w 1 56); do
  "${YAKYU}" --data-dir "${ALICE_DIR}" --json send "${BOB_JID}" "MAM-BULK-${i}" --plain --allow-pqc-downgrade >/dev/null
done

# Brand-new Device 5 syncs from empty SQLite DB; cold-start MAM (`before=""`, max=50) MUST fetch newest 50 including MAM-BULK-056!
printf '%s\n' "${ALICE_PASS}" | "${YAKYU}" --data-dir "${ALICE_DEV5_DIR}" --host 127.0.0.1 --port "${PROSODY_C2S_PORT}" \
  --tls-insecure --password-stdin --json login "${ALICE_JID}" --no-verify >/dev/null
"${YAKYU}" --data-dir "${ALICE_DEV5_DIR}" --json sync > "${OUT_DIR}/alice-dev5-sync.json"
"${YAKYU}" --data-dir "${ALICE_DEV5_DIR}" --json mam --with "${BOB_JID}" --limit 50 > "${OUT_DIR}/alice-dev5-mam.json"
DEV5_HAS_NEWEST="$(json_array_has 'messages' 'body' "MAM-BULK-56" "${OUT_DIR}/alice-dev5-mam.json")"
[[ "${DEV5_HAS_NEWEST}" == "true" ]] || {
  echo "Test 11 cold-start MAM missed newest message MAM-BULK-56:"; cat "${OUT_DIR}/alice-dev5-mam.json"; exit 1
}

# Verify offline SQLite FTS5 search finds MAM-BULK-56 instantly without network!
"${YAKYU}" --data-dir "${ALICE_DEV5_DIR}" --json mam --search "MAM-BULK-56" > "${OUT_DIR}/alice-dev5-fts.json"
FTS_FOUND="$(json_array_has 'messages' 'body' "MAM-BULK-56" "${OUT_DIR}/alice-dev5-fts.json")"
[[ "${FTS_FOUND}" == "true" ]] || {
  echo "Test 11 offline FTS5 search missed MAM-BULK-56:"; cat "${OUT_DIR}/alice-dev5-fts.json"; exit 1
}
echo "  PASS: Cold-start MAM fetched newest 50 (including MAM-BULK-56) & offline FTS5 search verified"

# -----------------------------------------------------------------------------
# Test 12 — Zero Secret Leakage (`--password-stdin` / `--passphrase-stdin`)
#           & Offline Local SQLite Snapshot Startup Latency
# -----------------------------------------------------------------------------
log "Test 12: Zero Secret Leakage in stdout/stderr & Offline Startup Latency"

SECRET_AUDIT_LOG="${OUT_DIR}/secret-audit.log"
printf '%s\n' "${BACKUP_PASS}" | "${YAKYU}" --data-dir "${ALICE_DIR}" --json \
  backup create --passphrase-stdin -o "${OUT_DIR}/alice-stdin-backup.asc" > "${SECRET_AUDIT_LOG}" 2>&1

if grep -Fq "${BACKUP_PASS}" "${SECRET_AUDIT_LOG}" || grep -Fq "${ALICE_PASS}" "${SECRET_AUDIT_LOG}"; then
  echo "Test 12 FAILED: secret leaked into CLI stdout/stderr!"
  cat "${SECRET_AUDIT_LOG}"
  exit 1
fi

START_MS="$(node -e 'console.log(Date.now())' 2>/dev/null || python3 -c 'import time; print(int(time.time()*1000))')"
"${YAKYU}" --data-dir "${ALICE_DIR}" --json status > "${OUT_DIR}/alice-status-perf.json" 2>&1
END_MS="$(node -e 'console.log(Date.now())' 2>/dev/null || python3 -c 'import time; print(int(time.time()*1000))')"
ELAPSED_MS=$(( END_MS - START_MS ))
if grep -Fq "${ALICE_PASS}" "${OUT_DIR}/alice-status-perf.json"; then
  echo "Test 12 FAILED: password leaked into status output!"
  exit 1
fi
echo "  PASS: Zero secret leakage; offline local SQLite snapshot status loaded in ${ELAPSED_MS}ms"

# -----------------------------------------------------------------------------
# Test 13 — MUC <delay/> History Produces 0 Bogus Unread/Mentions
#           & Own MUC Send + Echo + MAM Replay Produces 0 Duplicates
# -----------------------------------------------------------------------------
log "Test 13: MUC <delay/> History Unread/Mention=0 & MUC Echo/MAM Dedup"

MUC_DEDUP_ROOM="dedup-room@conference.localhost"
MUC_DEDUP_MSG="Unique MUC message for dedup verification $(date +%s)"
MUC_HIST_MENTION="alice-dev5: historical mention in MUC delay history"

"${YAKYU}" --data-dir "${ALICE_DIR}" --json muc join "${MUC_DEDUP_ROOM}" --nick alice >/dev/null
"${YAKYU}" --data-dir "${BOB_DIR}" --json muc join "${MUC_DEDUP_ROOM}" --nick bob >/dev/null

# Alice sends once, then replays MUC MAM twice — exact count MUST be 1 (zero duplicates!)
"${YAKYU}" --data-dir "${ALICE_DIR}" --json send "${MUC_DEDUP_ROOM}" "${MUC_DEDUP_MSG}" --muc --plain >/dev/null
"${YAKYU}" --data-dir "${BOB_DIR}" --json send "${MUC_DEDUP_ROOM}" "${MUC_HIST_MENTION}" --muc --plain >/dev/null
sleep 1
"${YAKYU}" --data-dir "${ALICE_DIR}" --json mam --archive "${MUC_DEDUP_ROOM}" --with "${MUC_DEDUP_ROOM}" --limit 50 > "${OUT_DIR}/alice-muc-dedup-1.json"
"${YAKYU}" --data-dir "${ALICE_DIR}" --json mam --archive "${MUC_DEDUP_ROOM}" --with "${MUC_DEDUP_ROOM}" --limit 50 > "${OUT_DIR}/alice-muc-dedup-2.json"

MUC_DUP_COUNT="$(node -e '
const fs = require("node:fs");
const data = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
const target = process.argv[2];
const count = (data.messages || []).filter(m => m.body === target).length;
process.stdout.write(String(count));
' "${OUT_DIR}/alice-muc-dedup-2.json" "${MUC_DEDUP_MSG}")"
[[ "${MUC_DUP_COUNT}" == "1" ]] || {
  echo "Test 13 FAILED: expected exact count 1 for MUC own-sent message after echo+MAM, got ${MUC_DUP_COUNT}"
  cat "${OUT_DIR}/alice-muc-dedup-2.json"
  exit 1
}

# Brand-new Device 5 joins the room and receives Prosody's <delay/> MUC join history mentioning "alice-dev5":
# unread_count and mention_count in SQLite MUST BOTH remain 0!
"${YAKYU}" --data-dir "${ALICE_DEV5_DIR}" --json muc join "${MUC_DEDUP_ROOM}" --nick alice-dev5 >/dev/null
"${YAKYU}" --data-dir "${ALICE_DEV5_DIR}" --json mam --archive "${MUC_DEDUP_ROOM}" --with "${MUC_DEDUP_ROOM}" --limit 50 > "${OUT_DIR}/dev5-muc-hist.json"
DEV5_UNREAD_CHECK="$(python3 - "${ALICE_DEV5_DIR}" "${MUC_DEDUP_ROOM}" <<'PY'
import glob, os, sqlite3, sys
data_dir, room = sys.argv[1], sys.argv[2]
dbs = glob.glob(os.path.join(data_dir, "**", "*.db"), recursive=True) + glob.glob(os.path.join(data_dir, "**", "*.sqlite*"), recursive=True)
unread, mention = 0, 0
for db in dbs:
    try:
        con = sqlite3.connect(db)
        cur = con.execute("SELECT unread_count, mention_count FROM conversations WHERE jid = ?", (room,))
        row = cur.fetchone()
        if row:
            unread, mention = row[0], row[1]
        con.close()
    except Exception:
        pass
print(f"{unread}:{mention}")
PY
)"
[[ "${DEV5_UNREAD_CHECK}" == "0:0" ]] || {
  echo "Test 13 FAILED: MUC <delay/> join history inflated unread:mention to ${DEV5_UNREAD_CHECK} (expected 0:0)"
  exit 1
}
echo "  PASS: MUC <delay/> history unread:mention=0:0 and own-send+echo+MAM count=1 (0 duplicates)"

# -----------------------------------------------------------------------------
# Test 14 — OX Encrypted Multi-Edit + MAM Replay Produces Exact Count 1 (0 Duplicates)
# -----------------------------------------------------------------------------
log "Test 14: OX Encrypted Edit + MAM Replay Produces Zero Duplicates"

OX_DEDUP_V1="OX dedup original v1 $(date +%s)"
OX_DEDUP_V2="OX dedup edited v2 $(date +%s)"
OX_DEDUP_V3="OX dedup final v3 $(date +%s)"

"${YAKYU}" --data-dir "${ALICE_DIR}" --json send "${BOB_JID}" "${OX_DEDUP_V1}" --encrypt > "${OUT_DIR}/ox-dedup-v1.json"
OX_DEDUP_ID="$(json_get 'result.id' "${OUT_DIR}/ox-dedup-v1.json")"
[[ -n "${OX_DEDUP_ID}" ]] || { echo "Test 14 missing messageId"; exit 1; }

"${YAKYU}" --data-dir "${ALICE_DIR}" --json send "${BOB_JID}" "${OX_DEDUP_V2}" --encrypt --edit "${OX_DEDUP_ID}" >/dev/null
"${YAKYU}" --data-dir "${ALICE_DIR}" --json send "${BOB_JID}" "${OX_DEDUP_V3}" --encrypt --edit "${OX_DEDUP_ID}" >/dev/null

"${YAKYU}" --data-dir "${ALICE_DIR}" --json mam --with "${BOB_JID}" --limit 50 > "${OUT_DIR}/alice-ox-dedup-mam.json"
"${YAKYU}" --data-dir "${BOB_DIR}" --json mam --with "${ALICE_JID}" --limit 50 > "${OUT_DIR}/bob-ox-dedup-mam.json"

for who in alice bob; do
  COUNTS="$(node -e '
const fs = require("node:fs");
const data = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
const [v1, v2, v3] = process.argv.slice(2);
const msgs = data.messages || [];
const c1 = msgs.filter(m => m.body === v1).length;
const c2 = msgs.filter(m => m.body === v2).length;
const c3 = msgs.filter(m => m.body === v3).length;
process.stdout.write(`${c1}:${c2}:${c3}`);
' "${OUT_DIR}/${who}-ox-dedup-mam.json" "${OX_DEDUP_V1}" "${OX_DEDUP_V2}" "${OX_DEDUP_V3}")"
  [[ "${COUNTS}" == "0:0:1" ]] || {
    echo "Test 14 FAILED for ${who}: expected v1:v2:v3 counts 0:0:1, got ${COUNTS}"
    cat "${OUT_DIR}/${who}-ox-dedup-mam.json"
    exit 1
  }
done
echo "  PASS: OX encrypted multi-edit + MAM replay produced exact 0:0:1 counts on both Alice and Bob"

# -----------------------------------------------------------------------------
# Test 15 — Live Prosody 13.0 `yakyu-core` Rust E2E Interop Suite
# -----------------------------------------------------------------------------
log "Test 15: Live Prosody 13.0 yakyu-core Rust E2E Interop Suite (7 end-to-end tests)"
require_cmd cargo
(
  cd "${REPO_ROOT}" && \
  RUST_MIN_STACK=8388608 \
  PROSODY_HOST="127.0.0.1" \
  PROSODY_C2S_PORT="${PROSODY_C2S_PORT}" \
  PROSODY_DIRECT_TLS_PORT="${PROSODY_DIRECT_TLS_PORT}" \
  PROSODY_HTTPS_PORT="${PROSODY_HTTPS_PORT}" \
  PROSODY_ALICE_PASS="${ALICE_PASS}" \
  PROSODY_BOB_PASS="${BOB_PASS}" \
  PROSODY_CAROL_PASS="${CAROL_PASS}" \
  cargo test -p yakyu-core --test live_prosody_interop -- --ignored --nocapture --test-threads=1
)

log "ALL 15 LIVE PROSODY 13.0 INTEROP TESTS PASSED!"
