#!/usr/bin/env bash
# Ephemeral Docker ejabberd 26.09 Live XMPP + PQC OpenPGP Interop Suite for Yakyu Chat.
#
# Runs completely self-contained on non-conflicting localhost ports (16222 / 16223 / 16280 / 16281),
# generates an ephemeral CA + TLS cert, registers alice/bob/carol@localhost, exercises real-server
# CLI + Rust `live_prosody_interop` E2E tests against ejabberd 26.09, and ALWAYS tears down on exit.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

EJABBERD_IMAGE="${EJABBERD_IMAGE:-ghcr.io/processone/ejabberd:26.09}"
EJABBERD_C2S_PORT="${EJABBERD_C2S_PORT:-16222}"
EJABBERD_DIRECT_TLS_PORT="${EJABBERD_DIRECT_TLS_PORT:-16223}"
EJABBERD_HTTP_PORT="${EJABBERD_HTTP_PORT:-16280}"
EJABBERD_HTTPS_PORT="${EJABBERD_HTTPS_PORT:-16281}"
CONTAINER_NAME="yakyu-ejabberd-interop-$$-$(date +%s)"

ALICE_JID="alice@localhost"
ALICE_PASS="alice-pass-123"
BOB_JID="bob@localhost"
BOB_PASS="bob-pass-456"
CAROL_JID="carol@localhost"
CAROL_PASS="carol-pass-789"
MUC_ROOM="interop-ejabberd@conference.localhost"

WORK_DIR="$(mktemp -d -t yakyu-ejabberd-interop.XXXXXX)"
CERT_DIR="${WORK_DIR}/certs"
ALICE_DIR="${WORK_DIR}/alice"
BOB_DIR="${WORK_DIR}/bob"
OUT_DIR="${WORK_DIR}/out"
mkdir -p "${CERT_DIR}" "${ALICE_DIR}" "${BOB_DIR}" "${OUT_DIR}"

cleanup() {
  local exit_code=$?
  set +e
  if [[ ${exit_code} -ne 0 ]]; then
    echo ""
    echo "=== ejabberd interop suite failed (exit=${exit_code}); last 80 lines of ejabberd logs ===" >&2
    docker logs --tail 80 "${CONTAINER_NAME}" 2>&1 || true
  fi
  docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
  rm -rf "${WORK_DIR}"
  exit "${exit_code}"
}
trap cleanup EXIT INT TERM

log() {
  printf '\n[ejabberd-interop] %s\n' "$*"
}

log "Generating ephemeral CA + TLS cert for localhost / 127.0.0.1..."
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "${CERT_DIR}/ca.key" -out "${CERT_DIR}/ca.crt" \
  -days 2 -subj "/CN=Yakyu Ejabberd Interop CA" >/dev/null 2>&1

cat > "${CERT_DIR}/leaf.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,DNS:conference.localhost,DNS:upload.localhost,IP:127.0.0.1
EOF

openssl req -newkey rsa:2048 -nodes \
  -keyout "${CERT_DIR}/localhost.key" -out "${CERT_DIR}/localhost.csr" \
  -subj "/CN=localhost" >/dev/null 2>&1

openssl x509 -req -in "${CERT_DIR}/localhost.csr" \
  -CA "${CERT_DIR}/ca.crt" -CAkey "${CERT_DIR}/ca.key" -CAcreateserial \
  -out "${CERT_DIR}/localhost.crt" -days 2 -extfile "${CERT_DIR}/leaf.ext" >/dev/null 2>&1

cat "${CERT_DIR}/localhost.key" "${CERT_DIR}/localhost.crt" "${CERT_DIR}/ca.crt" > "${CERT_DIR}/localhost.pem"
chmod 644 "${CERT_DIR}/localhost.pem" "${CERT_DIR}/ca.crt"

RENDERED_CFG="${WORK_DIR}/ejabberd.yml"
sed "s|https://127.0.0.1:16281/upload|https://127.0.0.1:${EJABBERD_HTTPS_PORT}/upload|g" \
  "${SCRIPT_DIR}/ejabberd.yml" > "${RENDERED_CFG}"
chmod 644 "${RENDERED_CFG}"

log "Starting ephemeral ejabberd container (${EJABBERD_IMAGE}) on ports ${EJABBERD_C2S_PORT}/${EJABBERD_DIRECT_TLS_PORT}/${EJABBERD_HTTP_PORT}/${EJABBERD_HTTPS_PORT}..."
docker run -d --name "${CONTAINER_NAME}" \
  -e ERLANG_COOKIE="yakyu-interop-cookie" \
  -p "127.0.0.1:${EJABBERD_C2S_PORT}:5222" \
  -p "127.0.0.1:${EJABBERD_DIRECT_TLS_PORT}:5223" \
  -p "127.0.0.1:${EJABBERD_HTTP_PORT}:5280" \
  -p "127.0.0.1:${EJABBERD_HTTPS_PORT}:5443" \
  -v "${RENDERED_CFG}:/opt/ejabberd/conf/ejabberd.yml:ro" \
  -v "${CERT_DIR}:/tmp/ejabberd-certs:ro" \
  "${EJABBERD_IMAGE}" >/dev/null

log "Waiting for ejabberd to become ready..."
sleep 1.5
for i in $(seq 1 60); do
  if docker exec "${CONTAINER_NAME}" bin/ejabberdctl status >/dev/null 2>&1; then
    break
  fi
  if [[ "$i" -eq 60 ]]; then
    echo "ejabberd failed to start in time" >&2
    exit 1
  fi
  sleep 0.5
done

log "Registering test accounts alice/bob/carol@localhost..."
docker exec "${CONTAINER_NAME}" bin/ejabberdctl register alice localhost "${ALICE_PASS}"
docker exec "${CONTAINER_NAME}" bin/ejabberdctl register bob localhost "${BOB_PASS}"
docker exec "${CONTAINER_NAME}" bin/ejabberdctl register carol localhost "${CAROL_PASS}"

log "Ensuring yakyu CLI binary is built..."
YAKYU="${YAKYU_BIN:-${REPO_ROOT}/target/debug/yakyu}"
if [[ ! -x "${YAKYU}" ]]; then
  (cd "${REPO_ROOT}" && cargo build -p yakyu-cli --bin yakyu)
fi

export YAKYU_TLS_CA_CERT="${CERT_DIR}/ca.crt"
export SSL_CERT_FILE="${CERT_DIR}/ca.crt"

log "Test 1: CLI login, PQC keygen+publish, 1:1 OX encrypted send + MAM verify on ejabberd 26.09..."
"${YAKYU}" --data-dir "${ALICE_DIR}" --json login "${ALICE_JID}" --password "${ALICE_PASS}" --host 127.0.0.1 --port "${EJABBERD_C2S_PORT}" --tls-insecure > "${OUT_DIR}/alice-login.json"
"${YAKYU}" --data-dir "${BOB_DIR}" --json login "${BOB_JID}" --password "${BOB_PASS}" --host 127.0.0.1 --port "${EJABBERD_C2S_PORT}" --tls-insecure > "${OUT_DIR}/bob-login.json"
"${YAKYU}" --data-dir "${ALICE_DIR}" --json keys generate > "${OUT_DIR}/alice-gen.json"
"${YAKYU}" --data-dir "${BOB_DIR}" --json keys generate > "${OUT_DIR}/bob-gen.json"
"${YAKYU}" --data-dir "${ALICE_DIR}" --json keys publish > "${OUT_DIR}/alice-publish.json" || { echo "alice keys publish failed:"; cat "${OUT_DIR}/alice-publish.json"; exit 1; }
"${YAKYU}" --data-dir "${BOB_DIR}" --json keys publish > "${OUT_DIR}/bob-publish.json" || { echo "bob keys publish failed:"; cat "${OUT_DIR}/bob-publish.json"; exit 1; }

MSG="Hello PQC over live ejabberd 26.09!"
"${YAKYU}" --data-dir "${ALICE_DIR}" --json send "${BOB_JID}" "${MSG}" --encrypt > "${OUT_DIR}/send-1.json"
"${YAKYU}" --data-dir "${BOB_DIR}" --json mam --with "${ALICE_JID}" --limit 20 > "${OUT_DIR}/bob-mam.json"
grep -q "${MSG}" "${OUT_DIR}/bob-mam.json" || { echo "ejabberd Test 1 FAILED: Bob MAM missing decrypted OX message"; cat "${OUT_DIR}/bob-mam.json"; exit 1; }
echo "  PASS: 1:1 OX encrypted send + MAM decrypt succeeded on ejabberd 26.09"

log "Test 2: MUC join + send + MAM verify on ejabberd 26.09..."
MUC_MSG="Hello MUC over live ejabberd 26.09!"
"${YAKYU}" --data-dir "${ALICE_DIR}" --json muc join "${MUC_ROOM}" --nick alice >/dev/null
"${YAKYU}" --data-dir "${BOB_DIR}" --json muc join "${MUC_ROOM}" --nick bob >/dev/null
"${YAKYU}" --data-dir "${ALICE_DIR}" --json muc send "${MUC_ROOM}" "${MUC_MSG}" >/dev/null
"${YAKYU}" --data-dir "${BOB_DIR}" --json mam --archive "${MUC_ROOM}" --limit 20 > "${OUT_DIR}/bob-muc-mam.json"
grep -q "${MUC_MSG}" "${OUT_DIR}/bob-muc-mam.json" || { echo "ejabberd Test 2 FAILED: Bob MUC MAM missing message"; cat "${OUT_DIR}/bob-muc-mam.json"; exit 1; }
echo "  PASS: MUC join + send + MAM verify succeeded on ejabberd 26.09"

log "Test 3: Live ejabberd 26.09 yakyu-core Rust E2E Interop Suite..."
(
  cd "${REPO_ROOT}" && \
  RUST_MIN_STACK=8388608 \
  PROSODY_HOST="127.0.0.1" \
  PROSODY_C2S_PORT="${EJABBERD_C2S_PORT}" \
  PROSODY_DIRECT_TLS_PORT="${EJABBERD_DIRECT_TLS_PORT}" \
  PROSODY_HTTPS_PORT="${EJABBERD_HTTPS_PORT}" \
  PROSODY_ALICE_PASS="${ALICE_PASS}" \
  PROSODY_BOB_PASS="${BOB_PASS}" \
  PROSODY_CAROL_PASS="${CAROL_PASS}" \
  cargo test -p yakyu-core --test live_prosody_interop -- --ignored --nocapture --test-threads=1
)

log "ALL LIVE EJABBERD 26.09 INTEROP TESTS PASSED!"
