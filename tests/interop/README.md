# Yakyu Chat — 3-Layer Compatibility & Live XMPP Interop Test Suite

This test suite validates wire-level, cryptographic, and live-server interoperability for `yakyu-core`, `yakyu-openpgp`, and `yakyu-cli` against `@fluux/openpgp-plugin`, `sequoia-wasm`, WebCrypto AES-256-GCM, OpenPGP.js, OpenKeychain, and real Prosody 13.0 XMPP servers.

---

## Layer 1 — Shared Golden Vector Cross-Engine Parity (Offline Rust)

File: [crates/yakyu-core/tests/golden_interop.rs](../../crates/yakyu-core/tests/golden_interop.rs)

Verifies exact wire/JSON/XML parity with zero network I/O:
1. **TrustStateSeal v2**: `canonical_json` key ordering, exact v2 JSON schema, legacy v2 seals omitting `pqcPeers` (`Sealed` / `PendingSeal`), and tamper/foreign-signer rejection (`Compromised`).
2. **Verification Sync v1 (`urn:xmpp:fluux:verifications:1`)**: JSON schema, `<verifications-data><data>…</data></verifications-data>` PEP XML parity, monotonic replay gate, own-key signature check, and legacy `urn:xmpp:fluux:verifications:0` decode parity.
3. **XEP-0373 `<signcrypt>`**: Inherited `urn:xmpp:openpgp:0` namespace rebinding on `<payload>`/`<body>`, sibling XEP extension preservation, reflection rejection, and live/archive/pre-2000 `<time/>` skew bounds.
4. **XEP-0454 `aesgcm://`**: Exact decryption of WebCrypto-encrypted AES-256-GCM golden vectors for both standard 12-byte IV (88-hex fragment) and legacy 16-byte IV (96-hex fragment), plus tamper rejection.
5. **XEP-0373 §5 Multi-Key Backup & Legacy NFKD Heal**: Restores a multi-key (v6 PQC primary + v4 classical secondary) backup encrypted with an accented/fullwidth legacy NFKD passphrase, plus frozen OpenPGP.js, Sequoia, and OpenKeychain `numeric9x4` fixtures.
6. **Encrypt-then-Sign (`outer-signature`)**: Verifies fail-closed `SignatureStatus::OuterSignature` classification, `MessageTrust::Untrusted`, and `OUTER_SIGNATURE_NOTE`.

Run Layer 1:
```bash
cargo test -p yakyu-core --test golden_interop
```

---

## Layer 2 — Ephemeral Docker Prosody 13.0 Live Interop Harness

Files:
- [tests/interop/prosody.cfg.lua](./prosody.cfg.lua)
- [tests/interop/run-prosody-interop.sh](./run-prosody-interop.sh)
- [tests/interop/ts-cross-parity.mjs](./ts-cross-parity.mjs)

Spins up a clean ephemeral `prosodyim/prosody:13.0` container on localhost ports `15222` (c2s STARTTLS), `15223` (Direct TLS), and `15280` (HTTP/WebSocket/Upload) with a dynamically generated ephemeral X.509 v3 CA + leaf certificate (`SSL_CERT_FILE`), registers `alice@localhost` and `bob@localhost`, and runs 8 real-server end-to-end tests:

1. Login + RFC 9980 PQC key generation + PEP `urn:xmpp:openpgp:0:public-keys` publish.
2. Cross-account PEP peer key discovery + live 1:1 PQC OpenPGP chat (`yakyu send --encrypt` -> `yakyu listen --json`).
3. Peer verification + `TrustStateSeal` v2 (`sealed`) + cross-device PEP verification sync (`urn:xmpp:fluux:verifications:1`).
4. Encryption subkey rotation + XEP-0373 §5 PEP secret-key backup & clean restore on Device 3.
5. Real Prosody XEP-0313 MAM backfill + historical pre-rotation subkey decryption on Device 3.
6. Real MUC (`interop-room@conference.localhost`) join, groupchat send, and XEP-0402 bookmarks add/list.
7. CLI plaintext history export (`markdown`, `json`, `csv`) verifying decrypted plaintext and `0600` Unix permissions.
8. Zero-dependency Node.js / WebCrypto cross-engine parity (`tests/interop/ts-cross-parity.mjs`) checking Alice's live armored RFC 9580/9980 PQC public key packet, TrustStateSeal v2 JSON, VerificationSync v1 XML/JSON, XEP-0454 AES-256-GCM WebCrypto vectors, and exported JSON schema.

Run Layer 2:
```bash
./tests/interop/run-prosody-interop.sh
```

Environment overrides:
- `YAKYU_BIN` — path to compiled `yakyu` binary (defaults to `target/debug/yakyu`, auto-building if absent).
- `PROSODY_IMAGE` — Docker image (defaults to `prosodyim/prosody:13.0`).
- `PROSODY_C2S_PORT` / `PROSODY_DIRECT_TLS_PORT` / `PROSODY_HTTP_PORT` — host port overrides (defaults `15222` / `15223` / `15280`).

Standalone Node/WebCrypto parity check (no Docker required):
```bash
node tests/interop/ts-cross-parity.mjs
```

---

## Layer 3 — Optional Live External XMPP Server Smoke Test

To smoke-test `yakyu` against a real public/self-hosted XMPP server (Prosody, ejabberd, Metronome, etc.) using an isolated temporary data directory:

```bash
export YAKYU_LIVE_JID="alice@example.org"
export YAKYU_LIVE_PASSWORD="your-app-password"
export YAKYU_LIVE_PEER="bob@example.org"

TMP_DATA="$(mktemp -d)"
yakyu --data-dir "$TMP_DATA" --password "$YAKYU_LIVE_PASSWORD" --json login "$YAKYU_LIVE_JID"
yakyu --data-dir "$TMP_DATA" --json status
yakyu --data-dir "$TMP_DATA" --json keys discover "$YAKYU_LIVE_PEER"
yakyu --data-dir "$TMP_DATA" --json mam --with "$YAKYU_LIVE_PEER" --limit 10
rm -rf "$TMP_DATA"
```
