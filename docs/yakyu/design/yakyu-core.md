# Yakyu Core Design & Architectural Contracts

<!-- @scope.begin spec.yakyu_core kind=spec -->
<!-- @hash sha256:e199bb86b9114170 -->
Unified pure-Rust multi-account XMPP + post-quantum OpenPGP core compiled to Native (Tauri desktop/mobile, CLI/TUI) and WebAssembly (Web/PWA Web Worker).
- **Single source of protocol truth**: All XMPP state machines, E2EE orchestration, trust evaluation, and local caching live in `crates/` with zero UI-framework coupling.
- **Extensible E2EE**: Exposes a pluggable `E2eeProvider` trait with `OpenPgpProvider` (XEP-0373/0374 + RFC 9980 PQC) as the first-class default; other protocols (such as OMEMO) remain structurally pluggable without removing existing app capabilities.
- **Zero-regression key & trust continuity**: Native key files (`<jid>.key`, `.secondary.keys`, OS Keychain) and Web IndexedDB private-key/Passkey slots stay byte-compatible with existing clients; trust records migrate seamlessly and reconcile via PEP `urn:xmpp:fluux:verifications:1`.
- **Fail-closed security invariants**: Unsigned or forged signcrypt stanzas are rejected before XML parsing; post-quantum anti-downgrade pins (`pqcPeers`) are sealed and synced; outer-layer signatures never authenticate a sender.
<!-- @scope.end -->

<!-- @scope.begin spec.yakyu_openpgp kind=spec -->
<!-- @hash sha256:1a380f54acece266 -->
Unified Sequoia-PGP cryptographic engine (`crates/yakyu-openpgp`) shared across Native and WebAssembly targets with zero duplicated crypto logic.
- **Supported profiles**: RFC 4880 v4, RFC 9580 v6, and RFC 9980 post-quantum (`ML-DSA-65+Ed25519` + `ML-KEM-768+X25519` default, `ML-DSA-87+Ed448` + `ML-KEM-1024+X448`).
- **Mandatory hardening bounds**: 8 MiB max decrypted message plaintext, 32 MiB max decrypted secret-key backup plaintext, strict Sign-then-Encrypt layer ordering (`outer-signature` classification, never `verified`), PKESK `KeyHandle`-first recipient matching excluding signing-only keys (preserving anonymous wildcard PKESKs), +1h signature clock-skew parity with `signature_not_yet_valid` reporting, volatile memory zeroization on drop, and Unix `0o600` atomic key-file creation.
- **XEP-0373 / XEP-0454 wire parity**: Exact signcrypt envelope (`<signcrypt>`, `<to>`, `<time>`, `<rpad>`, `<payload>`) with ±7-day skew and `2000-01-01` archive lower bound, XEP-0373 §5 multi-key passphrase backups (verbatim passphrase + legacy normalized heal), and XEP-0454 `aesgcm://` streaming AES-256-GCM media encryption.
<!-- @scope.end -->

<!-- @scope.begin spec.yakyu_xmpp kind=spec -->
<!-- @hash sha256:0ff4e8affbf5bf26 -->
Platform-agnostic Sans-I/O XMPP protocol engine (`crates/yakyu-xmpp`) built on `xmpp-parsers`, `jid`, and `minidom`/`xso`.
- **Dual transport abstraction**: `Transport` trait implemented natively via `tokio` + `rustls` (DNS SRV, Direct TLS, STARTTLS) and on `wasm32` via `web-sys::WebSocket` (RFC 7395) without leaking Tokio networking into core protocol state.
- **Resilient session lifecycle**: PLAIN, SCRAM-SHA-1/256/512, SASL2 (XEP-0388) + FAST (XEP-0484), Resource Binding, XEP-0198 Stream Management with persisted resume state and inbound/outbound sequence counters, XEP-0199 Ping, and XEP-0352 CSI.
- **Complete XEP coverage**: 1:1 chat, Carbons (XEP-0280), Receipts (XEP-0184), Chat States (XEP-0085), Edit (XEP-0308), Retraction (XEP-0424), Reactions (XEP-0444), Replies (XEP-0461), Fallback (XEP-0428), Stanza IDs (XEP-0359), Chat Markers (XEP-0333), MDS (XEP-0490), MAM v2 (XEP-0313), MUC (XEP-0045) + Bookmarks 2 (XEP-0402) + Occupant ID (XEP-0421) + Moderation (XEP-0425) + Hats + Whisper, Roster/Presence, Disco/Caps (XEP-0030/0115), PubSub/PEP (XEP-0060/0163), Avatar/vCard4/Nickname, Blocking (XEP-0191), HTTP Upload (XEP-0363) + SFS (XEP-0447), OX (XEP-0373/0374), Saved Messages, Forwarding, and Polls.
<!-- @scope.end -->

<!-- @scope.begin spec.yakyu_store kind=spec -->
<!-- @hash sha256:e25968e7b4e788e9 -->
Per-account isolated persistence layer (`crates/yakyu-store`) behind a unified async `Store` trait.
- **Native backend**: SQLite (`rusqlite`) in WAL mode with FTS5 full-text search, per-account database files (`accounts/<sanitized_jid>.db`), atomic transactions, and bounded LRU/cleanup helpers.
- **WASM backend**: IndexedDB (`indexed_db_futures`) scoped per account JID while preserving legacy private-key/Passkey slots without breaking existing browser unlocks.
- **Persisted state**: Account metadata, SM resume tokens, MAM cursors, conversations, messages, read markers, roster, MUC bookmarks, peer OpenPGP cert caches, and sealed trust records.
<!-- @scope.end -->

<!-- @scope.begin spec.yakyu_bridge kind=spec -->
<!-- @hash sha256:8dadc3ea30434117 -->
Unified frontend bridge contract (`CoreBridge`) shared identically between Tauri desktop/mobile (`TauriCoreBridge`) and Web/PWA Web Worker (`WasmWorkerCoreBridge`), plus the dual-mode `yakyu-cli` binary.
- **Command / Event / Snapshot parity**: React UI consumes one TypeScript `CoreBridge` interface backed by identical typed JSON RPC commands, incremental `CoreEvent` streams, and `UiSnapshot` hydration payloads.
- **Desktop idle WebView destruction budget**: Closing a Tauri desktop window hides it immediately and destroys the WebView process after 30 seconds of inactivity, leaving only `yakyu-core` resident in Rust (~15-25 MiB, near-0% CPU) to receive messages, decrypt notifications, and update tray/Dock badges; reopening recreates the WebView and hydrates instantly from `UiSnapshot`.
- **Dual-mode `yakyu` binary**: Launches full-screen `ratatui` TUI by default and headless `--json` CLI subcommands (`login`, `send`, `listen`, `mam`, `muc`, `keys`, `backup`, `trust`, `upload`, `sync`, `export`) for scripting and automated cross-client interop testing.
- **CLI-only plaintext history export**: `yakyu export` exports decrypted chat history by conversation selection (single/multiple/all), time range (`--since`/`--until`, with optional server MAM backfill), and format (`markdown`, `txt`, `json`, `jsonl`, `csv`), with optional attachment download and automatic XEP-0454 `aesgcm://` decryption into `0o600` sanitized files; intentionally omitted from Web/PWA builds.
<!-- @scope.end -->
