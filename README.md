# Yakyu Chat

A minimalist, standards-compliant, cross-platform XMPP client — an independent fork of [Fluux Messenger](https://github.com/processone/fluux-messenger) by ProcessOne (licensed under **GNU AGPLv3**), focused on clean OpenPGP (XEP-0373 / XEP-0374) usability, modern encrypted media sharing (XEP-0447 + XEP-0448 + constant-memory streaming AES-256-GCM), and a flat paper-and-ink minimalist UI.

> **Source & Attribution (GNU AGPLv3)**:
> - **This fork**: https://github.com/EvensonCalder/yakyu-chat
> - **Upstream project**: [Fluux Messenger](https://github.com/processone/fluux-messenger) by ProcessOne
> - This repository provides client source code and builds only — it does **not** operate a public XMPP server. It works with any standard XMPP provider (Prosody, ejabberd, XMPP.is, conversations.im, etc.).

## Core Principles

All custom changes live on the `yakyu` branch (`main` remains a clean mirror of `upstream/main`) and follow the written specifications under [`docs/yakyu/`](./docs/yakyu/):

- **[00-PRINCIPLES-AND-COMPATIBILITY.md](./docs/yakyu/00-PRINCIPLES-AND-COMPATIBILITY.md)** — Strict XEP compliance, hard backward-compatibility rules (frozen golden wire fixtures, additive-only storage), test-first TDD, and OpenPGP-first E2EE focus (OMEMO deferred until cross-device migration matures).
- **[01-XEP-0084-AVATAR.md](./docs/yakyu/01-XEP-0084-AVATAR.md)** — Spec-compliant 40-char lowercase SHA-1 avatar IDs, exact byte counts, `access_model=open` with conflict fallback, and faster lookup backoff.
- **[02-OPENPGP-DISPLAY-AND-FALLBACK.md](./docs/yakyu/02-OPENPGP-DISPLAY-AND-FALLBACK.md)** — Display already-decrypted OpenPGP messages with a yellow unverified shield when only sender-key signature verification is pending, Gajim/Sequoia-PGP `[C]/[S]/[E]` subkey interop, and XEP-0428 `<fallback/>` indication on E2EE stanzas.
- **[03-XEP-0447-0448-SFS-AND-STREAMING-MEDIA.md](./docs/yakyu/03-XEP-0447-0448-SFS-AND-STREAMING-MEDIA.md)** — XEP-0447 Stateless File Sharing + XEP-0448 AES-256-GCM encryption (with XEP-0454/OOB backward compatibility), E2EE payload protection + thumbnail leak prevention, and constant-memory streaming AES-256-GCM across **all clients**:
  - **Web / PWA / Android WebView**: Dedicated Web Worker + WebCrypto `AES-CTR` + incremental GHASH + OPFS disk-backed staging (`>= 8 MiB`).
  - **Desktop / iOS (Tauri Rust)**: 64 KiB streaming AES-256-GCM directly to/from disk with atomic temp-file commit (`0` file bytes crossing IPC).
- **[04-PAPER-THEME-AND-CICD.md](./docs/yakyu/04-PAPER-THEME-AND-CICD.md)** — Native built-in `paper` minimalist theme (Dark + Light, WCAG contrast verified) and automated GitHub Actions CI/CD.
- **[06-ARCHITECTURE-CONTRACTS.md](./docs/yakyu/06-ARCHITECTURE-CONTRACTS.md)** — Meta-lang contracts for connection lifecycle, message identity and macOS secret recovery.

## Branching & Builds

- `main`: Clean sync with `upstream/main`.
- `yakyu`: Active customization branch.

### Development

```bash
npm ci
npm run build -w @fluux/omemo
npm run build
npm run typecheck
```

### Multi-Platform Releases

Push a tag matching `v*-yakyu*` (or trigger `Yakyu Multi-Platform Release` via `workflow_dispatch`) to build and publish:
- Web / PWA (`.zip`)
- macOS arm64 (`.dmg`, `.app.tar.gz`)
- Windows x64 (NSIS `.exe`, `.msi`)
- Linux x86_64 (`.deb`, `.tar.gz`)
- Android arm64 (`.apk`)

## License & Attribution

Licensed under the **GNU Affero General Public License v3.0 or later** ([LICENSE](./LICENSE)).
Based on [processone/fluux-messenger](https://github.com/processone/fluux-messenger) by ProcessOne.
