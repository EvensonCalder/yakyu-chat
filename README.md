# Yakyu Chat

A minimalist, standards-compliant, cross-platform XMPP client — an independent fork of [Fluux Messenger](https://github.com/processone/fluux-messenger) by ProcessOne (licensed under **GNU AGPLv3**), focused on clean OpenPGP (XEP-0373 / XEP-0374) usability, encrypted media sharing (XEP-0447 + XEP-0448 with streaming AES-256-GCM), and a flat paper-and-ink minimalist UI.

> **Source & Attribution (GNU AGPLv3)**:
> - **This fork**: https://github.com/EvensonCalder/yakyu-chat
> - **Upstream project**: [Fluux Messenger](https://github.com/processone/fluux-messenger) by ProcessOne
> - This repository provides client source code and builds only — it does **not** operate a public XMPP server. It works with any standard XMPP provider (Prosody, ejabberd, XMPP.is, conversations.im, etc.).

## Documentation

- [Yakyu Chat documentation](./docs/yakyu/README.md) covers architecture, product design, XMPP compatibility, and releases.
- [Project documentation](./docs/README.md) indexes shared development, platform, protocol, and troubleshooting guides.

## Development

```bash
npm ci
npm run build -w @fluux/omemo
npm run build
npm run typecheck
```

Custom development lives on `yakyu`. See [continuous integration and Web deployment](./docs/yakyu/engineering/continuous-integration.md)
for the branch model and [release publishing](./docs/yakyu/release/publishing.md)
for packages and signing.

## License & Attribution

Licensed under the **GNU Affero General Public License v3.0 or later** ([LICENSE](./LICENSE)).
Based on [processone/fluux-messenger](https://github.com/processone/fluux-messenger) by ProcessOne.
