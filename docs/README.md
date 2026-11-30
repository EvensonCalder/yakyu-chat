# Project documentation

Start with the [Yakyu Chat documentation](yakyu/README.md) for fork-specific
design, architecture, protocol behavior, CI, and publishing.

## Development and testing

- [Development setup and commands](DEVELOPER.md)
- [Project glossary](GLOSSARY.md)
- [Demo mode](DEMO_MODE.md)
- [Platform regression coverage](PLATFORM_REGRESSIONS.md) and [Windows heavy tests](WINDOWS_HEAVY_TESTS.md)
- [Anomaly invariants](ANOMALY_INVARIANTS.md)
- [Build benchmarks](benchmarks/)

## Product and integrations

- [Theme authoring](THEMES.md) and [extension engine design](PLUGIN_THEME_ENGINE.md)
- [Desktop app bar](APP_BAR.md)
- [Message search filters](SEARCH_FILTERS.md)
- [URL schemes and room links](URL_SCHEMES.md)
- [Event hooks](EVENT_HOOKS.md) and [MCP integration](MCP.md)
- [Privacy policy](PRIVACY.md)

## XMPP behavior

- [XMPP conformance](xmpp-specifications/README.md) and [connection schemes](CONNECTION.md)
- [Message identifiers](MESSAGE_IDENTIFIERS.md), [archive catch-up](MAM_CATCHUP.md), and [room read markers](ROOM_READ_MARKERS.md)
- [Archive preferences](SERVER_ARCHIVING_PREFERENCES.md) and [upload retention](XEP_HTTP_UPLOAD_RETENTION.md)
- [End-to-end encryption](ENCRYPTION.md) and [SAS identity verification](SAS_VERIFICATION.md)
- [Multi-account design](MULTI_ACCOUNT.md), [notification content](NOTIFICATION_CONTENT.md), [push payload](PUSH_PAYLOAD.md), and [push gateway unregistration](PUSH_GATEWAY_UNREGISTER.md)
- [Draft protocol extensions](#draft-protocol-extensions)

## Platforms and release tooling

- [Android development](ANDROID_DEVELOPMENT.md)
- [iOS development](IOS_DEVELOPMENT.md), [notification diagnostics](ios-notification-diagnostic.md), and [iPad and iPhone simulator checks](qa/ipad-iphone-duo-simulators.md)
- [macOS widget](MACOS_WIDGET.md) and [communication notifications](MACOS_COMMUNICATION_PROTOTYPE.md)
- [Linux development icon](LINUX_DEV_ICON.md)
- [Shared Fluux release process](RELEASE.md) and [Yakyu release publishing](yakyu/release/publishing.md)

## Troubleshooting

- [General troubleshooting](TROUBLESHOOTING.md)
- [Memory troubleshooting](MEMORY_TROUBLESHOOTING.md)
- [Scroll positioning contract](2026-07-23-scroll-positioning-contract.md)

## Draft protocol extensions

- [Appearance settings](XEP-APPEARANCE.md)
- [Conversation sync](XEP-CONVERSATION_SYNC.md)
- [Ignored room users](XEP-IGNORED_USERS.md)
- [Room-wide mentions](XEP-MENTION_ALL.md)
- [Client-side polls](XEP-POLL_PROTOCOL.md)
- [Room notification levels](XEP-ROOM_NOTIFICATIONS.md)
- [Saved messages](XEP-SAVED_MESSAGES.md)
- [MUC PubSub delegation](MEP_DESIGN.md)
