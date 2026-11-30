# Architecture contracts

<!-- @scope.begin spec.connection kind=spec -->
<!-- @hash sha256:0e81474631b2fd75 -->
<!-- Transport ownership, retry policy and session resumption. -->
## Connection lifecycle

The SDK state machine owns retry transitions. The transport adapter owns I/O and
may publish handshake success or update Stream Management state only for its
current transport. An active transport can enable Stream Management after it
reports online. Resume grants follow the session through transport replacement
and storage reloads, with eligibility measured from the recorded interruption.
The application persists explicit logout intent before disconnect or cleanup so
surviving remembered credentials cannot re-enable automatic login on reload.

See [connection lifecycle](../xmpp-specifications/connection-lifecycle.md) for
the transport contract and race scenarios.
<!-- @scope.end spec.connection -->

<!-- @scope.begin spec.message_identity kind=spec -->
<!-- @hash sha256:ff0bf99d5d7b80ca -->
<!-- Shared identity and resident-window rules for live and archived messages. -->
## Message identity and history

Archive IDs are authoritative within their issuing archive. Identity matching
uses archive ID, origin ID and sender-qualified client ID in precedence order,
with room, occupant and delivery evidence constraining ambiguous matches.
Chat and room stores share pure resident-window transitions and supply their
own identity policies. The stores own persistence and notification effects.

See [message identifiers](../MESSAGE_IDENTIFIERS.md) for identity and legacy
cache compatibility details.
<!-- @scope.end spec.message_identity -->

<!-- @scope.begin spec.native_recovery kind=spec -->
<!-- @hash sha256:d8f223679d484ea7 -->
<!-- Durability and authorization boundaries for macOS secret recovery. -->
## macOS secret recovery

Restoring from a backup stages the new secret before promoting it and switches
the account's routing only after promotion. Combined-item writers validate
the revision observed for their own item, including after a sibling process
switches an account to fresh storage. A silent cleanup can retire verified
duplicates by their exact native references. Refused, conflicting and restored
account copies stay available for explicit recovery or erasure.
<!-- @scope.end spec.native_recovery -->
