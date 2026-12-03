# Architecture contracts

<!-- @scope.begin spec.connection kind=spec -->
<!-- @hash sha256:695901b5840f8b1c -->
<!-- Transport ownership, retry policy and session resumption. -->
## Connection lifecycle

The SDK state machine owns retry transitions. The transport adapter owns I/O and
may publish handshake success or update Stream Management state only for its
current transport. An active transport can enable Stream Management after it
reports online. Resume grants follow the session through transport replacement
and storage reloads, with eligibility measured from the recorded interruption.
The application persists explicit logout intent before disconnect or cleanup so
surviving remembered credentials cannot re-enable automatic login on reload.

See [connection lifecycle](../../xmpp-specifications/connection-lifecycle.md) for
the transport contract and race scenarios.
<!-- @scope.end spec.connection -->

<!-- @scope.begin spec.account_runtime kind=spec -->
<!-- @hash sha256:e1dcaf1748eefa02 -->
<!-- Keep accounts independently online and separate account data from app preferences. -->
## Account ownership

Every signed-in bare JID owns one client, transport, store bundle, storage
generation and encryption manager. Foreground selection changes the view and
route, never the transport. Messages, group memberships, contact data and
server permissions are read from the selected runtime. Late account work
must not update another runtime or prompt on its behalf. Saved unlock leases
retain their account and deadline; they may unlock an existing key in the
background but cannot create a key or request a passkey assertion there.

Explicit logout records intent before waiting for the server or keychain.
Close the account's producers before erasing its local state. Logout and
cleanup must not disconnect peer accounts, use a foreground-dependent
storage key or erase shared preferences. Theme, language and app updates
belong to the application, not the foreground account.

See [multi-account architecture](../../MULTI_ACCOUNT.md) for ownership and
verification details.
<!-- @scope.end spec.account_runtime -->

<!-- @scope.begin spec.openpgp_unlock kind=spec -->
<!-- @hash sha256:184d69f9b5ca3872 -->
<!-- Browser unlock persists only explicit, account-bound authorization. -->
## Web OpenPGP unlock

A timed unlock has an absolute deadline. Restoring a cached unlock does not
refresh that deadline. An indefinite trusted-browser record requires explicit
choice and authenticates its account and policy with the ciphertext.

Passkey enrollment and use require user verification and a valid WebAuthn PRF
result. Wrap the local unlock passphrase under a key derived from that result;
bind the record to the account, full OpenPGP fingerprint, relying party,
credential and enrollment revision. A removed or superseded enrollment cannot
publish an unlock from a delayed operation. Passkey unlock opens existing
local key material for at most 24 hours; it is not a recovery or key-generation
operation and does not silently create a trusted-browser record.
<!-- @scope.end spec.openpgp_unlock -->

<!-- @scope.begin spec.message_identity kind=spec -->
<!-- @hash sha256:34ceb15f66c9e804 -->
<!-- Shared identity and resident-window rules for live and archived messages. -->
## Message identity and history

Archive IDs are authoritative within their issuing archive. Identity matching
uses archive ID, origin ID and sender-qualified client ID in precedence order,
with room, occupant and delivery evidence constraining ambiguous matches.
Chat and room stores share pure resident-window transitions and supply their
own identity policies. The stores own persistence and notification effects.
Local pagination uses the archive order within a timestamp when a resident
row provides the boundary. A direct-chat cursor also distinguishes archive
rows that reuse a client ID. Date-based callers retain exclusive timestamp
bounds. A history read may change the live-edge claim only while its
account and conversation generations are current.

See [message identifiers](../../MESSAGE_IDENTIFIERS.md) for identity and legacy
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

<!-- @scope.begin spec.avatar kind=spec -->
<!-- @hash sha256:fd553c19dd13d6db -->
<!-- Avatar freshness across asynchronous lookups and transport changes. -->
## Avatar state

A pending avatar lookup belongs to the entity generation captured when it
started. Only the current generation may update the visible avatar. The
profile module owns retry scheduling and resnapshotting; writes are serialized
per entity without holding up network lookups.
Account startup restores the saved avatar from IndexedDB without delaying the
transport. New records store verified image bytes directly and readers also
accept legacy Blob records. XMPP avatar announcements and profile checks
reconcile the cached avatar with the server. Recovery replaces an unreadable
blob URL only when its verified successor exists. Readable URLs remain valid
for every account sharing the pool. Losing access to IndexedDB preserves the
current pool. The foreground recovery scan considers avatar elements only.

See [XEP-0084 avatar compatibility](../protocol/avatars.md) for the wire format.
<!-- @scope.end spec.avatar -->

<!-- @scope.begin spec.encrypted_media kind=spec -->
<!-- @hash sha256:b42e1b21e2aa922c -->
<!-- Interoperable file metadata and authenticated publication of plaintext. -->
## Encrypted attachments

The SDK owns SFS/ESFS XML, legacy attachment compatibility and the XMPP payload
boundary. Web and native streaming use the same AES-GCM representation with an
appended tag. A download can stage plaintext privately, and may expose it only
after authentication succeeds.

Plaintext cache entries identify the account scope, original URL, cipher,
key and IV together. Memory, in-flight work, native disk, Cache API and OPFS
use the same derived identifier. The identifier contains no raw key or IV.

See [encrypted file sharing and streaming](../protocol/encrypted-file-sharing.md)
for test fixtures and platform-specific I/O.
<!-- @scope.end spec.encrypted_media -->

<!-- @scope.begin spec.e2ee_lifecycle kind=spec -->
<!-- @hash sha256:dda656acc6a4395b -->
<!-- Initialization and plugin publication belong to the current E2EE manager. -->
## E2EE plugin lifecycle

Each account's E2EE manager owns registration and teardown. Registration
reserves the protocol ID while initialization is pending. Disable, logout or
account replacement prevents a pending plugin from entering the registry or
notifying active listeners. Once an abandoned initialization settles, the
manager releases the plugin's resources. Re-enabling OpenPGP waits for the
prior attempt to finish before attempting registration again.
<!-- @scope.end spec.e2ee_lifecycle -->

<!-- @scope.begin spec.activity_privacy kind=spec -->
<!-- @hash sha256:b705b58a5f8c6954 -->
<!-- Keep outgoing activity tied to the sending account and roster authorization. -->
## Activity privacy

Presence sharing changes the contact's incoming subscription on the server. A
reciprocal request still requires authorization even when we already receive the
contact's presence. The contact and our subscription to them remain in place.
Restoring permission requires an incoming request or advertised preapproval.
The server's roster confirms the change across resources. Room presence follows
the room's rules.

The typing preference belongs to an account on this device. Check it on the
sending stream for direct, room and private room messages, including stream
resumption. Suppress standalone chat states and strip attached chat states
while preserving the content and other protocols.
<!-- @scope.end spec.activity_privacy -->

<!-- @scope.begin spec.stanza_encryption kind=spec -->
<!-- @hash sha256:675e698ae3feca9f -->
<!-- Fail-closed stanza and room E2EE, authenticated envelope binding, and account-scoped deferred recovery. -->
## Stanza and room encryption

Outbound stanza encryption seals protected payload children before replacing
the outer plaintext body. Room OpenPGP requirements are stored per sending
account on this device (failing closed when storage is inaccessible) and
enforced both before sealing and at the transport boundary, including queued
retransmissions after policy changes. Sending encrypted room content requires
a joined, members-only, non-anonymous non-gateway room and a complete current
affiliation set (including offline members) rechecked after encryption; room
encryption targets all affiliated members who publish usable OpenPGP keys (plus
the sender's own announced keys), skipping members confirmed to lack a
published key while surfacing them to the UI, and fails closed on any own-key
conflict, incomplete sender or peer keyset, distrusted key, or key awaiting
user decision.

Inbound stanza decryption projects only authenticated payload fields into live
and archived messages, binds signcrypt addressees to the conversation or room,
and verifies room signers against the disclosed occupant JID. Unverified room
ciphertexts with missing signer keys fail transiently rather than surfacing
untrusted plaintext. Deferred recovery resumes stashed ciphertext within its
owning account and conversation generation, settling room reactions and
removing matching ciphertext atomically in one account-local transaction.
<!-- @scope.end spec.stanza_encryption -->

<!-- @scope.begin spec.desktop_window_chrome kind=spec -->
<!-- @hash sha256:ee300e449ef92272 -->
<!-- Desktop titlebar drag, double-click zoom/maximize, control exclusion, and modal isolation. -->
## Desktop window chrome

On the Tauri desktop shell, dragging the window from the custom `AppBar` or
login/reconnect `TitleBar` calls `startDragging()` on single primary `mousedown`
and `toggleMaximize()` on double-click — never from interactive controls or
while a modal blocks bar controls. Because macOS AppKit's
`performWindowDragWithEvent:` can swallow synthesized `dblclick` and reset
`event.detail` to `1` on the second click, double-click detection runs directly
on `mousedown` using both `event.detail === 2` and a short spatial/temporal
fallback window, deduplicating any trailing native `dblclick`. Tauri capabilities
explicitly grant `core:window:allow-toggle-maximize`.
<!-- @scope.end spec.desktop_window_chrome -->

<!-- @scope.begin spec.emoji_picker kind=spec -->
<!-- @hash sha256:fb1faf7dcce6bf16 -->
<!-- Shared local emoji artwork with stable picker scrolling and input accessibility. -->
## Emoji picker

All emoji picker entry points share a lazy-loaded picker that preloads after
startup and renders synchronously once the chunk is available. The cached native
grid has stable scroll geometry at each width before and after its glyphs paint.
Browsing, recents, search, and the skin-tone selector use the same bundled
artwork on every host. Artwork decodes per page and scroll position never gates
painting. While a page is loading or after a load failure, its cells show Unicode.
Selecting a cell sends the original Unicode emoji.

Category jumps still reach the selected section when leaving search. Search
exposes a `Search Results` heading and positional `aria-posinset` buttons.
Search computes matches when the query changes and resets to the first page.
Page changes update a reusable pool of at most 64 cells with absolute positions
in the complete result set. The update budget is independent of the page number.
The skin-tone selector uses `role="radiogroup"` with layered `Escape` dismissal.
Editing keys in search stay out of the conversation list. Selecting an emoji or
explicitly dismissing a focused composer search returns focus to the composer
before unmounting the search field.
<!-- @scope.end spec.emoji_picker -->

<!-- @scope.begin spec.chat_emoji_artwork kind=spec -->
<!-- @hash sha256:283df51883e2099c -->
<!-- App text uses shared local emoji artwork while keeping Unicode as the text of record. -->
## App emoji artwork

User-visible app text uses the same artwork as the picker, including names,
conversation previews, reply and forward previews, and editable text. A complete
supported emoji sequence takes one inline slot. Text retains its original Unicode
for editing, selection, copying, and transport. The text font comes before the
emoji face so ordinary letters, digits, and punctuation retain their typography.
Unrecognized sequences and unavailable artwork remain readable as Unicode.
<!-- @scope.end spec.chat_emoji_artwork -->

<!-- @scope.begin spec.bundled_chat_emoji kind=spec -->
<!-- @hash sha256:85624fd5dd6d9876 -->
<!-- Bundled chat emoji resolve explicit shortcodes to local artwork while retaining the original message text. -->
## Bundled chat emoji

Message composers insert canonical `:s74:`-style shortcodes. Renderers also
recognize `:[s74]:`, keep unknown names and code literal, and preserve the
original text for copying, history, and interoperable message transport.
Only catalog entries can resolve artwork. The picker and autocomplete use static
previews. Chat animations use the same foreground, viewport, and reduced-motion
gates as inline animated attachments.
<!-- @scope.end spec.bundled_chat_emoji -->

<!-- @scope.begin spec.message_scroll kind=spec -->
<!-- @hash sha256:dd28ca68219dcb9c -->
<!-- Smooth virtualized message-list scrolling and zero-snap pre-paint live-edge arrivals. -->
## Message list scrolling and arrivals

Viewport anchor capture scans rendered `.message-row` rects at most once per
scroll/geometry observation pass by sharing the bottom-anchor hit between
`findBottomAnchorWithElement` and `readViewportGeometry`. When a newly arrived
or measured message grows `VirtualizerSpacer` while the live-edge pin is held
(and no interaction hold is active), `commitVirtualizerLayout` re-pins
synchronously before paint so the newest message lands at `gap = 0` without a
multi-frame jump; send entrance animation stays within bottom footer clearance
so it never inflates `scrollHeight` on WebKit.
<!-- @scope.end spec.message_scroll -->

<!-- @scope.begin spec.mobile_composer kind=spec -->
<!-- @hash sha256:187c1f99c7c6a77c -->
<!-- Steady mobile virtual keyboard across message send on PWA and Android WebView. -->
## Mobile composer keyboard stability

Tapping Send on mobile (PWA and Android WebView) must never blur an already
focused editable input (`<textarea>` or `RoomComposerEditor`) or trigger a
blur→IME-hide→async-refocus jump:
- `.composer-send` intercepts primary-button `mousedown` (`event.preventDefault()`)
  whenever the composer input holds focus, at every viewport width.
- `handleSubmit` checks form-level focus and restores editable focus
  synchronously with `{ preventScroll: true }` before disabling the Send button
  or awaiting async encryption/stanza delivery.
- External value clears on `RoomComposerEditor` drop any active Lexical
  composition key (`$setCompositionKey(null)`) before replacing content so IME
  composition stays clean without blurring.
- Textarea auto-resize runs in `useLayoutEffect` to prevent a 1-frame height
  flicker when clearing multiline drafts.
<!-- @scope.end spec.mobile_composer -->

<!-- @scope.begin spec.media_attachments kind=spec -->
<!-- @hash sha256:9f279dacaf3b5697 -->
<!-- Visibility-gated inline GIF playback and unclipped responsive media sizing. -->
## Media attachment playback and sizing

1. **GIF playback & reduced motion**: Inline `image/gif` attachments animate in
   the viewport of a focused, visible window using `attachment.url` and its
   encryption params. Outside that state they neither start fetching the
   animated source nor leave it mounted. A cached non-GIF thumbnail or
   size-preserving placeholder can represent a paused preview. When reduced motion is active
   (`motionPreference === 'reduced'`, or `'system'` with OS
   `prefers-reduced-motion: reduce`), inline GIFs switch to a static non-GIF
   thumbnail when present, or freeze frame 0 via the shared `staticImageFrame`
   extractor (shared with `Avatar`), displaying a `GIF` badge while still
   allowing full playback on explicit Lightbox click.
2. **Responsive media sizing & no long-text clipping**: Both `ImageAttachment`
   (`120..384px × 80..300px`) and `VideoAttachment` (`240..448px × 160..360px`)
   map intrinsic dimensions through the shared `mediaDisplaySize` mapper so
   tiny images/videos scale up cleanly to a readable minimum, oversized media
   scales down proportionally to the maximum bounds, and extreme aspect ratios
   clamp the container without distorting `object-contain` content. Videos stay
   height-locked (`contain: layout`) across all states and never set `autoPlay`.
   `<MessageAttachments>` renders outside `<CollapsibleContent>` in
   `MessageBubble` so images and videos are never clipped behind `"Show more"`.
<!-- @scope.end spec.media_attachments -->
