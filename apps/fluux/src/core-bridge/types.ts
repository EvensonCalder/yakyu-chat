// @scope.file fluux.core_bridge.types
// @hash sha256:5bf56c8b3a2a2404
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default yakyu_core.protocol sha256:d6e143b43f1a13a6
// Canonical TypeScript types mirroring `crates/yakyu-core/src/protocol.rs` (exact serde JSON wire format), unified `CoreBridge` interface, structured error normalization, and Web Worker RPC envelopes shared identically by Tauri desktop/mobile and Web/PWA builds. Intentionally excludes CLI-only plaintext history export.

import type { ConnectionSecurity } from '@fluux/sdk'

export type { ConnectionSecurity }

export type AccountTransportMode = 'auto' | 'directTls' | 'startTls' | 'webSocket'

export interface AccountConfig {
  jid: string
  password?: string
  hostOverride?: string
  portOverride?: number
  wsUrl?: string
  resource?: string
  transportMode?: AccountTransportMode
  tlsInsecure?: boolean
  minSecurityLevel?: number | null
  autoConnect?: boolean
  dataDir?: string
  passphrase?: string
  fastToken?: string
  fastTokenExpiry?: string
  userAgentId?: string
}

export type ConnectionStatus =
  | { state: 'disconnected' }
  | { state: 'connecting' }
  | { state: 'connected' }
  | { state: 'reconnecting' }
  | { state: 'error'; detail: string }

export type TrustAction = 'verified' | 'distrusted' | 'tofu'

export type BackupDestination = 'pep' | 'armored'

export type BackupSource =
  | { kind: 'pep' }
  | { kind: 'armored'; armored: string }

export type KeyProfile = 'v4-cv25519' | 'v6-cv25519' | 'v6-pqc' | 'v6-pqc-high'

export type KeyDecision = 'verified' | 'tofu' | 'untrusted' | 'held'

export type KeyTrustLevel = 'verified' | 'introduced' | 'tofu' | 'untrusted' | 'unknown'

export type NotUsedReason = 'awaiting-decision' | 'trust-pending' | 'distrusted'

export type TrustStateStatus =
  | 'uninitialized'
  | 'sealed'
  | 'pending-seal'
  | 'awaiting-key'
  | 'compromised'

export interface TrustStateVerdict {
  status: TrustStateStatus
  details?: string[]
}

export interface PublicKeyInfo {
  fingerprint: string
  publicArmored: string
  keychainBacked: boolean
  createdAt: string
  componentFingerprints: string[]
  version: number
  primaryAlgorithm: string
  encryptionAlgorithms: string[]
  isPostQuantum: boolean
  hasEncryptionSubkey: boolean
}

export interface SecondaryKeyInfo {
  fingerprint: string
  createdAt: string
  version: number
  primaryAlgorithm: string
  encryptionAlgorithms: string[]
  isPostQuantum: boolean
}

export interface OwnKeyConflictInfo {
  kind: 'primary-mismatch' | 'subkey-mismatch' | string
  localFingerprint: string
  publishedFingerprint: string
  publishedDate?: string
}

export interface OpenPgpAccountStatus {
  hasKey: boolean
  primaryKey?: PublicKeyInfo
  /** Fingerprint of a local passphrase-locked key when `hasKey` is false and `isLocked` is true. */
  lockedFingerprint?: string
  secondaryKeys: SecondaryKeyInfo[]
  trustVerdict: TrustStateVerdict
  publishedOnServer: boolean
  pqcPinnedPeers: string[]
  isLocked?: boolean
  ownKeyConflict?: OwnKeyConflictInfo | null
  keychainBacked?: boolean
  recoveryNeeded?: boolean
  vaultError?: string | null
  keyStorageUnavailable?: boolean
}

export interface KeyStanding {
  trust: KeyTrustLevel
  used: boolean
  notUsedReason?: NotUsedReason
  allowedDecisions: KeyDecision[]
}

export interface PeerKeySummary {
  peerJid: string
  fingerprint: string
  isActive: boolean
  isPostQuantum: boolean
  version: number
  primaryAlgorithm: string
  encryptionAlgorithms: string[]
  standing: KeyStanding
  createdAt?: string
  publicArmored?: string
}

export type PresenceShow = 'chat' | 'away' | 'xa' | 'dnd'

export type PresenceType =
  | 'available'
  | 'unavailable'
  | 'subscribe'
  | 'subscribed'
  | 'unsubscribe'
  | 'unsubscribed'
  | 'probe'
  | 'error'

export type ChatState = 'active' | 'composing' | 'paused' | 'inactive' | 'gone'

export interface ReplyTo {
  to: string | null
  id: string
}

export type MucAffiliation = 'owner' | 'admin' | 'member' | 'outcast' | 'none'

export type MucRole = 'moderator' | 'participant' | 'visitor' | 'none'

export interface MucHat {
  uri: string
  title: string
  hue: string | null
}

export interface ContactResourcePresence {
  resource: string
  presenceType: PresenceType
  show?: PresenceShow
  status?: string
  priority?: number
  lastInteraction?: string
}

export interface MucOccupant {
  roomJid: string
  nick: string
  affiliation?: MucAffiliation
  role?: MucRole
  realJid?: string
  occupantId?: string
  hats: MucHat[]
  online: boolean
  show?: PresenceShow | string
  status?: string
  avatarHash?: string
}

export interface MucInvitationRecord {
  roomJid: string
  from: string
  reason?: string
  password?: string
  isQuickChat?: boolean
}

export type ConversationKind = 'chat' | 'groupchat'

export type MessageTrust =
  | 'verified'
  | 'tofu'
  | 'introduced'
  | 'untrusted'
  | 'rejected'
  | 'plaintext'

export type DeliveryState = 'sending' | 'sent' | 'delivered' | 'displayed' | 'failed'

export type RosterSubscription = 'none' | 'to' | 'from' | 'both'

/** Persisted E2EE verification metadata attached to a message (wire format: snake_case). */
export interface MessageSecurity {
  protocol_id: string
  trust: MessageTrust
  fingerprint: string | null
  notes: string[]
  decrypted_with_pqc: boolean
}

/** File/media attachment metadata (wire format: snake_case). */
export interface AttachmentRecord {
  url: string
  media_type: string | null
  name: string | null
  size: number | null
  width: number | null
  height: number | null
  thumbnail_url: string | null
  thumbnail_media_type?: string | null
  thumbnail_width?: number | null
  thumbnail_height?: number | null
  duration_ms?: number | null
  aesgcm_url: string | null
  hashes: Array<[string, string]>
}

/** XEP-0422 / OpenGraph link preview attached to a message (wire format: camelCase). */
export interface LinkPreviewRecord {
  url: string
  title?: string
  description?: string
  image?: string
  siteName?: string
}

/** XEP-0372 message reference (mention, room message link, or forward fallback range). */
export interface MessageReferenceRecord {
  type: string
  uri?: string
  begin?: number
  end?: number
  anchor?: string
}

/** XEP-0297 forwarded copy embedded in a message (wire format: camelCase). */
export interface ForwardedCopyRecord {
  author?: string
  from?: string
  msgType?: string
  text: string
  stamp?: string
  stanzaId?: string
  stanzaIdBy?: string
  originId?: string
  occupantId?: string
  fromEncrypted?: boolean
}

/** Extensible per-message metadata stored in `metadata_json` (wire format: camelCase). */
export interface MessageExtras {
  replyToFallbackBody?: string
  originalBody?: string
  isModerated?: boolean
  moderatedBy?: string
  moderationReason?: string
  pollClosedAtMs?: number
  linkPreview?: LinkPreviewRecord
  forwarded?: ForwardedCopyRecord
  references?: MessageReferenceRecord[]
  noStyling?: boolean
  isPrivate?: boolean
  whisperTargetNick?: string
  isMention?: boolean
  isMentionAll?: boolean
  correctionStanzaIds?: string[]
}

/** Emoji reaction entry (XEP-0444, wire format: snake_case). */
export interface ReactionRecord {
  sender: string
  emoji: string
  timestamp: number
}

/** Persisted chat or groupchat message record (wire format: snake_case). */
export interface MessageRecord {
  id: string
  account_jid: string
  conversation_jid: string
  stanza_id: string | null
  origin_id: string | null
  sender_jid: string
  sender_nick: string | null
  occupant_id: string | null
  outgoing: boolean
  body: string
  timestamp_ms: number
  edited_at_ms: number | null
  retracted: boolean
  reply_to_id: string | null
  reply_to_sender: string | null
  attachments: AttachmentRecord[]
  reactions: ReactionRecord[]
  security: MessageSecurity | null
  delivery_state: DeliveryState
  raw_xml: string | null
  extras?: MessageExtras | null
}

/** Persisted conversation record fields flattened into `ConversationSummary` (wire format: snake_case). */
export interface ConversationRecord {
  account_jid: string
  jid: string
  kind: ConversationKind
  name: string | null
  avatar_hash: string | null
  last_message_id: string | null
  last_message_preview: string | null
  last_message_at: number | null
  unread_count: number
  mention_count: number
  pinned: boolean
  muted: boolean
  archived: boolean
  room_require_openpgp: boolean
  draft_text: string | null
}

/** Enriched conversation summary (`#[serde(flatten)]` record + camelCase live metadata). */
export interface ConversationSummary extends ConversationRecord {
  isPqcPinned: boolean
  peerHasPqc: boolean
  subject?: string
  occupantCount: number
  notifyLevel?: string
  forcedPlaintext?: boolean
}

/** Persisted XMPP roster contact entry (wire format: snake_case). */
export interface RosterEntry {
  jid: string
  name: string | null
  subscription: RosterSubscription
  ask_subscribe: boolean
  groups: string[]
  avatar_hash: string | null
}

/** Persisted XEP-0402 MUC bookmark entry (wire format: snake_case). */
export interface MucBookmarkRecord {
  room_jid: string
  name: string | null
  nick: string | null
  autojoin: boolean
  password: string | null
  notify_level: string | null
}

/** XEP-0333 / XEP-0490 per-conversation read marker watermark (wire format: snake_case). */
export interface ReadMarkerRecord {
  account_jid: string
  conversation_jid: string
  last_read_stanza_id: string
  last_read_at_ms: number
}

/** OS / desktop notification payload emitted on new incoming unread messages. */
export interface NotificationPayload {
  accountJid: string
  conversationJid: string
  conversationKind?: ConversationKind
  messageId: string
  title: string
  body: string
  sender: string
  isEncrypted: boolean
  isPqc: boolean
  unreadTotal: number
  timestampMs: number
}

export interface FastTokenSnapshot {
  mechanism: string
  token: string
  expiry?: string | null
  userAgentId?: string | null
}

/** Complete serializable hydration state for one account. */
export interface AccountSnapshot {
  accountJid: string
  boundJid?: string
  status: ConnectionStatus
  connectionSecurity?: ConnectionSecurity | null
  conversations: ConversationSummary[]
  recentMessages: Record<string, MessageRecord[]>
  roster: RosterEntry[]
  bookmarks: MucBookmarkRecord[]
  blockedJids: string[]
  openpgp: OpenPgpAccountStatus
  peerKeys: Record<string, PeerKeySummary[]>
  unreadTotal: number
  ownNickname?: string
  ownAvatarHash?: string
  ownPresenceShow?: string
  ownPresenceStatus?: string
  serverFeatures?: string[]
  uploadServiceJid?: string
  uploadMaxFileSize?: number
  uploadSupportsRetention?: boolean
  mucServiceJid?: string
  occupantsByRoom?: Record<string, MucOccupant[]>
  joinedMucs?: Record<string, string>
  joiningMucs?: string[]
  contactPresences?: Record<string, ContactResourcePresence[]>
  ownResources?: ContactResourcePresence[]
  readMarkers?: Record<string, string>
  pendingSubscriptions?: string[]
  pendingInvitations?: MucInvitationRecord[]
  ignoredUsers?: string[]
  fastToken?: FastTokenSnapshot | null
}

/** Complete multi-account UI hydration snapshot enabling instant WebView / PWA rehydration. */
export interface UiSnapshot {
  generatedAtMs: number
  accounts: AccountSnapshot[]
  unreadTotal: number
}

export interface SavedMessageItem {
  itemId: string
  stamp: string
  from: string
  to?: string
  body: string
  messageId?: string
  encrypted: boolean
  sealed: boolean
  msgType?: string
  sentAtMs?: number
  stanzaId?: string
  originId?: string
  occupantId?: string
  unverified?: boolean
}

export interface CachedAvatarEntry {
  jid?: string
  id?: string | null
  hash?: string | null
  mediaType?: string | null
  media_type?: string | null
  dataBase64?: string | null
  data_base64?: string | null
  dataUrl?: string | null
  data_url?: string | null
}

export interface GetCachedAvatarsResponse {
  avatars: Record<string, CachedAvatarEntry | null>
  cachedMisses?: string[]
}

export interface UploadFileResult {
  url: string
  aesgcmUrl?: string
  filename: string
  mediaType: string
  size: number
  encrypted: boolean
  pendingPutUrl?: string
  pendingPutHeaders?: Record<string, string>
  pendingPayloadBase64?: string
}

export interface PinnedConversationItem {
  jid: string
  type: 'chat' | 'room'
}

export interface FetchPinnedConversationsResponse {
  status: 'ok' | 'absent' | 'refused' | 'unavailable'
  found: boolean
  items: PinnedConversationItem[]
  condition?: string
}

export interface PublishPinnedConversationsResponse {
  published: boolean
  refused?: boolean
  condition?: string
}

export interface UploadSlotResponse {
  putUrl: string
  getUrl: string
  headers?: Record<string, string>
  uploadServiceJid?: string
  appliedRetentionSeconds?: number
}

export interface ServerPublishedKeyEntry {
  fingerprint: string
  date?: string | null
  is_v6?: boolean
  isLocalPrimary?: boolean
  dataNodePresent?: boolean
  createdAt?: string | null
  version?: number | null
  primaryAlgorithm?: string | null
  encryptionAlgorithms?: string[] | null
  isPostQuantum?: boolean
}

export interface VerifyBackupCodeResult {
  primaryFingerprint: string
  fingerprints: string[]
  candidates?: PublicKeyInfo[]
  packetsSha256?: string | null
  backupSha256?: string | null
}

export interface ProbeRemoteIdentityResult {
  publicKeys: ServerPublishedKeyEntry[]
  hasSecretKeyBackup: boolean
  ownKeyConflict?: OwnKeyConflictInfo | null
  backupSha256?: string | null
  packetsSha256?: string | null
}

export interface ArchivingPreferencesResponse {
  defaultPolicy?: string
  default_policy?: string
  always: string[]
  never: string[]
}

export interface LastActivityResponse {
  seconds: number
  status?: string | null
}

export interface EntityTimeResponse {
  tzo: string
  utc: string
}

export interface DiscoIdentity {
  category: string
  type?: string
  identity_type?: string
  name?: string | null
}

export interface DiscoInfoResponse {
  identities: DiscoIdentity[]
  features: string[]
  extensions?: unknown[]
}

export interface RoomInfoResponse {
  roomJid: string
  name?: string | null
  identities: DiscoIdentity[]
  features: string[]
  extensions?: unknown[]
}

export interface BrowsePublicRoomsResponse {
  serviceJid: string
  rooms: Array<{ jid: string; name?: string | null; node?: string | null }>
}

export interface MucAffiliationItem {
  jid?: string | null
  nick?: string | null
  affiliation?: MucAffiliation | null
  role?: MucRole | null
  reason?: string | null
}

export interface RawStanzaEntry {
  direction: 'in' | 'out' | string
  xml: string
  timestampMs: number
}

/**
 * Canonical command union matching `crates/yakyu-core/src/protocol.rs` `CoreCommand`.
 * Note: `#[serde(tag = "type", rename_all = "camelCase")]` serializes variant tags in
 * camelCase and struct-variant fields in snake_case.
 * Plaintext chat-history export is intentionally omitted (CLI-only per `spec.yakyu_bridge`).
 */
export type CoreCommand =
  // Account lifecycle
  | { type: 'addAccount'; config: AccountConfig }
  | {
      type: 'removeAccount'
      account_jid: string
      purge_data?: boolean
      preserve_openpgp_keys?: boolean
      invalidate_fast_token?: boolean
    }
  | { type: 'connect'; account_jid: string; certificate_approval?: string }
  | { type: 'disconnect'; account_jid: string; invalidate_fast_token?: boolean }
  | { type: 'verifyConnection'; account_jid: string; force_ping?: boolean }
  | { type: 'setRawStanzaCapture'; account_jid: string; enabled: boolean }
  | {
      type: 'setPresence'
      account_jid: string
      show?: PresenceShow | null
      status?: string | null
      priority?: number | null
    }
  | { type: 'setCsi'; account_jid: string; active: boolean }
  | {
      type: 'getSnapshot'
      account_jid?: string | null
      recent_messages_limit?: number | null
    }
  | { type: 'listAccounts' }
  // Messaging
  | {
      type: 'sendMessage'
      account_jid: string
      to: string
      body: string
      is_groupchat?: boolean
      encrypt?: boolean
      reply_to?: ReplyTo | null
      reply_fallback_author?: string | null
      reply_fallback_body?: string | null
      reply_from_encrypted?: boolean
      attachments?: AttachmentRecord[]
      forwarded?: ForwardedCopyRecord | null
      references?: MessageReferenceRecord[]
      mention_all?: boolean
      thread?: string | null
      allow_pqc_downgrade?: boolean
      existing_id?: string | null
    }
  | {
      type: 'editMessage'
      account_jid: string
      to: string
      target_id: string
      new_body: string
      is_groupchat?: boolean
      encrypt?: boolean
      attachments?: AttachmentRecord[]
      references?: MessageReferenceRecord[]
      forwarded?: ForwardedCopyRecord | null
    }
  | {
      type: 'retractMessage'
      account_jid: string
      to: string
      target_id: string
      is_groupchat?: boolean
      encrypt?: boolean
    }
  | {
      type: 'sendReaction'
      account_jid: string
      to: string
      target_id: string
      emojis: string[]
      is_groupchat?: boolean
      encrypt?: boolean
    }
  | {
      type: 'sendChatState'
      account_jid: string
      to: string
      state: ChatState
      is_groupchat?: boolean
    }
  | {
      type: 'markDisplayed'
      account_jid: string
      conversation_jid: string
      stanza_id: string
      is_groupchat?: boolean
    }
  | {
      type: 'sendRoomReadMarker'
      account_jid: string
      room_jid: string
      stanza_id: string
    }
  | {
      type: 'loadMessages'
      account_jid: string
      conversation_jid: string
      before_timestamp_ms?: number | null
      before_id?: string | null
      limit?: number
    }
  | {
      type: 'searchMessages'
      account_jid: string
      query: string
      conversation_jid?: string | null
      limit?: number
    }
  | {
      type: 'fetchMam'
      account_jid: string
      archive_jid?: string | null
      with?: string | null
      start?: string | null
      end?: string | null
      before?: string | null
      after?: string | null
      max?: number | null
    }
  | {
      type: 'deleteConversation'
      account_jid: string
      conversation_jid: string
    }
  // Roster & Blocking & Profile
  | { type: 'refreshRoster'; account_jid: string }
  | {
      type: 'addContact'
      account_jid: string
      jid: string
      name?: string | null
      groups?: string[]
    }
  | { type: 'removeContact'; account_jid: string; jid: string }
  | {
      type: 'respondSubscription'
      account_jid: string
      jid: string
      approve: boolean
    }
  | { type: 'blockJid'; account_jid: string; jid: string }
  | { type: 'unblockJid'; account_jid: string; jid: string }
  | {
      type: 'fetchAvatar'
      account_jid: string
      jid: string
      cache_only?: boolean
      force?: boolean
    }
  | {
      type: 'getCachedAvatars'
      account_jid: string
      jids?: string[]
    }
  | {
      type: 'fetchAvatarsBatch'
      account_jid: string
      jids: string[]
      force?: boolean
    }
  | { type: 'fetchVcard'; account_jid: string; jid: string }
  // MUC
  | {
      type: 'joinMuc'
      account_jid: string
      room_jid: string
      nick: string
      password?: string | null
      max_stanzas?: number | null
    }
  | {
      type: 'leaveMuc'
      account_jid: string
      room_jid: string
      status?: string | null
    }
  | {
      type: 'sendMucWhisper'
      account_jid: string
      room_jid: string
      nick: string
      body: string
      attachments?: AttachmentRecord[]
    }
  | {
      type: 'sendWhisperChatState'
      account_jid: string
      room_jid: string
      nick: string
      state: ChatState
    }
  | {
      type: 'declineMucInvitation'
      account_jid: string
      room_jid: string
    }
  | {
      type: 'setMucSubject'
      account_jid: string
      room_jid: string
      subject: string
    }
  | {
      type: 'moderateMessage'
      account_jid: string
      room_jid: string
      stanza_id: string
      reason?: string | null
    }
  | { type: 'listBookmarks'; account_jid: string; cache_only?: boolean }
  | {
      type: 'saveBookmark'
      account_jid: string
      bookmark: MucBookmarkRecord
    }
  | { type: 'removeBookmark'; account_jid: string; room_jid: string }
  // OpenPGP, Trust & Backup
  | { type: 'getOpenPgpStatus'; account_jid: string }
  | {
      type: 'generateOrUpgradeKey'
      account_jid: string
      profile?: KeyProfile
      publish?: boolean
      passphrase?: string
    }
  | {
      type: 'rotateEncryptionSubkey'
      account_jid: string
      publish?: boolean
    }
  | { type: 'publishPublicKey'; account_jid: string }
  | { type: 'discoverPeerKeys'; account_jid: string; peer_jid: string }
  | { type: 'exportPublicKey'; account_jid: string }
  | {
      type: 'importSecretKey'
      account_jid: string
      armored: string
      passphrase?: string
      as_secondary?: boolean
    }
  | {
      type: 'createBackup'
      account_jid: string
      passphrase: string
      use_aead?: boolean
      destination?: BackupDestination
    }
  | {
      type: 'restoreBackup'
      account_jid: string
      passphrase: string
      source: BackupSource
    }
  | {
      type: 'setKeyTrust'
      account_jid: string
      peer_jid: string
      fingerprint: string
      trust: TrustAction
    }
  | {
      type: 'getTrustState'
      account_jid: string
      peer_jid?: string | null
    }
  | { type: 'syncVerifications'; account_jid: string; push?: boolean }
  | { type: 'listSecondaryKeys'; account_jid: string }
  | { type: 'deleteOpenPgpIdentity'; account_jid: string }
  | { type: 'verifyBackupCode'; account_jid: string; passphrase: string; armored?: string | null }
  // Media
  | {
      type: 'uploadFile'
      account_jid: string
      upload_service_jid?: string | null
      filename: string
      content_type: string
      data_base64: string
      encrypt_aesgcm?: boolean
    }
  // Saved Messages
  | {
      type: 'saveMessage'
      account_jid: string
      conversation_jid: string
      message_id: string
      body: string
      sender: string
      encrypt?: boolean
      to?: string | null
      is_groupchat?: boolean | null
      sent_at_ms?: number | null
      stanza_id?: string | null
      origin_id?: string | null
      occupant_id?: string | null
      source_encrypted?: boolean
    }
  | { type: 'removeSavedMessage'; account_jid: string; item_id: string }
  | { type: 'listSavedMessages'; account_jid: string }
  | { type: 'fetchPinnedConversations'; account_jid: string }
  | { type: 'publishPinnedConversations'; account_jid: string; items: PinnedConversationItem[] }
  // Conversation UX
  | {
      type: 'updateConversationPrefs'
      account_jid: string
      conversation_jid: string
      pinned?: boolean | null
      muted?: boolean | null
      archived?: boolean | null
      notify_level?: string | null
      room_require_openpgp?: boolean | null
      is_groupchat?: boolean | null
    }
  | {
      type: 'setDraft'
      account_jid: string
      conversation_jid: string
      draft_text?: string | null
      is_groupchat?: boolean | null
    }
  | {
      type: 'setForcedPlaintext'
      account_jid: string
      conversation_jid: string
      forced: boolean
    }
  | {
      type: 'markConversationRead'
      account_jid: string
      conversation_jid: string
    }
  | { type: 'markAllRead'; account_jid: string }
  // Profile, Account & Server Queries
  | {
      type: 'setOwnNickname'
      account_jid: string
      nickname?: string | null
    }
  | {
      type: 'setOwnAvatar'
      account_jid: string
      data_base64: string
      content_type: string
      width?: number | null
      height?: number | null
    }
  | { type: 'clearOwnAvatar'; account_jid: string }
  | {
      type: 'setOwnVcard'
      account_jid: string
      full_name?: string | null
      nickname?: string | null
      note?: string | null
      email?: string | null
      org?: string | null
      country?: string | null
    }
  | {
      type: 'changePassword'
      account_jid: string
      new_password: string
    }
  | { type: 'getArchivingPreferences'; account_jid: string }
  | {
      type: 'setArchivingPreferences'
      account_jid: string
      default_policy: string
      always?: string[]
      never?: string[]
    }
  | {
      type: 'queryLastActivity'
      account_jid: string
      target_jid: string
    }
  | {
      type: 'queryEntityTime'
      account_jid: string
      target_jid: string
    }
  | {
      type: 'queryDiscoInfo'
      account_jid: string
      target_jid: string
      node?: string | null
    }
  | {
      type: 'renameContact'
      account_jid: string
      jid: string
      name?: string | null
      groups?: string[]
    }
  // Large Uploads, Link Previews, Polls & Raw Console
  | {
      type: 'requestUploadSlot'
      account_jid: string
      filename: string
      size: number
      content_type: string
      upload_service_jid?: string | null
      suggested_retention_seconds?: number | null
    }
  | {
      type: 'sendLinkPreview'
      account_jid: string
      to: string
      target_id: string
      url: string
      title?: string | null
      description?: string | null
      image_url?: string | null
      site_name?: string | null
      is_groupchat?: boolean
      encrypt?: boolean
    }
  | {
      type: 'sendPoll'
      account_jid: string
      to: string
      question: string
      options: string[]
      multiple?: boolean
      is_groupchat?: boolean
      description?: string | null
      deadline?: string | null
      hide_results?: boolean
      custom_emojis?: string[]
    }
  | {
      type: 'votePoll'
      account_jid: string
      to: string
      poll_id: string
      option_ids: string[]
      is_groupchat?: boolean
    }
  | {
      type: 'closePoll'
      account_jid: string
      to: string
      poll_id: string
      is_groupchat?: boolean
    }
  | {
      type: 'sendRawXml'
      account_jid: string
      xml: string
    }
  | {
      type: 'sendRawIq'
      account_jid: string
      iq_xml: string
    }
  | {
      type: 'sendRawIqs'
      account_jid: string
      iq_xmls: string[]
      timeout_ms?: number
    }
  // OpenPGP Full UI Lifecycle
  | {
      type: 'unlockOpenPgp'
      account_jid: string
      passphrase: string
    }
  | { type: 'lockOpenPgp'; account_jid: string }
  | { type: 'resealTrustState'; account_jid: string }
  | {
      type: 'rotatePrimaryKey'
      account_jid: string
      profile?: KeyProfile | null
      publish?: boolean
    }
  | {
      type: 'removeSecondaryKey'
      account_jid: string
      fingerprint: string
    }
  | {
      type: 'promoteSecondaryKey'
      account_jid: string
      fingerprint: string
      publish?: boolean
    }
  | {
      type: 'exportSecretKey'
      account_jid: string
      fingerprint?: string | null
      passphrase: string
    }
  | { type: 'listServerPublishedKeys'; account_jid: string }
  | {
      type: 'retractServerPublishedKey'
      account_jid: string
      fingerprint: string
    }
  | { type: 'probeRemoteIdentity'; account_jid: string }
  | {
      type: 'resolveOwnKeyConflict'
      account_jid: string
      strategy: 'overwriteServer' | 'importFromServer' | string
      passphrase?: string | null
    }
  | {
      type: 'importLegacyTrustState'
      account_jid: string
      trust_records_json?: string
      trust_seal_json?: string
      trust_seal_written?: boolean
    }
  // MUC Management, Moderation & Ignored Users
  | {
      type: 'createRoom'
      account_jid: string
      room_jid: string
      nick: string
      name?: string | null
      members_only?: boolean
      persistent?: boolean
      is_public?: boolean | null
      allow_invites?: boolean
    }
  | {
      type: 'destroyRoom'
      account_jid: string
      room_jid: string
      reason?: string | null
    }
  | {
      type: 'getRoomInfo'
      account_jid: string
      room_jid: string
    }
  | {
      type: 'browsePublicRooms'
      account_jid: string
      service_jid?: string | null
    }
  | {
      type: 'inviteToRoom'
      account_jid: string
      room_jid: string
      invitee_jid: string
      reason?: string | null
      password?: string | null
      is_quick_chat?: boolean
    }
  | {
      type: 'changeMucNick'
      account_jid: string
      room_jid: string
      new_nick: string
    }
  | {
      type: 'setMucAffiliation'
      account_jid: string
      room_jid: string
      target_jid: string
      affiliation: MucAffiliation | string
      reason?: string | null
    }
  | {
      type: 'setMucRole'
      account_jid: string
      room_jid: string
      nick: string
      role: MucRole | string
      reason?: string | null
    }
  | {
      type: 'queryMucAffiliations'
      account_jid: string
      room_jid: string
      affiliation: MucAffiliation | string
    }
  | { type: 'getIgnoredUsers'; account_jid: string }
  | {
      type: 'setIgnoredUsers'
      account_jid: string
      jids: string[]
    }

/**
 * Incremental runtime events matching `crates/yakyu-core/src/protocol.rs` `CoreEvent`.
 * Note: `Notification(NotificationPayload)` flattens its camelCase fields under `type: 'notification'`.
 */
export type CoreEvent =
  | {
      type: 'connectionChanged'
      account_jid: string
      status: ConnectionStatus
      bound_jid?: string
      fast_token?: FastTokenSnapshot | null
      connection_security?: ConnectionSecurity | null
    }
  | { type: 'snapshotReady'; snapshot: UiSnapshot }
  | { type: 'workerRestarted' }
  | {
      type: 'messageReceived'
      account_jid: string
      message: MessageRecord
      from_archive?: boolean
    }
  | {
      type: 'messageUpdated'
      account_jid: string
      conversation_jid: string
      message: MessageRecord
      from_archive?: boolean
    }
  | {
      type: 'messageDeleted'
      account_jid: string
      conversation_jid: string
      message_id: string
    }
  | { type: 'messageSent'; account_jid: string; message: MessageRecord }
  | {
      type: 'chatStateReceived'
      account_jid: string
      conversation_jid: string
      sender_jid: string
      state: ChatState
    }
  | {
      type: 'receiptReceived'
      account_jid: string
      conversation_jid: string
      message_id: string
    }
  | {
      type: 'readMarkerUpdated'
      account_jid: string
      marker: ReadMarkerRecord
    }
  | {
      type: 'conversationUpdated'
      account_jid: string
      conversation: ConversationSummary
    }
  | { type: 'rosterUpdated'; account_jid: string; roster: RosterEntry[] }
  | {
      type: 'presenceUpdated'
      account_jid: string
      from: string
      presence_type: PresenceType
      show?: PresenceShow
      status?: string
      priority?: number
      idle_since?: string
    }
  | { type: 'mucJoining'; account_jid: string; room_jid: string; nick: string }
  | { type: 'mucJoined'; account_jid: string; room_jid: string; nick: string }
  | { type: 'mucOccupantUpdated'; account_jid: string; occupant: MucOccupant }
  | {
      type: 'mucModerated'
      account_jid: string
      room_jid: string
      target_id: string
      moderated_by?: string
      reason?: string
    }
  | {
      type: 'bookmarksUpdated'
      account_jid: string
      bookmarks: MucBookmarkRecord[]
    }
  | {
      type: 'blockingUpdated'
      account_jid: string
      blocked_jids: string[]
    }
  | {
      type: 'openPgpStatusChanged'
      account_jid: string
      status: OpenPgpAccountStatus
    }
  | {
      type: 'peerKeysUpdated'
      account_jid: string
      peer_jid: string
      keys: PeerKeySummary[]
    }
  | {
      type: 'trustStateChanged'
      account_jid: string
      verdict: TrustStateVerdict
      peer_jid?: string
    }
  | ({ type: 'notification' } & NotificationPayload)
  | {
      type: 'subscriptionRequested'
      account_jid: string
      from: string
    }
  | {
      type: 'mucInvitationReceived'
      account_jid: string
      invitation: MucInvitationRecord
    }
  | {
      type: 'mucVoiceRequestReceived'
      account_jid: string
      room_jid: string
      request_id: string
      user_jid: string
      user_nick: string
      role: string
    }
  | {
      type: 'mucSubjectChanged'
      account_jid: string
      room_jid: string
      subject: string
      from?: string
    }
  | {
      type: 'mucLeft'
      account_jid: string
      room_jid: string
    }
  | {
      type: 'ignoredUsersUpdated'
      account_jid: string
      jids: string[]
    }
  | {
      type: 'savedMessagesUpdated'
      account_jid: string
      upserts?: SavedMessageItem[]
      removed_ids?: string[]
    }
  | {
      type: 'pinnedConversationsUpdated'
      account_jid: string
      items?: PinnedConversationItem[]
    }
  | {
      type: 'serverCapabilitiesUpdated'
      account_jid: string
      server_features: string[]
      upload_service_jid?: string
      upload_max_file_size?: number
      upload_supports_retention?: boolean
      muc_service_jid?: string
    }
  | {
      type: 'rawStanza'
      account_jid: string
      direction: string
      xml: string
      timestamp_ms: number
    }
  | {
      type: 'error'
      account_jid?: string
      code: string
      message: string
    }

export interface AddAccountWasmResult {
  accountJid: string
  storage: string
  hasLegacyKeySlot: boolean
}

export interface WasmBridgeVersion {
  version: string
  capabilities: string[]
}

export interface TauriIdleStatus {
  idleTimeoutSecs: number
  webviewAlive: boolean
  residentAccounts: number
  unreadTotal: number
}

export type TauriWebviewReadyResponse = TauriIdleStatus

/** Structured error thrown by `TauriCoreBridge` and `WasmWorkerCoreBridge`. */
export class CoreBridgeError extends Error {
  readonly code: string
  override readonly cause?: unknown

  constructor(code: string, message: string, cause?: unknown) {
    super(message)
    this.name = 'CoreBridgeError'
    this.code = code
    this.cause = cause
  }
}

/** Normalize raw Tauri IPC strings, WASM JSON error payloads, or JS Errors into `CoreBridgeError`. */
export function parseCoreBridgeError(err: unknown, fallbackCode = 'bridge_error'): CoreBridgeError {
  if (err instanceof CoreBridgeError) {
    return err
  }
  if (typeof err === 'string') {
    const trimmed = err.trim()
    if (trimmed.startsWith('{')) {
      try {
        const parsed = JSON.parse(trimmed) as { code?: unknown; message?: unknown }
        if (typeof parsed.code === 'string' && typeof parsed.message === 'string') {
          return new CoreBridgeError(parsed.code, parsed.message, err)
        }
      } catch {
        // Fall through to plain-string error.
      }
    }
    return new CoreBridgeError(fallbackCode, err, err)
  }
  if (err && typeof err === 'object') {
    const record = err as { code?: unknown; message?: unknown }
    if (typeof record.code === 'string' && typeof record.message === 'string') {
      return new CoreBridgeError(record.code, record.message, err)
    }
    if (typeof record.message === 'string') {
      return parseCoreBridgeError(record.message, fallbackCode)
    }
  }
  return new CoreBridgeError(fallbackCode, String(err), err)
}

/** Unified frontend bridge interface implemented identically by Tauri IPC and Web/PWA WASM Worker. */
export interface CoreBridge {
  readonly kind: 'tauri' | 'wasm-worker'
  init(): Promise<void>
  dispatch<T = unknown>(command: CoreCommand): Promise<T>
  getSnapshot(accountJid?: string): Promise<UiSnapshot>
  subscribe(listener: (event: CoreEvent) => void): () => void
  dispose(): void
}

/** RPC requests sent from the main thread to the dedicated WASM Core Web Worker. */
export type WorkerRpcRequest =
  | { kind: 'request'; id: string; op: 'init'; wasmModuleUrl?: string }
  | {
      kind: 'request'
      id: string
      op: 'addAccount'
      config: AccountConfig
      useIndexedDb?: boolean
    }
  | { kind: 'request'; id: string; op: 'connectAccount'; accountJid: string }
  | { kind: 'request'; id: string; op: 'dispatch'; command: CoreCommand }
  | { kind: 'request'; id: string; op: 'snapshot'; accountJid?: string }
  | {
      kind: 'request'
      id: string
      op: 'readLegacyKeySlot'
      dbName: string
      storeName: string
      key: string
    }
  | {
      kind: 'request'
      id: string
      op: 'verifyExclusiveTskUid'
      armored: string
      expectedUid: string
    }
  | { kind: 'request'; id: string; op: 'dispose' }

/** Correlated RPC responses sent from the WASM Core Web Worker back to the main thread. */
export type WorkerRpcResponse =
  | { kind: 'response'; id: string; ok: true; result: unknown }
  | { kind: 'response'; id: string; ok: false; code: string; message: string }

/** Push event envelope emitted from the WASM Core Web Worker to the main thread. */
export type WorkerEventEnvelope =
  | { kind: 'event'; eventJson: string }
  | { kind: 'event'; event: CoreEvent }

export type WorkerMessageToMain = WorkerRpcResponse | WorkerEventEnvelope
