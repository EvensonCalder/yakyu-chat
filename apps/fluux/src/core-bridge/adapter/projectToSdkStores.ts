// @scope.file fluux.core_bridge.adapter.project_to_sdk_stores
// @hash sha256:57724aeb4b1a88c1
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.types sha256:5bf56c8b3a2a2404
// @ref default fluux.core_bridge.hydrate sha256:937ea5eb2872c794
// @ref default sdk.stores.sdk_stores sha256:d9849331b45ba3b6
// @ref default sdk.stores.ignore_store sha256:8f4c4896b2649d74
// @ref default sdk.utils.message_cache sha256:ed33eca78c922179
// @ref default sdk.core.modules.transport_errors sha256:b166308f4ea791cb
// @ref default sdk.stores.shared.read_pointer sha256:5bb0bab3025acf4a
// Pure projection functions translating `yakyu-core` `AccountSnapshot` payloads and incremental `CoreEvent`s into vanilla Zustand `SDKStores` so existing React components render seamlessly on top of the Rust core without rewriting UI views.

import { advance as advanceReadPointer, classifyConnectionError, isMessageFromIgnoredUser, withArchiveId } from '@fluux/sdk'
import type {
  ConnectionErrorKind,
  ConnectionMethod,
  ConnectionSecurity,
  ConnectionStatus as SdkConnectionStatus,
  Contact,
  Conversation,
  FileAttachment,
  FileEncryption,
  ForwardedCopy,
  Hat,
  LinkPreview,
  MentionReference,
  Message as SdkMessage,
  MessageReference,
  MessageSecurityContext,
  PollClosedData,
  PollData,
  PresenceShow,
  PresenceStatus,
  ReadPointer,
  ResourcePresence,
  Room,
  RoomAffiliation,
  RoomMessage as SdkRoomMessage,
  RoomOccupant,
  RoomRole,
  SavedMessage,
} from '@fluux/sdk'
import type { XMPPClient } from '@fluux/sdk/core'
import { deleteMessage, isMessageCacheAvailable, saveMessagesForScope } from '@fluux/sdk/cache'
import { OUTER_SIGNATURE_NOTE as OPENPGP_UI_OUTER_SIGNATURE_NOTE } from '@fluux/openpgp-plugin'

export type SDKStores = XMPPClient['sdkStores']
import { OUTER_SIGNATURE_NOTE as CORE_OUTER_SIGNATURE_NOTE } from '../hydrate'
import type {
  AccountSnapshot,
  AttachmentRecord,
  ConnectionStatus as CoreConnectionStatus,
  ContactResourcePresence,
  ConversationSummary,
  CoreEvent,
  ForwardedCopyRecord,
  LinkPreviewRecord,
  MessageExtras,
  MessageRecord,
  MessageReferenceRecord,
  MessageSecurity,
  MucBookmarkRecord,
  MucOccupant,
  ReactionRecord,
  RosterEntry,
  SavedMessageItem,
} from '../types'

const GLOBAL_IGNORE_SCOPE = '*'
const VALID_PRESENCE_SHOWS = new Set<PresenceShow>(['chat', 'away', 'xa', 'dnd'])

const PRESENCE_SHOW_RANK: Record<string, number> = {
  chat: 0,
  '': 1,
  away: 2,
  xa: 3,
  dnd: 4,
}

function presenceStatusFromShow(show?: PresenceShow | null): PresenceStatus {
  switch (show) {
    case 'away':
    case 'xa':
      return 'away'
    case 'dnd':
      return 'dnd'
    default:
      return 'online'
  }
}

function aggregateContactResources(resources: Map<string, ResourcePresence>): {
  presence: PresenceStatus
  statusMessage?: string
  lastInteraction?: Date
} {
  if (resources.size === 0) return { presence: 'offline' }
  let best: ResourcePresence | null = null
  for (const res of resources.values()) {
    if (!best) {
      best = res
      continue
    }
    if (res.priority > best.priority) {
      best = res
    } else if (res.priority === best.priority) {
      const rankRes = PRESENCE_SHOW_RANK[res.show ?? ''] ?? 1
      const rankBest = PRESENCE_SHOW_RANK[best.show ?? ''] ?? 1
      if (rankRes < rankBest) best = res
    }
  }
  return {
    presence: presenceStatusFromShow(best!.show),
    statusMessage: best!.status,
    lastInteraction: best!.lastInteraction,
  }
}

function applySnapshotContactPresences(
  contacts: Contact[],
  contactPresences: Record<string, ContactResourcePresence[]>,
  accountJid: string,
): void {
  const byJid = new Map<string, Contact>()
  for (const c of contacts) {
    byJid.set(c.jid, c)
  }
  for (const [contactJid, resources] of Object.entries(contactPresences)) {
    const bareContact = bareJid(contactJid)
    if (!bareContact || bareContact === accountJid) continue
    const contact = byJid.get(bareContact)
    if (!contact) continue
    let resMap = contact.resources ? new Map(contact.resources) : new Map<string, ResourcePresence>()
    let errored = false
    for (const res of resources) {
      const resKey = res.resource || ''
      if (res.presenceType === 'available') {
        errored = false
        contact.presenceError = undefined
        resMap.set(resKey, {
          show: res.show ?? null,
          priority: res.priority ?? 0,
          status: res.status,
          lastInteraction: parseOptionalDate(res.lastInteraction),
        })
      } else if (res.presenceType === 'unavailable') {
        resMap.delete(resKey)
      } else if (res.presenceType === 'error') {
        errored = true
        resMap = new Map()
        contact.presence = 'offline'
        contact.presenceError = res.status || 'Presence error'
        contact.resources = undefined
        contact.statusMessage = undefined
        contact.lastInteraction = undefined
      }
    }
    if (!errored) {
      const agg = aggregateContactResources(resMap)
      contact.presence = agg.presence
      contact.statusMessage = agg.statusMessage
      contact.lastInteraction = agg.lastInteraction
      contact.resources = resMap.size > 0 ? resMap : undefined
    }
  }
}

function fnv1aHash(str: string): number {
  let hash = 0x811c9dc5
  for (let i = 0; i < str.length; i++) {
    hash ^= str.charCodeAt(i)
    hash = Math.imul(hash, 0x01000193)
  }
  return hash >>> 0
}

export function computeMessagesCacheSignature(msgs: readonly (SdkMessage | SdkRoomMessage)[]): string {
  if (msgs.length === 0) return '0'
  const parts: string[] = [String(msgs.length)]
  for (let i = 0; i < msgs.length; i++) {
    const m = msgs[i]
    let rxCount = 0
    if (m.reactions) {
      for (const senders of Object.values(m.reactions)) {
        rxCount += senders.length
      }
    }
    parts.push(
      `${m.id}|${m.stanzaId ?? ''}|${m.timestamp.getTime()}|${fnv1aHash(m.body)}|${m.isEdited ? 1 : 0}|${m.isRetracted ? 1 : 0}|${m.securityContext?.trust ?? ''}|${m.contentAvailability?.state ?? ''}|${rxCount}`,
    )
  }
  return parts.join(';')
}

function sameReactionsMap(
  a: Record<string, string[]> | undefined,
  b: Record<string, string[]> | undefined,
): boolean {
  if (a === b) return true
  const aKeys = a ? Object.keys(a) : []
  const bKeys = b ? Object.keys(b) : []
  if (aKeys.length !== bKeys.length) return false
  for (const key of aKeys) {
    const aSenders = a?.[key]
    const bSenders = b?.[key]
    if (!aSenders || !bSenders || aSenders.length !== bSenders.length) return false
    for (let i = 0; i < aSenders.length; i++) {
      if (aSenders[i] !== bSenders[i]) return false
    }
  }
  return true
}

function sameAttachment(
  a: FileAttachment | undefined,
  b: FileAttachment | undefined,
): boolean {
  if (a === b) return true
  if (!a || !b) return false
  return (
    a.url === b.url &&
    a.name === b.name &&
    a.mediaType === b.mediaType &&
    a.size === b.size
  )
}

function sameContentAvailability(
  a: SdkMessage['contentAvailability'],
  b: SdkMessage['contentAvailability'],
): boolean {
  if (a === b) return true
  if (!a || !b) return false
  if (a.state !== b.state) return false
  if (a.state === 'failed' && b.state === 'failed') {
    return a.reason === b.reason
  }
  return true
}

function sameStringArrays(a?: readonly string[], b?: readonly string[]): boolean {
  if (a === b) return true
  if (!a || !b) return (a?.length ?? 0) === 0 && (b?.length ?? 0) === 0
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false
  }
  return true
}

function sameConnectionSecurity(
  a: ConnectionSecurity | null,
  b: ConnectionSecurity | null,
): boolean {
  if (a === b) return true
  if (!a || !b) return false
  if (a.status !== b.status) return false
  if (a.status === 'disconnected' || b.status === 'disconnected') return true
  if (
    a.route !== b.route ||
    a.identity !== b.identity ||
    a.version?.id !== b.version?.id ||
    a.version?.name !== b.version?.name ||
    a.group?.id !== b.group?.id ||
    a.group?.name !== b.group?.name ||
    a.suite?.id !== b.suite?.id ||
    a.suite?.name !== b.suite?.name ||
    a.obsolete.length !== b.obsolete.length
  ) {
    return false
  }
  for (let i = 0; i < a.obsolete.length; i++) {
    const ao = a.obsolete[i]
    const bo = b.obsolete[i]
    if (ao.id !== bo.id || ao.kind !== bo.kind || ao.reason !== bo.reason) return false
  }
  return true
}

function sameOwnResources(
  a: Map<string, ResourcePresence>,
  b: Map<string, ResourcePresence>,
): boolean {
  if (a === b) return true
  if (a.size !== b.size) return false
  for (const [res, av] of a) {
    const bv = b.get(res)
    if (!bv) return false
    if (
      av.show !== bv.show ||
      av.status !== bv.status ||
      av.priority !== bv.priority ||
      av.client !== bv.client ||
      av.lastInteraction?.getTime() !== bv.lastInteraction?.getTime()
    ) {
      return false
    }
  }
  return true
}

type ComparableProjectedMessage = Omit<SdkMessage, 'type'> & {
  type?: unknown
  senderNickname?: string
  senderJid?: string
  occupantId?: string
  isPrivate?: boolean
  isModerated?: boolean
  moderationReason?: string
  thread?: string
  poll?: unknown
  pollClosed?: unknown
  forwarded?: unknown
  originalBody?: string
  isMention?: boolean
  isMentionAll?: boolean
  noStyling?: boolean
  linkPreview?: unknown
  references?: unknown
}

/**
 * Lossless structural equality check for projected message arrays so background
 * snapshot refreshes and post-activation hydrations skip replacing unchanged
 * array references (eliminating redundant React renders and virtualizer flashes).
 */
export function areProjectedMessageListsEquivalent(
  a: readonly (SdkMessage | SdkRoomMessage)[],
  b: readonly (SdkMessage | SdkRoomMessage)[],
): boolean {
  if (a === b) return true
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) {
    const x = a[i] as unknown as ComparableProjectedMessage
    const y = b[i] as unknown as ComparableProjectedMessage
    if (x === y) continue
    if (
      x.id !== y.id ||
      x.stanzaId !== y.stanzaId ||
      x.originId !== y.originId ||
      x.body !== y.body ||
      x.originalBody !== y.originalBody ||
      x.timestamp.getTime() !== y.timestamp.getTime() ||
      x.from !== y.from ||
      x.isOutgoing !== y.isOutgoing ||
      x.isEdited !== y.isEdited ||
      x.isRetracted !== y.isRetracted ||
      x.isMention !== y.isMention ||
      x.isMentionAll !== y.isMentionAll ||
      x.noStyling !== y.noStyling ||
      x.deliveryError?.condition !== y.deliveryError?.condition ||
      x.deliveryError?.text !== y.deliveryError?.text ||
      x.senderNickname !== y.senderNickname ||
      x.senderJid !== y.senderJid ||
      x.occupantId !== y.occupantId ||
      x.isPrivate !== y.isPrivate ||
      x.isModerated !== y.isModerated ||
      x.moderationReason !== y.moderationReason ||
      x.thread !== y.thread ||
      x.securityContext?.trust !== y.securityContext?.trust ||
      x.securityContext?.protocolId !== y.securityContext?.protocolId ||
      x.securityContext?.failureReason !== y.securityContext?.failureReason ||
      x.securityContext?.fingerprint !== y.securityContext?.fingerprint ||
      !sameStringArrays(x.securityContext?.notes, y.securityContext?.notes) ||
      !sameContentAvailability(x.contentAvailability, y.contentAvailability) ||
      x.replyTo?.id !== y.replyTo?.id ||
      x.replyTo?.to !== y.replyTo?.to ||
      x.replyTo?.fallbackBody !== y.replyTo?.fallbackBody ||
      !sameAttachment(x.attachment, y.attachment) ||
      !sameReactionsMap(x.reactions, y.reactions)
    ) {
      return false
    }
    if (x.linkPreview !== y.linkPreview && JSON.stringify(x.linkPreview) !== JSON.stringify(y.linkPreview)) {
      return false
    }
    if (x.references !== y.references && JSON.stringify(x.references) !== JSON.stringify(y.references)) {
      return false
    }
    if (x.poll !== y.poll && JSON.stringify(x.poll) !== JSON.stringify(y.poll)) {
      return false
    }
    if (x.pollClosed !== y.pollClosed && JSON.stringify(x.pollClosed) !== JSON.stringify(y.pollClosed)) {
      return false
    }
    if (x.forwarded !== y.forwarded && JSON.stringify(x.forwarded) !== JSON.stringify(y.forwarded)) {
      return false
    }
  }
  return true
}

const savedChatSnapshotSignatures = new WeakMap<SDKStores['chat'], Map<string, string>>()
const savedRoomSnapshotSignatures = new WeakMap<SDKStores['room'], Map<string, string>>()

function getSignatureMap<K extends object>(wm: WeakMap<K, Map<string, string>>, key: K): Map<string, string> {
  let map = wm.get(key)
  if (!map) {
    map = new Map<string, string>()
    wm.set(key, map)
  }
  return map
}

/**
 * Persist fresh/healed messages loaded directly from Rust Core into the JS IndexedDB
 * message cache, deduplicated by content signature so repeated re-activations with
 * unchanged history incur zero IndexedDB write I/O.
 */
export function persistMessagesToIndexedDbCache(
  kind: 'chat' | 'room',
  accountJid: string,
  stores: SDKStores,
  targetJid: string,
  messages: readonly (SdkMessage | SdkRoomMessage)[],
): void {
  if (
    messages.length === 0 ||
    typeof isMessageCacheAvailable !== 'function' ||
    !isMessageCacheAvailable() ||
    typeof saveMessagesForScope !== 'function'
  ) {
    return
  }
  const sigMap =
    kind === 'chat'
      ? getSignatureMap(savedChatSnapshotSignatures, stores.chat)
      : getSignatureMap(savedRoomSnapshotSignatures, stores.room)
  const key = `${bareJid(accountJid)}::${bareJid(targetJid)}`
  const sig = computeMessagesCacheSignature(messages)
  if (sigMap.get(key) === sig) return
  sigMap.set(key, sig)
  if (kind === 'chat') {
    void saveMessagesForScope('chat', accountJid, messages as SdkMessage[]).catch(() => {
      if (sigMap.get(key) === sig) sigMap.delete(key)
    })
  } else {
    void saveMessagesForScope('room', accountJid, messages as SdkRoomMessage[]).catch(() => {
      if (sigMap.get(key) === sig) sigMap.delete(key)
    })
  }
}

interface LiveMucJoinTracker {
  seq: number
  roomSeq: Map<string, number>
  roomJoinAt: Map<string, number>
}

const liveMucJoinTrackers = new WeakMap<SDKStores['room'], LiveMucJoinTracker>()

function getOrCreateLiveMucJoinTracker(roomStore: SDKStores['room']): LiveMucJoinTracker {
  let tracker = liveMucJoinTrackers.get(roomStore)
  if (!tracker) {
    tracker = { seq: 0, roomSeq: new Map(), roomJoinAt: new Map() }
    liveMucJoinTrackers.set(roomStore, tracker)
  }
  return tracker
}

/** Capture the monotonic live-join sequence before dispatching a `getSnapshot()` IPC. */
export function getLiveMucJoinSeq(stores: SDKStores): number {
  return liveMucJoinTrackers.get(stores.room)?.seq ?? 0
}

export interface ProjectSnapshotOptions {
  /** Monotonic live-join sequence captured before `getSnapshot()` started. */
  snapshotStartedJoinSeq?: number
  /** Snapshot generation timestamp (`UiSnapshot.generatedAtMs`) if available. */
  snapshotGeneratedAtMs?: number
}

interface PendingOccupantUpdate {
  targetAccount: string
  occupant: MucOccupant
}

interface OccupantBatchState {
  stores: SDKStores
  byRoom: Map<string, Map<string, PendingOccupantUpdate>>
  wrapFlush?: (roomJids: readonly string[], flush: () => void) => void
  timer: ReturnType<typeof setTimeout> | null
}

const occupantBatches = new WeakMap<SDKStores['room'], OccupantBatchState>()

function flushOccupantEntries(
  stores: SDKStores,
  roomEntries: Array<[string, Map<string, PendingOccupantUpdate>]>,
): void {
  const roomState = stores.room.getState()
  for (const [roomJid, byNick] of roomEntries) {
    if (byNick.size === 0) continue
    let sampleAccount = ''
    for (const entry of byNick.values()) {
      sampleAccount = entry.targetAccount
      break
    }
    if (!roomState.getRoom(roomJid)) {
      roomState.addRoom(
        buildRoomFromSummaryAndBookmark(sampleAccount, roomJid, undefined, undefined, [], [], undefined),
      )
    }
    const currentRoom = stores.room.getState().getRoom(roomJid)
    const onlineToAdd: RoomOccupant[] = []
    const offlineNicks: string[] = []
    for (const { occupant } of byNick.values()) {
      if (occupant.online) {
        const existingOcc = currentRoom?.occupants.get(occupant.nick)
        onlineToAdd.push(mapMucOccupant(occupant, existingOcc))
      } else {
        offlineNicks.push(occupant.nick)
      }
    }
    if (onlineToAdd.length > 0) {
      if (typeof roomState.batchAddOccupants === 'function') {
        roomState.batchAddOccupants(roomJid, onlineToAdd)
      } else {
        for (const occ of onlineToAdd) {
          roomState.addOccupant(roomJid, occ)
        }
      }
      const updatedRoom = stores.room.getState().getRoom(roomJid)
      if (updatedRoom) {
        const selfMatch = onlineToAdd.find(o => o.nick === updatedRoom.nickname)
        if (selfMatch) {
          roomState.updateRoom(roomJid, { selfOccupant: selfMatch })
        }
      }
    }
    for (const nick of offlineNicks) {
      roomState.removeOccupant(roomJid, nick)
    }
  }
}

/** Flush buffered `mucOccupantUpdated` events immediately (for one room or all rooms). */
export function flushPendingMucOccupants(stores: SDKStores, roomJid?: string): void {
  const batch = occupantBatches.get(stores.room)
  if (!batch || batch.byRoom.size === 0) return

  if (roomJid) {
    const clean = bareJid(roomJid)
    const entries = batch.byRoom.get(clean)
    if (!entries || entries.size === 0) return
    batch.byRoom.delete(clean)
    if (batch.byRoom.size === 0 && batch.timer !== null) {
      clearTimeout(batch.timer)
      batch.timer = null
    }
    if (batch.wrapFlush) {
      batch.wrapFlush([clean], () => flushOccupantEntries(stores, [[clean, entries]]))
    } else {
      flushOccupantEntries(stores, [[clean, entries]])
    }
    return
  }

  if (batch.timer !== null) {
    clearTimeout(batch.timer)
    batch.timer = null
  }
  const allEntries = Array.from(batch.byRoom.entries())
  batch.byRoom.clear()
  const roomJids = allEntries.map(([rid]) => rid)
  if (batch.wrapFlush) {
    batch.wrapFlush(roomJids, () => flushOccupantEntries(stores, allEntries))
  } else {
    flushOccupantEntries(stores, allEntries)
  }
}

/** Discard buffered `mucOccupantUpdated` events (e.g. on room leave, disconnect, snapshot, or teardown). */
export function clearPendingMucOccupants(stores: SDKStores, roomJid?: string): void {
  const batch = occupantBatches.get(stores.room)
  if (!batch) return
  if (roomJid) {
    batch.byRoom.delete(bareJid(roomJid))
    if (batch.byRoom.size === 0 && batch.timer !== null) {
      clearTimeout(batch.timer)
      batch.timer = null
    }
    return
  }
  if (batch.timer !== null) {
    clearTimeout(batch.timer)
    batch.timer = null
  }
  batch.byRoom.clear()
}

function samePreviewMessage(
  a: { id?: string; body?: string; timestamp?: Date } | undefined,
  b: { id?: string; body?: string; timestamp?: Date } | undefined,
): boolean {
  if (a === b) return true
  if (!a || !b) return false
  return (
    a.id === b.id &&
    a.body === b.body &&
    a.timestamp?.getTime() === b.timestamp?.getTime()
  )
}

function normalizePresenceShow(show?: string | null): PresenceShow | undefined {
  if (!show) return undefined
  return VALID_PRESENCE_SHOWS.has(show as PresenceShow) ? (show as PresenceShow) : undefined
}

function parseOptionalDate(iso?: string | null): Date | undefined {
  if (!iso) return undefined
  const ms = Date.parse(iso)
  return Number.isFinite(ms) ? new Date(ms) : undefined
}

function jidResource(jid: string): string | null {
  const idx = jid.indexOf('/')
  if (idx < 0 || idx + 1 >= jid.length) return null
  return jid.slice(idx + 1)
}

function evictRoomFromChatStore(stores: SDKStores, roomJid: string): void {
  const clean = bareJid(roomJid)
  const chatState = stores.chat.getState()
  if (!chatState.hasConversation(clean)) return
  if (typeof chatState.deleteConversation === 'function') {
    chatState.deleteConversation(clean)
  } else {
    stores.chat.setState(state => {
      if (!state.conversations.has(clean)) return state
      const nextEntities = new Map(state.conversationEntities)
      const nextConvs = new Map(state.conversations)
      const nextMeta = new Map(state.conversationMeta)
      const nextMessages = new Map(state.messages)
      const nextArchived = new Set(state.archivedConversations)
      const nextDrafts = new Map(state.drafts)
      nextEntities.delete(clean)
      nextConvs.delete(clean)
      nextMeta.delete(clean)
      nextMessages.delete(clean)
      nextArchived.delete(clean)
      nextDrafts.delete(clean)
      return {
        conversationEntities: nextEntities,
        conversations: nextConvs,
        conversationMeta: nextMeta,
        messages: nextMessages,
        archivedConversations: nextArchived,
        drafts: nextDrafts,
      }
    })
  }
}

function bareJid(jid: string): string {
  const idx = jid.indexOf('/')
  return (idx >= 0 ? jid.slice(0, idx) : jid).trim().toLowerCase()
}

function jidLocalOrBare(jid: string): string {
  const bare = bareJid(jid)
  const at = bare.indexOf('@')
  return at > 0 ? bare.slice(0, at) : bare
}

function jidDomain(jid: string): string {
  const bare = bareJid(jid)
  const at = bare.indexOf('@')
  return at >= 0 ? bare.slice(at + 1) : bare
}

function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) return null
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

function parseAesGcmFragment(aesgcmUrl: string): { httpsUrl: string; encryption?: FileEncryption } {
  if (!/^aesgcm:\/\//i.test(aesgcmUrl)) {
    return { httpsUrl: aesgcmUrl }
  }
  const hashIdx = aesgcmUrl.indexOf('#')
  const base = (hashIdx >= 0 ? aesgcmUrl.slice(0, hashIdx) : aesgcmUrl).replace(/^aesgcm:\/\//i, 'https://')
  if (hashIdx < 0) {
    return { httpsUrl: base }
  }
  const fragment = aesgcmUrl.slice(hashIdx + 1)
  // XEP-0454: 12-byte IV (24 hex) + 32-byte key (64 hex) = 88 hex chars (or legacy 16-byte IV = 96 hex chars).
  if (fragment.length === 88 || fragment.length === 96) {
    const ivHexLen = fragment.length - 64
    const iv = hexToBytes(fragment.slice(0, ivHexLen))
    const key = hexToBytes(fragment.slice(ivHexLen))
    if (iv && key) {
      return {
        httpsUrl: base,
        encryption: { cipher: 'aes-256-gcm', iv, key },
      }
    }
  }
  return { httpsUrl: base }
}

const VALID_CONNECTION_ERROR_KINDS = new Set<ConnectionErrorKind>([
  'connection-policy',
  'tls-certificate',
  'tls-other',
  'connection-refused',
  'timeout',
  'auth',
  'unknown',
])

function connectionMethodFromSecurity(
  security: ConnectionSecurity | null | undefined,
): ConnectionMethod | null {
  if (!security || security.status === 'disconnected') return null
  if (security.route === 'websocket') return 'websocket'
  if (security.route === 'direct-tls' || security.route === 'starttls') return 'proxy'
  return null
}

/**
 * Classify `yakyu-core` connection failures (structured `ConnectionError`, `CoreBridgeError`,
 * or raw Rust status detail strings) into upstream `ConnectionErrorKind` categories so
 * `LoginScreen` and `LoginErrorPanel` render the exact localized guidance.
 */
export function classifyCoreConnectionError(error: unknown): ConnectionErrorKind {
  if (
    error &&
    typeof error === 'object' &&
    'kind' in error &&
    typeof (error as { kind?: unknown }).kind === 'string' &&
    VALID_CONNECTION_ERROR_KINDS.has((error as { kind: ConnectionErrorKind }).kind)
  ) {
    return (error as { kind: ConnectionErrorKind }).kind
  }

  const sdkKind = classifyConnectionError(error)
  if (sdkKind !== 'unknown') return sdkKind

  const code =
    error && typeof error === 'object' && typeof (error as { code?: unknown }).code === 'string'
      ? (error as { code: string }).code.toLowerCase()
      : ''
  const message =
    error instanceof Error
      ? error.message
      : typeof error === 'string'
        ? error
        : error && typeof error === 'object' && typeof (error as { message?: unknown }).message === 'string'
          ? (error as { message: string }).message
          : ''
  const messageKind = message ? classifyConnectionError(message) : 'unknown'
  if (messageKind !== 'unknown') return messageKind
  const lower = message.toLowerCase()

  if (
    code === 'connection_policy' ||
    code === 'minimum_security_level' ||
    code === 'tls_policy' ||
    /minimum[\s_-]*(connection|security)[\s_-]*level|security[\s_-]*level.*not met|connection[\s_-]*policy|tls-error[:\s]+minimum-level/.test(
      lower,
    )
  ) {
    return 'connection-policy'
  }

  if (
    code === 'auth_refused' ||
    code === 'fast_proof_failed' ||
    /not-authorized|authentication failed|auth[\s_-]*refused|invalid[\s_-]*credentials|sasl.*fail|fast.*(proof|token.*fail|refused)|responder proof|server signature/.test(
      lower,
    )
  ) {
    return 'auth'
  }

  if (
    code === 'tls_certificate' ||
    /certificate|unknown issuer|self[- ]signed|invalid peer|bad certificate|not valid for name|hostname mismatch|webpki/.test(
      lower,
    )
  ) {
    return 'tls-certificate'
  }

  if (
    code === 'tls_error' ||
    /\btls\b|\bssl\b|handshake|starttls|alpn|cipher suite|protocol version/.test(lower)
  ) {
    return 'tls-other'
  }

  if (code === 'timeout' || /timed?\s*out|\btimeout\b/.test(lower)) {
    return 'timeout'
  }

  if (code === 'connection_refused' || /connection refused|econnrefused/.test(lower)) {
    return 'connection-refused'
  }

  return 'unknown'
}

/** Map `yakyu-core` tagged `ConnectionStatus` into SDK `connectionStore` status + optional error detail. */
export function mapCoreConnectionStatus(status: CoreConnectionStatus): {
  status: SdkConnectionStatus
  error: string | null
} {
  switch (status.state) {
    case 'connected':
      return { status: 'online', error: null }
    case 'connecting':
      return { status: 'connecting', error: null }
    case 'reconnecting':
      return { status: 'reconnecting', error: null }
    case 'disconnected':
      return { status: 'disconnected', error: null }
    case 'error':
      return { status: 'error', error: status.detail }
  }
}

/** Map `yakyu-core` `MessageSecurity` into SDK `MessageSecurityContext`, preserving PQC, failureReason & outer-signature UI markers. */
export function mapMessageSecurity(security: MessageSecurity | null): MessageSecurityContext | undefined {
  if (!security || security.trust === 'plaintext') return undefined

  const notes: string[] = []
  for (const rawNote of security.notes) {
    if (rawNote === CORE_OUTER_SIGNATURE_NOTE) {
      if (!notes.includes(OPENPGP_UI_OUTER_SIGNATURE_NOTE)) {
        notes.push(OPENPGP_UI_OUTER_SIGNATURE_NOTE)
      }
    } else if (!notes.includes(rawNote)) {
      notes.push(rawNote)
    }
  }
  if (security.decrypted_with_pqc && !notes.includes('post-quantum')) {
    notes.push('post-quantum')
  }

  const availability = mapContentAvailability(security)
  const failureReason = availability?.state === 'failed' ? availability.reason : undefined

  return {
    protocolId: security.protocol_id,
    trust: security.trust,
    ...(security.fingerprint ? { fingerprint: security.fingerprint } : {}),
    ...(failureReason ? { failureReason } : {}),
    ...(notes.length > 0 ? { notes } : {}),
  }
}

/** Map `yakyu-core` `MessageSecurity` to SDK `contentAvailability` so saved messages & previews reflect decrypted/failed status. */
const UNSUPPORTED_PROTOCOL_BODY_RE = /^\[Encrypted with unsupported protocol \((.+)\)\]$/
const UNSUPPORTED_NS_NOTE_PREFIX = 'Unsupported encryption namespace:'

/**
 * Derive `@fluux/sdk` `unsupportedEncryption` metadata when Rust Core persisted an
 * OMEMO / OMEMO 2 / unknown EME stanza so UI bubbles render the localized
 * `<UnsupportedEncryptionNotice>` instead of hardcoded English or an OpenPGP decrypt failure.
 */
export function mapUnsupportedEncryption(
  security: MessageSecurity | null,
  body?: string | null,
): SdkMessage['unsupportedEncryption'] {
  if (security) {
    const pid = security.protocol_id
    const nsNote = security.notes.find(n => n.startsWith(UNSUPPORTED_NS_NOTE_PREFIX))
    const noteNs = nsNote ? nsNote.slice(UNSUPPORTED_NS_NOTE_PREFIX.length).trim() : ''
    const isUnsupportedProtocol =
      pid === 'omemo' || pid === 'omemo2' || pid.startsWith('unsupported:') || noteNs.length > 0
    if (isUnsupportedProtocol) {
      const namespace =
        noteNs ||
        (pid === 'omemo'
          ? 'eu.siacs.conversations.axolotl'
          : pid === 'omemo2'
            ? 'urn:xmpp:omemo:2'
            : pid.startsWith('unsupported:')
              ? pid.slice('unsupported:'.length)
              : 'unknown')
      const bodyMatch = body ? UNSUPPORTED_PROTOCOL_BODY_RE.exec(body.trim()) : null
      const name =
        bodyMatch?.[1]?.trim() ||
        (pid === 'omemo' ? 'OMEMO' : pid === 'omemo2' ? 'OMEMO 2' : namespace)
      return { namespace, name }
    }
  }
  const bodyMatch = body ? UNSUPPORTED_PROTOCOL_BODY_RE.exec(body.trim()) : null
  if (bodyMatch) {
    const name = bodyMatch[1].trim() || 'Unknown'
    const namespace =
      name === 'OMEMO'
        ? 'eu.siacs.conversations.axolotl'
        : name === 'OMEMO 2'
          ? 'urn:xmpp:omemo:2'
          : 'unknown'
    return { namespace, name }
  }
  return undefined
}

export function mapContentAvailability(
  security: MessageSecurity | null,
): SdkMessage['contentAvailability'] {
  if (!security || security.trust === 'plaintext') return undefined
  if (
    security.trust === 'verified' ||
    security.trust === 'tofu' ||
    security.trust === 'introduced'
  ) {
    return { state: 'ready' }
  }
  if (security.trust === 'untrusted') {
    return { state: 'verification' }
  }
  const joinedNotes = security.notes.join(' ').toLowerCase()
  if (
    joinedNotes.includes('signature') ||
    joinedNotes.includes('unsigned') ||
    joinedNotes.includes('spoof') ||
    joinedNotes.includes('forged') ||
    joinedNotes.includes('reflection') ||
    joinedNotes.includes('stale')
  ) {
    return { state: 'failed', reason: 'signature-invalid' }
  }
  if (
    joinedNotes.includes('no key') ||
    joinedNotes.includes('missing') ||
    joinedNotes.includes('locked') ||
    joinedNotes.includes('decrypt')
  ) {
    return { state: 'failed', reason: 'key-unavailable' }
  }
  return { state: 'failed', reason: 'unreadable' }
}

function deriveEncryptedPayload(
  record: MessageRecord,
  contentAvailability: SdkMessage['contentAvailability'],
): string | undefined {
  if (contentAvailability?.state !== 'failed') return undefined
  return record.raw_xml?.trim() || '<openpgp xmlns="urn:xmpp:openpgp:0"/>'
}

const SAFE_HTTP_URL_RE = /^https?:\/\//i
const SAFE_THUMBNAIL_DATA_URI_RE =
  /^data:image\/(?:png|jpeg|jpg|gif|webp|avif);base64,[A-Za-z0-9+/=\s]+$/i

export function isSafeHttpUrl(url: string | undefined | null): boolean {
  if (typeof url !== 'string') return false
  const trimmed = url.trim()
  if (!trimmed || !SAFE_HTTP_URL_RE.test(trimmed)) return false
  try {
    const parsed = new URL(trimmed)
    return parsed.protocol === 'https:' || parsed.protocol === 'http:'
  } catch {
    return false
  }
}

export function isSafeThumbnailUri(uri: string | undefined | null): boolean {
  if (typeof uri !== 'string') return false
  const trimmed = uri.trim()
  if (!trimmed) return false
  return isSafeHttpUrl(trimmed) || SAFE_THUMBNAIL_DATA_URI_RE.test(trimmed)
}

/** Map `yakyu-core` `AttachmentRecord` to SDK `FileAttachment` with optional XEP-0454 AES-GCM params (including encrypted thumbnails). Rejects unsafe non-http(s) URL schemes. */
export function mapAttachmentRecord(att: AttachmentRecord): FileAttachment | undefined {
  const aesSource = att.aesgcm_url || att.url
  const parsed = parseAesGcmFragment(aesSource)
  const url = (parsed.httpsUrl || att.url || '').trim()
  if (!isSafeHttpUrl(url)) {
    return undefined
  }
  const encryption = parsed.encryption

  let thumbnail: FileAttachment['thumbnail']
  if (att.thumbnail_url) {
    const parsedThumb = parseAesGcmFragment(att.thumbnail_url)
    const thumbUri = (parsedThumb.httpsUrl || att.thumbnail_url || '').trim()
    if (isSafeThumbnailUri(thumbUri)) {
      thumbnail = {
        uri: thumbUri,
        mediaType: att.thumbnail_media_type ?? 'image/jpeg',
        width: att.thumbnail_width ?? att.width ?? 0,
        height: att.thumbnail_height ?? att.height ?? 0,
        ...(parsedThumb.encryption ? { encryption: parsedThumb.encryption } : {}),
      }
    }
  }

  const duration =
    att.duration_ms !== null && att.duration_ms !== undefined
      ? att.duration_ms / 1000
      : undefined

  return {
    url,
    ...(att.name ? { name: att.name } : {}),
    ...(att.size !== null ? { size: att.size } : {}),
    ...(att.media_type ? { mediaType: att.media_type } : {}),
    ...(att.width !== null ? { width: att.width } : {}),
    ...(att.height !== null ? { height: att.height } : {}),
    ...(duration !== undefined ? { duration } : {}),
    ...(thumbnail ? { thumbnail } : {}),
    ...(encryption ? { encryption } : {}),
  }
}

function mapLinkPreviewRecord(lp: LinkPreviewRecord): LinkPreview | undefined {
  const url = lp.url?.trim() ?? ''
  if (!isSafeHttpUrl(url)) return undefined
  const safeImage = lp.image && isSafeHttpUrl(lp.image) ? lp.image.trim() : undefined
  return {
    url,
    ...(lp.title ? { title: lp.title } : {}),
    ...(lp.description ? { description: lp.description } : {}),
    ...(safeImage ? { image: safeImage } : {}),
    ...(lp.siteName ? { siteName: lp.siteName } : {}),
  }
}

function mapForwardedCopyRecord(fwd: ForwardedCopyRecord): ForwardedCopy {
  const parsedTs = fwd.stamp ? Date.parse(fwd.stamp) : Number.NaN
  const msgType = fwd.msgType === 'chat' || fwd.msgType === 'groupchat' ? fwd.msgType : undefined
  return {
    author: fwd.author || (fwd.from ? jidLocalOrBare(fwd.from) : ''),
    ...(fwd.from ? { from: fwd.from } : {}),
    text: fwd.text,
    ...(Number.isFinite(parsedTs) ? { timestamp: parsedTs } : {}),
    ...(fwd.fromEncrypted ? { fromEncrypted: true as const } : {}),
    ...(msgType ? { type: msgType } : {}),
    ...(fwd.originId ? { id: fwd.originId } : {}),
    ...(fwd.stanzaId ? { stanzaId: fwd.stanzaId } : {}),
    ...(fwd.stanzaIdBy ? { stanzaIdBy: fwd.stanzaIdBy } : {}),
  }
}

function mapMessageReferences(
  refs?: readonly MessageReferenceRecord[],
): MessageReference[] | undefined {
  if (!refs || refs.length === 0) return undefined
  const out: MessageReference[] = []
  for (const r of refs) {
    if (!r.uri) continue
    if (r.type === 'mention' && typeof r.begin === 'number' && typeof r.end === 'number') {
      out.push({ type: 'mention', uri: r.uri, begin: r.begin, end: r.end })
    } else {
      out.push({
        type: 'data',
        uri: r.uri,
        ...(typeof r.begin === 'number' ? { begin: r.begin } : {}),
        ...(typeof r.end === 'number' ? { end: r.end } : {}),
      })
    }
  }
  return out.length > 0 ? out : undefined
}

function mapCommonExtras(extras?: MessageExtras | null): {
  originalBody?: string
  isModerated?: boolean
  moderatedBy?: string
  moderationReason?: string
  pollClosedAt?: Date
  linkPreview?: LinkPreview
  forwarded?: ForwardedCopy
  references?: MessageReference[]
  noStyling?: boolean
} {
  if (!extras) return {}
  const references = mapMessageReferences(extras.references)
  const linkPreview = extras.linkPreview ? mapLinkPreviewRecord(extras.linkPreview) : undefined
  return {
    ...(extras.originalBody !== undefined ? { originalBody: extras.originalBody } : {}),
    ...(extras.isModerated ? { isModerated: true } : {}),
    ...(extras.moderatedBy ? { moderatedBy: extras.moderatedBy } : {}),
    ...(extras.moderationReason ? { moderationReason: extras.moderationReason } : {}),
    ...(typeof extras.pollClosedAtMs === 'number'
      ? { pollClosedAt: new Date(extras.pollClosedAtMs) }
      : {}),
    ...(linkPreview ? { linkPreview } : {}),
    ...(extras.forwarded ? { forwarded: mapForwardedCopyRecord(extras.forwarded) } : {}),
    ...(references ? { references } : {}),
    ...(extras.noStyling ? { noStyling: true } : {}),
  }
}

/** Map a `yakyu-core` `SavedMessageItem` into an SDK `SavedMessage` entry for `sdkStores.saved`. */
export function mapSavedMessageItem(
  item: SavedMessageItem,
  accountJid: string,
  stores: SDKStores,
): SavedMessage {
  const ownBare = bareJid(accountJid)
  const fromBare = bareJid(item.from)
  const toBare = item.to ? bareJid(item.to) : ''
  const isRoom =
    item.msgType === 'groupchat' ||
    (item.msgType !== 'chat' &&
      (stores.room.getState().rooms.has(fromBare) ||
        (toBare !== '' && stores.room.getState().rooms.has(toBare))))
  const conversationJid = isRoom
    ? (stores.room.getState().rooms.has(fromBare) ? fromBare : (toBare || fromBare))
    : fromBare === ownBare && toBare
      ? toBare
      : fromBare
  const parsedStamp = Date.parse(item.stamp)
  const savedAt = Number.isFinite(parsedStamp) ? parsedStamp : Date.now()
  const sentAt =
    typeof item.sentAtMs === 'number' && Number.isFinite(item.sentAtMs) ? item.sentAtMs : savedAt
  return {
    id: item.itemId,
    conversationJid,
    type: isRoom ? 'groupchat' : 'chat',
    from: item.from,
    ...(item.to ? { to: item.to } : {}),
    text: item.body,
    ...(item.encrypted ? { encrypted: true as const } : {}),
    savedAt,
    sentAt,
    ...(item.messageId ? { messageId: item.messageId } : {}),
    ...(item.stanzaId ? { stanzaId: item.stanzaId } : {}),
    ...(item.originId ? { originId: item.originId } : {}),
    ...(item.occupantId ? { occupantId: item.occupantId } : {}),
    ...(item.unverified ? { unverified: true as const } : {}),
  }
}

/** Group XEP-0444 reaction rows into the SDK's `Record<emoji, sender[]>` map. */
export function mapReactionRecords(
  reactions: readonly ReactionRecord[],
  occupantIdToNick?: ReadonlyMap<string, string>,
): Record<string, string[]> | undefined {
  if (reactions.length === 0) return undefined
  const grouped: Record<string, string[]> = {}
  for (const r of reactions) {
    const resolvedSender = occupantIdToNick?.get(r.sender) ?? r.sender
    const list = grouped[r.emoji] ?? []
    if (!list.includes(resolvedSender)) {
      list.push(resolvedSender)
    }
    grouped[r.emoji] = list
  }
  return grouped
}

/** Map a persisted `MessageRecord` into an SDK 1:1 `Message`. */
export function mapChatMessageRecord(record: MessageRecord): SdkMessage {
  const unsupportedEncryption = mapUnsupportedEncryption(record.security, record.body)
  const securityContext = unsupportedEncryption ? undefined : mapMessageSecurity(record.security)
  const contentAvailability = unsupportedEncryption ? undefined : mapContentAvailability(record.security)
  const encryptedPayload = unsupportedEncryption ? undefined : deriveEncryptedPayload(record, contentAvailability)
  const reactions = mapReactionRecords(record.reactions)
  const attachment = record.attachments.map(mapAttachmentRecord).find((a): a is FileAttachment => a !== undefined)
  const extras = record.extras ?? undefined
  const mappedExtras = mapCommonExtras(extras)
  return {
    type: 'chat',
    id: record.id,
    conversationId: bareJid(record.conversation_jid),
    stanzaId: record.stanza_id ?? undefined,
    originId: record.origin_id ?? undefined,
    ...(extras?.correctionStanzaIds && extras.correctionStanzaIds.length > 0
      ? {
          stanzaIdAliases: extras.correctionStanzaIds,
          correctionStanzaIds: [...extras.correctionStanzaIds],
        }
      : {}),
    from: record.sender_jid,
    body: unsupportedEncryption ? '' : record.body,
    timestamp: new Date(record.timestamp_ms),
    isOutgoing: record.outgoing,
    ...(record.edited_at_ms !== null ? { isEdited: true } : {}),
    ...(record.retracted ? { isRetracted: true, retractedAt: new Date(record.edited_at_ms ?? record.timestamp_ms) } : {}),
    ...(record.reply_to_id
      ? {
          replyTo: {
            id: record.reply_to_id,
            ...(record.reply_to_sender ? { to: record.reply_to_sender } : {}),
            ...(extras?.replyToFallbackBody ? { fallbackBody: extras.replyToFallbackBody } : {}),
          },
        }
      : {}),
    ...mappedExtras,
    ...(attachment ? { attachment } : {}),
    ...(reactions ? { reactions } : {}),
    ...(unsupportedEncryption ? { unsupportedEncryption } : {}),
    ...(securityContext ? { securityContext } : {}),
    ...(contentAvailability ? { contentAvailability } : {}),
    ...(encryptedPayload ? { encryptedPayload } : {}),
    deliveryError:
      record.delivery_state === 'failed'
        ? {
            condition: 'undefined-condition',
            type: 'cancel',
            text: 'Message delivery failed',
          }
        : undefined,
  } as SdkMessage
}

interface ParsedRawRoomExtensions {
  isPrivate: boolean
  whisperTargetNick?: string
  poll?: PollData
  pollClosed?: PollClosedData
}

const NS_MUC_USER = 'http://jabber.org/protocol/muc#user'
const NS_FLUUX_POLL = 'urn:fluux:poll:0'
const NS_CARBONS = 'urn:xmpp:carbons:2'
const NS_FORWARD = 'urn:xmpp:forward:0'
const NS_OPENPGP = 'urn:xmpp:openpgp:0'
const EMPTY_RAW_ROOM_EXTENSIONS: ParsedRawRoomExtensions = Object.freeze({ isPrivate: false })
let sharedDomParser: DOMParser | null = null
let sharedDomParserCtor: typeof DOMParser | null = null

function getSharedDomParser(): DOMParser {
  if (!sharedDomParser || sharedDomParserCtor !== DOMParser) {
    sharedDomParser = new DOMParser()
    sharedDomParserCtor = DOMParser
  }
  return sharedDomParser
}

function unwrapCarbonMessageElement(root: Element): Element {
  const children = Array.from(root.children)
  const carbonWrapper = children.find(
    el => (el.localName === 'sent' || el.localName === 'received') && el.namespaceURI === NS_CARBONS,
  )
  if (!carbonWrapper) return root
  const forwarded = Array.from(carbonWrapper.children).find(
    el => el.localName === 'forwarded' && el.namespaceURI === NS_FORWARD,
  )
  if (!forwarded) return root
  const innerMsg = Array.from(forwarded.children).find(el => el.localName === 'message')
  return innerMsg ?? root
}

function parseRawRoomExtensions(
  rawXml: string | null | undefined,
  creatorFallback?: string,
  assumeRoomContext = false,
  isEncrypted = false,
): ParsedRawRoomExtensions {
  if (!rawXml || typeof DOMParser === 'undefined') {
    return EMPTY_RAW_ROOM_EXTENSIONS
  }
  // Fast-path short-circuit: ordinary type="groupchat" messages carry muc#user
  // but are never whispers or Fluux polls, so skip DOMParser unless a poll
  // namespace or type="chat" / type='chat' attribute is present.
  if (
    !rawXml.includes(NS_FLUUX_POLL) &&
    !rawXml.includes("type='chat'") &&
    !rawXml.includes('type="chat"')
  ) {
    return EMPTY_RAW_ROOM_EXTENSIONS
  }
  try {
    const doc = getSharedDomParser().parseFromString(rawXml, 'application/xml')
    if (doc.querySelector('parsererror')) {
      return { isPrivate: false }
    }
    const outerRoot = doc.documentElement
    if (!outerRoot || outerRoot.localName !== 'message') {
      return { isPrivate: false }
    }
    const root = unwrapCarbonMessageElement(outerRoot)
    const msgType = root.getAttribute('type') ?? 'chat'
    const children = Array.from(root.children)
    const hasMucUser = children.some(
      el => el.localName === 'x' && el.namespaceURI === NS_MUC_USER,
    )
    const hasOuterEncrypted = children.some(
      el =>
        (el.localName === 'openpgp' && el.namespaceURI === NS_OPENPGP) ||
        el.localName === 'encrypted',
    )
    const isPrivate = msgType === 'chat' && (assumeRoomContext || hasMucUser)
    let whisperTargetNick: string | undefined
    if (isPrivate) {
      const toAttr = root.getAttribute('to') ?? ''
      const toSlash = toAttr.indexOf('/')
      if (toSlash >= 0 && toSlash + 1 < toAttr.length) {
        whisperTargetNick = toAttr.slice(toSlash + 1)
      }
    }

    // Security: NEVER parse unauthenticated outer `<poll>` / `<poll-closed>` siblings on
    // encrypted OX or OMEMO stanzas — `yakyu-core` explicitly strips all outer cleartext extensions
    // before decryption, while persisting the raw outer stanza in `raw_xml` for re-decryption.
    if (isEncrypted || hasOuterEncrypted) {
      return { isPrivate, whisperTargetNick }
    }

    let poll: PollData | undefined
    const pollEl = children.find(
      el => el.localName === 'poll' && el.namespaceURI === NS_FLUUX_POLL,
    )
    if (pollEl) {
      const pollChildren = Array.from(pollEl.children)
      const title =
        pollChildren.find(el => el.localName === 'title')?.textContent?.trim() ?? ''
      const description =
        pollChildren.find(el => el.localName === 'description')?.textContent?.trim() || undefined
      const options = pollChildren
        .filter(el => el.localName === 'option')
        .map(el => ({
          emoji: el.getAttribute('emoji') ?? '',
          label: el.textContent ?? '',
        }))
        .filter(o => o.emoji.length > 0)
      const allowMultipleAttr = pollEl.getAttribute('allow-multiple')
      const hideResultsAttr = pollEl.getAttribute('hide-results')
      const deadline = pollEl.getAttribute('deadline')?.trim() || undefined
      poll = {
        title,
        ...(description ? { description } : {}),
        options,
        settings: {
          allowMultiple: allowMultipleAttr === 'true' || allowMultipleAttr === '1',
          hideResultsBeforeVote: hideResultsAttr === 'true' || hideResultsAttr === '1',
        },
        ...(deadline ? { deadline } : {}),
        ...(creatorFallback ? { creatorId: creatorFallback } : {}),
      }
    }

    let pollClosed: PollClosedData | undefined
    const closedEl = children.find(
      el => el.localName === 'poll-closed' && el.namespaceURI === NS_FLUUX_POLL,
    )
    if (closedEl) {
      const pollMessageId = closedEl.getAttribute('message-id')?.trim() ?? ''
      if (pollMessageId) {
        const closedChildren = Array.from(closedEl.children)
        const title =
          closedChildren.find(el => el.localName === 'title')?.textContent?.trim() ?? ''
        const description =
          closedChildren.find(el => el.localName === 'description')?.textContent?.trim() ||
          undefined
        const results = closedChildren
          .filter(el => el.localName === 'tally')
          .map(el => {
            const votersAttr = el.getAttribute('voters')?.trim()
            const voters = votersAttr
              ? votersAttr
                  .split(',')
                  .map(v => v.trim())
                  .filter(Boolean)
              : undefined
            return {
              emoji: el.getAttribute('emoji') ?? '',
              label: el.getAttribute('label') ?? '',
              count: Number.parseInt(el.getAttribute('count') ?? '0', 10) || 0,
              ...(voters && voters.length > 0 ? { voters } : {}),
            }
          })
          .filter(r => r.emoji.length > 0)
        pollClosed = {
          title,
          ...(description ? { description } : {}),
          pollMessageId,
          results,
        }
      }
    }

    return { isPrivate, whisperTargetNick, poll, pollClosed }
  } catch {
    return { isPrivate: false }
  }
}

/** Map a persisted `MessageRecord` into an SDK MUC `RoomMessage`. */
export function mapRoomMessageRecord(record: MessageRecord): SdkRoomMessage {
  return mapRoomMessageRecordWithOwnNick(record)
}

/** Map a persisted `MessageRecord` into an SDK MUC `RoomMessage`, using `ownNick` for outgoing whispers and `occupantIdToNick` for reaction resolution. */
export function mapRoomMessageRecordWithOwnNick(
  record: MessageRecord,
  ownNick?: string,
  occupantIdToNick?: ReadonlyMap<string, string>,
): SdkRoomMessage {
  const unsupportedEncryption = mapUnsupportedEncryption(record.security, record.body)
  const securityContext = unsupportedEncryption ? undefined : mapMessageSecurity(record.security)
  const contentAvailability = unsupportedEncryption ? undefined : mapContentAvailability(record.security)
  const encryptedPayload = unsupportedEncryption ? undefined : deriveEncryptedPayload(record, contentAvailability)
  const reactions = mapReactionRecords(record.reactions, occupantIdToNick)
  const attachment = record.attachments.map(mapAttachmentRecord).find((a): a is FileAttachment => a !== undefined)
  const slashIdx = record.sender_jid.indexOf('/')
  const nickFromJid = slashIdx >= 0 ? record.sender_jid.slice(slashIdx + 1) : jidLocalOrBare(record.sender_jid)
  const rawNick = record.sender_nick ?? nickFromJid
  const isEncryptedRecord = Boolean(record.security && record.security.trust !== 'plaintext')
  const extras = record.extras ?? undefined
  const mappedExtras = mapCommonExtras(extras)
  const ext = parseRawRoomExtensions(
    record.raw_xml,
    record.occupant_id ?? rawNick,
    true,
    isEncryptedRecord,
  )
  const isPrivate = Boolean(extras?.isPrivate || ext.isPrivate)
  const whisperTargetNick = extras?.whisperTargetNick ?? ext.whisperTargetNick
  const whisperWith = isPrivate
    ? (record.outgoing ? (whisperTargetNick ?? rawNick) : rawNick)
    : undefined
  const nick = isPrivate && record.outgoing ? (ownNick || rawNick) : rawNick
  const mentions = mappedExtras.references?.filter(
    (r): r is MentionReference => r.type === 'mention',
  )

  return {
    type: 'groupchat',
    id: record.id,
    roomJid: bareJid(record.conversation_jid),
    nick,
    occupantId: record.occupant_id ?? undefined,
    stanzaId: isPrivate ? undefined : (record.stanza_id ?? undefined),
    originId: record.origin_id ?? undefined,
    ...(extras?.correctionStanzaIds && extras.correctionStanzaIds.length > 0
      ? {
          stanzaIdAliases: extras.correctionStanzaIds,
          correctionStanzaIds: [...extras.correctionStanzaIds],
        }
      : {}),
    from: record.sender_jid,
    body: unsupportedEncryption ? '' : record.body,
    timestamp: new Date(record.timestamp_ms),
    isOutgoing: record.outgoing,
    ...(isPrivate
      ? {
          isPrivate: true,
          whisperWith,
          ...(record.occupant_id ? { whisperWithOccupantId: record.occupant_id } : {}),
        }
      : {}),
    ...(extras?.isMention ? { isMention: true } : {}),
    ...(extras?.isMentionAll ? { isMentionAll: true } : {}),
    ...(mentions && mentions.length > 0 ? { mentions } : {}),
    ...(ext.poll ? { poll: ext.poll } : {}),
    ...(ext.pollClosed ? { pollClosed: ext.pollClosed } : {}),
    ...(record.edited_at_ms !== null ? { isEdited: true } : {}),
    ...(record.retracted ? { isRetracted: true, retractedAt: new Date(record.edited_at_ms ?? record.timestamp_ms) } : {}),
    ...(record.reply_to_id
      ? {
          replyTo: {
            id: record.reply_to_id,
            ...(record.reply_to_sender ? { to: record.reply_to_sender } : {}),
            ...(extras?.replyToFallbackBody ? { fallbackBody: extras.replyToFallbackBody } : {}),
          },
        }
      : {}),
    ...mappedExtras,
    ...(attachment ? { attachment } : {}),
    ...(reactions ? { reactions } : {}),
    ...(unsupportedEncryption ? { unsupportedEncryption } : {}),
    ...(securityContext ? { securityContext } : {}),
    ...(contentAvailability ? { contentAvailability } : {}),
    ...(encryptedPayload ? { encryptedPayload } : {}),
    deliveryError:
      record.delivery_state === 'failed'
        ? {
            condition: 'undefined-condition',
            type: 'cancel',
            text: 'Message delivery failed',
          }
        : undefined,
  } as SdkRoomMessage
}

/** Map a `yakyu-core` `MucOccupant` into an SDK `RoomOccupant`. */
export function mapMucOccupant(occ: MucOccupant, existing?: RoomOccupant): RoomOccupant {
  const hats: Hat[] | undefined =
    occ.hats.length > 0
      ? occ.hats.map(h => {
          const parsedHue = h.hue !== null ? Number(h.hue) : Number.NaN
          return {
            uri: h.uri,
            title: h.title,
            ...(Number.isFinite(parsedHue) ? { hue: parsedHue } : {}),
          }
        })
      : undefined
  const show = normalizePresenceShow(occ.show)
  const avatarHash = occ.avatarHash ?? existing?.avatarHash
  const avatar =
    existing?.avatar && (!occ.avatarHash || occ.avatarHash === existing.avatarHash)
      ? existing.avatar
      : undefined

  return {
    nick: occ.nick,
    ...(occ.realJid ? { jid: occ.realJid } : {}),
    affiliation: (occ.affiliation ?? 'none') as RoomAffiliation,
    role: (occ.role ?? 'participant') as RoomRole,
    ...(show ? { show } : {}),
    ...(occ.status ? { status: occ.status } : {}),
    ...(avatar ? { avatar } : {}),
    ...(avatarHash ? { avatarHash } : {}),
    ...(occ.occupantId ? { occupantId: occ.occupantId } : {}),
    ...(hats ? { hats } : {}),
  } as RoomOccupant
}

/** Map a `yakyu-core` `RosterEntry` into an SDK `Contact`, optionally preserving live presence from `existing`. */
export function mapRosterEntry(
  entry: RosterEntry,
  existing?: Contact,
  preservePresence = true,
): Contact {
  const jid = bareJid(entry.jid)
  return {
    jid,
    name: entry.name?.trim() || existing?.name || jidLocalOrBare(jid),
    presence: preservePresence ? (existing?.presence ?? 'offline') : 'offline',
    statusMessage: preservePresence ? existing?.statusMessage : undefined,
    presenceError: preservePresence ? existing?.presenceError : undefined,
    avatar: existing?.avatar,
    avatarHash: entry.avatar_hash ?? existing?.avatarHash,
    subscription: entry.subscription,
    groups: entry.groups.length > 0 ? [...entry.groups] : existing?.groups,
    lastInteraction: preservePresence ? existing?.lastInteraction : undefined,
    lastSeen: existing?.lastSeen,
    resources: preservePresence ? existing?.resources : undefined,
  }
}

function reconcileSnapshotMessage<T extends SdkMessage | SdkRoomMessage>(
  existing: T,
  incoming: T,
): T {
  const existingFailed =
    Boolean(existing.encryptedPayload) || existing.contentAvailability?.state === 'failed'
  const incomingFailed =
    Boolean(incoming.encryptedPayload) || incoming.contentAvailability?.state === 'failed'

  // Incoming freshly decrypted message always heals a previously undecryptable placeholder.
  if (existingFailed && !incomingFailed) {
    return incoming
  }

  let merged: T = incoming
  let changed = false

  // Never regress a decrypted in-memory message back to an undecryptable snapshot row.
  if (!existingFailed && incomingFailed) {
    merged = {
      ...merged,
      body: existing.body,
      securityContext: existing.securityContext,
      contentAvailability: existing.contentAvailability,
      encryptedPayload: existing.encryptedPayload,
    }
    changed = true
  }

  if (existing.isRetracted && !merged.isRetracted) {
    merged = {
      ...merged,
      body: existing.body,
      isRetracted: true,
      retractedAt: existing.retractedAt,
    }
    changed = true
  } else if (existing.isEdited && !merged.isEdited) {
    merged = {
      ...merged,
      body: existing.body,
      isEdited: true,
      originalBody: existing.originalBody ?? merged.originalBody,
    }
    changed = true
  }

  const existingReactionKeys = existing.reactions ? Object.keys(existing.reactions) : []
  const incomingReactionKeys = merged.reactions ? Object.keys(merged.reactions) : []
  if (existingReactionKeys.length > 0 && incomingReactionKeys.length === 0) {
    merged = { ...merged, reactions: existing.reactions }
    changed = true
  }

  if (existing.securityContext && !merged.securityContext) {
    merged = { ...merged, securityContext: existing.securityContext }
    changed = true
  }

  return changed ? merged : incoming
}

export function mergeChatMessagesNonTruncating(
  existing: readonly SdkMessage[],
  incoming: readonly SdkMessage[],
  options?: { preserveNewerInMemory?: boolean },
): SdkMessage[] {
  if (incoming.length === 0) return existing.slice()
  if (existing.length === 0) return incoming.slice()
  const preserveNewer = Boolean(options?.preserveNewerInMemory)
  const existingById = new Map<string, SdkMessage>()
  const existingByStanzaId = new Map<string, SdkMessage>()
  const existingByOriginId = new Map<string, SdkMessage>()
  if (preserveNewer) {
    for (const m of existing) {
      existingById.set(m.id, m)
      if (m.stanzaId) existingByStanzaId.set(m.stanzaId, m)
      if (m.originId) existingByOriginId.set(m.originId, m)
    }
  }
  const incomingIds = new Set<string>()
  const incomingStanzaIds = new Set<string>()
  const incomingOriginIds = new Set<string>()
  const reconciledIncoming = incoming.map(m => {
    incomingIds.add(m.id)
    if (m.stanzaId) incomingStanzaIds.add(m.stanzaId)
    if (m.originId) incomingOriginIds.add(m.originId)
    if (!preserveNewer) return m
    const prev =
      existingById.get(m.id) ??
      (m.stanzaId ? existingByStanzaId.get(m.stanzaId) : undefined) ??
      (m.originId ? existingByOriginId.get(m.originId) : undefined)
    return prev ? reconcileSnapshotMessage(prev, m) : m
  })
  const preservedOlder = existing.filter(
    m =>
      !incomingIds.has(m.id) &&
      !(m.stanzaId && incomingStanzaIds.has(m.stanzaId)) &&
      !(m.originId && incomingOriginIds.has(m.originId)),
  )
  if (preservedOlder.length === 0) return reconciledIncoming
  return [...preservedOlder, ...reconciledIncoming].sort(
    (a, b) => a.timestamp.getTime() - b.timestamp.getTime() || a.id.localeCompare(b.id),
  )
}

export function mergeRoomMessagesNonTruncating(
  existing: readonly SdkRoomMessage[],
  incoming: readonly SdkRoomMessage[],
  options?: { preserveNewerInMemory?: boolean },
): SdkRoomMessage[] {
  if (incoming.length === 0) return existing.slice()
  if (existing.length === 0) return incoming.slice()
  const preserveNewer = Boolean(options?.preserveNewerInMemory)
  const existingById = new Map<string, SdkRoomMessage>()
  const existingByStanzaId = new Map<string, SdkRoomMessage>()
  const existingByOriginId = new Map<string, SdkRoomMessage>()
  if (preserveNewer) {
    for (const m of existing) {
      existingById.set(m.id, m)
      if (m.stanzaId) existingByStanzaId.set(m.stanzaId, m)
      if (m.originId) existingByOriginId.set(m.originId, m)
    }
  }
  const incomingIds = new Set<string>()
  const incomingStanzaIds = new Set<string>()
  const incomingOriginIds = new Set<string>()
  const reconciledIncoming = incoming.map(m => {
    incomingIds.add(m.id)
    if (m.stanzaId) incomingStanzaIds.add(m.stanzaId)
    if (m.originId) incomingOriginIds.add(m.originId)
    if (!preserveNewer) return m
    const prev =
      existingById.get(m.id) ??
      (m.stanzaId ? existingByStanzaId.get(m.stanzaId) : undefined) ??
      (m.originId ? existingByOriginId.get(m.originId) : undefined)
    return prev ? reconcileSnapshotMessage(prev, m) : m
  })
  const preservedOlder = existing.filter(
    m =>
      !incomingIds.has(m.id) &&
      !(m.stanzaId && incomingStanzaIds.has(m.stanzaId)) &&
      !(m.originId && incomingOriginIds.has(m.originId)),
  )
  if (preservedOlder.length === 0) return reconciledIncoming
  return [...preservedOlder, ...reconciledIncoming].sort(
    (a, b) => a.timestamp.getTime() - b.timestamp.getTime() || a.id.localeCompare(b.id),
  )
}

function buildSynthesizedChatPreview(conv: ConversationSummary, latestMsg?: SdkMessage): SdkMessage | undefined {
  if (latestMsg) return latestMsg
  if (!conv.last_message_preview && !conv.last_message_at) return undefined
  const unsupportedEncryption = mapUnsupportedEncryption(null, conv.last_message_preview)
  return {
    type: 'chat',
    id: conv.last_message_id ?? `preview-${conv.jid}`,
    conversationId: bareJid(conv.jid),
    stanzaId: undefined,
    originId: undefined,
    from: bareJid(conv.jid),
    body: unsupportedEncryption ? '' : (conv.last_message_preview ?? ''),
    timestamp: new Date(conv.last_message_at ?? Date.now()),
    isOutgoing: false,
    ...(unsupportedEncryption ? { unsupportedEncryption } : {}),
  }
}

function buildSynthesizedRoomPreview(conv: ConversationSummary, latestMsg?: SdkRoomMessage): SdkRoomMessage | undefined {
  if (latestMsg) return latestMsg
  if (!conv.last_message_preview && !conv.last_message_at) return undefined
  const unsupportedEncryption = mapUnsupportedEncryption(null, conv.last_message_preview)
  return {
    type: 'groupchat',
    id: conv.last_message_id ?? `preview-${conv.jid}`,
    roomJid: bareJid(conv.jid),
    nick: '',
    occupantId: undefined,
    stanzaId: undefined,
    originId: undefined,
    from: bareJid(conv.jid),
    body: unsupportedEncryption ? '' : (conv.last_message_preview ?? ''),
    timestamp: new Date(conv.last_message_at ?? Date.now()),
    isOutgoing: false,
    ...(unsupportedEncryption ? { unsupportedEncryption } : {}),
  }
}

interface BuildRoomSnapshotOptions {
  joinedNick?: string
  hasAuthoritativeJoinedMucs?: boolean
  isJoining?: boolean
  hasOccupantsSnapshot?: boolean
  snapshotConnected?: boolean
  joinedSinceSnapshotStart?: boolean
  suppressActiveUnread?: boolean
}

function buildRoomFromSummaryAndBookmark(
  accountJid: string,
  roomJid: string,
  summary: ConversationSummary | undefined,
  bookmark: MucBookmarkRecord | undefined,
  occupants: readonly MucOccupant[],
  residentMessages: readonly SdkRoomMessage[],
  existingRoom: Room | undefined,
  opts?: BuildRoomSnapshotOptions,
): Room {
  const occupantMap = new Map<string, RoomOccupant>()
  const nickToJidCache = new Map<string, string>(existingRoom?.nickToJidCache)
  const occupantIdToJidCache = new Map<string, string>(existingRoom?.occupantIdToJidCache)
  const occupantIdToNick = new Map<string, string>(existingRoom?.occupantIdToNick)

  for (const occ of occupants) {
    if (!occ.online) continue
    const mapped = mapMucOccupant(occ, existingRoom?.occupants.get(occ.nick))
    occupantMap.set(mapped.nick, mapped)
    if (mapped.jid) {
      nickToJidCache.set(mapped.nick, bareJid(mapped.jid))
      if (mapped.occupantId) occupantIdToJidCache.set(mapped.occupantId, bareJid(mapped.jid))
    }
    if (mapped.occupantId) {
      occupantIdToNick.set(mapped.occupantId, mapped.nick)
    }
  }

  // Guard against stale in-flight `getSnapshot()` races where a live `mucJoined` event
  // already transitioned `existingRoom.joined` to `true` before the older snapshot (which
  // either still listed the room in `joiningMucs`, or began before `joinMuc` was issued)
  // arrived over IPC. Never regress a freshly-joined live room back to `joined: false`.
  const staleJoiningRace =
    opts?.hasAuthoritativeJoinedMucs === true &&
    opts.snapshotConnected === true &&
    opts.joinedNick === undefined &&
    existingRoom?.joined === true &&
    (opts.isJoining === true || opts.joinedSinceSnapshotStart === true)

  const joined = staleJoiningRace
    ? true
    : opts?.hasAuthoritativeJoinedMucs
      ? opts.joinedNick !== undefined
      : occupantMap.size > 0 || (summary?.occupantCount ?? 0) > 0 || existingRoom?.joined === true

  if (
    (!opts?.hasOccupantsSnapshot || staleJoiningRace) &&
    joined &&
    existingRoom &&
    existingRoom.occupants.size > 0
  ) {
    for (const [occNick, occ] of existingRoom.occupants) {
      if (!occupantMap.has(occNick)) {
        occupantMap.set(occNick, occ)
      }
    }
  }

  const isJoining = !joined && Boolean(opts?.isJoining)

  const latestMsg = residentMessages.length > 0 ? residentMessages[residentMessages.length - 1] : undefined
  const snapshotLast = summary
    ? buildSynthesizedRoomPreview(summary, latestMsg)
    : (latestMsg ?? existingRoom?.lastMessage)
  const prevLast = existingRoom?.lastMessage
  const lastMessage =
    prevLast &&
    snapshotLast &&
    prevLast.timestamp.getTime() > snapshotLast.timestamp.getTime()
      ? prevLast
      : snapshotLast
  const lastMsgTs = lastMessage?.timestamp
  const prevInteractedAt = existingRoom?.lastInteractedAt
  const lastInteractedAt =
    lastMsgTs && prevInteractedAt
      ? lastMsgTs.getTime() > prevInteractedAt.getTime()
        ? lastMsgTs
        : prevInteractedAt
      : (lastMsgTs ?? prevInteractedAt)

  const notifyLevel = summary?.notifyLevel ?? bookmark?.notify_level ?? undefined
  const notifyAllPersistent =
    notifyLevel !== undefined
      ? notifyLevel === 'all'
      : summary || bookmark
        ? false
        : existingRoom?.notifyAllPersistent
  const notifyOffPersistent =
    notifyLevel !== undefined
      ? notifyLevel === 'off' || notifyLevel === 'none'
      : summary || bookmark
        ? false
        : existingRoom?.notifyOffPersistent

  const nickname =
    opts?.joinedNick || bookmark?.nick || existingRoom?.nickname || jidLocalOrBare(accountJid)
  const selfOccupant = occupantMap.get(nickname) ?? existingRoom?.selfOccupant

  return {
    jid: roomJid,
    name: summary?.name || bookmark?.name || existingRoom?.name || jidLocalOrBare(roomJid),
    nickname,
    joined,
    isJoining,
    subject: summary?.subject ?? existingRoom?.subject,
    avatar: existingRoom?.avatar,
    avatarHash: summary?.avatar_hash ?? existingRoom?.avatarHash,
    avatarFromPresence: existingRoom?.avatarFromPresence,
    isBookmarked: Boolean(bookmark),
    autojoin: bookmark ? bookmark.autojoin : undefined,
    password: bookmark ? (bookmark.password ?? undefined) : undefined,
    bookmarkNick: bookmark ? (bookmark.nick ?? undefined) : undefined,
    bookmarkExtensions: existingRoom?.bookmarkExtensions,
    isQuickChat: existingRoom?.isQuickChat ?? (roomJid.startsWith('quickchat-') ? true : undefined),
    supportsMAM: existingRoom?.supportsMAM,
    supportsReactions:
      existingRoom?.supportsReactions ??
      (occupants.some(occ => Boolean(occ.occupantId)) ? true : undefined),
    supportsHats:
      existingRoom?.supportsHats ??
      (occupants.some(occ => occ.hats.length > 0) ? true : undefined),
    supportsModeration: existingRoom?.supportsModeration,
    isIrcGateway: existingRoom?.isIrcGateway,
    isNonAnonymous: existingRoom?.isNonAnonymous,
    isPrivate: existingRoom?.isPrivate,
    isMembersOnly: existingRoom?.isMembersOnly,
    muted: summary?.muted ?? existingRoom?.muted,
    unreadCount: opts?.suppressActiveUnread ? 0 : (summary?.unread_count ?? existingRoom?.unreadCount ?? 0),
    mentionsCount: opts?.suppressActiveUnread ? 0 : (summary?.mention_count ?? existingRoom?.mentionsCount ?? 0),
    typingUsers: existingRoom?.typingUsers ?? new Set<string>(),
    notifyAll: existingRoom?.notifyAll,
    notifyOff: existingRoom?.notifyOff,
    notifyAllPersistent,
    notifyOffPersistent,
    readPointer: existingRoom?.readPointer,
    historyFloor: existingRoom?.historyFloor,
    pendingRemoteDisplayedStanzaId: existingRoom?.pendingRemoteDisplayedStanzaId,
    lastMessage,
    lastInteractedAt,
    occupants: occupantMap,
    nickToJidCache,
    occupantIdToJidCache,
    occupantIdToNick,
    nickToAvatarCache: existingRoom?.nickToAvatarCache,
    occupantIdToAvatarCache: existingRoom?.occupantIdToAvatarCache,
    selfOccupant,
    affiliatedMembers: existingRoom?.affiliatedMembers,
  }
}

function setIgnoredUsersOnStore(stores: SDKStores, jids: readonly string[]): void {
  const ignoreState = stores.ignore.getState()
  const mapped = jids.map(jid => {
    const clean = bareJid(jid)
    return {
      identifier: clean,
      displayName: jidLocalOrBare(clean),
      jid: clean,
    }
  })
  ignoreState.setIgnoredForRoom(GLOBAL_IGNORE_SCOPE, mapped)
  // Also mirror into any known rooms so room-level selectors see account-wide ignores.
  for (const roomJid of stores.room.getState().rooms.keys()) {
    ignoreState.setIgnoredForRoom(roomJid, mapped)
  }
}

function areChatPreviewMessagesEquivalent(a: SdkMessage, b: SdkMessage): boolean {
  if (a === b) return true
  return (
    a.id === b.id &&
    a.stanzaId === b.stanzaId &&
    a.originId === b.originId &&
    a.body === b.body &&
    a.timestamp.getTime() === b.timestamp.getTime() &&
    a.isOutgoing === b.isOutgoing &&
    a.isEdited === b.isEdited &&
    a.isRetracted === b.isRetracted &&
    a.isModerated === b.isModerated &&
    a.attachment?.url === b.attachment?.url &&
    a.securityContext?.trust === b.securityContext?.trust &&
    sameContentAvailability(a.contentAvailability, b.contentAvailability) &&
    a.deliveryError?.text === b.deliveryError?.text
  )
}

/**
 * Project a complete `AccountSnapshot` into the target per-account `SDKStores`.
 * Safe to invoke repeatedly during initial boot and after Tauri 30s-idle WebView recreation.
 */
export function projectSnapshotToSdkStores(
  snapshot: AccountSnapshot,
  stores: SDKStores,
  hasPendingDraft?: (convJid: string) => boolean,
  options?: ProjectSnapshotOptions,
): void {
  const accountJid = bareJid(snapshot.accountJid)
  const liveJoinTracker = liveMucJoinTrackers.get(stores.room)
  if (snapshot.status.state !== 'connected' && liveJoinTracker) {
    liveJoinTracker.roomSeq.clear()
    liveJoinTracker.roomJoinAt.clear()
  }

  // 1. Connection & server capabilities (batched into a single atomic Zustand update)
  const conn = stores.connection.getState()
  const mappedStatus = mapCoreConnectionStatus(snapshot.status)
  if (
    mappedStatus.status !== 'online' &&
    (conn.status === 'online' ||
      conn.isCatchingUp ||
      conn.replayOwners > 0 ||
      conn.catchUpOwners > 0)
  ) {
    conn.resetCatchUp()
  }
  const latestConn = stores.connection.getState()
  const nextErrorKind: ConnectionErrorKind | null =
    mappedStatus.error !== null ? classifyCoreConnectionError(mappedStatus.error) : null
  const nextSecurity: ConnectionSecurity | null = snapshot.connectionSecurity ?? null
  const methodFromSecurity = connectionMethodFromSecurity(snapshot.connectionSecurity)
  const nextJid = snapshot.boundJid ?? accountJid

  const connPatch: Partial<ReturnType<typeof stores.connection.getState>> = {}
  if (latestConn.status !== mappedStatus.status) {
    connPatch.status = mappedStatus.status
  }
  if (latestConn.error !== mappedStatus.error || latestConn.errorKind !== nextErrorKind) {
    connPatch.error = mappedStatus.error
    connPatch.errorKind = nextErrorKind
  }
  if (!sameConnectionSecurity(latestConn.connectionSecurity, nextSecurity)) {
    connPatch.connectionSecurity = nextSecurity
  }
  if (methodFromSecurity !== null && latestConn.connectionMethod !== methodFromSecurity) {
    connPatch.connectionMethod = methodFromSecurity
  }
  if (latestConn.jid !== nextJid) {
    connPatch.jid = nextJid
  }
  if (snapshot.ownNickname !== undefined && latestConn.ownNickname !== snapshot.ownNickname) {
    connPatch.ownNickname = snapshot.ownNickname
  }
  if (
    snapshot.ownAvatarHash !== undefined &&
    latestConn.ownAvatarHash !== snapshot.ownAvatarHash
  ) {
    connPatch.ownAvatarHash = snapshot.ownAvatarHash ?? null
  }
  if (snapshot.serverFeatures && snapshot.serverFeatures.length > 0) {
    const domain = jidDomain(accountJid)
    const prevInfo = latestConn.serverInfo
    const sameFeatures =
      prevInfo !== null &&
      prevInfo.domain === domain &&
      prevInfo.features.length === snapshot.serverFeatures.length &&
      prevInfo.features.every((f, idx) => f === snapshot.serverFeatures![idx])
    if (!sameFeatures) {
      connPatch.serverInfo = {
        domain,
        identities: [{ category: 'server', type: 'im', name: domain }],
        features: [...snapshot.serverFeatures],
      }
    }
    const hasFulltext = snapshot.serverFeatures.some(
      f => f === 'urn:xmpp:fulltext:0' || (f.includes('mam') && f.includes('fulltext')),
    )
    if (hasFulltext && !latestConn.mamFulltextSearch) {
      connPatch.mamFulltextSearch = true
    }
  }
  if (snapshot.uploadServiceJid) {
    const prevUpload = latestConn.httpUploadService
    const nextMaxSize = snapshot.uploadMaxFileSize
    const nextRetention = snapshot.uploadSupportsRetention ? true : undefined
    if (
      !prevUpload ||
      prevUpload.jid !== snapshot.uploadServiceJid ||
      prevUpload.maxFileSize !== nextMaxSize ||
      prevUpload.supportsRetention !== nextRetention
    ) {
      connPatch.httpUploadService = {
        jid: snapshot.uploadServiceJid,
        ...(nextMaxSize !== undefined ? { maxFileSize: nextMaxSize } : {}),
        ...(nextRetention ? { supportsRetention: true } : {}),
      }
    }
  }
  if (snapshot.ownResources !== undefined) {
    const nextResources = new Map<string, ResourcePresence>()
    const ownBoundResource = snapshot.boundJid ? jidResource(snapshot.boundJid) : null
    for (const res of snapshot.ownResources) {
      if (!res.resource || res.resource === ownBoundResource) continue
      if (res.presenceType === 'available') {
        nextResources.set(res.resource, {
          show: res.show ?? null,
          status: res.status,
          priority: res.priority ?? 0,
          lastInteraction: parseOptionalDate(res.lastInteraction),
        })
      }
    }
    if (!sameOwnResources(latestConn.ownResources, nextResources)) {
      connPatch.ownResources = nextResources
    }
  }
  if (Object.keys(connPatch).length > 0) {
    stores.connection.setState(connPatch)
  }
  if (snapshot.mucServiceJid) {
    stores.admin.getState().setMucServiceJid(snapshot.mucServiceJid)
  }

  // 2. Roster + live per-resource presence hydration (single atomic store write)
  // Clear prior presence/resources whenever disconnected OR snapshot carries authoritative `contactPresences`
  // so contacts/devices that went offline while detached never remain stuck "online".
  const rosterState = stores.roster.getState()
  const existingContacts = rosterState.contacts
  const isDisconnected = snapshot.status.state === 'disconnected'
  const preservePriorPresence = !isDisconnected && snapshot.contactPresences === undefined
  const contacts: Contact[] = snapshot.roster.map(entry => {
    const existing = existingContacts.get(bareJid(entry.jid))
    const mapped = mapRosterEntry(entry, existing, preservePriorPresence)
    if (isDisconnected && existing?.presence && existing.presence !== 'offline') {
      mapped.lastSeen = new Date()
    }
    return mapped
  })
  if (!isDisconnected && snapshot.contactPresences) {
    applySnapshotContactPresences(contacts, snapshot.contactPresences, accountJid)
  }
  rosterState.setContacts(contacts, accountJid)

  // 3. Blocking
  stores.blocking.getState().setBlocklist(snapshot.blockedJids.map(bareJid))

  // 4. Conversations (1:1 chat vs MUC room) + recent messages + bookmarks
  const bookmarksByRoom = new Map<string, MucBookmarkRecord>()
  for (const bm of snapshot.bookmarks) {
    bookmarksByRoom.set(bareJid(bm.room_jid), bm)
  }

  const hasAuthoritativeJoinedMucs = snapshot.joinedMucs !== undefined
  const joinedMucsNormalized = new Map<string, string>()
  if (snapshot.joinedMucs) {
    for (const [rawRoomJid, nick] of Object.entries(snapshot.joinedMucs)) {
      joinedMucsNormalized.set(bareJid(rawRoomJid), nick)
    }
  }
  const joiningMucsSet = new Set<string>(
    (snapshot.joiningMucs ?? []).map(bareJid),
  )
  const occupantsByRoomNormalized = new Map<string, MucOccupant[]>()
  if (snapshot.occupantsByRoom) {
    for (const [rawRoomJid, occs] of Object.entries(snapshot.occupantsByRoom)) {
      occupantsByRoomNormalized.set(bareJid(rawRoomJid), occs)
    }
  }
  const readMarkersNormalized = new Map<string, string>()
  if (snapshot.readMarkers) {
    for (const [rawConvJid, stanzaId] of Object.entries(snapshot.readMarkers)) {
      if (stanzaId) {
        readMarkersNormalized.set(bareJid(rawConvJid), stanzaId)
      }
    }
  }

  const chatSummaries: ConversationSummary[] = []
  const roomSummaries = new Map<string, ConversationSummary>()
  const discoveredMucService = (
    snapshot.mucServiceJid ??
    stores.admin.getState().mucServiceJid ??
    ''
  )
    .trim()
    .toLowerCase()
  for (const conv of snapshot.conversations) {
    const convJid = bareJid(conv.jid)
    if (
      conv.kind === 'groupchat' ||
      bookmarksByRoom.has(convJid) ||
      joinedMucsNormalized.has(convJid) ||
      joiningMucsSet.has(convJid)
    ) {
      roomSummaries.set(convJid, conv)
    } else if (
      convJid.startsWith('quickchat-') &&
      (!discoveredMucService || jidDomain(convJid) === discoveredMucService)
    ) {
      // Suppress legacy polluted 1:1 conversations created before MUC invitations stopped
      // falling through into 1:1 message storage.
      evictRoomFromChatStore(stores, convJid)
    } else {
      chatSummaries.push(conv)
    }
  }

  const allRoomJids = new Set<string>([
    ...roomSummaries.keys(),
    ...bookmarksByRoom.keys(),
    ...joinedMucsNormalized.keys(),
    ...joiningMucsSet.keys(),
  ])

  // Evict any misclassified MUC rooms that may have leaked into `stores.chat`.
  for (const roomJid of allRoomJids) {
    evictRoomFromChatStore(stores, roomJid)
  }

  // 4a. 1:1 chats — batch entities, metadata, compat conversations, messages, archived flags,
  // live-edge flags, and drafts in ONE atomic `stores.chat.setState` update instead of O(C^2) Map clones.
  if (chatSummaries.length > 0) {
    const rosterState = stores.roster.getState()
    const chatState = stores.chat.getState()
    const nextEntities = new Map(chatState.conversationEntities)
    const nextConvs = new Map(chatState.conversations)
    const nextMeta = new Map(chatState.conversationMeta)
    const nextMessages = new Map(chatState.messages)
    const nextLiveEdge = new Map(chatState.windowAtLiveEdge)
    const nextArchived = new Set(chatState.archivedConversations)
    const nextDrafts = new Map(chatState.drafts)
    let entitiesChanged = false
    let metaChanged = false
    let convsChanged = false
    let messagesChanged = false
    let liveEdgeChanged = false
    let archivedChanged = false
    let draftsChanged = false
    const chatSigMap = getSignatureMap(savedChatSnapshotSignatures, stores.chat)
    const changedChatSnapshotMsgs: SdkMessage[] = []
    const changedChatSigKeys: Array<[string, string]> = []

    for (const conv of chatSummaries) {
      const convJid = bareJid(conv.jid)
      const rawMsgs = snapshot.recentMessages[conv.jid] ?? snapshot.recentMessages[convJid] ?? []
      const mappedMsgs = rawMsgs
        .slice()
        .sort((a, b) => a.timestamp_ms - b.timestamp_ms || a.id.localeCompare(b.id))
        .map(mapChatMessageRecord)

      const existingMsgs = nextMessages.get(convJid) ?? []
      let mergedMsgs: SdkMessage[] = existingMsgs
      if (mappedMsgs.length > 0) {
        const candidateMerged = mergeChatMessagesNonTruncating(existingMsgs, mappedMsgs, {
          preserveNewerInMemory: true,
        })
        if (!areProjectedMessageListsEquivalent(existingMsgs, candidateMerged)) {
          mergedMsgs = candidateMerged
          nextMessages.set(convJid, mergedMsgs)
          messagesChanged = true
        }
        if (chatState.activeConversationId !== convJid && nextLiveEdge.get(convJid) === false) {
          nextLiveEdge.set(convJid, true)
          liveEdgeChanged = true
        }
        const sigKey = `${accountJid}::${convJid}`
        const sig = computeMessagesCacheSignature(mappedMsgs)
        if (chatSigMap.get(sigKey) !== sig) {
          changedChatSigKeys.push([sigKey, sig])
          changedChatSnapshotMsgs.push(...mappedMsgs)
        }
      }

      const latestMsg = mergedMsgs.length > 0 ? mergedMsgs[mergedMsgs.length - 1] : undefined
      const contactName = rosterState.getContact(convJid)?.name
      const prevEntity = nextEntities.get(convJid)
      const prevConv = nextConvs.get(convJid)
      const prevMeta = nextMeta.get(convJid)
      const prevLast = prevMeta?.lastMessage ?? prevConv?.lastMessage
      const snapshotLast = buildSynthesizedChatPreview(conv, latestMsg)
      const candidateLast =
        prevLast &&
        snapshotLast &&
        prevLast.timestamp.getTime() > snapshotLast.timestamp.getTime()
          ? prevLast
          : snapshotLast
      const lastMessage =
        prevLast && candidateLast && areChatPreviewMessagesEquivalent(prevLast, candidateLast)
          ? prevLast
          : candidateLast
      let readPointer: ReadPointer | undefined = prevMeta?.readPointer ?? prevConv?.readPointer
      let pendingRemoteDisplayedStanzaId: string | undefined =
        prevMeta?.pendingRemoteDisplayedStanzaId ?? prevConv?.pendingRemoteDisplayedStanzaId
      const markerStanzaId = readMarkersNormalized.get(convJid)
      if (markerStanzaId) {
        const markerMsg = mergedMsgs.find(
          m => m.stanzaId === markerStanzaId || m.id === markerStanzaId,
        )
        const prevArchiveId =
          readPointer?.identity.state === 'addressable' ? readPointer.identity.archiveId : undefined
        if (!readPointer || prevArchiveId !== markerStanzaId) {
          if (markerMsg) {
            const candidate: ReadPointer = {
              order: {
                role: 'exact',
                timestamp: markerMsg.timestamp.getTime(),
                tiebreak: { kind: 'chat', id: markerMsg.id },
              },
              identity: {
                state: 'addressable',
                messageId: markerMsg.id,
                archiveId: markerStanzaId,
              },
            }
            if (!readPointer) {
              readPointer = candidate
            } else if (
              readPointer.identity.state === 'local' &&
              readPointer.identity.messageId === markerMsg.id
            ) {
              const advanced = advanceReadPointer(readPointer, candidate)
              readPointer =
                advanced !== readPointer ? advanced : withArchiveId(readPointer, markerStanzaId)
            } else {
              readPointer = advanceReadPointer(readPointer, candidate)
            }
            if (pendingRemoteDisplayedStanzaId === markerStanzaId) {
              pendingRemoteDisplayedStanzaId = undefined
            }
          } else {
            // Marker is older than (or absent from) the snapshot's recent slice:
            // never fabricate a forward-only floor at `latestMsg`/`Date.now()` — preserve
            // any existing `readPointer` and queue `markerStanzaId` for honest resolution.
            pendingRemoteDisplayedStanzaId = markerStanzaId
          }
        }
      }
      const nextName =
        conv.name || contactName || prevEntity?.name || prevConv?.name || jidLocalOrBare(convJid)
      const entity =
        prevEntity &&
        prevEntity.id === convJid &&
        prevEntity.name === nextName &&
        prevEntity.type === 'chat'
          ? prevEntity
          : {
              id: convJid,
              name: nextName,
              type: 'chat' as const,
            }
      if (entity !== prevEntity) {
        nextEntities.set(convJid, entity)
        entitiesChanged = true
      }

      const windowVisible = stores.connection.getState().windowVisible
      const suppressActiveUnread =
        windowVisible &&
        chatState.activeConversationId === convJid &&
        (prevMeta?.unreadCount ?? prevConv?.unreadCount ?? 0) === 0 &&
        conv.unread_count > 0
      const nextUnreadCount = suppressActiveUnread ? 0 : conv.unread_count
      const nextHistoryFloor = prevMeta?.historyFloor ?? prevConv?.historyFloor ?? new Date()
      const nextArchivedAt = conv.archived ? (prevMeta?.archivedAt ?? new Date()) : undefined
      const metaUnchanged =
        prevMeta !== undefined &&
        prevMeta.unreadCount === nextUnreadCount &&
        prevMeta.lastMessage === lastMessage &&
        prevMeta.readPointer === readPointer &&
        prevMeta.pendingRemoteDisplayedStanzaId === pendingRemoteDisplayedStanzaId &&
        prevMeta.historyFloor === nextHistoryFloor &&
        prevMeta.archivedAt === nextArchivedAt
      const mergedMeta = metaUnchanged
        ? prevMeta
        : {
            ...(prevMeta ?? {}),
            unreadCount: nextUnreadCount,
            lastMessage,
            readPointer,
            ...(pendingRemoteDisplayedStanzaId !== undefined
              ? { pendingRemoteDisplayedStanzaId }
              : { pendingRemoteDisplayedStanzaId: undefined }),
            historyFloor: nextHistoryFloor,
            ...(conv.archived ? { archivedAt: nextArchivedAt } : { archivedAt: undefined }),
          }
      if (mergedMeta !== prevMeta) {
        nextMeta.set(convJid, mergedMeta)
        metaChanged = true
      }

      const prevConvWithPrefs = prevConv as (Conversation & { pinned?: boolean; muted?: boolean }) | undefined
      const convUnchanged =
        prevConvWithPrefs !== undefined &&
        entity === prevEntity &&
        mergedMeta === prevMeta &&
        prevConvWithPrefs.name === entity.name &&
        prevConvWithPrefs.unreadCount === mergedMeta.unreadCount &&
        prevConvWithPrefs.lastMessage === mergedMeta.lastMessage &&
        prevConvWithPrefs.readPointer === mergedMeta.readPointer &&
        prevConvWithPrefs.pendingRemoteDisplayedStanzaId === mergedMeta.pendingRemoteDisplayedStanzaId &&
        prevConvWithPrefs.pinned === conv.pinned &&
        prevConvWithPrefs.muted === conv.muted
      const baseConv = convUnchanged
        ? prevConvWithPrefs
        : ({
            ...(prevConv ?? {}),
            ...entity,
            ...mergedMeta,
            pinned: conv.pinned,
            muted: conv.muted,
          } as unknown as Conversation)
      if (baseConv !== prevConv) {
        nextConvs.set(convJid, baseConv)
        convsChanged = true
      }

      if (conv.archived) {
        if (!nextArchived.has(convJid)) {
          nextArchived.add(convJid)
          archivedChanged = true
        }
      } else if (nextArchived.delete(convJid)) {
        archivedChanged = true
      }

      if (!hasPendingDraft?.(convJid)) {
        if (conv.draft_text) {
          if (nextDrafts.get(convJid) !== conv.draft_text) {
            nextDrafts.set(convJid, conv.draft_text)
            draftsChanged = true
          }
        } else if (nextDrafts.delete(convJid)) {
          draftsChanged = true
        }
      }
    }

    if (
      entitiesChanged ||
      convsChanged ||
      metaChanged ||
      messagesChanged ||
      liveEdgeChanged ||
      archivedChanged ||
      draftsChanged
    ) {
      stores.chat.setState({
        ...(entitiesChanged ? { conversationEntities: nextEntities } : {}),
        ...(convsChanged ? { conversations: nextConvs } : {}),
        ...(metaChanged ? { conversationMeta: nextMeta } : {}),
        ...(messagesChanged ? { messages: nextMessages } : {}),
        ...(liveEdgeChanged ? { windowAtLiveEdge: nextLiveEdge } : {}),
        ...(archivedChanged ? { archivedConversations: nextArchived } : {}),
        ...(draftsChanged ? { drafts: nextDrafts } : {}),
      })
    }
    if (
      changedChatSnapshotMsgs.length > 0 &&
      typeof isMessageCacheAvailable === 'function' &&
      isMessageCacheAvailable() &&
      typeof saveMessagesForScope === 'function'
    ) {
      for (const [k, v] of changedChatSigKeys) {
        chatSigMap.set(k, v)
      }
      // Forward-compatibility & dual-storage convergence: heal any stale pre-import
      // `key-unavailable` / legacy rows in IndexedDB `messageCache` with authoritative
      // decrypted rows from Rust SQLite so switching away and returning via
      // `activateConversation()` never resurrects old undecryptable placeholders.
      void saveMessagesForScope('chat', accountJid, changedChatSnapshotMsgs).catch(() => {
        for (const [k] of changedChatSigKeys) {
          chatSigMap.delete(k)
        }
      })
    }
  }

  // 4b. MUC rooms (union of groupchat summaries + bookmarks + live joined/joining rooms) — batch in ONE atomic Zustand update.
  clearPendingMucOccupants(stores)
  const roomState = stores.room.getState()
  const roomSigMap = getSignatureMap(savedRoomSnapshotSignatures, stores.room)
  const changedRoomSnapshotMsgs: SdkRoomMessage[] = []
  const changedRoomSigKeys: Array<[string, string]> = []
  const nonActiveRoomsToResetLiveEdge: string[] = []
  const roomEntries: Array<{ room: Room; resident: SdkRoomMessage[]; draft?: string | null }> = []
  for (const roomJid of allRoomJids) {
    const summary = roomSummaries.get(roomJid)
    const bookmark = bookmarksByRoom.get(roomJid)
    const rawMsgs =
      (summary ? snapshot.recentMessages[summary.jid] : undefined) ??
      snapshot.recentMessages[roomJid] ??
      []
    const existingRoom = roomState.getRoom(roomJid)
    const joinedNick = joinedMucsNormalized.get(roomJid)
    const ownNick =
      joinedNick || bookmark?.nick || existingRoom?.nickname || jidLocalOrBare(accountJid)
    const hasOccupantsSnapshot = occupantsByRoomNormalized.has(roomJid)
    const occupants = occupantsByRoomNormalized.get(roomJid) ?? []
    const occIdToNick = new Map<string, string>(existingRoom?.occupantIdToNick ?? [])
    for (const occ of occupants) {
      if (occ.occupantId) occIdToNick.set(occ.occupantId, occ.nick)
    }
    const mappedMsgs = rawMsgs
      .slice()
      .sort((a, b) => a.timestamp_ms - b.timestamp_ms || a.id.localeCompare(b.id))
      .map(m => mapRoomMessageRecordWithOwnNick(m, ownNick, occIdToNick))
    if (mappedMsgs.length > 0) {
      if (
        roomState.activeRoomJid !== roomJid &&
        roomState.windowAtLiveEdge.get(roomJid) === false
      ) {
        nonActiveRoomsToResetLiveEdge.push(roomJid)
      }
      const sigKey = `${accountJid}::${roomJid}`
      const sig = computeMessagesCacheSignature(mappedMsgs)
      if (roomSigMap.get(sigKey) !== sig) {
        changedRoomSigKeys.push([sigKey, sig])
        changedRoomSnapshotMsgs.push(...mappedMsgs)
      }
    }
    const joinedSinceSnapshotStart =
      snapshot.status.state === 'connected' &&
      liveJoinTracker !== undefined &&
      ((options?.snapshotStartedJoinSeq !== undefined &&
        (liveJoinTracker.roomSeq.get(roomJid) ?? 0) > options.snapshotStartedJoinSeq) ||
        (options?.snapshotGeneratedAtMs !== undefined &&
          options.snapshotGeneratedAtMs > 0 &&
          (liveJoinTracker.roomJoinAt.get(roomJid) ?? 0) > options.snapshotGeneratedAtMs))
    const suppressRoomActiveUnread =
      stores.connection.getState().windowVisible &&
      roomState.activeRoomJid === roomJid &&
      (existingRoom?.unreadCount ?? 0) === 0 &&
      (summary?.unread_count ?? 0) > 0
    const existingRoomMsgs = roomState.messages.get(roomJid) ?? []
    let residentForUpsert: SdkRoomMessage[] = mappedMsgs
    let candidateMerged: SdkRoomMessage[] = mappedMsgs.length > 0 ? mappedMsgs : existingRoomMsgs
    if (mappedMsgs.length > 0 && existingRoomMsgs.length > 0) {
      candidateMerged = mergeRoomMessagesNonTruncating(existingRoomMsgs, mappedMsgs, {
        preserveNewerInMemory: true,
      })
      if (areProjectedMessageListsEquivalent(existingRoomMsgs, candidateMerged)) {
        residentForUpsert = []
      } else {
        residentForUpsert = candidateMerged
      }
    }
    const room = buildRoomFromSummaryAndBookmark(
      accountJid,
      roomJid,
      summary,
      bookmark,
      occupants,
      candidateMerged,
      existingRoom,
      {
        joinedNick,
        hasAuthoritativeJoinedMucs,
        isJoining: joiningMucsSet.has(roomJid),
        hasOccupantsSnapshot,
        snapshotConnected: snapshot.status.state === 'connected',
        joinedSinceSnapshotStart,
        suppressActiveUnread: suppressRoomActiveUnread,
      },
    )
    roomEntries.push({
      room,
      resident: residentForUpsert,
      draft: hasPendingDraft?.(roomJid)
        ? undefined
        : summary
          ? (summary.draft_text ?? null)
          : undefined,
    })
  }
  const removedBookmarks: string[] = []
  for (const [roomJid, existing] of roomState.rooms.entries()) {
    if (existing.isBookmarked && !bookmarksByRoom.has(bareJid(roomJid))) {
      removedBookmarks.push(roomJid)
    }
  }
  const shouldMarkLoaded = snapshot.bookmarks.length > 0 || allRoomJids.size > 0
  if (roomEntries.length > 0 || removedBookmarks.length > 0 || shouldMarkLoaded) {
    roomState.batchUpsertRooms(roomEntries, {
      removeBookmarks: removedBookmarks,
      markBookmarksLoaded: shouldMarkLoaded,
    })
  }
  if (nonActiveRoomsToResetLiveEdge.length > 0) {
    stores.room.setState(state => {
      const nextLiveEdge = new Map(state.windowAtLiveEdge)
      let changed = false
      for (const roomJid of nonActiveRoomsToResetLiveEdge) {
        if (state.activeRoomJid !== roomJid && nextLiveEdge.get(roomJid) === false) {
          nextLiveEdge.set(roomJid, true)
          changed = true
        }
      }
      return changed ? { windowAtLiveEdge: nextLiveEdge } : state
    })
  }
  if (
    changedRoomSnapshotMsgs.length > 0 &&
    typeof isMessageCacheAvailable === 'function' &&
    isMessageCacheAvailable() &&
    typeof saveMessagesForScope === 'function'
  ) {
    for (const [k, v] of changedRoomSigKeys) {
      roomSigMap.set(k, v)
    }
    void saveMessagesForScope('room', accountJid, changedRoomSnapshotMsgs).catch(() => {
      for (const [k] of changedRoomSigKeys) {
        roomSigMap.delete(k)
      }
    })
  }
  if (readMarkersNormalized.size > 0) {
    const freshRoomState = stores.room.getState()
    if (typeof freshRoomState.applyRemoteDisplayed === 'function') {
      for (const roomJid of allRoomJids) {
        const markerStanzaId = readMarkersNormalized.get(roomJid)
        if (markerStanzaId) {
          freshRoomState.applyRemoteDisplayed(roomJid, markerStanzaId)
        }
      }
    }
  }

  // 5. Pending subscriptions & MUC invitations
  const eventsState = stores.events.getState()
  for (const from of snapshot.pendingSubscriptions ?? []) {
    eventsState.addSubscriptionRequest(bareJid(from))
  }
  for (const inv of snapshot.pendingInvitations ?? []) {
    const roomJid = bareJid(inv.roomJid)
    eventsState.addMucInvitation(
      roomJid,
      bareJid(inv.from),
      inv.reason,
      inv.password,
      false,
      Boolean(inv.isQuickChat || roomJid.startsWith('quickchat-')),
    )
  }

  // 6. Ignored users
  if (snapshot.ignoredUsers) {
    setIgnoredUsersOnStore(stores, snapshot.ignoredUsers)
  }
}

function isGroupchatMessage(record: MessageRecord, stores: SDKStores): boolean {
  const convJid = bareJid(record.conversation_jid)
  if (stores.room.getState().rooms.has(convJid)) return true
  if (record.occupant_id !== null || record.sender_nick !== null) return true
  if (stores.chat.getState().hasConversation(convJid)) return false
  return false
}

/**
 * R43 P0-1 guard: prevent spoofed MUC events from hijacking an existing 1:1 chat peer into a room,
 * while still allowing genuine MUC rooms on the discovered `mucServiceJid` (or already in `stores.room`)
 * to evict any stale `stores.chat` entry.
 */
function isSpoofedMucFor1to1Chat(roomJid: string, stores: SDKStores): boolean {
  if (stores.room.getState().rooms.has(roomJid)) return false
  if (!stores.chat.getState().hasConversation(roomJid)) return false
  const mucService = stores.admin.getState().mucServiceJid?.trim().toLowerCase()
  if (mucService && jidDomain(roomJid) === mucService) return false
  return true
}

export interface ApplyEventOptions {
  /** Optional wrapper around asynchronous `mucOccupantUpdated` batch flushes (for projection guarding + O(1) baseline sync + debounced read-marker updates). */
  wrapOccupantFlush?: (roomJids: readonly string[], flush: () => void) => void
}

/**
 * Apply one incremental `CoreEvent` to an account's `SDKStores`.
 * Events belonging to other accounts are ignored cleanly.
 */
export function applyEventToSdkStores(
  event: CoreEvent,
  stores: SDKStores,
  accountJid: string,
  hasPendingDraft?: (convJid: string) => boolean,
  options?: ApplyEventOptions,
): void {
  const targetAccount = bareJid(accountJid)

  if (event.type === 'snapshotReady') {
    const matching = event.snapshot.accounts.find(a => bareJid(a.accountJid) === targetAccount)
    if (matching) {
      projectSnapshotToSdkStores(matching, stores, hasPendingDraft, {
        snapshotGeneratedAtMs: event.snapshot.generatedAtMs,
      })
    }
    return
  }

  if (event.type === 'workerRestarted') {
    return
  }

  if (event.type === 'notification') {
    // Handled by OS/notification listeners; message state comes via `messageReceived`.
    return
  }

  if (event.type === 'error') {
    if (event.account_jid && bareJid(event.account_jid) !== targetAccount) return
    stores.console.getState().addEvent(`[${event.code}] ${event.message}`, 'error')
    if (event.code.startsWith('muc_presence_')) {
      const match = event.message.match(
        /MUC (?:error in|nick-conflict retry failed to send for) ([^:\s]+@[^:\s]+)/i,
      )
      if (match) {
        const roomJid = bareJid(match[1])
        const roomState = stores.room.getState()
        if (roomState.getRoom(roomJid)) {
          roomState.updateRoom(roomJid, { isJoining: false })
        }
      }
    }
    return
  }

  if (bareJid(event.account_jid) !== targetAccount) {
    return
  }

  switch (event.type) {
    case 'connectionChanged': {
      const conn = stores.connection.getState()
      const mapped = mapCoreConnectionStatus(event.status)
      conn.setStatus(mapped.status)
      if (
        event.status.state !== 'connected' &&
        (conn.isCatchingUp || conn.replayOwners > 0 || conn.catchUpOwners > 0)
      ) {
        conn.resetCatchUp()
      }
      conn.setError(
        mapped.error,
        mapped.error !== null ? classifyCoreConnectionError(mapped.error) : undefined,
      )
      if (event.connection_security !== undefined) {
        conn.setConnectionSecurity(event.connection_security)
        const methodFromSecurity = connectionMethodFromSecurity(event.connection_security)
        if (methodFromSecurity !== null) {
          conn.setConnectionMethod(methodFromSecurity)
        }
      } else if (event.status.state === 'disconnected' || event.status.state === 'error') {
        conn.setConnectionSecurity({ status: 'disconnected' })
      }
      if (event.bound_jid) {
        conn.setJid(event.bound_jid)
      }
      if (event.status.state === 'disconnected') {
        clearPendingMucOccupants(stores)
        const joinTracker = liveMucJoinTrackers.get(stores.room)
        if (joinTracker) {
          joinTracker.roomSeq.clear()
          joinTracker.roomJoinAt.clear()
        }
        stores.roster.getState().resetAllPresence()
        conn.clearOwnResources()
        const roomState = stores.room.getState()
        const disconnectedEntries: Array<{ room: Room }> = []
        for (const room of roomState.rooms.values()) {
          if (room.joined || room.isJoining || room.occupants.size > 0) {
            disconnectedEntries.push({
              room: {
                ...room,
                joined: false,
                isJoining: false,
                occupants: new Map(),
              },
            })
          }
        }
        if (disconnectedEntries.length > 0) {
          roomState.batchUpsertRooms(disconnectedEntries)
        }
      }
      break
    }

    case 'messageReceived':
    case 'messageSent': {
      const msg = event.message
      const isLiveArrival =
        event.type === 'messageReceived' && !msg.outgoing && event.from_archive !== true
      if (isGroupchatMessage(msg, stores)) {
        const roomJid = bareJid(msg.conversation_jid)
        flushPendingMucOccupants(stores, roomJid)
        const roomState = stores.room.getState()
        if (!roomState.getRoom(roomJid)) {
          roomState.addRoom(
            buildRoomFromSummaryAndBookmark(targetAccount, roomJid, undefined, undefined, [], [], undefined),
          )
        }
        const existingRoom = roomState.getRoom(roomJid)
        const ownNick = existingRoom?.nickname
        const mapped = mapRoomMessageRecordWithOwnNick(msg, ownNick, existingRoom?.occupantIdToNick)
        const ignoreState = stores.ignore.getState()
        const roomIgnored = ignoreState.getIgnoredForRoom(roomJid)
        const globalIgnored = ignoreState.getIgnoredForRoom(GLOBAL_IGNORE_SCOPE)
        const isIgnoredSender =
          (roomIgnored.length > 0 &&
            isMessageFromIgnoredUser(roomIgnored, mapped, existingRoom?.nickToJidCache)) ||
          (globalIgnored.length > 0 &&
            isMessageFromIgnoredUser(globalIgnored, mapped, existingRoom?.nickToJidCache))
        const shouldIncrementMentions =
          isLiveArrival &&
          !isIgnoredSender &&
          Boolean(mapped.isPrivate || mapped.isMention || mapped.isMentionAll)
        roomState.addMessage(roomJid, mapped, {
          isLiveArrival,
          incrementUnread: isLiveArrival && !isIgnoredSender,
          ...(shouldIncrementMentions ? { incrementMentions: true } : {}),
        })
      } else {
        const convJid = bareJid(msg.conversation_jid)
        const chatState = stores.chat.getState()
        const mapped = mapChatMessageRecord(msg)
        if (!chatState.hasConversation(convJid)) {
          const contactName = stores.roster.getState().getContact(convJid)?.name
          chatState.addConversation({
            id: convJid,
            name: contactName || jidLocalOrBare(convJid),
            type: 'chat',
            unreadCount: 0,
            lastMessage: mapped,
          })
        }
        chatState.addMessage(mapped, { isLiveArrival })
      }
      break
    }

    case 'messageUpdated': {
      const msg = event.message
      const convJid = bareJid(event.conversation_jid)
      if (isGroupchatMessage(msg, stores)) {
        const existingRoom = stores.room.getState().getRoom(convJid)
        const mapped = mapRoomMessageRecordWithOwnNick(
          msg,
          existingRoom?.nickname,
          existingRoom?.occupantIdToNick,
        )
        const roomAliases = (
          mapped as SdkRoomMessage & {
            stanzaIdAliases?: readonly string[]
            correctionStanzaIds?: string[]
          }
        )
        stores.room.getState().updateMessage(convJid, mapped.id, {
          body: mapped.body,
          from: mapped.from,
          nick: mapped.nick,
          occupantId: mapped.occupantId,
          isEdited: mapped.isEdited,
          originalBody: mapped.originalBody,
          isRetracted: mapped.isRetracted,
          retractedAt: mapped.retractedAt,
          isModerated: mapped.isModerated,
          moderatedBy: mapped.moderatedBy,
          moderationReason: mapped.moderationReason,
          poll: mapped.poll,
          pollClosed: mapped.pollClosed,
          pollClosedAt: mapped.pollClosedAt,
          isPrivate: mapped.isPrivate,
          whisperWith: mapped.whisperWith,
          whisperWithOccupantId: mapped.whisperWithOccupantId,
          ...(roomAliases.stanzaIdAliases ? { stanzaIdAliases: roomAliases.stanzaIdAliases } : {}),
          ...(roomAliases.correctionStanzaIds
            ? { correctionStanzaIds: roomAliases.correctionStanzaIds }
            : {}),
          linkPreview: mapped.linkPreview,
          forwarded: mapped.forwarded,
          references: mapped.references,
          noStyling: mapped.noStyling,
          isMention: mapped.isMention,
          isMentionAll: mapped.isMentionAll,
          mentions: mapped.mentions,
          replyTo: mapped.replyTo,
          reactions: mapped.reactions,
          securityContext: mapped.securityContext,
          contentAvailability: mapped.contentAvailability,
          encryptedPayload: mapped.encryptedPayload,
          attachment: mapped.attachment,
          stanzaId: mapped.stanzaId,
          deliveryError: mapped.deliveryError,
        } as Partial<SdkRoomMessage>)
      } else {
        const mapped = mapChatMessageRecord(msg)
        // Pass the full `mapped` target object (not bare `mapped.id` string) so
        // `chatStore.updateMessage` also updates `lastMessage` preview and IndexedDB
        // `messageCache` when the conversation is currently deactivated/non-resident
        // (e.g. while the user is in Settings importing/unlocking an OpenPGP key).
        stores.chat.getState().updateMessage(convJid, mapped, {
          body: mapped.body,
          isEdited: mapped.isEdited,
          originalBody: mapped.originalBody,
          isRetracted: mapped.isRetracted,
          retractedAt: mapped.retractedAt,
          isModerated: mapped.isModerated,
          moderatedBy: mapped.moderatedBy,
          moderationReason: mapped.moderationReason,
          pollClosedAt: mapped.pollClosedAt,
          linkPreview: mapped.linkPreview,
          forwarded: mapped.forwarded,
          references: mapped.references,
          noStyling: mapped.noStyling,
          stanzaIdAliases: mapped.stanzaIdAliases,
          replyTo: mapped.replyTo,
          reactions: mapped.reactions,
          securityContext: mapped.securityContext,
          contentAvailability: mapped.contentAvailability,
          encryptedPayload: mapped.encryptedPayload,
          attachment: mapped.attachment,
          stanzaId: mapped.stanzaId,
          deliveryError: mapped.deliveryError,
        })
      }
      break
    }

    case 'messageDeleted': {
      const convJid = bareJid(event.conversation_jid)
      const roomState = stores.room.getState()
      const canTouchCache =
        typeof isMessageCacheAvailable === 'function' &&
        isMessageCacheAvailable() &&
        typeof deleteMessage === 'function'
      if (roomState.rooms.has(convJid)) {
        stores.room.setState(state => {
          const prevList = state.messages.get(convJid)
          const filtered = prevList ? prevList.filter(m => m.id !== event.message_id) : undefined
          const listChanged = Boolean(prevList && filtered && filtered.length !== prevList.length)
          const existingRoom = state.rooms.get(convJid)
          const existingMeta = state.roomMeta.get(convJid)
          const previewHit =
            existingRoom?.lastMessage?.id === event.message_id ||
            existingMeta?.lastMessage?.id === event.message_id
          if (!listChanged && !previewHit) return state
          const nextMessages = listChanged && filtered ? new Map(state.messages).set(convJid, filtered) : state.messages
          const nextLast = filtered && filtered.length > 0 ? filtered[filtered.length - 1] : undefined
          const patch: Partial<typeof state> = {}
          if (listChanged) patch.messages = nextMessages
          if (previewHit) {
            if (existingRoom) {
              patch.rooms = new Map(state.rooms).set(convJid, { ...existingRoom, lastMessage: nextLast })
            }
            if (existingMeta) {
              patch.roomMeta = new Map(state.roomMeta).set(convJid, { ...existingMeta, lastMessage: nextLast })
            }
          }
          return patch
        })
        if (canTouchCache) {
          void deleteMessage('room', convJid, event.message_id, undefined, undefined, targetAccount).catch(() => {})
        }
      } else if (stores.chat.getState().hasConversation(convJid)) {
        stores.chat.getState().removeMessage(convJid, event.message_id)
        if (canTouchCache) {
          void deleteMessage('chat', convJid, event.message_id, undefined, targetAccount).catch(() => {})
        }
      }
      break
    }

    case 'chatStateReceived': {
      const convJid = bareJid(event.conversation_jid)
      const isTyping = event.state === 'composing'
      if (stores.room.getState().rooms.has(convJid)) {
        const slashIdx = event.sender_jid.indexOf('/')
        const nick = slashIdx >= 0 ? event.sender_jid.slice(slashIdx + 1) : jidLocalOrBare(event.sender_jid)
        stores.room.getState().setTyping(convJid, nick, isTyping)
      } else {
        stores.chat.getState().setTyping(convJid, bareJid(event.sender_jid), isTyping)
      }
      break
    }

    case 'receiptReceived': {
      const convJid = bareJid(event.conversation_jid)
      if (stores.room.getState().rooms.has(convJid)) {
        stores.room.getState().updateMessage(convJid, event.message_id, {
          deliveryError: undefined,
        })
      } else {
        const chatState = stores.chat.getState()
        const existing = (chatState.messages.get(convJid) ?? []).find(
          m =>
            m.id === event.message_id ||
            m.originId === event.message_id ||
            m.stanzaId === event.message_id,
        )
        chatState.updateMessage(convJid, existing ?? event.message_id, {
          deliveryError: undefined,
        })
      }
      break
    }

    case 'readMarkerUpdated': {
      const convJid = bareJid(event.marker.conversation_jid)
      const stanzaId = event.marker.last_read_stanza_id
      if (!stanzaId) break
      const roomState = stores.room.getState()
      if (roomState.rooms.has(convJid)) {
        if (typeof roomState.applyRemoteDisplayed === 'function') {
          roomState.applyRemoteDisplayed(convJid, stanzaId)
        } else {
          roomState.markAsRead(convJid)
        }
      } else if (stores.chat.getState().hasConversation(convJid)) {
        const chatState = stores.chat.getState()
        if (typeof chatState.applyRemoteDisplayed === 'function') {
          chatState.applyRemoteDisplayed(convJid, stanzaId)
        } else {
          chatState.markAsRead(convJid)
        }
      }
      break
    }

    case 'conversationUpdated': {
      const conv = event.conversation
      const convJid = bareJid(conv.jid)
      const windowVisible = stores.connection.getState().windowVisible
      if (conv.kind === 'groupchat' || stores.room.getState().rooms.has(convJid)) {
        evictRoomFromChatStore(stores, convJid)
        const roomState = stores.room.getState()
        const existing = roomState.getRoom(convJid)
        const suppressActiveUnread =
          windowVisible &&
          roomState.activeRoomJid === convJid &&
          (existing?.unreadCount ?? 0) === 0 &&
          conv.unread_count > 0
        if (!existing) {
          roomState.addRoom(
            buildRoomFromSummaryAndBookmark(targetAccount, convJid, conv, undefined, [], [], undefined),
          )
        } else {
          const residentMsgs = stores.room.getState().messages.get(convJid) ?? []
          const residentLatest =
            conv.last_message_id !== null
              ? residentMsgs.find(m => m.id === conv.last_message_id)
              : undefined
          const candidateLast =
            conv.last_message_id === null
              ? undefined
              : buildSynthesizedRoomPreview(conv, residentLatest)
          const nextLastMessage =
            !residentLatest &&
            existing.lastMessage &&
            candidateLast &&
            samePreviewMessage(existing.lastMessage, candidateLast)
              ? existing.lastMessage
              : candidateLast
          const nextUnread = suppressActiveUnread ? 0 : conv.unread_count
          const nextMentions = suppressActiveUnread ? 0 : conv.mention_count
          const nextName = conv.name || existing.name
          const nextSubject = conv.subject !== undefined ? conv.subject : existing.subject
          const nextNotifyAll =
            conv.notifyLevel !== undefined ? conv.notifyLevel === 'all' : existing.notifyAllPersistent
          const nextNotifyOff =
            conv.notifyLevel !== undefined
              ? conv.notifyLevel === 'off' || conv.notifyLevel === 'none'
              : existing.notifyOffPersistent
          const roomChanged =
            nextName !== existing.name ||
            nextSubject !== existing.subject ||
            nextNotifyAll !== existing.notifyAllPersistent ||
            nextNotifyOff !== existing.notifyOffPersistent ||
            nextUnread !== (existing.unreadCount ?? 0) ||
            nextMentions !== (existing.mentionsCount ?? 0) ||
            conv.muted !== Boolean(existing.muted) ||
            !samePreviewMessage(existing.lastMessage, nextLastMessage)
          if (roomChanged) {
            roomState.updateRoom(convJid, {
              ...(conv.name ? { name: conv.name } : {}),
              ...(conv.subject !== undefined ? { subject: conv.subject } : {}),
              ...(conv.notifyLevel !== undefined
                ? {
                    notifyAllPersistent: conv.notifyLevel === 'all',
                    notifyOffPersistent: conv.notifyLevel === 'off' || conv.notifyLevel === 'none',
                  }
                : {}),
              unreadCount: nextUnread,
              mentionsCount: nextMentions,
              muted: conv.muted,
              lastMessage: nextLastMessage,
            })
          }
        }
        if (!hasPendingDraft?.(convJid)) {
          if (conv.draft_text !== null) {
            if (roomState.drafts.get(convJid) !== conv.draft_text) {
              roomState.setDraft(convJid, conv.draft_text)
            }
          } else if (roomState.drafts.has(convJid)) {
            roomState.clearDraft(convJid)
          }
        }
      } else {
        const chatState = stores.chat.getState()
        if (!chatState.hasConversation(convJid)) {
          chatState.addConversation({
            id: convJid,
            name: conv.name || jidLocalOrBare(convJid),
            type: 'chat',
            unreadCount: conv.unread_count,
            lastMessage: buildSynthesizedChatPreview(conv),
          })
        } else {
          const existingName = chatState.conversations.get(convJid)?.name
          if (conv.name && conv.name !== existingName) {
            chatState.updateConversationName(convJid, conv.name)
          }
          stores.chat.setState(state => {
            const prevMeta = state.conversationMeta.get(convJid)
            const prevConv = state.conversations.get(convJid)
            if (!prevConv) return state
            const suppressActiveUnread =
              windowVisible &&
              state.activeConversationId === convJid &&
              (prevConv.unreadCount ?? 0) === 0 &&
              conv.unread_count > 0
            const nextUnread = suppressActiveUnread ? 0 : conv.unread_count
            const residentLatest =
              conv.last_message_id !== null
                ? chatState.getMessage(convJid, conv.last_message_id)
                : undefined
            const candidateLast =
              conv.last_message_id === null
                ? undefined
                : buildSynthesizedChatPreview(conv, residentLatest)
            const prevLast = prevMeta?.lastMessage ?? prevConv.lastMessage
            const nextLastMessage =
              !residentLatest && prevLast && candidateLast && samePreviewMessage(prevLast, candidateLast)
                ? prevLast
                : candidateLast
            const prevUnread = prevConv.unreadCount ?? 0
            const prevMetaUnread = prevMeta?.unreadCount ?? prevUnread
            const prevPinned = Boolean((prevConv as { pinned?: boolean }).pinned)
            const prevMuted = Boolean((prevConv as { muted?: boolean }).muted)
            if (
              prevUnread === nextUnread &&
              prevMetaUnread === nextUnread &&
              prevPinned === conv.pinned &&
              prevMuted === conv.muted &&
              samePreviewMessage(prevLast, nextLastMessage)
            ) {
              return state
            }
            const nextMeta = new Map(state.conversationMeta)
            nextMeta.set(convJid, {
              ...(prevMeta ?? {}),
              unreadCount: nextUnread,
              lastMessage: nextLastMessage,
            })
            const nextConvs = new Map(state.conversations)
            nextConvs.set(convJid, {
              ...prevConv,
              unreadCount: nextUnread,
              lastMessage: nextLastMessage,
              pinned: conv.pinned,
              muted: conv.muted,
            } as Conversation)
            return { conversationMeta: nextMeta, conversations: nextConvs }
          })
        }
        const currentlyArchived = stores.chat.getState().isArchived(convJid)
        if (conv.archived && !currentlyArchived) chatState.archiveConversation(convJid)
        else if (!conv.archived && currentlyArchived) chatState.unarchiveConversation(convJid)
        if (!hasPendingDraft?.(convJid)) {
          if (conv.draft_text !== null) {
            if (stores.chat.getState().drafts.get(convJid) !== conv.draft_text) {
              chatState.setDraft(convJid, conv.draft_text)
            }
          } else if (stores.chat.getState().drafts.has(convJid)) {
            chatState.clearDraft(convJid)
          }
        }
      }
      break
    }

    case 'rosterUpdated': {
      const rosterState = stores.roster.getState()
      const existing = rosterState.contacts
      const mapped = event.roster.map(entry =>
        mapRosterEntry(entry, existing.get(bareJid(entry.jid))),
      )
      rosterState.setContacts(mapped, targetAccount)
      break
    }

    case 'presenceUpdated': {
      const fromBare = bareJid(event.from)
      const priority = event.priority ?? 0
      const lastInteraction = parseOptionalDate(event.idle_since)

      // Route own sibling resources (`alice@example.com/mobile`) to connectionStore.ownResources.
      if (fromBare === targetAccount) {
        const res = jidResource(event.from)
        const ownBound = stores.connection.getState().jid
        const ownRes = ownBound ? jidResource(ownBound) : null
        if (res && res !== ownRes) {
          if (event.presence_type === 'unavailable') {
            stores.connection.getState().removeOwnResource(res)
          } else if (event.presence_type === 'available') {
            stores.connection
              .getState()
              .updateOwnResource(res, event.show ?? null, priority, event.status, lastInteraction)
          }
        }
        break
      }

      const fromRes = jidResource(event.from)
      const canonicalFrom = fromRes ? `${fromBare}/${fromRes}` : fromBare
      const rosterState = stores.roster.getState()
      if (event.presence_type === 'unavailable') {
        if (typeof rosterState.queuePresenceRemoval === 'function') {
          rosterState.queuePresenceRemoval(canonicalFrom)
        } else {
          rosterState.removePresence(canonicalFrom)
        }
      } else if (event.presence_type === 'available') {
        if (typeof rosterState.queuePresence === 'function') {
          rosterState.queuePresence(
            canonicalFrom,
            event.show ?? null,
            priority,
            event.status,
            lastInteraction,
          )
        } else {
          rosterState.updatePresence(
            canonicalFrom,
            event.show ?? null,
            priority,
            event.status,
            lastInteraction,
          )
        }
      } else if (event.presence_type === 'error') {
        rosterState.setPresenceError(fromBare, event.status || 'Presence error')
      } else if (event.presence_type === 'subscribe') {
        stores.events.getState().addSubscriptionRequest(fromBare)
      }
      break
    }

    case 'mucJoining': {
      const roomJid = bareJid(event.room_jid)
      if (isSpoofedMucFor1to1Chat(roomJid, stores)) {
        break
      }
      evictRoomFromChatStore(stores, roomJid)
      const roomState = stores.room.getState()
      const existing = roomState.getRoom(roomJid)
      if (!existing) {
        roomState.addRoom({
          ...buildRoomFromSummaryAndBookmark(targetAccount, roomJid, undefined, undefined, [], [], undefined),
          nickname: event.nick || jidLocalOrBare(targetAccount),
          joined: false,
          isJoining: true,
        })
      } else {
        roomState.updateRoom(roomJid, {
          isJoining: true,
          ...(event.nick ? { nickname: event.nick } : {}),
        })
      }
      break
    }

    case 'mucJoined': {
      const roomJid = bareJid(event.room_jid)
      if (isSpoofedMucFor1to1Chat(roomJid, stores)) {
        break
      }
      const joinTracker = getOrCreateLiveMucJoinTracker(stores.room)
      joinTracker.seq += 1
      joinTracker.roomSeq.set(roomJid, joinTracker.seq)
      joinTracker.roomJoinAt.set(roomJid, Date.now())
      evictRoomFromChatStore(stores, roomJid)
      flushPendingMucOccupants(stores, roomJid)
      const roomState = stores.room.getState()
      const existing = roomState.getRoom(roomJid)
      if (!existing) {
        roomState.addRoom({
          ...buildRoomFromSummaryAndBookmark(targetAccount, roomJid, undefined, undefined, [], [], undefined),
          nickname: event.nick,
          joined: true,
          isJoining: false,
        })
      } else {
        const selfOccupant = existing.occupants.get(event.nick) ?? existing.selfOccupant
        roomState.updateRoom(roomJid, {
          joined: true,
          isJoining: false,
          nickname: event.nick,
          ...(selfOccupant ? { selfOccupant } : {}),
        })
      }
      break
    }

    case 'mucOccupantUpdated': {
      const roomJid = bareJid(event.occupant.roomJid)
      if (isSpoofedMucFor1to1Chat(roomJid, stores)) {
        break
      }
      evictRoomFromChatStore(stores, roomJid)
      let batch = occupantBatches.get(stores.room)
      if (!batch) {
        batch = {
          stores,
          byRoom: new Map(),
          wrapFlush: options?.wrapOccupantFlush,
          timer: null,
        }
        occupantBatches.set(stores.room, batch)
      } else if (options?.wrapOccupantFlush) {
        batch.wrapFlush = options.wrapOccupantFlush
      }
      let roomMap = batch.byRoom.get(roomJid)
      if (!roomMap) {
        roomMap = new Map()
        batch.byRoom.set(roomJid, roomMap)
      }
      roomMap.set(event.occupant.nick, { targetAccount, occupant: event.occupant })
      if (batch.timer === null) {
        batch.timer = setTimeout(() => {
          flushPendingMucOccupants(stores)
        }, 16)
      }
      break
    }

    case 'mucModerated': {
      const roomJid = bareJid(event.room_jid)
      const roomState = stores.room.getState()
      const existingMsg =
        roomState.getMessage(roomJid, event.target_id) ??
        (roomState.messages.get(roomJid) ?? []).find(
          m =>
            m.id === event.target_id ||
            m.stanzaId === event.target_id ||
            m.originId === event.target_id,
        )
      void roomState.updateMessage(
        roomJid,
        existingMsg?.id ?? event.target_id,
        {
          isRetracted: true,
          isModerated: true,
          moderatedBy: event.moderated_by,
          moderationReason: event.reason,
          body: '',
        },
        event.target_id,
        existingMsg,
      )
      break
    }

    case 'mucSubjectChanged': {
      const roomJid = bareJid(event.room_jid)
      if (isSpoofedMucFor1to1Chat(roomJid, stores)) {
        break
      }
      evictRoomFromChatStore(stores, roomJid)
      const roomState = stores.room.getState()
      if (!roomState.getRoom(roomJid)) {
        roomState.addRoom({
          ...buildRoomFromSummaryAndBookmark(targetAccount, roomJid, undefined, undefined, [], [], undefined),
          subject: event.subject,
        })
      } else {
        roomState.updateRoom(roomJid, { subject: event.subject })
      }
      break
    }

    case 'mucLeft': {
      const roomJid = bareJid(event.room_jid)
      const joinTracker = liveMucJoinTrackers.get(stores.room)
      if (joinTracker) {
        joinTracker.roomSeq.delete(roomJid)
        joinTracker.roomJoinAt.delete(roomJid)
      }
      clearPendingMucOccupants(stores, roomJid)
      const roomState = stores.room.getState()
      if (roomState.getRoom(roomJid)) {
        roomState.updateRoom(roomJid, {
          joined: false,
          isJoining: false,
          occupants: new Map(),
        })
      }
      break
    }

    case 'bookmarksUpdated': {
      const roomState = stores.room.getState()
      const activeBookmarkJids = new Set(event.bookmarks.map(bm => bareJid(bm.room_jid)))
      const entries: Array<{ room: Room }> = []
      for (const bm of event.bookmarks) {
        const roomJid = bareJid(bm.room_jid)
        evictRoomFromChatStore(stores, roomJid)
        const existing = roomState.getRoom(roomJid)
        if (!existing) {
          entries.push({
            room: buildRoomFromSummaryAndBookmark(
              targetAccount,
              roomJid,
              undefined,
              bm,
              [],
              [],
              undefined,
            ),
          })
        } else {
          const rawLevel = bm.notify_level?.trim().toLowerCase()
          const normalizedNotifyLevel: 'all' | 'mentions' | 'none' | undefined =
            rawLevel === 'all'
              ? 'all'
              : rawLevel === 'off' || rawLevel === 'none'
                ? 'none'
                : rawLevel === 'mentions'
                  ? 'mentions'
                  : undefined
          const inRoom = existing.joined || !!existing.isJoining
          entries.push({
            room: {
              ...existing,
              name: bm.name || existing.name,
              nickname: inRoom ? existing.nickname : (bm.nick || existing.nickname),
              isBookmarked: true,
              autojoin: bm.autojoin,
              password: bm.password ?? undefined,
              bookmarkNick: bm.nick ?? undefined,
              notifyAllPersistent: normalizedNotifyLevel === 'all',
              notifyOffPersistent: normalizedNotifyLevel === 'none',
            },
          })
        }
      }
      const removeBookmarks: string[] = []
      for (const [roomJid, existing] of roomState.rooms.entries()) {
        if (existing.isBookmarked && !activeBookmarkJids.has(bareJid(roomJid))) {
          removeBookmarks.push(roomJid)
        }
      }
      roomState.batchUpsertRooms(entries, {
        removeBookmarks,
        markBookmarksLoaded: true,
      })
      break
    }

    case 'blockingUpdated': {
      stores.blocking.getState().setBlocklist(event.blocked_jids.map(bareJid))
      break
    }

    case 'subscriptionRequested': {
      stores.events.getState().addSubscriptionRequest(bareJid(event.from))
      break
    }

    case 'mucInvitationReceived': {
      const inv = event.invitation
      const roomJid = bareJid(inv.roomJid)
      stores.events.getState().addMucInvitation(
        roomJid,
        bareJid(inv.from),
        inv.reason,
        inv.password,
        false,
        Boolean(inv.isQuickChat || roomJid.startsWith('quickchat-')),
      )
      break
    }

    case 'mucVoiceRequestReceived': {
      const roomJid = bareJid(event.room_jid)
      const nick = event.user_nick?.trim() ?? ''
      const jid = event.user_jid?.trim() ?? ''
      if (roomJid && nick && jid) {
        stores.events.getState().addVoiceRequest({
          id: event.request_id || `${roomJid}:${nick}`,
          roomJid,
          nick,
          jid,
        })
      }
      break
    }

    case 'ignoredUsersUpdated': {
      setIgnoredUsersOnStore(stores, event.jids)
      break
    }

    case 'savedMessagesUpdated': {
      const upserts = (event.upserts ?? []).map(item =>
        mapSavedMessageItem(item, targetAccount, stores),
      )
      const removedIds = event.removed_ids ?? []
      if (upserts.length > 0 || removedIds.length > 0) {
        stores.saved.getState().applyNotify({ upserts, removedIds })
      }
      break
    }

    case 'serverCapabilitiesUpdated': {
      const connState = stores.connection.getState()
      const domain = jidDomain(targetAccount)
      const incomingFeatures = Array.isArray(event.server_features) ? event.server_features : []
      if (incomingFeatures.length > 0) {
        const prevInfo = connState.serverInfo
        const merged = Array.from(
          new Set([...(prevInfo?.features ?? []), ...incomingFeatures]),
        ).sort()
        const sameFeatures =
          prevInfo !== null &&
          prevInfo.domain === domain &&
          prevInfo.features.length === merged.length &&
          prevInfo.features.every((f, idx) => f === merged[idx])
        if (!sameFeatures) {
          connState.setServerInfo({
            domain,
            identities:
              prevInfo?.identities && prevInfo.identities.length > 0
                ? prevInfo.identities
                : [{ category: 'server', type: 'im', name: domain }],
            features: merged,
          })
        }
        const hasFulltext = merged.some(
          f => f === 'urn:xmpp:fulltext:0' || (f.includes('mam') && f.includes('fulltext')),
        )
        if (hasFulltext && !connState.mamFulltextSearch) {
          connState.setMAMFulltextSearch(true)
        }
      }
      if (event.upload_service_jid) {
        const prevUpload = connState.httpUploadService
        const nextMaxSize = event.upload_max_file_size
        const nextRetention = event.upload_supports_retention ? true : undefined
        if (
          !prevUpload ||
          prevUpload.jid !== event.upload_service_jid ||
          prevUpload.maxFileSize !== nextMaxSize ||
          prevUpload.supportsRetention !== nextRetention
        ) {
          connState.setHttpUploadService({
            jid: event.upload_service_jid,
            ...(nextMaxSize !== undefined ? { maxFileSize: nextMaxSize } : {}),
            ...(nextRetention ? { supportsRetention: true } : {}),
          })
        }
      }
      break
    }

    case 'rawStanza': {
      if (stores.console.getState().isOpen) {
        const dir =
          event.direction === 'in' || event.direction === 'incoming'
            ? 'incoming'
            : 'outgoing'
        stores.console.getState().addPacket(dir, event.xml)
      }
      break
    }

    case 'openPgpStatusChanged':
    case 'peerKeysUpdated':
    case 'trustStateChanged':
      // Handled by CoreBridgeE2EEAdapter.
      break
  }
}
