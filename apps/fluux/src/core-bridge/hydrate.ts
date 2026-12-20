// @scope.file fluux.core_bridge.hydrate
// @hash sha256:937ea5eb2872c794
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.types sha256:5bf56c8b3a2a2404
// Pure, framework-agnostic state adapter and Zustand store factory translating `UiSnapshot` hydration payloads and incremental `CoreEvent`s into normalized multi-account view models so React UI stays 100% identical across Tauri and Web/PWA WASM runtimes.

import { create, type StoreApi, type UseBoundStore } from 'zustand'
import type {
  AccountSnapshot,
  ChatState,
  ConnectionSecurity,
  ConnectionStatus,
  ConversationSummary,
  CoreBridge,
  CoreEvent,
  MessageRecord,
  MucBookmarkRecord,
  MucInvitationRecord,
  MucOccupant,
  NotificationPayload,
  OpenPgpAccountStatus,
  PeerKeySummary,
  PresenceShow,
  PresenceType,
  RawStanzaEntry,
  RosterEntry,
  UiSnapshot,
} from './types'

const MAX_RAW_STANZAS = 500

/** Marker note emitted by `yakyu-openpgp` when a message only carried an outer signature (never trusted as verified). */
export const OUTER_SIGNATURE_NOTE = 'outer-signature'

export interface PeerPresenceState {
  presenceType: PresenceType
  show?: PresenceShow
  status?: string
}

export interface NormalizedAccountState {
  accountJid: string
  boundJid?: string
  status: ConnectionStatus
  connectionSecurity?: ConnectionSecurity | null
  unreadTotal: number
  conversationsByJid: Record<string, ConversationSummary>
  conversationOrder: string[]
  messagesByConversation: Record<string, MessageRecord[]>
  rosterByJid: Record<string, RosterEntry>
  bookmarksByRoom: Record<string, MucBookmarkRecord>
  blockedJids: string[]
  openpgp: OpenPgpAccountStatus
  peerKeysByJid: Record<string, PeerKeySummary[]>
  typingByConversation: Record<string, Record<string, ChatState>>
  presenceByJid: Record<string, PeerPresenceState>
  occupantsByRoom: Record<string, Record<string, MucOccupant>>
  ownNickname?: string
  ownAvatarHash?: string
  ownPresenceShow?: string
  ownPresenceStatus?: string
  serverFeatures: string[]
  uploadServiceJid?: string
  uploadMaxFileSize?: number
  mucServiceJid?: string
  pendingSubscriptions: string[]
  pendingInvitations: MucInvitationRecord[]
  ignoredUsers: string[]
  rawStanzas: RawStanzaEntry[]
}

export interface CoreBridgeErrorNotice {
  accountJid?: string
  code: string
  message: string
}

export interface CoreBridgeViewState {
  generatedAtMs: number
  unreadTotal: number
  accounts: Record<string, NormalizedAccountState>
  accountOrder: string[]
  lastError: CoreBridgeErrorNotice | null
  lastNotification: NotificationPayload | null
}

export interface CoreBridgeStoreState extends CoreBridgeViewState {
  hydrate: (snapshot: UiSnapshot, options?: HydrateSnapshotOptions) => void
  applyEvent: (event: CoreEvent) => void
  attachBridge: (bridge: CoreBridge) => () => void
  reset: () => void
}

export interface HydrateSnapshotOptions {
  /**
   * When `true` (default when `existing` is supplied and snapshot contains a subset),
   * merges snapshot accounts into existing accounts instead of discarding untouched accounts.
   * When `false`, replaces the entire account map with `snapshot.accounts`.
   */
  merge?: boolean
}

function emptyOpenPgpStatus(): OpenPgpAccountStatus {
  return {
    hasKey: false,
    secondaryKeys: [],
    trustVerdict: { status: 'uninitialized' },
    publishedOnServer: false,
    pqcPinnedPeers: [],
  }
}

export function createEmptyCoreViewState(): CoreBridgeViewState {
  return {
    generatedAtMs: 0,
    unreadTotal: 0,
    accounts: {},
    accountOrder: [],
    lastError: null,
    lastNotification: null,
  }
}

function createPlaceholderAccount(accountJid: string): NormalizedAccountState {
  return {
    accountJid,
    status: { state: 'disconnected' },
    unreadTotal: 0,
    conversationsByJid: {},
    conversationOrder: [],
    messagesByConversation: {},
    rosterByJid: {},
    bookmarksByRoom: {},
    blockedJids: [],
    openpgp: emptyOpenPgpStatus(),
    peerKeysByJid: {},
    typingByConversation: {},
    presenceByJid: {},
    occupantsByRoom: {},
    serverFeatures: [],
    pendingSubscriptions: [],
    pendingInvitations: [],
    ignoredUsers: [],
    rawStanzas: [],
  }
}

function sortConversationOrder(conversationsByJid: Record<string, ConversationSummary>): string[] {
  return Object.values(conversationsByJid)
    .sort((a, b) => {
      if (a.pinned !== b.pinned) return a.pinned ? -1 : 1
      const tsA = a.last_message_at ?? -1
      const tsB = b.last_message_at ?? -1
      if (tsA !== tsB) return tsB - tsA
      return a.jid.localeCompare(b.jid)
    })
    .map(conv => conv.jid)
}

function recomputeAccountUnread(conversationsByJid: Record<string, ConversationSummary>): number {
  let total = 0
  for (const conv of Object.values(conversationsByJid)) {
    total += Math.max(0, conv.unread_count)
  }
  return total
}

function recomputeGlobalUnread(accounts: Record<string, NormalizedAccountState>): number {
  let total = 0
  for (const acc of Object.values(accounts)) {
    total += Math.max(0, acc.unreadTotal)
  }
  return total
}

function sortMessagesChronologically(messages: MessageRecord[]): MessageRecord[] {
  return [...messages].sort((a, b) => {
    if (a.timestamp_ms !== b.timestamp_ms) return a.timestamp_ms - b.timestamp_ms
    return a.id.localeCompare(b.id)
  })
}

function sameMessageIdentity(a: MessageRecord, b: MessageRecord): boolean {
  if (a.id === b.id) return true
  if (a.stanza_id && b.stanza_id && a.stanza_id === b.stanza_id) return true
  if (a.origin_id && b.origin_id && a.origin_id === b.origin_id) return true
  return false
}

function upsertMessageList(
  existing: readonly MessageRecord[],
  incoming: MessageRecord,
): { messages: MessageRecord[]; wasNew: boolean } {
  const idx = existing.findIndex(item => sameMessageIdentity(item, incoming))
  if (idx >= 0) {
    const next = existing.slice()
    next[idx] = incoming
    return { messages: sortMessagesChronologically(next), wasNew: false }
  }
  return {
    messages: sortMessagesChronologically([...existing, incoming]),
    wasNew: true,
  }
}

function messageEffectiveTimestampMs(msg: MessageRecord): number {
  let maxTs = msg.timestamp_ms
  if (msg.edited_at_ms !== null && msg.edited_at_ms > maxTs) {
    maxTs = msg.edited_at_ms
  }
  for (const r of msg.reactions) {
    if (r.timestamp > maxTs) maxTs = r.timestamp
  }
  return maxTs
}

function normalizeAccountSnapshot(
  snap: AccountSnapshot,
  previous?: NormalizedAccountState,
  snapshotGeneratedAtMs = 0,
): NormalizedAccountState {
  const conversationsByJid: Record<string, ConversationSummary> = {}
  for (const conv of snap.conversations) {
    conversationsByJid[conv.jid] = conv
  }

  const messagesByConversation: Record<string, MessageRecord[]> = {}
  for (const [convJid, msgs] of Object.entries(snap.recentMessages)) {
    const merged = sortMessagesChronologically(msgs)
    const prevMsgs = previous?.messagesByConversation[convJid]
    if (prevMsgs && prevMsgs.length > 0 && snapshotGeneratedAtMs > 0) {
      let modified = false
      for (const prevMsg of prevMsgs) {
        const prevEffectiveTs = messageEffectiveTimestampMs(prevMsg)
        if (prevEffectiveTs <= snapshotGeneratedAtMs) continue
        const existingIdx = merged.findIndex(item => sameMessageIdentity(item, prevMsg))
        if (existingIdx < 0) {
          merged.push(prevMsg)
          modified = true
        } else {
          const snapMsg = merged[existingIdx]
          const snapEffectiveTs = messageEffectiveTimestampMs(snapMsg)
          if (
            prevEffectiveTs > snapEffectiveTs ||
            (prevMsg.retracted && !snapMsg.retracted) ||
            prevMsg.reactions.length > snapMsg.reactions.length
          ) {
            merged[existingIdx] = prevMsg
            modified = true
          }
        }
      }
      messagesByConversation[convJid] = modified ? sortMessagesChronologically(merged) : merged
    } else {
      messagesByConversation[convJid] = merged
    }
  }

  // Preserve conversations & messages that arrived via live events AFTER this snapshot was generated.
  if (previous && snapshotGeneratedAtMs > 0) {
    for (const [convJid, prevMsgs] of Object.entries(previous.messagesByConversation)) {
      if (convJid in messagesByConversation) continue
      const newerMsgs = prevMsgs.filter(m => messageEffectiveTimestampMs(m) > snapshotGeneratedAtMs)
      if (newerMsgs.length === 0) continue
      messagesByConversation[convJid] = sortMessagesChronologically(newerMsgs)
      if (!(convJid in conversationsByJid) && previous.conversationsByJid[convJid]) {
        conversationsByJid[convJid] = previous.conversationsByJid[convJid]
      }
    }
    for (const [convJid, msgs] of Object.entries(messagesByConversation)) {
      const newest = msgs[msgs.length - 1]
      const conv = conversationsByJid[convJid]
      if (newest && conv && newest.timestamp_ms > (conv.last_message_at ?? -1)) {
        conversationsByJid[convJid] = {
          ...conv,
          last_message_id: newest.id,
          last_message_preview: newest.retracted ? null : newest.body,
          last_message_at: newest.timestamp_ms,
        }
      }
    }
  }

  const rosterByJid: Record<string, RosterEntry> = {}
  for (const entry of snap.roster) {
    rosterByJid[entry.jid] = entry
  }

  const bookmarksByRoom: Record<string, MucBookmarkRecord> = {}
  for (const bookmark of snap.bookmarks) {
    bookmarksByRoom[bookmark.room_jid] = bookmark
  }

  const peerKeysByJid: Record<string, PeerKeySummary[]> = {}
  for (const [peerJid, keys] of Object.entries(snap.peerKeys)) {
    peerKeysByJid[peerJid] = [...keys]
  }

  let occupantsByRoom: Record<string, Record<string, MucOccupant>>
  if (snap.occupantsByRoom) {
    occupantsByRoom = {}
    for (const [roomJid, occupants] of Object.entries(snap.occupantsByRoom)) {
      const byNick: Record<string, MucOccupant> = {}
      for (const occ of occupants) {
        if (occ.online) {
          byNick[occ.nick] = occ
        }
      }
      occupantsByRoom[roomJid] = byNick
    }
  } else {
    occupantsByRoom = previous ? { ...previous.occupantsByRoom } : {}
  }

  return {
    accountJid: snap.accountJid,
    boundJid: snap.boundJid,
    status: snap.status,
    ...(snap.connectionSecurity !== undefined
      ? { connectionSecurity: snap.connectionSecurity }
      : snap.status.state === 'disconnected' || snap.status.state === 'error'
        ? previous?.connectionSecurity !== undefined
          ? { connectionSecurity: { status: 'disconnected' as const } }
          : {}
        : previous?.connectionSecurity !== undefined
          ? { connectionSecurity: previous.connectionSecurity }
          : {}),
    unreadTotal: snap.unreadTotal,
    conversationsByJid,
    conversationOrder: sortConversationOrder(conversationsByJid),
    messagesByConversation,
    rosterByJid,
    bookmarksByRoom,
    blockedJids: [...snap.blockedJids],
    openpgp: snap.openpgp,
    peerKeysByJid,
    // Preserve ephemeral in-memory presence/typing/stanza logs across soft rehydration.
    typingByConversation: previous ? { ...previous.typingByConversation } : {},
    presenceByJid: previous ? { ...previous.presenceByJid } : {},
    occupantsByRoom,
    ownNickname: snap.ownNickname ?? previous?.ownNickname,
    ownAvatarHash: snap.ownAvatarHash ?? previous?.ownAvatarHash,
    ownPresenceShow: snap.ownPresenceShow ?? previous?.ownPresenceShow,
    ownPresenceStatus: snap.ownPresenceStatus ?? previous?.ownPresenceStatus,
    serverFeatures: snap.serverFeatures ? [...snap.serverFeatures] : (previous ? [...previous.serverFeatures] : []),
    uploadServiceJid: snap.uploadServiceJid ?? previous?.uploadServiceJid,
    uploadMaxFileSize: snap.uploadMaxFileSize ?? previous?.uploadMaxFileSize,
    mucServiceJid: snap.mucServiceJid ?? previous?.mucServiceJid,
    pendingSubscriptions: snap.pendingSubscriptions ? [...snap.pendingSubscriptions] : (previous ? [...previous.pendingSubscriptions] : []),
    pendingInvitations: snap.pendingInvitations ? [...snap.pendingInvitations] : (previous ? [...previous.pendingInvitations] : []),
    ignoredUsers: snap.ignoredUsers ? [...snap.ignoredUsers] : (previous ? [...previous.ignoredUsers] : []),
    rawStanzas: previous ? [...previous.rawStanzas] : [],
  }
}

/**
 * Hydrate normalized view state from a `UiSnapshot`.
 * When `existing` is provided and `options.merge` is `true`, snapshot accounts are merged into
 * `existing` (supporting single-account refreshes in multi-account sessions); otherwise replaces
 * the account set cleanly.
 */
export function hydrateSnapshot(
  snapshot: UiSnapshot,
  existing?: CoreBridgeViewState,
  options: HydrateSnapshotOptions = {},
): CoreBridgeViewState {
  const base = existing ?? createEmptyCoreViewState()
  const merge = options.merge ?? false

  const nextAccounts: Record<string, NormalizedAccountState> = merge ? { ...base.accounts } : {}
  for (const accSnap of snapshot.accounts) {
    nextAccounts[accSnap.accountJid] = normalizeAccountSnapshot(
      accSnap,
      base.accounts[accSnap.accountJid],
      snapshot.generatedAtMs,
    )
  }

  const accountOrder = Object.keys(nextAccounts).sort((a, b) => a.localeCompare(b))
  const unreadTotal = merge ? recomputeGlobalUnread(nextAccounts) : snapshot.unreadTotal

  return {
    generatedAtMs: Math.max(base.generatedAtMs, snapshot.generatedAtMs),
    unreadTotal,
    accounts: nextAccounts,
    accountOrder,
    lastError: base.lastError,
    lastNotification: base.lastNotification,
  }
}

function updateAccount(
  state: CoreBridgeViewState,
  accountJid: string,
  updater: (account: NormalizedAccountState) => NormalizedAccountState,
): CoreBridgeViewState {
  const current = state.accounts[accountJid] ?? createPlaceholderAccount(accountJid)
  const updated = updater(current)
  const nextAccounts = {
    ...state.accounts,
    [accountJid]: updated,
  }
  const accountOrder = state.accounts[accountJid]
    ? state.accountOrder
    : Object.keys(nextAccounts).sort((a, b) => a.localeCompare(b))

  return {
    ...state,
    accounts: nextAccounts,
    accountOrder,
    unreadTotal: recomputeGlobalUnread(nextAccounts),
  }
}

function synthesizeConversationForMessage(
  accountJid: string,
  message: MessageRecord,
): ConversationSummary {
  const isGroupchat = message.occupant_id !== null || message.sender_nick !== null
  return {
    account_jid: accountJid,
    jid: message.conversation_jid,
    kind: isGroupchat ? 'groupchat' : 'chat',
    name: null,
    avatar_hash: null,
    last_message_id: message.id,
    last_message_preview: message.retracted ? null : message.body,
    last_message_at: message.timestamp_ms,
    unread_count: 0,
    mention_count: 0,
    pinned: false,
    muted: false,
    archived: false,
    room_require_openpgp: false,
    draft_text: null,
    isPqcPinned: false,
    peerHasPqc: Boolean(message.security?.decrypted_with_pqc),
    occupantCount: 0,
  }
}

/** Pure reducer applying one incremental `CoreEvent` to normalized view state. */
export function applyCoreEvent(
  state: CoreBridgeViewState,
  event: CoreEvent,
): CoreBridgeViewState {
  switch (event.type) {
    case 'snapshotReady': {
      // A full snapshot replaces; single-account snapshots merge if multiple accounts already exist.
      const isPartial =
        event.snapshot.accounts.length === 1 && state.accountOrder.length > 1
      return hydrateSnapshot(event.snapshot, state, { merge: isPartial })
    }

    case 'connectionChanged':
      return updateAccount(state, event.account_jid, acc => ({
        ...acc,
        status: event.status,
        boundJid:
          event.bound_jid !== undefined
            ? event.bound_jid
            : event.status.state === 'disconnected'
              ? undefined
              : acc.boundJid,
        ...(event.connection_security !== undefined
          ? { connectionSecurity: event.connection_security }
          : event.status.state === 'disconnected' || event.status.state === 'error'
            ? { connectionSecurity: { status: 'disconnected' as const } }
            : {}),
      }))

    case 'messageReceived':
    case 'messageSent':
      return updateAccount(state, event.account_jid, acc => {
        const msg = event.message
        const convJid = msg.conversation_jid
        const existingMsgs = acc.messagesByConversation[convJid] ?? []
        const { messages, wasNew } = upsertMessageList(existingMsgs, msg)

        const prevConv =
          acc.conversationsByJid[convJid] ??
          synthesizeConversationForMessage(event.account_jid, msg)
        const shouldBumpUnread = event.type === 'messageReceived' && !msg.outgoing && wasNew
        const isLatest = (prevConv.last_message_at ?? -1) <= msg.timestamp_ms

        const updatedConv: ConversationSummary = {
          ...prevConv,
          last_message_id: isLatest ? msg.id : prevConv.last_message_id,
          last_message_preview: isLatest
            ? msg.retracted
              ? null
              : msg.body
            : prevConv.last_message_preview,
          last_message_at: isLatest ? msg.timestamp_ms : prevConv.last_message_at,
          unread_count: shouldBumpUnread ? prevConv.unread_count + 1 : prevConv.unread_count,
          peerHasPqc: prevConv.peerHasPqc || Boolean(msg.security?.decrypted_with_pqc),
        }

        const conversationsByJid = {
          ...acc.conversationsByJid,
          [convJid]: updatedConv,
        }

        return {
          ...acc,
          conversationsByJid,
          conversationOrder: sortConversationOrder(conversationsByJid),
          messagesByConversation: {
            ...acc.messagesByConversation,
            [convJid]: messages,
          },
          unreadTotal: recomputeAccountUnread(conversationsByJid),
        }
      })

    case 'messageUpdated':
      return updateAccount(state, event.account_jid, acc => {
        const msg = event.message
        const convJid = event.conversation_jid
        const existingMsgs = acc.messagesByConversation[convJid] ?? []
        const { messages } = upsertMessageList(existingMsgs, msg)

        let conversationsByJid = acc.conversationsByJid
        const existingConv = acc.conversationsByJid[convJid]
        if (existingConv && existingConv.last_message_id === msg.id) {
          conversationsByJid = {
            ...acc.conversationsByJid,
            [convJid]: {
              ...existingConv,
              last_message_preview: msg.retracted ? null : msg.body,
            },
          }
        }

        return {
          ...acc,
          conversationsByJid,
          messagesByConversation: {
            ...acc.messagesByConversation,
            [convJid]: messages,
          },
        }
      })

    case 'messageDeleted':
      return updateAccount(state, event.account_jid, acc => {
        const convJid = event.conversation_jid
        const existingMsgs = acc.messagesByConversation[convJid]
        if (!existingMsgs) return acc
        const filtered = existingMsgs.filter(m => m.id !== event.message_id)
        if (filtered.length === existingMsgs.length) return acc
        return {
          ...acc,
          messagesByConversation: {
            ...acc.messagesByConversation,
            [convJid]: filtered,
          },
        }
      })

    case 'receiptReceived':
      return updateAccount(state, event.account_jid, acc => {
        const convMsgs = acc.messagesByConversation[event.conversation_jid]
        if (!convMsgs) return acc
        let changed = false
        const nextMsgs = convMsgs.map(msg => {
          if (
            (msg.id === event.message_id ||
              msg.origin_id === event.message_id ||
              msg.stanza_id === event.message_id) &&
            msg.delivery_state !== 'displayed'
          ) {
            changed = true
            return { ...msg, delivery_state: 'delivered' as const }
          }
          return msg
        })
        if (!changed) return acc
        return {
          ...acc,
          messagesByConversation: {
            ...acc.messagesByConversation,
            [event.conversation_jid]: nextMsgs,
          },
        }
      })

    case 'readMarkerUpdated':
      return updateAccount(state, event.account_jid, acc => {
        const convJid = event.marker.conversation_jid
        const existingConv = acc.conversationsByJid[convJid]
        if (!existingConv) return acc
        const conversationsByJid = {
          ...acc.conversationsByJid,
          [convJid]: {
            ...existingConv,
            unread_count: 0,
            mention_count: 0,
          },
        }
        return {
          ...acc,
          conversationsByJid,
          unreadTotal: recomputeAccountUnread(conversationsByJid),
        }
      })

    case 'conversationUpdated':
      return updateAccount(state, event.account_jid, acc => {
        const conversationsByJid = {
          ...acc.conversationsByJid,
          [event.conversation.jid]: event.conversation,
        }
        return {
          ...acc,
          conversationsByJid,
          conversationOrder: sortConversationOrder(conversationsByJid),
          unreadTotal: recomputeAccountUnread(conversationsByJid),
        }
      })

    case 'chatStateReceived':
      return updateAccount(state, event.account_jid, acc => {
        const prevRoomTyping = acc.typingByConversation[event.conversation_jid] ?? {}
        const nextRoomTyping = { ...prevRoomTyping }
        if (event.state === 'composing') {
          nextRoomTyping[event.sender_jid] = event.state
        } else {
          delete nextRoomTyping[event.sender_jid]
        }
        return {
          ...acc,
          typingByConversation: {
            ...acc.typingByConversation,
            [event.conversation_jid]: nextRoomTyping,
          },
        }
      })

    case 'rosterUpdated':
      return updateAccount(state, event.account_jid, acc => {
        const rosterByJid: Record<string, RosterEntry> = {}
        for (const entry of event.roster) {
          rosterByJid[entry.jid] = entry
        }
        return { ...acc, rosterByJid }
      })

    case 'presenceUpdated':
      return updateAccount(state, event.account_jid, acc => ({
        ...acc,
        presenceByJid: {
          ...acc.presenceByJid,
          [event.from]: {
            presenceType: event.presence_type,
            show: event.show,
            status: event.status,
          },
        },
      }))

    case 'mucJoined':
      return updateAccount(state, event.account_jid, acc => {
        const existingConv = acc.conversationsByJid[event.room_jid]
        if (existingConv) return acc
        const created: ConversationSummary = {
          account_jid: event.account_jid,
          jid: event.room_jid,
          kind: 'groupchat',
          name: null,
          avatar_hash: null,
          last_message_id: null,
          last_message_preview: null,
          last_message_at: null,
          unread_count: 0,
          mention_count: 0,
          pinned: false,
          muted: false,
          archived: false,
          room_require_openpgp: false,
          draft_text: null,
          isPqcPinned: false,
          peerHasPqc: false,
          occupantCount: Object.keys(acc.occupantsByRoom[event.room_jid] ?? {}).length,
        }
        const conversationsByJid = {
          ...acc.conversationsByJid,
          [event.room_jid]: created,
        }
        return {
          ...acc,
          conversationsByJid,
          conversationOrder: sortConversationOrder(conversationsByJid),
        }
      })

    case 'mucOccupantUpdated':
      return updateAccount(state, event.account_jid, acc => {
        const roomJid = event.occupant.roomJid
        const prevRoom = acc.occupantsByRoom[roomJid] ?? {}
        const nextRoom = { ...prevRoom }
        if (event.occupant.online) {
          nextRoom[event.occupant.nick] = event.occupant
        } else {
          delete nextRoom[event.occupant.nick]
        }

        let conversationsByJid = acc.conversationsByJid
        const existingConv = acc.conversationsByJid[roomJid]
        if (existingConv) {
          conversationsByJid = {
            ...acc.conversationsByJid,
            [roomJid]: {
              ...existingConv,
              occupantCount: Object.keys(nextRoom).length,
            },
          }
        }

        return {
          ...acc,
          conversationsByJid,
          occupantsByRoom: {
            ...acc.occupantsByRoom,
            [roomJid]: nextRoom,
          },
        }
      })

    case 'mucModerated':
      return updateAccount(state, event.account_jid, acc => {
        const roomMsgs = acc.messagesByConversation[event.room_jid]
        if (!roomMsgs) return acc
        const nextMsgs = roomMsgs.map(msg =>
          msg.id === event.target_id || msg.stanza_id === event.target_id
            ? { ...msg, retracted: true, body: '' }
            : msg,
        )
        return {
          ...acc,
          messagesByConversation: {
            ...acc.messagesByConversation,
            [event.room_jid]: nextMsgs,
          },
        }
      })

    case 'bookmarksUpdated':
      return updateAccount(state, event.account_jid, acc => {
        const bookmarksByRoom: Record<string, MucBookmarkRecord> = {}
        for (const bookmark of event.bookmarks) {
          bookmarksByRoom[bookmark.room_jid] = bookmark
        }
        return { ...acc, bookmarksByRoom }
      })

    case 'blockingUpdated':
      return updateAccount(state, event.account_jid, acc => ({
        ...acc,
        blockedJids: [...event.blocked_jids],
      }))

    case 'openPgpStatusChanged':
      return updateAccount(state, event.account_jid, acc => ({
        ...acc,
        openpgp: event.status,
      }))

    case 'peerKeysUpdated':
      return updateAccount(state, event.account_jid, acc => {
        const peerHasPqc = event.keys.some(k => k.isActive && k.isPostQuantum)
        let conversationsByJid = acc.conversationsByJid
        const existingConv = acc.conversationsByJid[event.peer_jid]
        if (existingConv && existingConv.peerHasPqc !== peerHasPqc) {
          conversationsByJid = {
            ...acc.conversationsByJid,
            [event.peer_jid]: { ...existingConv, peerHasPqc },
          }
        }
        return {
          ...acc,
          conversationsByJid,
          peerKeysByJid: {
            ...acc.peerKeysByJid,
            [event.peer_jid]: [...event.keys],
          },
        }
      })

    case 'trustStateChanged':
      return updateAccount(state, event.account_jid, acc => ({
        ...acc,
        openpgp: {
          ...acc.openpgp,
          trustVerdict: event.verdict,
        },
      }))

    case 'notification': {
      const payload: NotificationPayload = {
        accountJid: event.accountJid,
        conversationJid: event.conversationJid,
        messageId: event.messageId,
        title: event.title,
        body: event.body,
        sender: event.sender,
        isEncrypted: event.isEncrypted,
        isPqc: event.isPqc,
        unreadTotal: event.unreadTotal,
        timestampMs: event.timestampMs,
      }
      return {
        ...state,
        unreadTotal: Math.max(state.unreadTotal, payload.unreadTotal),
        lastNotification: payload,
      }
    }

    case 'subscriptionRequested':
      return updateAccount(state, event.account_jid, acc => {
        if (acc.pendingSubscriptions.includes(event.from)) return acc
        return {
          ...acc,
          pendingSubscriptions: [...acc.pendingSubscriptions, event.from],
        }
      })

    case 'mucInvitationReceived':
      return updateAccount(state, event.account_jid, acc => {
        const filtered = acc.pendingInvitations.filter(
          inv => inv.roomJid !== event.invitation.roomJid,
        )
        return {
          ...acc,
          pendingInvitations: [...filtered, event.invitation],
        }
      })

    case 'mucSubjectChanged':
      return updateAccount(state, event.account_jid, acc => {
        const existingConv = acc.conversationsByJid[event.room_jid]
        const updatedConv: ConversationSummary = existingConv
          ? { ...existingConv, subject: event.subject }
          : {
              account_jid: event.account_jid,
              jid: event.room_jid,
              kind: 'groupchat',
              name: null,
              avatar_hash: null,
              last_message_id: null,
              last_message_preview: null,
              last_message_at: null,
              unread_count: 0,
              mention_count: 0,
              pinned: false,
              muted: false,
              archived: false,
              room_require_openpgp: false,
              draft_text: null,
              isPqcPinned: false,
              peerHasPqc: false,
              subject: event.subject,
              occupantCount: Object.keys(acc.occupantsByRoom[event.room_jid] ?? {}).length,
            }
        const conversationsByJid = {
          ...acc.conversationsByJid,
          [event.room_jid]: updatedConv,
        }
        return {
          ...acc,
          conversationsByJid,
          conversationOrder: existingConv
            ? acc.conversationOrder
            : sortConversationOrder(conversationsByJid),
        }
      })

    case 'mucLeft':
      return updateAccount(state, event.account_jid, acc => {
        const nextOccupants = { ...acc.occupantsByRoom }
        delete nextOccupants[event.room_jid]
        let conversationsByJid = acc.conversationsByJid
        const existingConv = acc.conversationsByJid[event.room_jid]
        if (existingConv) {
          conversationsByJid = {
            ...acc.conversationsByJid,
            [event.room_jid]: {
              ...existingConv,
              occupantCount: 0,
            },
          }
        }
        return {
          ...acc,
          conversationsByJid,
          occupantsByRoom: nextOccupants,
        }
      })

    case 'ignoredUsersUpdated':
      return updateAccount(state, event.account_jid, acc => ({
        ...acc,
        ignoredUsers: [...event.jids],
      }))

    case 'serverCapabilitiesUpdated':
      return updateAccount(state, event.account_jid, acc => ({
        ...acc,
        serverFeatures:
          event.server_features.length > 0 ? [...event.server_features] : acc.serverFeatures,
        uploadServiceJid: event.upload_service_jid ?? acc.uploadServiceJid,
        uploadMaxFileSize: event.upload_max_file_size ?? acc.uploadMaxFileSize,
        mucServiceJid: event.muc_service_jid ?? acc.mucServiceJid,
      }))

    case 'rawStanza':
      return updateAccount(state, event.account_jid, acc => {
        const next = [
          ...acc.rawStanzas,
          {
            direction: event.direction,
            xml: event.xml,
            timestampMs: event.timestamp_ms,
          },
        ]
        return {
          ...acc,
          rawStanzas: next.length > MAX_RAW_STANZAS ? next.slice(-MAX_RAW_STANZAS) : next,
        }
      })

    case 'mucJoining':
    case 'mucVoiceRequestReceived':
    case 'savedMessagesUpdated':
    case 'pinnedConversationsUpdated':
    case 'workerRestarted':
      return state

    case 'error':
      return {
        ...state,
        lastError: {
          accountJid: event.account_jid,
          code: event.code,
          message: event.message,
        },
      }
  }
}

/** True iff the message was decrypted with RFC 9980 post-quantum OpenPGP (ML-KEM + ML-DSA). */
export function isPostQuantumMessage(message: MessageRecord): boolean {
  return Boolean(message.security?.decrypted_with_pqc)
}

/**
 * True iff the message carried only an outer-layer signature (Encrypt-then-Sign),
 * which `yakyu-openpgp` refuses to promote to `verified` per `spec.yakyu_openpgp`.
 */
export function hasOuterSignatureWarning(message: MessageRecord): boolean {
  return Boolean(message.security?.notes.includes(OUTER_SIGNATURE_NOTE))
}

/**
 * Create a Zustand store backed by `hydrateSnapshot` + `applyCoreEvent` so any React
 * view can subscribe identically across Tauri desktop/mobile and Web/PWA WASM bridges.
 */
export function createCoreBridgeStore(): UseBoundStore<StoreApi<CoreBridgeStoreState>> {
  return create<CoreBridgeStoreState>((set) => ({
    ...createEmptyCoreViewState(),
    hydrate: (snapshot, options) => {
      set(state => ({
        ...state,
        ...hydrateSnapshot(snapshot, state, options),
      }))
    },
    applyEvent: (event) => {
      set(state => ({
        ...state,
        ...applyCoreEvent(state, event),
      }))
    },
    attachBridge: (bridge) => {
      return bridge.subscribe((event) => {
        set(state => ({
          ...state,
          ...applyCoreEvent(state, event),
        }))
      })
    },
    reset: () => {
      set(state => ({
        ...state,
        ...createEmptyCoreViewState(),
      }))
    },
  }))
}
