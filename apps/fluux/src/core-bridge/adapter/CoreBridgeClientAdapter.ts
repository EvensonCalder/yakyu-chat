// @scope.file fluux.core_bridge.adapter.client
// @hash sha256:658a907317d8e1fe
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @implements spec.connection sha256:695901b5840f8b1c
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// @ref default fluux.core_bridge.types sha256:5bf56c8b3a2a2404
// @ref default fluux.core_bridge.adapter.project_to_sdk_stores sha256:57724aeb4b1a88c1
// @ref default fluux.core_bridge.adapter.e2ee sha256:861fb2650429bac9
// @ref default sdk.core.xmppclient sha256:b72c95f8901751df
// @ref default sdk.core.fast_token_storage sha256:7ec5d990f613e97c
// @ref default sdk.core.user_agent sha256:438d8be9614c6b25
// @ref default sdk.core.modules.web_push sha256:c857fecb1bf26e9e
// @ref default sdk.core.modules.push sha256:f340e055a3bd4de5
// @ref default sdk.core.modules.room_read_markers sha256:7688fea4f62f6c1e
// @ref default sdk.core.modules.state_snapshot sha256:d0301e9180aa3fad
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.presence_machine sha256:4a0c1985d7899ca4
// @ref default app.encryption.room_preference sha256:46469b66efc54c12
// @ref default app.stores.encryption_settings_store sha256:5116cba3961c7570
// @ref default fluux.core_bridge.adapter.admin_xml sha256:88e0ba2f39cf2f2b
// @ref default sdk.core.e2ee.errors sha256:a61985abf09cb7c7
// @ref default sdk.e2ee.manager sha256:15de94aa550e19ae
// @ref default sdk.core.errors sha256:fa6dccf614da9ba0
// @ref default sdk.core.poll sha256:0cb1d9817be7a8f6
// @ref.ignore fluux.core_bridge.wasm_worker_bridge : Calls generic CoreBridge interface, not WasmWorkerCoreBridge directly.
// @ref.ignore sdk.avatar.restore_own : Method name mirrors SDK profile helper; dispatches over CoreBridge.
// @ref.ignore sdk.core.modules.admin : Method names mirror SDK admin namespace; dispatches over CoreBridge.
// @ref.ignore sdk.core.modules.blocking : Method names mirror SDK blocking namespace; dispatches over CoreBridge.
// @ref.ignore sdk.core.modules.ignore : Method names mirror SDK ignore namespace; dispatches over CoreBridge.
// @ref.ignore sdk.core.modules.profile : Method names mirror SDK profile namespace; dispatches over CoreBridge.
// @ref.ignore sdk.core.modules.pinned_conversations : Method names mirror SDK pinnedConversations namespace; dispatches over CoreBridge.
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default sdk.core.modules.transport_errors sha256:b166308f4ea791cb
// @ref default sdk.stores.pinned_store sha256:7d10fe7885571bb7
// Strangler-fig `XMPPClient`-compatible adapter routing every messaging, MUC, roster, blocking, profile, upload, ignore, poll, raw console, CSI, presence, and OpenPGP E2EE action through `CoreBridge` while projecting live `CoreEvent`s and `AccountSnapshot`s into isolated per-account `SDKStores`.

import {
  ConnectionError,
  deleteFastToken,
  discoverWebSocket,
  E2EEEncryptionRequiredError,
  E2EEPluginError,
  fetchFastToken,
  getBareJid,
  getDomain,
  getLocalPart,
  getPollOptionEmojis,
  getPresenceShowFromState,
  getUserAgentId,
  hasFastToken,
  isPollExpired,
  RoomJoinError,
  saveFastToken,
  WhisperCounterpartGoneError,
  type AdminCommand,
  type AdminRoom,
  type AdminSession,
  type AdminUser,
  type ArchivingDefault,
  type ArchivingPreferences,
  type ChatStateNotification,
  type ClientState,
  type ConnectOptions,
  type DataForm,
  type FileAttachment,
  type Hat,
  type HistoryPagingSearchOptions,
  type HistoryResult,
  type HistorySearchOptions,
  type HttpUploadService,
  type LastActivityResult,
  type LinkPreview,
  type Message as SdkMessage,
  type MessageReference,
  type MessageRowRef,
  type PageInfo,
  type PageRequest,
  type PinnedConversation,
  type PollData,
  type PollSettings,
  type PresenceContext,
  type PresenceShow,
  type PresenceStateValue,
  type ProfileDetails,
  type PushAppServerRegistration,
  type PushDeviceRegistrationRequest,
  type PushDeviceUnregistrationRequest,
  type ReadPointer,
  type RoomAffiliation,
  type RoomFeatures,
  type RoomHistorySearchOptions,
  type RoomMember,
  type RoomMessage as SdkRoomMessage,
  type RoomReadConsent,
  type RoomReader,
  type RoomRole,
  type RoomVoiceRequest,
  type SDKEvents,
  type SDKEventHandler,
  type SendMessageOptions,
  type ServerStats,
  type UploadSlot,
  type WebPushService,
  type XMPPErrorType,
} from '@fluux/sdk'
import { samePins } from '@fluux/sdk/stores'
import type { PEPItem, PEPPublishOptions } from '@fluux/sdk/xmpp'
import { XMPPClient } from '@fluux/sdk/core'
import { roomRequiresOpenPgp } from '@/accounts/roomOpenPgpPreference'
import { platform } from '@/platform'
import { isOpenpgpEnabled, useEncryptionSettingsStore } from '@/stores/encryptionSettingsStore'
import { readConnectionMinimum } from '@/utils/connectionMinimum'
import {
  applyEventToSdkStores,
  areProjectedMessageListsEquivalent,
  classifyCoreConnectionError,
  clearPendingMucOccupants,
  getLiveMucJoinSeq,
  mapChatMessageRecord,
  mapCoreConnectionStatus,
  mapRoomMessageRecordWithOwnNick,
  mapSavedMessageItem,
  mergeChatMessagesNonTruncating,
  mergeRoomMessagesNonTruncating,
  persistMessagesToIndexedDbCache,
  projectSnapshotToSdkStores,
  type ProjectSnapshotOptions,
  type SDKStores,
} from './projectToSdkStores'
import { CoreBridgeE2EEAdapter } from './CoreBridgeE2EEAdapter'
import {
  NS_ADMIN,
  NS_COMMANDS,
  NS_DATA_FORMS,
  NS_DISCO_INFO,
  NS_DISCO_ITEMS,
  NS_LAST,
  NS_MUC_OWNER,
  NS_RSM,
  NS_VCARD_TEMP,
  NS_VERSION,
  buildDataFormSubmitXml,
  buildRsmXml,
  directChildrenByName,
  escapeXmlText,
  extractAdminCommandsFromDiscoXml,
  firstDirectChild,
  getDataFormFieldValue,
  getDataFormFieldValues,
  parseAdminCommandResponseXml,
  parseAdminLastLoginTimestamp,
  parseDataFormElement,
  parseRsmElement,
  parseXmlElement,
} from './adminXml'
import type {
  AccountConfig,
  AccountSnapshot,
  ArchivingPreferencesResponse,
  AttachmentRecord,
  BrowsePublicRoomsResponse,
  CachedAvatarEntry,
  ChatState,
  CoreBridge,
  CoreEvent,
  DiscoInfoResponse,
  EntityTimeResponse,
  FetchPinnedConversationsResponse,
  ForwardedCopyRecord,
  GetCachedAvatarsResponse,
  LastActivityResponse,
  MessageRecord,
  MessageReferenceRecord,
  MucAffiliationItem,
  MucBookmarkRecord,
  PinnedConversationItem,
  PublishPinnedConversationsResponse,
  RoomInfoResponse,
  SavedMessageItem,
  UploadSlotResponse,
} from '../types'

const NS_MAM_2 = 'urn:xmpp:mam:2'
const NS_MDS = 'urn:xmpp:mds:displayed:0'
const NS_FULLTEXT = 'urn:xmpp:fulltext:0'
const MAM_FULLTEXT_FIELD = `{${NS_FULLTEXT}}fulltext`
const NS_PEP_PREFIX = 'http://jabber.org/protocol/pubsub'
const NS_OX = 'urn:xmpp:openpgp:0'
const NS_CHAT_MARKERS = 'urn:xmpp:chat-markers:0'
const NS_OCCUPANT_ID = 'urn:xmpp:occupant-id:0'
const NS_NICK = 'http://jabber.org/protocol/nick'
const NS_MUC_USER = 'http://jabber.org/protocol/muc#user'
const ROOM_READ_PREFERENCE_NS = 'urn:fluux:room-preferences:0'
const ROOM_READ_PREFERENCE_SETTING = 'read-position'
const ROOM_MARKER_OCCUPANT_LIMIT = 20
const MAX_SIGNAL_ONLY_BACKWARD_PAGES = 5
const MAX_PREVIEW_MAM_PAGES = 5
const LIVE_REACTION_MAX_AGE_MS = 5 * 60 * 1000
const OX_PUBLIC_KEYS_NODE = 'urn:xmpp:openpgp:0:public-keys'
const OX_SECRET_KEY_NODE = 'urn:xmpp:openpgp:0:secret-key'
const QUERY_PEP_NODE_SYMBOL = Symbol.for('@fluux/sdk/query-pep-node')
const PUBLISH_PEP_NODE_SYMBOL = Symbol.for('@fluux/sdk/publish-pep-node')
const EMPTY_ROOM_READERS: readonly RoomReader[] = Object.freeze([])
const ROOM_SHARING_DISABLED = Object.freeze({ enabled: false, saving: false })
const ROOM_SHARING_ENABLED = Object.freeze({ enabled: true, saving: false })
const ADMIN_MAX_USERS = 10000
const ADMIN_USER_PAGE_SIZE = 1500
const DRAFT_DEBOUNCE_MS = 350
const PRIVATE_MDS_DEBOUNCE_MS = 350
const DEFAULT_AVATAR_REFRESH_INTERVAL_MS = 300_000
const ROOM_READ_CONSENT_TTL_MS = 60_000
const MAX_CONCURRENT_AVATAR_FETCHES = 2
const AVATAR_NETWORK_BATCH_SIZE = 6

function areRoomReadersEqual(a: readonly RoomReader[], b: readonly RoomReader[]): boolean {
  if (a === b) return true
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i += 1) {
    if (
      a[i].occupantId !== b[i].occupantId ||
      a[i].nick !== b[i].nick ||
      a[i].avatar !== b[i].avatar
    ) {
      return false
    }
  }
  return true
}
const ROOM_READ_CONSENT_PREFIX = 'yakyu-room-read-consent:'
const ROOM_READ_SUPPRESSED_OFF_PREFIX = 'yakyu-room-read-suppressed-off:'
const WS_URL_CACHE_PREFIX = 'yakyu-xep0156-ws-url:'
const WS_URL_CACHE_TTL_MS = 24 * 60 * 60 * 1000
const ADMIN_STATS_PRIMARY_TIMEOUT_MS = 4_000
const ADMIN_STATS_FOLLOWUP_TIMEOUT_MS = 3_000
const NON_VHOST_SERVICE_PREFIXES = [
  'conference.',
  'muc.',
  'rooms.',
  'channels.',
  'pubsub.',
  'upload.',
  'share.',
  'files.',
  'http.',
  'proxy.',
  'proxy65.',
  'multicast.',
  'push.',
  'webpush.',
  'turn.',
  'stun.',
  'jingle.',
  'call.',
  'voip.',
  'anon.',
  'guest.',
] as const

function isLikelyNonVhostServiceJid(jid: string): boolean {
  const lower = jid.toLowerCase()
  return NON_VHOST_SERVICE_PREFIXES.some(prefix => lower.startsWith(prefix))
}

function isLikelyMucServiceJid(jid: string): boolean {
  const lower = jid.toLowerCase()
  return (
    lower.startsWith('conference.') ||
    lower.startsWith('muc.') ||
    lower.startsWith('rooms.') ||
    lower.startsWith('channels.') ||
    lower.startsWith('chat.') ||
    lower.startsWith('groupchat.')
  )
}

interface AppearanceSettings {
  mode: string
  themeId?: string
  fontSize?: number
  accentPreset?: string
}

function readCachedWsUrl(domain: string): string | null {
  if (typeof localStorage === 'undefined' || !domain) return null
  try {
    const raw = localStorage.getItem(`${WS_URL_CACHE_PREFIX}${domain.toLowerCase()}`)
    if (!raw) return null
    const parsed = JSON.parse(raw) as { wsUrl?: unknown; cachedAt?: unknown }
    if (
      typeof parsed.wsUrl === 'string' &&
      /^wss?:\/\//i.test(parsed.wsUrl) &&
      typeof parsed.cachedAt === 'number' &&
      Date.now() - parsed.cachedAt < WS_URL_CACHE_TTL_MS
    ) {
      return parsed.wsUrl
    }
  } catch {
    // Ignore unreadable cache entries.
  }
  return null
}

function writeCachedWsUrl(domain: string, wsUrl: string): void {
  if (typeof localStorage === 'undefined' || !domain || !/^wss?:\/\//i.test(wsUrl)) return
  try {
    localStorage.setItem(
      `${WS_URL_CACHE_PREFIX}${domain.toLowerCase()}`,
      JSON.stringify({ wsUrl, cachedAt: Date.now() }),
    )
  } catch {
    // Best-effort cache write.
  }
}

function enforceSingleVote(
  currentReactions: string[],
  newVote: string,
  pollEmojis: string[],
): string[] {
  const pollEmojiSet = new Set(pollEmojis)
  const nonPollReactions = currentReactions.filter(emoji => !pollEmojiSet.has(emoji))
  if (currentReactions.includes(newVote)) {
    return nonPollReactions
  }
  return [...nonPollReactions, newVote]
}

function enforceMultiVote(currentReactions: string[], toggledEmoji: string): string[] {
  if (currentReactions.includes(toggledEmoji)) {
    return currentReactions.filter(e => e !== toggledEmoji)
  }
  return [...currentReactions, toggledEmoji]
}

interface CoreAvatarPayload {
  id?: string | null
  hash?: string | null
  mediaType?: string | null
  media_type?: string | null
  dataBase64?: string | null
  data_base64?: string | null
  dataUrl?: string | null
  data_url?: string | null
}

const ALLOWED_AVATAR_MIME_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/jpg',
  'image/gif',
  'image/webp',
  'image/avif',
])

function isAllowedAvatarMime(mime: string | null | undefined): boolean {
  if (!mime) return false
  const base = mime.split(';')[0]?.trim().toLowerCase() ?? ''
  return ALLOWED_AVATAR_MIME_TYPES.has(base)
}

function sanitizeAvatarUrl(rawUrl: string | null | undefined): string | null {
  if (!rawUrl) return null
  const trimmed = rawUrl.trim()
  if (!trimmed) return null
  if (/^blob:/i.test(trimmed)) return trimmed
  const dataMatch = trimmed.match(/^data:([^;,]+)(?:;[^,]*)?,/i)
  if (dataMatch) {
    return isAllowedAvatarMime(dataMatch[1]) ? trimmed : null
  }
  return null
}

function isUnsupportedCommandError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false
  const code = (err as { code?: unknown }).code
  if (typeof code === 'string' && code.toLowerCase() === 'unsupported_command') {
    return true
  }
  const msg = (err as { message?: unknown }).message
  if (typeof msg === 'string' && /unsupported|unknown variant/i.test(msg)) {
    return true
  }
  return false
}

function isWorkerCrashedError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false
  const code = (err as { code?: unknown }).code
  if (typeof code === 'string' && code.toLowerCase() === 'worker_crashed') {
    return true
  }
  const msg = (err as { message?: unknown }).message
  return typeof msg === 'string' && /\bworker_crashed\b/i.test(msg)
}

function isMamItemNotFoundError(err: unknown): boolean {
  if (!err) return false
  if (typeof err === 'string') return /item-not-found/i.test(err)
  if (typeof err === 'object') {
    const rec = err as { condition?: unknown; message?: unknown; code?: unknown }
    if (typeof rec.condition === 'string' && rec.condition.toLowerCase() === 'item-not-found') {
      return true
    }
    if (typeof rec.message === 'string' && /item-not-found/i.test(rec.message)) {
      return true
    }
  }
  return false
}

function isDefinitiveSavedRefusal(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false
  const rec = err as { name?: unknown; code?: unknown; condition?: unknown; message?: unknown }
  if (rec.name === 'StanzaError') return true
  if (rec.code === 'stanza_error' || rec.code === 'iq_error') return true
  if (typeof rec.condition === 'string' && rec.condition.length > 0) return true
  if (
    typeof rec.message === 'string' &&
    /\b(forbidden|not-allowed|not-authorized|bad-request|item-not-found|not-acceptable|conflict|feature-not-implemented|policy-violation|resource-constraint)\b/i.test(
      rec.message,
    )
  ) {
    return true
  }
  return false
}

function parseMucPresenceError(
  code: string,
  message: string,
): { roomJid: string; condition: string } | null {
  if (!code.startsWith('muc_presence_')) return null
  const match = message.match(
    /MUC (?:error in|nick-conflict retry failed to send for) ([^:\s]+@[^:\s]+)/i,
  )
  if (!match) return null
  const roomJid = canonicalBareJid(match[1])
  if (!roomJid) return null
  const condition = code.slice('muc_presence_'.length) || 'undefined-condition'
  return { roomJid, condition }
}

function normalizeAvatarResponse(raw: unknown): { dataUrl: string | null; hash: string | null } {
  if (!raw) return { dataUrl: null, hash: null }
  if (typeof raw === 'string') {
    return {
      dataUrl: sanitizeAvatarUrl(raw),
      hash: null,
    }
  }
  if (typeof raw === 'object') {
    const obj = raw as CoreAvatarPayload
    const hash = (obj.hash ?? obj.id ?? null) || null
    const rawDataUrl = obj.dataUrl ?? obj.data_url ?? null
    if (rawDataUrl) {
      return { dataUrl: sanitizeAvatarUrl(rawDataUrl), hash }
    }
    const base64 = obj.dataBase64 ?? obj.data_base64 ?? null
    const rawMime = obj.mediaType ?? obj.media_type ?? 'image/png'
    if (base64 && isAllowedAvatarMime(rawMime)) {
      const normalizedMime = rawMime.split(';')[0]!.trim().toLowerCase()
      return { dataUrl: `data:${normalizedMime};base64,${base64}`, hash }
    }
    return { dataUrl: null, hash }
  }
  return { dataUrl: null, hash: null }
}

const BASE64_PAYLOAD_RE = /^[A-Za-z0-9+/]*={0,2}$/

function stripBase64DataUrl(
  input: string,
  fallbackContentType = 'image/png',
): { base64: string; contentType: string; dataUrl: string } {
  const trimmed = input.trim()
  const match = trimmed.match(/^data:([^;,]+)(?:;[^,]*)?;base64,(.*)$/is)
  const rawMime = match ? match[1] : fallbackContentType
  const contentType = rawMime.split(';')[0]?.trim().toLowerCase() ?? ''
  if (!isAllowedAvatarMime(contentType)) {
    throw new Error(`Unsupported avatar MIME type: ${contentType || '(empty)'}`)
  }
  const base64 = (match ? match[2] : trimmed).replace(/\s+/g, '')
  if (!base64 || base64.length % 4 !== 0 || !BASE64_PAYLOAD_RE.test(base64)) {
    throw new Error('Invalid base64 avatar payload')
  }
  return {
    base64,
    contentType,
    dataUrl: `data:${contentType};base64,${base64}`,
  }
}

type PepElementNode = {
  name: string
  attrs: Record<string, string>
  children: Array<PepElementNode | string>
}

function domElementToPepNode(el: Element): PepElementNode {
  const attrs: Record<string, string> = {}
  for (let i = 0; i < el.attributes.length; i += 1) {
    const attr = el.attributes[i]
    attrs[attr.name] = attr.value
  }
  if (el.namespaceURI && !attrs.xmlns) {
    attrs.xmlns = el.namespaceURI
  }
  const children: Array<PepElementNode | string> = []
  for (let i = 0; i < el.childNodes.length; i += 1) {
    const child = el.childNodes[i]
    if (child.nodeType === 1) {
      children.push(domElementToPepNode(child as Element))
    } else if (child.nodeType === 3 && child.textContent) {
      children.push(child.textContent)
    }
  }
  return {
    name: el.localName || el.nodeName.replace(/^[^:]+:/, ''),
    attrs,
    children,
  }
}

function serializeXmlElementData(node: PepElementNode | string): string {
  if (typeof node === 'string') return escapeXmlText(node)
  const attrs = Object.entries(node.attrs ?? {})
    .map(([k, v]) => ` ${k}="${escapeXmlAttr(String(v))}"`)
    .join('')
  if (!node.children || node.children.length === 0) {
    return `<${node.name}${attrs}/>`
  }
  const inner = node.children.map(child => serializeXmlElementData(child)).join('')
  return `<${node.name}${attrs}>${inner}</${node.name}>`
}

function roomReadPreferenceItemId(roomJid: string): string {
  return JSON.stringify([roomJid, ROOM_READ_PREFERENCE_SETTING])
}

async function roomReadPreferenceNodeName(roomJid: string): Promise<string | null> {
  if (!roomJid || typeof globalThis.crypto?.subtle?.digest !== 'function') return null
  try {
    const digest = await globalThis.crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(roomReadPreferenceItemId(roomJid)),
    )
    const suffix = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('')
    return `${ROOM_READ_PREFERENCE_NS}:${suffix}`
  } catch {
    return null
  }
}

function parsePepItemsFromIqXml(replyXml: string): PEPItem[] {
  const root = parseXmlElement(replyXml)
  if (!root) return []
  const pubsub = firstDirectChild(root, 'pubsub')
  const itemsEl = firstDirectChild(pubsub, 'items')
  if (!itemsEl) return []
  const out: PEPItem[] = []
  for (const itemEl of directChildrenByName(itemsEl, 'item')) {
    const id = itemEl.getAttribute('id') ?? ''
    let firstChildEl: Element | null = null
    for (let i = 0; i < itemEl.childNodes.length; i += 1) {
      if (itemEl.childNodes[i].nodeType === 1) {
        firstChildEl = itemEl.childNodes[i] as Element
        break
      }
    }
    if (firstChildEl) {
      out.push({
        id,
        payload: domElementToPepNode(firstChildEl) as unknown as PEPItem['payload'],
      })
    }
  }
  return out
}

function parseTimestampMs(value?: Date | string): number | null {
  if (!value) return null
  const ms = value instanceof Date ? value.getTime() : Date.parse(value)
  return Number.isFinite(ms) ? ms : null
}

export type WebSocketDiscoveryFn = (domain: string, timeoutMs?: number) => Promise<string | null>

function canonicalBareJid(jid: string): string {
  return getBareJid(jid).trim().toLowerCase()
}

/** Parse an XEP-0202 timezone offset string (`+08:00`, `-05:30`, `Z`) into signed minutes. */
export function parseTzoMinutes(tzo: string): number | null {
  const trimmed = tzo.trim()
  if (!trimmed) return null
  if (trimmed === 'Z' || trimmed === '+00:00' || trimmed === '-00:00' || trimmed === '00:00') {
    return 0
  }
  const match = trimmed.match(/^([+-])?(\d{2}):(\d{2})$/)
  if (!match) return null
  const hours = parseInt(match[2], 10)
  const minutes = parseInt(match[3], 10)
  if (!Number.isFinite(hours) || !Number.isFinite(minutes) || hours > 23 || minutes > 59) {
    return null
  }
  const sign = match[1] === '-' ? -1 : 1
  return sign * (hours * 60 + minutes)
}

export type ParsedServerAddress =
  | { kind: 'websocket'; wsUrl: string }
  | { kind: 'directTls' | 'startTls' | 'auto'; host: string; port?: number }

function parseHostPortSegment(segment: string): { host: string; port?: number } | null {
  const cleaned = segment.trim().replace(/\/.*$/, '')
  if (!cleaned) return null
  if (cleaned.startsWith('[')) {
    const closeIdx = cleaned.indexOf(']')
    if (closeIdx < 0) return null
    const host = cleaned.slice(1, closeIdx)
    const rest = cleaned.slice(closeIdx + 1)
    if (rest.startsWith(':')) {
      const port = Number(rest.slice(1))
      if (Number.isInteger(port) && port >= 1 && port <= 65535) {
        return { host, port }
      }
    }
    return { host }
  }
  const lastColon = cleaned.lastIndexOf(':')
  if (lastColon > 0 && cleaned.indexOf(':') === lastColon) {
    const host = cleaned.slice(0, lastColon).trim()
    const portStr = cleaned.slice(lastColon + 1).trim()
    const port = Number(portStr)
    if (host && /^\d+$/.test(portStr) && Number.isInteger(port) && port >= 1 && port <= 65535) {
      return { host, port }
    }
  }
  return { host: cleaned }
}

/**
 * Parse custom server address inputs (`wss://`, `ws://`, `tls://host:port`,
 * `xmpp://host:port`, `host:port`, or bare `host`) into structured transport config.
 */
export function parseServerAddress(rawServer: string): ParsedServerAddress | null {
  const server = rawServer.trim()
  if (!server) return null
  if (/^wss?:\/\//i.test(server)) {
    return { kind: 'websocket', wsUrl: server }
  }
  if (/^tls:\/\//i.test(server)) {
    const parsed = parseHostPortSegment(server.slice('tls://'.length))
    if (!parsed) return null
    return { kind: 'directTls', ...parsed }
  }
  if (/^xmpp:\/\//i.test(server)) {
    const parsed = parseHostPortSegment(server.slice('xmpp://'.length))
    if (!parsed) return null
    return { kind: 'startTls', ...parsed }
  }
  const parsed = parseHostPortSegment(server)
  if (!parsed) return null
  if (parsed.port !== undefined) {
    const kind =
      parsed.port === 5223
        ? 'directTls'
        : parsed.port === 5222
          ? 'startTls'
          : 'auto'
    return { kind, host: parsed.host, port: parsed.port }
  }
  return { kind: 'auto', host: parsed.host }
}

function bytesToHex(bytes: Uint8Array): string {
  let out = ''
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0')
  }
  return out
}

function toAesGcmUrl(url: string, iv: Uint8Array, key: Uint8Array): string | null {
  if (!/^(?:https|aesgcm):\/\//i.test(url)) return null
  const hashIdx = url.indexOf('#')
  const stripped = hashIdx >= 0 ? url.slice(0, hashIdx) : url
  const base = stripped.replace(/^https:\/\//i, 'aesgcm://')
  const fragment = `${bytesToHex(iv)}${bytesToHex(key)}`
  return `${base}#${fragment}`
}

function toAttachmentRecords(attachment?: FileAttachment): AttachmentRecord[] {
  if (!attachment) return []
  let aesgcmUrl: string | null = null
  if (attachment.encryption) {
    aesgcmUrl = toAesGcmUrl(attachment.url, attachment.encryption.iv, attachment.encryption.key)
  }
  let thumbnailUrl: string | null = attachment.thumbnail?.uri ?? null
  if (attachment.thumbnail?.uri && attachment.thumbnail.encryption) {
    const encodedThumb = toAesGcmUrl(
      attachment.thumbnail.uri,
      attachment.thumbnail.encryption.iv,
      attachment.thumbnail.encryption.key,
    )
    if (encodedThumb) {
      thumbnailUrl = encodedThumb
    }
  }
  const durationMs =
    typeof attachment.duration === 'number' && Number.isFinite(attachment.duration)
      ? Math.round(attachment.duration * 1000)
      : null
  return [
    {
      url: attachment.url,
      media_type: attachment.mediaType ?? null,
      name: attachment.name ?? null,
      size: attachment.size ?? null,
      width: attachment.width ?? null,
      height: attachment.height ?? null,
      thumbnail_url: thumbnailUrl,
      thumbnail_media_type: attachment.thumbnail?.mediaType ?? null,
      thumbnail_width: attachment.thumbnail?.width ?? null,
      thumbnail_height: attachment.thumbnail?.height ?? null,
      duration_ms: durationMs,
      aesgcm_url: aesgcmUrl,
      hashes: [],
    },
  ]
}

function toForwardedCopyRecord(
  fwd?: SendMessageOptions['forwarded'],
): ForwardedCopyRecord | null {
  if (!fwd) return null
  const from = fwd.from
  const slash = from.indexOf('/')
  const author =
    fwd.type === 'groupchat' && slash >= 0
      ? from.slice(slash + 1)
      : getLocalPart(getBareJid(from)) || from
  return {
    author,
    from,
    ...(fwd.type ? { msgType: fwd.type } : {}),
    text: fwd.text,
    ...(typeof fwd.timestamp === 'number' && Number.isFinite(fwd.timestamp)
      ? { stamp: new Date(fwd.timestamp).toISOString() }
      : {}),
    ...(fwd.stanzaId ? { stanzaId: fwd.stanzaId } : {}),
    ...(fwd.stanzaIdBy ? { stanzaIdBy: fwd.stanzaIdBy } : {}),
    ...(fwd.id ? { originId: fwd.id } : {}),
    ...(fwd.fromEncrypted ? { fromEncrypted: true } : {}),
  }
}

function toMessageReferenceRecords(
  refs?: readonly MessageReference[] | unknown,
): MessageReferenceRecord[] {
  if (!Array.isArray(refs) || refs.length === 0) return []
  const out: MessageReferenceRecord[] = []
  for (const item of refs) {
    if (!item || typeof item !== 'object') continue
    const ref = item as Partial<MessageReference> & { anchor?: string }
    if (typeof ref.type !== 'string') continue
    out.push({
      type: ref.type,
      ...(typeof ref.uri === 'string' ? { uri: ref.uri } : {}),
      ...(typeof ref.begin === 'number' ? { begin: ref.begin } : {}),
      ...(typeof ref.end === 'number' ? { end: ref.end } : {}),
      ...(typeof ref.anchor === 'string' ? { anchor: ref.anchor } : {}),
    })
  }
  return out
}

function detectMentionAll(
  refs: readonly MessageReferenceRecord[],
  roomBareJid: string,
): boolean {
  const expected = `xmpp:${roomBareJid.toLowerCase()}`
  return refs.some(
    r => r.type === 'mention' && typeof r.uri === 'string' && r.uri.toLowerCase() === expected,
  )
}

/**
 * Build an `AccountConfig` from `ConnectOptions`, resolving XEP-0156 WebSocket
 * endpoints on Web/PWA and parsing custom server formats (`tls://`, `xmpp://`,
 * `host:port`, `wss://`, `ws://`, bare host) on Desktop & Web.
 */
export async function buildAccountConfig(
  options: ConnectOptions,
  bridgeKind: CoreBridge['kind'],
  discoverWsFn: WebSocketDiscoveryFn = discoverWebSocket,
  minSecurityLevel?: number | null,
): Promise<AccountConfig> {
  const jid = canonicalBareJid(options.jid)
  const jidDomain = jid.split('@')[1] ?? ''
  const parsed = parseServerAddress(options.server ?? '')
  const fallbackWs = options.fallbackWebSocketUrl?.trim()
  const validFallbackWs = fallbackWs && /^wss?:\/\//i.test(fallbackWs) ? fallbackWs : undefined
  const securityFields =
    minSecurityLevel !== undefined && minSecurityLevel !== null && minSecurityLevel > 0
      ? { minSecurityLevel }
      : {}

  const legacyFast = fetchFastToken(jid)
  const legacyUaId = getUserAgentId()
  const fastFields = {
    ...(legacyFast?.token
      ? {
          fastToken: legacyFast.token,
          ...(legacyFast.expiry ? { fastTokenExpiry: legacyFast.expiry } : {}),
        }
      : {}),
    ...(legacyUaId ? { userAgentId: legacyUaId } : {}),
  }

  if (bridgeKind === 'wasm-worker') {
    let wsUrl: string
    if (parsed?.kind === 'websocket') {
      wsUrl = parsed.wsUrl
    } else {
      const discoveryHost = parsed?.host || jidDomain
      let discovered: string | null = null
      if (!options.skipDiscovery && discoveryHost) {
        const cached = readCachedWsUrl(discoveryHost)
        if (cached) {
          discovered = cached
        } else {
          try {
            const res = await discoverWsFn(discoveryHost, 5000)
            if (res && /^wss?:\/\//i.test(res)) {
              discovered = res
              writeCachedWsUrl(discoveryHost, res)
            }
          } catch {
            discovered = null
          }
        }
      }
      wsUrl =
        discovered ??
        validFallbackWs ??
        (parsed?.port !== undefined
          ? `wss://${discoveryHost}:${parsed.port}/xmpp-websocket`
          : `wss://${discoveryHost}/xmpp-websocket`)
    }

    return {
      jid,
      password: options.password,
      wsUrl,
      ...(parsed &&
      parsed.kind !== 'websocket' &&
      parsed.host.toLowerCase() !== jidDomain.toLowerCase()
        ? { hostOverride: parsed.host }
        : {}),
      ...(options.resource ? { resource: options.resource } : {}),
      ...fastFields,
      ...securityFields,
      transportMode: 'webSocket',
      autoConnect: false,
    }
  }

  if (parsed?.kind === 'websocket') {
    return {
      jid,
      password: options.password,
      wsUrl: parsed.wsUrl,
      ...(options.resource ? { resource: options.resource } : {}),
      ...fastFields,
      ...securityFields,
      transportMode: 'webSocket',
      autoConnect: false,
    }
  }

  if (parsed && (parsed.kind === 'directTls' || parsed.kind === 'startTls')) {
    return {
      jid,
      password: options.password,
      hostOverride: parsed.host,
      ...(parsed.port !== undefined ? { portOverride: parsed.port } : {}),
      ...(options.resource ? { resource: options.resource } : {}),
      ...fastFields,
      ...securityFields,
      transportMode: parsed.kind,
      autoConnect: false,
    }
  }

  if (parsed && parsed.port !== undefined) {
    return {
      jid,
      password: options.password,
      hostOverride: parsed.host,
      portOverride: parsed.port,
      ...(options.resource ? { resource: options.resource } : {}),
      ...fastFields,
      ...securityFields,
      transportMode: 'auto',
      autoConnect: false,
    }
  }

  return {
    jid,
    password: options.password,
    ...(parsed && parsed.host.toLowerCase() !== jidDomain.toLowerCase()
      ? { hostOverride: parsed.host }
      : {}),
    ...(options.resource ? { resource: options.resource } : {}),
    ...fastFields,
    ...securityFields,
    transportMode: 'auto',
    autoConnect: false,
  }
}

function escapeXmlAttr(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;')
}

function generateRandomSlug(length = 8): string {
  const chars = 'abcdefghijklmnopqrstuvwxyz0123456789'
  let out = ''
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    const bytes = new Uint8Array(length)
    crypto.getRandomValues(bytes)
    for (let i = 0; i < length; i++) {
      out += chars[bytes[i] % chars.length]
    }
    return out
  }
  for (let i = 0; i < length; i++) {
    out += chars[Math.floor(Math.random() * chars.length)]
  }
  return out
}

function isFileAttachmentArg(value: unknown): value is FileAttachment {
  return Boolean(
    value &&
      typeof value === 'object' &&
      'url' in value &&
      typeof (value as { url?: unknown }).url === 'string',
  )
}

function readPointerId(ptr: ReadPointer | undefined): string | null {
  if (!ptr?.identity) return null
  if (ptr.identity.state === 'addressable') {
    return ptr.identity.archiveId || ptr.identity.messageId || null
  }
  return ptr.identity.messageId || null
}

/** Return ONLY a server-assigned XEP-0359 archive stanzaId for XEP-0490 MDS publication; never fabricate from client-local IDs. */
function readPointerArchiveId(ptr: ReadPointer | undefined): string | null {
  if (!ptr?.identity || ptr.identity.state !== 'addressable') return null
  return ptr.identity.archiveId || null
}

function parseArchivingDefault(value: string | undefined): ArchivingDefault {
  if (value === 'always' || value === 'never' || value === 'roster') return value
  return 'always'
}

export interface CoreBridgeClientAdapterOptions {
  bridge: CoreBridge
  accountJid?: string
  shouldAutoReconnect?: () => boolean
  /** Privacy opt-out predicate controlling XEP-0085 chat state emission (defaults to enabled). */
  shouldSendChatStates?: (accountJid: string) => boolean
  /** Desktop per-account TLS minimum security level reader (defaults to `readConnectionMinimum` on desktop). */
  getMinimumConnectionLevel?: (jid: string) => number
  /** Optional externally provided per-account stores (mainly for isolated tests). */
  sdkStores?: SDKStores
  /** Optional override for XEP-0156 WebSocket discovery (used in tests). */
  discoverWebSocket?: WebSocketDiscoveryFn
}

interface AccountStorageScope {
  getJid(): string | null
  setJid(jid: string | null | undefined): string | null
  invalidate(): void
  capture(): { jid: string | null; isCurrent(): boolean; assertCurrent(): void }
}

function createFallbackAccountScope(): AccountStorageScope {
  let currentJid: string | null = null
  let generation = 0
  return {
    getJid: () => currentJid,
    invalidate() {
      generation += 1
    },
    setJid(jid: string | null | undefined): string | null {
      const next = jid ? canonicalBareJid(jid) : null
      if (next !== currentJid) {
        generation += 1
        currentJid = next
      }
      return currentJid
    },
    capture() {
      const jid = currentJid
      const captured = generation
      const isCurrent = () => captured === generation
      return {
        jid,
        isCurrent,
        assertCurrent() {
          if (!isCurrent()) throw new DOMException('Storage account changed', 'AbortError')
        },
      }
    },
  }
}

interface ConnectionActorSnapshot {
  value: string
  context: {
    reconnectAttempt: number
    nextRetryDelayMs: number | null
    reconnectTargetTime: number | null
    smResumeViable: boolean
    displayAsleep: boolean
    jid: string | null
    error: string | null
  }
}

/**
 * `XMPPClient`-compatible adapter backed by Rust `yakyu-core` over `CoreBridge`.
 * Preserves the exact store, presenceActor, connectionActor, event bus, PEP symbol,
 * and domain namespace contracts expected by `AccountRuntimeRegistry`,
 * `XMPPAccountProvider`, and all React hooks/views.
 */
export class CoreBridgeClientAdapter {
  readonly isCoreBridgeAdapter = true as const
  readonly bridge: CoreBridge
  readonly sdkStores: SDKStores
  readonly presenceActor: XMPPClient['presenceActor']
  readonly connectionActor: {
    getSnapshot(): ConnectionActorSnapshot
    subscribe(listener: (snapshot: ConnectionActorSnapshot) => void): { unsubscribe(): void }
    send(_event: unknown): void
    stop(): void
  }
  readonly e2ee: CoreBridgeE2EEAdapter

  private readonly shellClient: XMPPClient
  private readonly bridgeAccountScope: AccountStorageScope
  private readonly shellAccountRuntime?: { refreshScope(): void }
  private readonly autoReconnectCheck?: () => boolean
  private readonly chatStatesAllowedCheck?: (accountJid: string) => boolean
  private readonly getMinimumConnectionLevelFn?: (jid: string) => number
  private readonly discoverWebSocketFn: WebSocketDiscoveryFn
  private accountJid: string
  private boundJid: string | null
  private mucServiceJid: string | null = null
  private connected = false
  private destroyed = false
  private connectGeneration = 0
  private connectInFlight = false
  private awaitingBridgeInitInConnect = false
  private coreProjectionDepth = 0
  private suppressingPresenceSync = false
  private authenticatedEmittedForSession = false
  private e2eeReadyEmittedForSession = false
  private savedHydratedForJid: string | null = null
  private pinnedHydratedForJid: string | null = null
  private pinnedSyncTimer: ReturnType<typeof setTimeout> | null = null
  private pinnedPublishTimer: ReturnType<typeof setTimeout> | null = null
  private pinnedSyncEpoch = 0
  private pinnedPublishing = false
  private pinnedInFlight: PinnedConversation[] | undefined
  private pinnedFailures = 0
  private lastHydratedSnapshotRef: AccountSnapshot | null = null
  private lastPresenceKey: string | null = null
  private lastAuthMethod: 'password' | 'fast-token' | null = null
  private lastConnectOptions: ConnectOptions | null = null
  private rememberSession = false
  private capabilitiesAndPushDiscoveredForSession = false
  private capsPushTimer: ReturnType<typeof setTimeout> | null = null
  private bridgeUnsubscribe: (() => void) | null = null
  private presenceUnsubscribe: { unsubscribe(): void } | null = null
  private chatStoreUnsubscribe: (() => void) | null = null
  private roomStoreUnsubscribe: (() => void) | null = null
  private savedStoreUnsubscribe: (() => void) | null = null
  private pinnedStoreUnsubscribe: (() => void) | null = null
  private connectionStoreUnsubscribe: (() => void) | null = null
  private encryptionSettingsUnsubscribe: (() => void) | null = null
  private roomOpenPgpPrefUnsubscribe: (() => void) | null = null
  private consoleStoreUnsubscribe: (() => void) | null = null
  private onlineListenerUnsubscribe: (() => void) | null = null
  private rawStanzaCaptureEnabled = false
  private trackedActiveChatId: string | null = null
  private trackedActiveRoomJid: string | null = null
  private lastServerSupportsMam = false
  private readonly activeConversationMamQueried = new Set<string>()
  private readonly activeConversationMamInFlight = new Set<string>()
  private readonly trackedRoomSupportsMam = new Map<string, boolean>()
  private readonly activeHydrationGeneration = new Map<string, number>()
  private readonly trackedRoomRequireOpenPgp = new Map<string, boolean>()
  private lastOpenpgpEnabled: boolean | null = null
  private readonly trackedChatIds = new Set<string>()
  private readonly trackedChatUnread = new Map<string, number>()
  private readonly trackedChatReadPtr = new Map<string, string | null>()
  private readonly trackedChatArchived = new Set<string>()
  private readonly trackedChatDrafts = new Map<string, string>()
  private readonly trackedChatPinned = new Map<string, boolean>()
  private readonly trackedChatMuted = new Map<string, boolean>()
  private readonly trackedRoomIds = new Set<string>()
  private readonly trackedRoomUnread = new Map<string, number>()
  private readonly trackedRoomReadPtr = new Map<string, string | null>()
  private readonly trackedRoomDrafts = new Map<string, string>()
  private readonly trackedRoomMuted = new Map<string, boolean>()
  private readonly trackedSavedIds = new Set<string>()
  private readonly inflightSavedOps = new Map<string, string>()
  private readonly bridgeSdkEventHandlers = new Map<keyof SDKEvents, Set<SDKEventHandler<keyof SDKEvents>>>()
  private readonly stanzaListeners = new Set<(direction: 'incoming' | 'outgoing', xml: string) => void>()
  private lastConnectionActorSnapshot: ConnectionActorSnapshot | null = null
  private readonly draftTimers = new Map<
    string,
    { timer: ReturnType<typeof setTimeout>; text: string | null }
  >()
  private readonly privateMdsTimers = new Map<
    string,
    { timer: ReturnType<typeof setTimeout>; stanzaId: string }
  >()
  private readonly lastPublishedPrivateMds = new Map<string, string>()
  private readonly previewRoomMessageInFlight = new Map<
    string,
    Promise<{ kind: 'found'; message: SdkRoomMessage } | { kind: 'absent' } | { kind: 'unknown' }>
  >()
  private readonly inFlightDraftCounts = new Map<string, number>()
  private lastChatConversationsRef: unknown = null
  private lastChatMetaRef: unknown = null
  private lastChatMessagesRef: unknown = null
  private lastChatArchivedRef: unknown = null
  private lastChatDraftsRef: unknown = null
  private lastRoomRoomsRef: unknown = null
  private lastRoomMetaRef: unknown = null
  private lastRoomMessagesRef: unknown = null
  private lastRoomDraftsRef: unknown = null
  private readonly checkedEncryptedMessageKeys = new Set<string>()
  private readonly roomReadListeners = new Set<() => void>()
  private readonly roomReadEnabledRooms = new Set<string>()
  private readonly roomReadSuppressedOff = new Set<string>()
  private readonly roomReadSentWatermarks = new Map<string, { archiveId: string; timestampMs: number }>()
  private readonly roomReadSaving = new Set<string>()
  private readonly roomReadErrors = new Map<string, 'remote' | 'local' | 'upgrade'>()
  private readonly roomReadSharingCache = new Map<
    string,
    { enabled: boolean; saving: boolean; foregroundPending?: boolean; error?: 'remote' | 'local' | 'upgrade' }
  >()
  private readonly roomReadForegroundPending = new Set<string>()
  private readonly roomReadPeerPositions = new Map<
    string,
    Map<string, { archiveId: string; nick: string; timestampMs?: number }>
  >()
  private readonly roomReadBadges = new Map<string, Map<string, readonly RoomReader[]>>()
  private readonly roomReadBadgeRooms = new Set<string>()
  private readonly roomReadConsentInFlight = new Map<string, Promise<void>>()
  private readonly roomReadConsentLastFetchedAt = new Map<string, number>()
  private roomReadForegroundRefreshInFlight: Promise<void> | null = null
  private roomReadConsentAccount: string | null = null
  private roomReadConsentCache: RoomReadConsent | null = null
  private discoveredAdminNodes: Set<string> | null = null
  private inFlightServerStats: Promise<ServerStats> | null = null
  private adminRequestGeneration = 0
  private readonly avatarQueue: Array<() => Promise<void>> = []
  private readonly avatarInFlight = new Set<string>()
  private readonly avatarNetworkInFlight = new Set<string>()
  private readonly avatarLastRefreshAt = new Map<string, number>()
  private readonly avatarHydratedHashes = new Map<string, string>()
  private readonly avatarCachedMisses = new Set<string>()
  private readonly avatarNetworkFetchedJids = new Set<string>()
  private readonly avatarRetryTargets = new Set<string>()
  private avatarActiveCount = 0
  private avatarHydrationTimer: ReturnType<typeof setTimeout> | null = null
  private readonly localSnapshotHydratedListeners = new Set<() => void>()
  private readonly pendingRoomJoins = new Map<
    string,
    {
      promise: Promise<void>
      resolve: () => void
      reject: (err: Error) => void
      passwordSent: boolean
      password?: string
      isQuickChat?: boolean
      settled: boolean
    }
  >()
  private adminDiscoveryStartedForSession = false
  private savedHydrationInFlight: Promise<void> | null = null
  private startupReconnectTimer: ReturnType<typeof setTimeout> | null = null
  private startupReconnectAttempt = 0
  private startupReconnectInFlight = false
  private startupReconnectGeneration = 0
  private startupReconnectContext: {
    jid: string
    options: ConnectOptions & { deferConnectingStatus?: boolean }
    migrationPromise: Promise<unknown> | null
  } | null = null

  constructor(options: CoreBridgeClientAdapterOptions) {
    this.bridge = options.bridge
    this.autoReconnectCheck = options.shouldAutoReconnect
    this.chatStatesAllowedCheck = options.shouldSendChatStates
    this.getMinimumConnectionLevelFn = options.getMinimumConnectionLevel
    this.discoverWebSocketFn = options.discoverWebSocket ?? discoverWebSocket
    this.accountJid = options.accountJid ? canonicalBareJid(options.accountJid) : ''
    this.boundJid = this.accountJid || null

    // Never-connected XMPPClient shell creates an isolated per-account StorageScope,
    // SDKStores graph, and XState presenceActor. Immediately detach its live setupBindings()
    // listeners WITHOUT disposing accountRuntime or presenceActor so legacy JS IndexedDB caches
    // and savedMessagesSideEffects never clobber Rust Core's hydrated stores or savedStore.sealState.
    this.shellClient = new XMPPClient({
      account: { jid: this.accountJid || undefined },
      shouldAutoReconnect: () => false,
    })
    const shellInternal = this.shellClient as unknown as {
      accountScope?: AccountStorageScope
      accountRuntime?: { refreshScope(): void }
      cleanupFunctions?: Array<() => void>
      stopRoomReadReconnect?: (() => void) | undefined
      roomReadMarkers?: { cancelPending(): void } | undefined
      stateSnapshot?: { stop(): void } | undefined
    }
    shellInternal.stopRoomReadReconnect?.()
    shellInternal.stopRoomReadReconnect = undefined
    shellInternal.roomReadMarkers?.cancelPending()
    if (Array.isArray(shellInternal.cleanupFunctions)) {
      for (const disposeBinding of shellInternal.cleanupFunctions) {
        try {
          disposeBinding()
        } catch {
          // Isolate binding teardown errors.
        }
      }
      shellInternal.cleanupFunctions = []
    }
    shellInternal.stateSnapshot?.stop()
    shellInternal.stateSnapshot = undefined
    this.bridgeAccountScope = shellInternal.accountScope ?? createFallbackAccountScope()
    this.shellAccountRuntime = shellInternal.accountRuntime
    this.sdkStores = options.sdkStores ?? this.shellClient.sdkStores
    this.presenceActor = this.shellClient.presenceActor
    this.connectionActor = {
      getSnapshot: () => this.buildConnectionActorSnapshot(),
      subscribe: (listener) => {
        const unsub = this.sdkStores.connection.subscribe(() => {
          listener(this.buildConnectionActorSnapshot())
        })
        return { unsubscribe: unsub }
      },
      send: () => {},
      stop: () => {},
    }

    // Route shellClient's searchStore queries through this adapter's CoreBridge messages API.
    const shellMessages = this.shellClient.messages as unknown as {
      searchMessages?: unknown
      searchRoomMessages?: unknown
      searchConversationHistory?: unknown
    }
    shellMessages.searchMessages = this.messages.searchMessages
    shellMessages.searchRoomMessages = this.messages.searchRoomMessages
    shellMessages.searchConversationHistory = this.messages.searchConversationHistory

    this.e2ee = new CoreBridgeE2EEAdapter({
      bridge: this.bridge,
      accountJid: this.accountJid,
      onEmitKeyUnlocked: () => {
        this.emitSDK('e2ee:key-unlocked', undefined)
      },
    })

    if (this.accountJid) {
      this.bindAccountScope(this.accountJid)
      this.syncE2EEPluginRegistrationState(this.accountJid)
      this.sdkStores.pinned.getState().hydrate()
    }

    this.syncTrackedStoreBaselines()
    this.attachSubscriptions()
  }

  /** StorageScope bound to this account's bare JID (mirrors `XMPPClient` contract without colliding with `XMPPClient`'s private field). */
  getAccountScope(): AccountStorageScope {
    return this.bridgeAccountScope
  }

  private bindAccountScope(jid: string): void {
    const bare = canonicalBareJid(jid)
    if (!bare) return
    const prev = this.bridgeAccountScope.getJid()
    this.bridgeAccountScope.setJid(bare)
    if (prev !== bare) {
      this.shellAccountRuntime?.refreshScope()
    }
  }

  private buildConnectionActorSnapshot(): ConnectionActorSnapshot {
    const conn = this.sdkStores.connection.getState()
    const value =
      conn.status === 'online' || conn.status === 'verifying'
        ? 'connected'
        : conn.status
    const smResumeViable = this.connected
    const jid = this.getJid()
    const error = conn.error
    const prev = this.lastConnectionActorSnapshot
    if (
      prev &&
      prev.value === value &&
      prev.context.smResumeViable === smResumeViable &&
      prev.context.jid === jid &&
      prev.context.error === error
    ) {
      return prev
    }
    const next: ConnectionActorSnapshot = {
      value,
      context: {
        reconnectAttempt: 0,
        nextRetryDelayMs: null,
        reconnectTargetTime: null,
        smResumeViable,
        displayAsleep: false,
        jid,
        error,
      },
    }
    this.lastConnectionActorSnapshot = next
    return next
  }

  /** Raw PEP query hook for `@fluux/sdk/xmpp` `queryPepNode` / `@fluux/openpgp-plugin` `pepReaderFor`. */
  async [QUERY_PEP_NODE_SYMBOL](jid: string, node: string, maxItems?: number): Promise<PEPItem[]> {
    const targetJid = canonicalBareJid(jid || this.accountJid)
    if (
      targetJid === this.accountJid &&
      (node === OX_PUBLIC_KEYS_NODE || node === OX_SECRET_KEY_NODE)
    ) {
      const probe = await this.e2ee.openpgpPlugin.probeRemoteIdentity()
      if (node === OX_PUBLIC_KEYS_NODE) {
        if (!probe.publicKeys || probe.publicKeys.length === 0) return []
        const children = probe.publicKeys.map(entry => {
          const fp = entry.fingerprint
          const isV6 = entry.version === 6 || fp.length === 64
          const attrs: Record<string, string> = isV6
            ? { 'v6-fingerprint': fp }
            : { 'v4-fingerprint': fp }
          if (entry.date ?? entry.createdAt) {
            attrs.date = String(entry.date ?? entry.createdAt)
          }
          return { name: 'pubkey-metadata', attrs, children: [] }
        })
        return [
          {
            id: 'current',
            payload: {
              name: 'public-keys-list',
              attrs: { xmlns: NS_OX },
              children,
            },
          },
        ]
      }
      if (!probe.hasSecretKeyBackup) return []
      return [
        {
          id: 'current',
          payload: {
            name: 'secretkey',
            attrs: { xmlns: NS_OX },
            // Non-empty valid base64 marker so `probeRemoteSecretKeyBackup` confirms presence;
            // actual decryption/restore always delegates to Rust Core `restoreBackup`.
            children: ['b3BlbnBncA=='],
          },
        },
      ]
    }

    const maxAttr = maxItems !== undefined ? ` max_items="${maxItems}"` : ''
    const iqId = `pep-query-${Date.now()}`
    const iqXml =
      `<iq type="get" to="${escapeXmlAttr(targetJid)}" id="${iqId}">` +
      `<pubsub xmlns="${NS_PEP_PREFIX}"><items node="${escapeXmlAttr(node)}"${maxAttr}/></pubsub>` +
      `</iq>`
    const replyXml = await this.server.sendRawIq(iqXml)
    return parsePepItemsFromIqXml(replyXml)
  }

  /** Raw PEP publish hook for `@fluux/sdk/xmpp` `publishPepNode`. */
  async [PUBLISH_PEP_NODE_SYMBOL](
    node: string,
    item: PEPItem,
    options?: PEPPublishOptions,
  ): Promise<void> {
    if (node === OX_PUBLIC_KEYS_NODE) {
      await this.e2ee.openpgpPlugin.publishPublicKey()
      return
    }
    const payloadXml = serializeXmlElementData(item.payload as unknown as PepElementNode)
    const publishOptionFields: Record<string, string> = {}
    if (options) {
      publishOptionFields.FORM_TYPE = `${NS_PEP_PREFIX}#publish-options`
      if (options.accessModel) publishOptionFields['pubsub#access_model'] = options.accessModel
      if (options.maxItems !== undefined) {
        publishOptionFields['pubsub#max_items'] = String(options.maxItems)
      }
      if (options.persistItems !== undefined) {
        publishOptionFields['pubsub#persist_items'] = options.persistItems ? 'true' : 'false'
      }
      if (options.sendLastPublishedItem) {
        publishOptionFields['pubsub#send_last_published_item'] = options.sendLastPublishedItem
      }
      if (options.deliverPayloads !== undefined) {
        publishOptionFields['pubsub#deliver_payloads'] = options.deliverPayloads ? 'true' : 'false'
      }
    }
    const publishOptionsXml =
      Object.keys(publishOptionFields).length > 1
        ? `<publish-options>${buildDataFormSubmitXml(publishOptionFields)}</publish-options>`
        : ''
    const iqId = `pep-pub-${Date.now()}-${generateRandomSlug(6)}`
    const iqXml =
      `<iq type="set" id="${iqId}">` +
      `<pubsub xmlns="${NS_PEP_PREFIX}">` +
      `<publish node="${escapeXmlAttr(node)}">` +
      `<item id="${escapeXmlAttr(item.id)}">${payloadXml}</item>` +
      `</publish>` +
      `${publishOptionsXml}` +
      `</pubsub></iq>`
    await this.server.sendRawIq(iqXml)
  }

  /** Cast helper when plugging into `AccountRuntime.client: XMPPClient`. */
  asXmppClient(): XMPPClient {
    return this as unknown as XMPPClient
  }

  /** Subscribe to typed SDK events (`connection:authenticated`, `e2ee:manager-ready`, etc.). */
  subscribe<K extends keyof SDKEvents>(event: K, handler: SDKEventHandler<K>): () => void {
    let set = this.bridgeSdkEventHandlers.get(event)
    if (!set) {
      set = new Set()
      this.bridgeSdkEventHandlers.set(event, set)
    }
    set.add(handler as SDKEventHandler<keyof SDKEvents>)
    return () => {
      set?.delete(handler as SDKEventHandler<keyof SDKEvents>)
    }
  }

  emitSDK<K extends keyof SDKEvents>(event: K, payload: SDKEvents[K]): void {
    const handlers = this.bridgeSdkEventHandlers.get(event)
    if (!handlers) return
    for (const handler of [...handlers]) {
      try {
        handler(payload as never)
      } catch {
        // Isolate subscriber exceptions.
      }
    }
  }

  onStanza(listener: (direction: 'incoming' | 'outgoing', xml: string) => void): () => void {
    this.stanzaListeners.add(listener)
    this.syncRawStanzaCapture()
    return () => {
      this.stanzaListeners.delete(listener)
      this.syncRawStanzaCapture()
    }
  }

  private syncRawStanzaCapture(): void {
    if (this.destroyed || !this.accountJid) return
    const shouldCapture =
      this.sdkStores.console.getState().isOpen || this.stanzaListeners.size > 0
    if (shouldCapture === this.rawStanzaCaptureEnabled) return
    this.rawStanzaCaptureEnabled = shouldCapture
    void this.bridge
      .dispatch({
        type: 'setRawStanzaCapture',
        account_jid: this.accountJid,
        enabled: shouldCapture,
      })
      .catch(() => {})
  }

  /** Subscribe to notification fired as soon as the local SQLite/IndexedDB snapshot is hydrated during `connect()`. */
  onLocalSnapshotHydrated(listener: () => void): () => void {
    this.localSnapshotHydratedListeners.add(listener)
    return () => {
      this.localSnapshotHydratedListeners.delete(listener)
    }
  }

  getJid(): string | null {
    return this.boundJid ?? (this.accountJid || null)
  }

  isConnected(): boolean {
    return this.connected || this.sdkStores.connection.getState().status === 'online'
  }

  supportsMAM(): boolean {
    const features = this.sdkStores.connection.getState().serverInfo?.features ?? []
    return features.length === 0 || features.includes(NS_MAM_2)
  }

  /** Instantly hydrate per-account `SDKStores` + E2EE view from a resident `AccountSnapshot`. */
  hydrateFromSnapshot(snapshot: AccountSnapshot, options?: ProjectSnapshotOptions): void {
    if (this.destroyed) return
    if (this.lastHydratedSnapshotRef === snapshot) return
    this.lastHydratedSnapshotRef = snapshot

    this.accountJid = canonicalBareJid(snapshot.accountJid)
    this.checkedEncryptedMessageKeys.clear()
    this.boundJid = snapshot.boundJid ?? this.accountJid
    this.bindAccountScope(this.accountJid)
    this.syncE2EEPluginRegistrationState(this.accountJid)
    if (snapshot.mucServiceJid) {
      this.mucServiceJid = snapshot.mucServiceJid
    }
    this.connected = snapshot.status.state === 'connected'
    this.e2ee.applyAccountSnapshot(snapshot)
    this.runCoreProjection(() => {
      projectSnapshotToSdkStores(
        snapshot,
        this.sdkStores,
        jid => this.hasPendingOrInFlightDraft(jid),
        options,
      )
    })
    this.lastServerSupportsMam = this.supportsMAM()
    this.syncSavedSealState()
    this.loadRoomReadConsentForAccount(this.accountJid)

    // On Web/WASM, mirror the live/rotated XEP-0484 FAST token & user-agent id into
    // browser localStorage whenever the account opted into remembered login so closing
    // and reopening the tab/PWA restores login automatically without re-entering password.
    if (
      this.bridge.kind === 'wasm-worker' &&
      snapshot.fastToken?.token &&
      (this.rememberSession || hasFastToken(this.accountJid))
    ) {
      try {
        saveFastToken(this.accountJid, {
          mechanism: snapshot.fastToken.mechanism || 'HT-SHA-256-NONE',
          token: snapshot.fastToken.token,
          ...(snapshot.fastToken.expiry ? { expiry: snapshot.fastToken.expiry } : {}),
        })
        if (snapshot.fastToken.userAgentId && typeof localStorage !== 'undefined') {
          localStorage.setItem('fluux:user-agent-id', snapshot.fastToken.userAgentId)
        }
      } catch {
        // Ignore storage quota errors.
      }
    }

    if (this.connected) {
      this.syncPresenceActorConnectWithoutDispatch()
      this.emitE2EEReadyOnce()
      // Defer saved-messages hydration, admin command discovery & pending flush to next tick
      // so synchronous `hydrateFromSnapshot` never blocks first paint or fires synchronous IPC.
      this.deferSavedMessagesSync()
      this.deferPinnedConversationsSync()
      this.deferAdminCommandDiscovery()
      this.deferServerCapabilitiesAndPushDiscovery()
    }
    this.deferBackgroundAvatarHydration(snapshot)
  }

  private savedSyncTimer: ReturnType<typeof setTimeout> | null = null
  private adminDiscoveryTimer: ReturnType<typeof setTimeout> | null = null

  private deferServerCapabilitiesAndPushDiscovery(): void {
    if (
      this.destroyed ||
      !this.accountJid ||
      !this.connected ||
      this.capabilitiesAndPushDiscoveredForSession
    ) {
      return
    }
    this.capabilitiesAndPushDiscoveredForSession = true
    if (this.capsPushTimer !== null) {
      clearTimeout(this.capsPushTimer)
    }
    this.capsPushTimer = setTimeout(() => {
      this.capsPushTimer = null
      if (this.destroyed || !this.accountJid || !this.connected) return
      void this.runServerCapabilitiesAndPushDiscovery().catch(() => {})
    }, 0)
  }

  private async runServerCapabilitiesAndPushDiscovery(): Promise<void> {
    const accountJid = this.accountJid
    if (this.destroyed || !accountJid || !this.connected) return
    const conn = this.sdkStores.connection.getState()
    let serverInfo = conn.serverInfo
    const domain = getDomain(accountJid)
    const parseDiscoReply = (replyXml: string) => {
      const root = parseXmlElement(replyXml)
      const query = firstDirectChild(root, 'query', NS_DISCO_INFO) ?? firstDirectChild(root, 'query')
      if (!query) return null
      const identities = directChildrenByName(query, 'identity').map(el => ({
        category: el.getAttribute('category') ?? 'server',
        type: el.getAttribute('type') ?? 'im',
        name: el.getAttribute('name') ?? undefined,
      }))
      const features = directChildrenByName(query, 'feature')
        .map(el => el.getAttribute('var') ?? '')
        .filter(Boolean)
      return { identities, features }
    }
    const needDomainDisco = !serverInfo || serverInfo.features.length === 0
    const needAccountMamDisco = !serverInfo || !serverInfo.features.includes(NS_MAM_2)
    if (domain && (needDomainDisco || needAccountMamDisco)) {
      let identities =
        serverInfo?.identities && serverInfo.identities.length > 0
          ? [...serverInfo.identities]
          : []
      const featureSet = new Set<string>(serverInfo?.features ?? [])
      let discoveredAny = false

      if (needDomainDisco) {
        try {
          const iqId = `disco-srv-${Date.now()}-${generateRandomSlug(6)}`
          const replyXml = await this.server.sendRawIq(
            `<iq type="get" to="${escapeXmlAttr(domain)}" id="${iqId}">` +
              `<query xmlns="${NS_DISCO_INFO}"/>` +
              `</iq>`,
          )
          if (this.destroyed || this.accountJid !== accountJid) return
          const parsed = parseDiscoReply(replyXml)
          if (parsed) {
            if (parsed.identities.length > 0) identities = parsed.identities
            for (const f of parsed.features) featureSet.add(f)
            if (parsed.features.length > 0 || parsed.identities.length > 0) discoveredAny = true
          }
        } catch {
          // Best-effort domain disco#info; still probe bare JID below per XEP-0313 §3.
        }
      }

      // XEP-0313 §3: Personal archive (`urn:xmpp:mam:2`), fulltext search, and account-level
      // capabilities are advertised on the user's bare JID (Prosody strictly scopes them there
      // rather than on the server domain).
      if (!featureSet.has(NS_MAM_2)) {
        try {
          const iqId = `disco-acct-${Date.now()}-${generateRandomSlug(6)}`
          const replyXml = await this.server.sendRawIq(
            `<iq type="get" to="${escapeXmlAttr(accountJid)}" id="${iqId}">` +
              `<query xmlns="${NS_DISCO_INFO}"/>` +
              `</iq>`,
          )
          if (this.destroyed || this.accountJid !== accountJid) return
          const parsed = parseDiscoReply(replyXml)
          if (parsed && parsed.features.length > 0) {
            for (const f of parsed.features) featureSet.add(f)
            discoveredAny = true
          }
        } catch {
          // Best-effort bare-JID disco#info fallback; Rust Core Phase-B also probes bare JID.
        }
      }

      const features = Array.from(featureSet).sort()
      if (discoveredAny && (features.length > 0 || identities.length > 0)) {
        serverInfo = {
          domain,
          identities: identities.length > 0 ? identities : [{ category: 'server', type: 'im', name: domain }],
          features,
        }
        this.sdkStores.connection.getState().setServerInfo(serverInfo)
        if (
          features.includes(NS_FULLTEXT) ||
          features.some(f => f.includes('mam') && f.includes('fulltext'))
        ) {
          this.sdkStores.connection.getState().setMAMFulltextSearch(true)
        }
      }
    }
    if (this.destroyed || this.accountJid !== accountJid || !this.connected) return
    const currentConn = this.sdkStores.connection.getState()
    const features = currentConn.serverInfo?.features ?? []
    if (currentConn.webPushEnabled && features.includes('p1:push:webpush')) {
      await this.push.queryServices().catch(() => [])
    }
    if (platform().usesNativePush) {
      await this.push.checkSupport().catch(() => false)
    }
  }

  private deferAdminCommandDiscovery(): void {
    if (
      this.destroyed ||
      !this.accountJid ||
      !this.connected ||
      this.adminDiscoveryStartedForSession
    ) {
      return
    }
    this.adminDiscoveryStartedForSession = true
    if (this.adminDiscoveryTimer !== null) {
      clearTimeout(this.adminDiscoveryTimer)
    }
    this.adminDiscoveryTimer = setTimeout(() => {
      this.adminDiscoveryTimer = null
      if (this.destroyed || !this.accountJid || !this.connected) return
      void this.admin.discoverAdminCommands().catch(() => {})
    }, 0)
  }

  private deferSavedMessagesSync(): void {
    if (this.destroyed || !this.accountJid || !this.connected) return
    if (this.savedSyncTimer !== null) {
      clearTimeout(this.savedSyncTimer)
    }
    this.savedSyncTimer = setTimeout(() => {
      this.savedSyncTimer = null
      if (this.destroyed || !this.accountJid || !this.connected) return
      void this.hydrateSavedMessages()
      this.handleSavedStoreMutation()
    }, 0)
  }

  /** Pinned conversations PEP sync module backed by Rust Core commands (`urn:xmpp:fluux:pinned-conversations:0`). */
  readonly pinnedConversations = {
    fetch: async (): Promise<
      | { status: 'ok'; pins: PinnedConversation[] }
      | { status: 'absent' }
      | { status: 'refused' }
      | { status: 'unavailable' }
    > => {
      if (!this.accountJid) return { status: 'unavailable' }
      try {
        const res = await this.bridge.dispatch<FetchPinnedConversationsResponse>({
          type: 'fetchPinnedConversations',
          account_jid: this.accountJid,
        })
        if (!res || res.status === 'unavailable') return { status: 'unavailable' }
        if (res.status === 'refused') return { status: 'refused' }
        if (res.status === 'absent' || !res.found) return { status: 'absent' }
        const pins: PinnedConversation[] = []
        const seen = new Set<string>()
        for (const item of res.items ?? []) {
          if (item.type !== 'chat' && item.type !== 'room') continue
          const jid = canonicalBareJid(item.jid)
          if (!jid || seen.has(jid)) continue
          seen.add(jid)
          pins.push({ jid, kind: item.type })
        }
        return { status: 'ok', pins }
      } catch {
        return { status: 'unavailable' }
      }
    },

    publish: async (pins: PinnedConversation[]): Promise<void> => {
      if (!this.accountJid) throw new Error('Not connected')
      const items: PinnedConversationItem[] = pins.map((pin) => ({
        jid: canonicalBareJid(pin.jid),
        type: pin.kind,
      }))
      const res = await this.bridge.dispatch<PublishPinnedConversationsResponse>({
        type: 'publishPinnedConversations',
        account_jid: this.accountJid,
        items,
      })
      if (res?.refused) {
        throw Object.assign(new Error(res.condition ?? 'refused'), {
          name: 'StanzaError',
          condition: res.condition ?? 'forbidden',
        })
      }
    },
  }

  private clearPinnedTimers(): void {
    if (this.pinnedSyncTimer !== null) {
      clearTimeout(this.pinnedSyncTimer)
      this.pinnedSyncTimer = null
    }
    if (this.pinnedPublishTimer !== null) {
      clearTimeout(this.pinnedPublishTimer)
      this.pinnedPublishTimer = null
    }
  }

  private deferPinnedConversationsSync(): void {
    if (this.destroyed || !this.accountJid || !this.connected) return
    if (this.pinnedSyncTimer !== null) {
      clearTimeout(this.pinnedSyncTimer)
    }
    this.pinnedSyncTimer = setTimeout(() => {
      this.pinnedSyncTimer = null
      if (this.destroyed || !this.accountJid || !this.connected) return
      void this.refreshPinnedConversations()
    }, 0)
  }

  private schedulePinnedPublish(delayMs = 1_000): void {
    if (this.destroyed || !this.accountJid || !this.connected) return
    if (this.pinnedPublishTimer !== null) {
      clearTimeout(this.pinnedPublishTimer)
    }
    this.pinnedPublishTimer = setTimeout(() => {
      this.pinnedPublishTimer = null
      void this.publishPinnedConversations()
    }, delayMs)
  }

  private async refreshPinnedConversations(): Promise<void> {
    if (this.destroyed || !this.accountJid || !this.connected) return
    const targetJid = this.accountJid
    if (this.pinnedHydratedForJid === targetJid) {
      if (this.sdkStores.pinned.getState().synced && this.sdkStores.pinned.getState().dirty) {
        this.schedulePinnedPublish(0)
      }
      return
    }
    this.pinnedHydratedForJid = targetJid
    const mine = this.pinnedSyncEpoch
    const store = this.sdkStores.pinned.getState()
    store.setSynced(false)
    const result = await this.pinnedConversations.fetch()
    if (this.destroyed || mine !== this.pinnedSyncEpoch || this.accountJid !== targetJid) return
    if (result.status === 'unavailable') {
      if (this.pinnedHydratedForJid === targetJid) {
        this.pinnedHydratedForJid = null
      }
      return
    }
    if (result.status === 'refused') {
      this.sdkStores.pinned.getState().setRefused(true)
      this.sdkStores.pinned.getState().setSynced(true)
      return
    }
    this.sdkStores.pinned.getState().setRefused(false)
    if (result.status === 'absent') {
      this.sdkStores.pinned.getState().seed()
    } else {
      this.sdkStores.pinned.getState().reconcile(result.pins)
    }
    this.sdkStores.pinned.getState().setSynced(true)
    if (this.sdkStores.pinned.getState().dirty) {
      this.schedulePinnedPublish(0)
    }
  }

  private async publishPinnedConversations(): Promise<void> {
    const s = this.sdkStores.pinned.getState()
    if (this.destroyed || this.pinnedPublishing || !s.synced || s.refused || !s.dirty || !this.connected) {
      return
    }
    const mine = this.pinnedSyncEpoch
    const sent = s.pins
    this.pinnedPublishing = true
    this.pinnedInFlight = sent
    try {
      await this.pinnedConversations.publish(sent)
      if (this.destroyed || mine !== this.pinnedSyncEpoch) return
      this.pinnedFailures = 0
      this.sdkStores.pinned.getState().markPublished(sent)
    } catch (error) {
      if (this.destroyed || mine !== this.pinnedSyncEpoch) return
      if ((error as { name?: unknown } | null)?.name === 'StanzaError') {
        this.sdkStores.pinned.getState().setRefused(true)
        return
      }
      this.pinnedFailures += 1
      if (this.pinnedPublishTimer === null && this.pinnedFailures <= 3) {
        this.schedulePinnedPublish(30_000)
      }
    } finally {
      if (mine === this.pinnedSyncEpoch) {
        this.pinnedPublishing = false
        this.pinnedInFlight = undefined
        if (this.sdkStores.pinned.getState().dirty && this.pinnedPublishTimer === null && this.pinnedFailures === 0) {
          this.schedulePinnedPublish(1_000)
        }
      }
    }
  }

  private handlePinnedConversationsUpdated(items: PinnedConversationItem[]): void {
    const pins: PinnedConversation[] = []
    const seen = new Set<string>()
    for (const item of items) {
      if (item.type !== 'chat' && item.type !== 'room') continue
      const jid = canonicalBareJid(item.jid)
      if (!jid || seen.has(jid)) continue
      seen.add(jid)
      pins.push({ jid, kind: item.type })
    }
    this.emitSDK('pinned:synced', { pins })
    const store = this.sdkStores.pinned.getState()
    if (this.pinnedInFlight && samePins(pins, this.pinnedInFlight)) {
      store.markPublished(this.pinnedInFlight)
      return
    }
    store.reconcile(pins)
    if (this.sdkStores.pinned.getState().synced && this.sdkStores.pinned.getState().dirty) {
      this.schedulePinnedPublish(1_000)
    }
  }

  /** Fetch saved messages from Rust Core and reconcile them into `sdkStores.saved`. */
  async hydrateSavedMessages(): Promise<void> {
    if (this.destroyed || !this.accountJid) return
    if (this.savedHydratedForJid === this.accountJid) return
    if (this.savedHydrationInFlight) return this.savedHydrationInFlight
    const targetJid = this.accountJid
    this.savedHydratedForJid = targetJid
    const fetchToken = this.sdkStores.saved.getState().beginFetch()
    let task: Promise<void> | null = null
    task = (async () => {
      try {
        const items = await this.messages.listSavedMessages()
        if (this.destroyed || this.accountJid !== targetJid) return
        const mapped = items.map(item => mapSavedMessageItem(item, targetJid, this.sdkStores))
        this.runCoreProjection(() => {
          this.sdkStores.saved.getState().reconcileFetch(mapped, fetchToken)
        })
      } catch {
        if (this.savedHydratedForJid === targetJid) {
          this.savedHydratedForJid = null
        }
      } finally {
        if (this.savedHydrationInFlight === task) {
          this.savedHydrationInFlight = null
        }
        if (!this.destroyed) {
          this.sdkStores.saved.getState().endFetch(fetchToken)
        }
      }
    })()
    this.savedHydrationInFlight = task
    return task
  }

  async connect(options: ConnectOptions & { deferConnectingStatus?: boolean }): Promise<void> {
    if (this.destroyed) return
    const gen = ++this.connectGeneration
    this.connectInFlight = true
    this.awaitingBridgeInitInConnect = false
    try {
      const jid = canonicalBareJid(options.jid)
      const previousAccountJid = this.accountJid
      const switchedAccount = previousAccountJid !== '' && previousAccountJid !== jid
      if (switchedAccount) {
        // Flush Account A's pending debounced drafts and private MDS markers BEFORE switching
        // `this.accountJid` to Account B so neither leaks into Account B's account context!
        this.flushPendingDrafts(previousAccountJid)
        void this.flushPendingPrivateMdsDisplayed()
      }
      this.accountJid = jid
      this.boundJid = options.resource ? `${jid}/${options.resource}` : jid
      this.bindAccountScope(jid)
      this.e2ee.setAccountJid(jid)
      this.syncE2EEPluginRegistrationState(jid)
      this.lastAuthMethod = options.password ? 'password' : 'fast-token'
      this.lastConnectOptions = { ...options, jid }
      this.rememberSession = options.rememberSession === true || hasFastToken(jid)
      this.authenticatedEmittedForSession = false
      this.e2eeReadyEmittedForSession = false
      this.adminDiscoveryStartedForSession = false
      this.capabilitiesAndPushDiscoveredForSession = false
      this.savedHydratedForJid = null
      this.savedHydrationInFlight = null
      this.pinnedHydratedForJid = null
      this.lastHydratedSnapshotRef = null
      this.activeConversationMamQueried.clear()
      this.activeConversationMamInFlight.clear()

      if (switchedAccount) {
        this.connected = false
        this.mucServiceJid = null
        this.adminRequestGeneration += 1
        this.discoveredAdminNodes = null
        this.inFlightServerStats = null
        this.avatarQueue.length = 0
        this.avatarInFlight.clear()
        this.avatarHydratedHashes.clear()
        this.avatarCachedMisses.clear()
        this.avatarNetworkFetchedJids.clear()
        this.avatarNetworkInFlight.clear()
        this.avatarLastRefreshAt.clear()
        this.avatarRetryTargets.clear()
        this.previewRoomMessageInFlight.clear()
        this.trackedRoomSupportsMam.clear()
        this.trackedRoomRequireOpenPgp.clear()
        this.checkedEncryptedMessageKeys.clear()
        this.inflightSavedOps.clear()
        this.roomReadSentWatermarks.clear()
        this.roomReadConsentInFlight.clear()
        this.roomReadConsentLastFetchedAt.clear()
        this.roomReadForegroundPending.clear()
        this.roomReadForegroundRefreshInFlight = null
        this.clearAllPrivateMdsTimers()
        this.lastPublishedPrivateMds.clear()
        this.rejectAllPendingRoomJoins('Account switched')
        if (this.avatarHydrationTimer !== null) {
          clearTimeout(this.avatarHydrationTimer)
          this.avatarHydrationTimer = null
        }
        if (this.savedSyncTimer !== null) {
          clearTimeout(this.savedSyncTimer)
          this.savedSyncTimer = null
        }
        this.pinnedSyncEpoch += 1
        this.pinnedPublishing = false
        this.pinnedInFlight = undefined
        this.pinnedFailures = 0
        this.clearPinnedTimers()
        if (this.adminDiscoveryTimer !== null) {
          clearTimeout(this.adminDiscoveryTimer)
          this.adminDiscoveryTimer = null
        }
        if (this.capsPushTimer !== null) {
          clearTimeout(this.capsPushTimer)
          this.capsPushTimer = null
        }
        this.clearAllDraftTimers()
        clearPendingMucOccupants(this.sdkStores)
        this.trackedActiveChatId = null
        this.trackedActiveRoomJid = null
        this.activeHydrationGeneration.clear()
        this.runCoreProjection(() => {
          const prevWindowVisible = this.sdkStores.connection.getState().windowVisible
          this.sdkStores.connection.getState().reset()
          this.sdkStores.connection.getState().setWindowVisible(prevWindowVisible)
          this.sdkStores.connection.getState().loadWebPushPreference()
          this.sdkStores.roster.getState().switchAccount(jid)
          this.sdkStores.chat.getState().switchAccount(jid)
          this.sdkStores.room.getState().switchAccount(jid)
          this.sdkStores.admin.getState().reset()
          this.sdkStores.events.getState().reset()
          this.sdkStores.blocking.getState().reset()
          this.sdkStores.ignore.getState().rehydrate()
          this.sdkStores.pinned.getState().reset()
          this.sdkStores.pinned.getState().hydrate()
          this.sdkStores.saved.getState().reset()
          this.sdkStores.search.getState().clearSearch()
          this.sdkStores.console.getState().reset()
        })
      }
      this.loadRoomReadConsentForAccount(jid)
      this.cancelStartupReconnect()

      if (!options.deferConnectingStatus) {
        this.sdkStores.connection.getState().setStatus('connecting')
      }
      this.sdkStores.connection.getState().setError(null)
      this.sdkStores.connection.getState().setJid(this.boundJid)

      const readMin =
        this.getMinimumConnectionLevelFn ??
        (platform().shell === 'desktop' ? readConnectionMinimum : undefined)
      let minSecurityLevel: number | null = null
      if (readMin) {
        try {
          const level = readMin(jid)
          if (!Number.isInteger(level) || level < 0 || level > 3) {
            throw new ConnectionError(
              'Minimum connection level is invalid; choose a supported minimum explicitly',
              'connection-policy',
            )
          }
          minSecurityLevel = level > 0 ? level : null
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err)
          const classified = classifyCoreConnectionError(err)
          const errorKind = classified === 'unknown' ? 'connection-policy' : classified
          const conn = this.sdkStores.connection.getState()
          conn.setConnectionSecurity({ status: 'disconnected' })
          conn.setError(msg, errorKind)
          conn.setStatus('error')
          throw err
        }
      }

      this.awaitingBridgeInitInConnect = true
      try {
        await this.bridge.init()
      } finally {
        if (gen === this.connectGeneration) {
          this.awaitingBridgeInitInConnect = false
        }
      }
      if (this.destroyed || gen !== this.connectGeneration) return
      const config = await buildAccountConfig(
        options,
        this.bridge.kind,
        this.discoverWebSocketFn,
        minSecurityLevel,
      )
      if (this.destroyed || gen !== this.connectGeneration) return
      await this.bridge.dispatch({ type: 'addAccount', config })
      if (this.destroyed || gen !== this.connectGeneration) return
      this.rawStanzaCaptureEnabled = false
      this.syncRawStanzaCapture()

      // Run legacy desktop trust-state migration non-blocking in parallel so it never stalls
      // Frame 1 local snapshot hydration or XMPP connection establishment.
      const migrationPromise =
        this.bridge.kind === 'tauri'
          ? this.e2ee.migrateLegacyDesktopTrustState().catch((err) => {
              console.warn('[CoreBridge] Legacy desktop trust-state migration failed:', err)
            })
          : null

      // Immediately hydrate local SQLite/IndexedDB snapshot BEFORE TCP/TLS/WS connects so
      // Frame 1 renders cached chats, rooms, roster, and cached avatars within milliseconds.
      let hydratedLocalSnapshot = false
      try {
        const preConnectJoinSeq = getLiveMucJoinSeq(this.sdkStores)
        const localSnap = await this.bridge.getSnapshot(jid)
        if (this.destroyed || gen !== this.connectGeneration) return
        const localAccSnap = localSnap.accounts.find(a => canonicalBareJid(a.accountJid) === jid)
        if (localAccSnap) {
          const preConnectSnap: AccountSnapshot = {
            ...localAccSnap,
            status: { state: 'connecting' },
          }
          this.hydrateFromSnapshot(preConnectSnap, { snapshotStartedJoinSeq: preConnectJoinSeq })
          hydratedLocalSnapshot = true
        }
      } catch {
        if (this.destroyed || gen !== this.connectGeneration) return
        // Best-effort local pre-hydration; connection proceeds regardless.
      }
      if (this.destroyed || gen !== this.connectGeneration) return
      if (!hydratedLocalSnapshot && options.deferConnectingStatus) {
        this.sdkStores.connection.getState().setStatus('connecting')
      }
      for (const listener of [...this.localSnapshotHydratedListeners]) {
        try {
          listener()
        } catch {
          // Isolate listener errors.
        }
      }

      try {
        await this.bridge.dispatch({
          type: 'connect',
          account_jid: jid,
          ...(options.certificateApproval ? { certificate_approval: options.certificateApproval } : {}),
        })
      } catch (err) {
        if (this.destroyed || gen !== this.connectGeneration) return
        const msg = err instanceof Error ? err.message : String(err)
        const errorKind = classifyCoreConnectionError(err)
        const isTerminalAuthOrPolicy =
          errorKind === 'auth' ||
          errorKind === 'connection-policy' ||
          errorKind === 'tls-certificate' ||
          /not-authorized|auth.*refused|invalid.*credentials|fast.*proof|minimum.*connection.*level/i.test(
            msg,
          )
        if (!options.password && /not-authorized|auth.*refused|invalid.*credentials|fast.*proof/i.test(msg)) {
          deleteFastToken(jid)
        }
        if (
          options.deferConnectingStatus &&
          !isTerminalAuthOrPolicy &&
          !this.destroyed &&
          gen === this.connectGeneration &&
          this.autoReconnectCheck?.() !== false
        ) {
          const conn = this.sdkStores.connection.getState()
          conn.setConnectionSecurity({ status: 'disconnected' })
          conn.setError(null)
          conn.setStatus('reconnecting')
          this.scheduleStartupReconnect(jid, options, migrationPromise)
          return
        }
        const conn = this.sdkStores.connection.getState()
        conn.setConnectionSecurity({ status: 'disconnected' })
        conn.setError(msg, errorKind)
        conn.setStatus('error')
        throw err
      }
      if (this.destroyed || gen !== this.connectGeneration) return
      await this.finishConnectedSession(jid, migrationPromise, gen)
    } finally {
      if (gen === this.connectGeneration) {
        this.connectInFlight = false
      }
    }
  }

  private async finishConnectedSession(
    jid: string,
    migrationPromise: Promise<unknown> | null,
    expectedConnectGen?: number,
  ): Promise<void> {
    const isStale = () =>
      this.destroyed ||
      this.accountJid !== jid ||
      (expectedConnectGen !== undefined && expectedConnectGen !== this.connectGeneration)
    if (migrationPromise) {
      await migrationPromise
      if (isStale()) return
    }

    // Hydrate the freshly connected account snapshot so stores reflect server state immediately.
    try {
      const snapshotStartedJoinSeq = getLiveMucJoinSeq(this.sdkStores)
      const snap = await this.bridge.getSnapshot(jid)
      if (isStale()) return
      const accSnap = snap.accounts.find(a => canonicalBareJid(a.accountJid) === jid)
      if (accSnap) {
        this.hydrateFromSnapshot(accSnap, { snapshotStartedJoinSeq })
      }
    } catch (err) {
      if (isStale() || isWorkerCrashedError(err)) return
      // Snapshot fetch is best-effort; incremental events will still keep stores current.
    }

    if (isStale()) return
    if (!this.connected) {
      this.connected = true
      this.sdkStores.connection.getState().setStatus('online')
      this.syncPresenceActorConnectWithoutDispatch()
    }

    this.emitAuthenticatedOnce(jid)
    this.emitE2EEReadyOnce()
    this.deferSavedMessagesSync()
    this.deferPinnedConversationsSync()
    this.deferAdminCommandDiscovery()
    this.deferServerCapabilitiesAndPushDiscovery()
    this.deferBackgroundAvatarHydration()
    void this.profile.fetchOwnProfile().catch(() => {})
    const activeChat = this.sdkStores.chat.getState().activeConversationId
    if (activeChat) {
      this.maybeAutoFetchActiveMam('chat', activeChat)
    }
    const activeRoom = this.sdkStores.room.getState().activeRoomJid
    if (activeRoom) {
      this.maybeAutoFetchActiveMam('room', activeRoom)
    }
  }

  private cancelStartupReconnect(): void {
    this.startupReconnectGeneration += 1
    if (this.startupReconnectTimer !== null) {
      clearTimeout(this.startupReconnectTimer)
      this.startupReconnectTimer = null
    }
    this.startupReconnectAttempt = 0
    this.startupReconnectInFlight = false
    this.startupReconnectContext = null
  }

  private scheduleStartupReconnect(
    jid: string,
    options: ConnectOptions & { deferConnectingStatus?: boolean },
    migrationPromise: Promise<unknown> | null,
    delayOverrideMs?: number,
  ): void {
    if (this.destroyed || this.accountJid !== jid) return
    const gen = this.startupReconnectGeneration
    this.startupReconnectContext = { jid, options, migrationPromise }
    if (this.startupReconnectTimer !== null) {
      clearTimeout(this.startupReconnectTimer)
      this.startupReconnectTimer = null
    }
    const backoffDelays = [1_000, 2_000, 4_000, 8_000, 15_000, 30_000, 60_000]
    const delayMs =
      delayOverrideMs ??
      backoffDelays[Math.min(this.startupReconnectAttempt, backoffDelays.length - 1)]
    this.startupReconnectTimer = setTimeout(() => {
      this.startupReconnectTimer = null
      void this.runStartupReconnectAttempt(gen)
    }, delayMs)
  }

  private nudgeStartupReconnect(): boolean {
    const ctx = this.startupReconnectContext
    if (!ctx || this.destroyed || this.accountJid !== ctx.jid) return false
    if (this.startupReconnectInFlight) return true
    this.startupReconnectAttempt = 0
    this.scheduleStartupReconnect(ctx.jid, ctx.options, ctx.migrationPromise, 0)
    return true
  }

  private async runStartupReconnectAttempt(gen: number): Promise<void> {
    const ctx = this.startupReconnectContext
    if (
      !ctx ||
      this.destroyed ||
      this.connected ||
      this.startupReconnectInFlight ||
      this.startupReconnectGeneration !== gen ||
      this.accountJid !== ctx.jid ||
      this.autoReconnectCheck?.() === false
    ) {
      return
    }
    this.startupReconnectInFlight = true
    this.startupReconnectAttempt += 1
    const connectGen = this.connectGeneration
    try {
      await this.bridge.dispatch({ type: 'connect', account_jid: ctx.jid })
      if (this.destroyed || this.startupReconnectGeneration !== gen || this.accountJid !== ctx.jid) {
        return
      }
      this.cancelStartupReconnect()
      await this.finishConnectedSession(ctx.jid, ctx.migrationPromise, connectGen)
    } catch (err) {
      if (this.destroyed || this.startupReconnectGeneration !== gen || this.accountJid !== ctx.jid) {
        return
      }
      const msg = err instanceof Error ? err.message : String(err)
      const errorKind = classifyCoreConnectionError(err)
      const isTerminalAuthOrPolicy =
        errorKind === 'auth' ||
        errorKind === 'connection-policy' ||
        errorKind === 'tls-certificate' ||
        /not-authorized|auth.*refused|invalid.*credentials|fast.*proof|minimum.*connection.*level/i.test(
          msg,
        )
      if (isTerminalAuthOrPolicy) {
        if (!ctx.options.password && /not-authorized|auth.*refused|invalid.*credentials|fast.*proof/i.test(msg)) {
          deleteFastToken(ctx.jid)
        }
        this.cancelStartupReconnect()
        const conn = this.sdkStores.connection.getState()
        conn.setConnectionSecurity({ status: 'disconnected' })
        conn.setError(msg, errorKind)
        conn.setStatus('error')
        return
      }
      this.startupReconnectInFlight = false
      this.scheduleStartupReconnect(ctx.jid, ctx.options, ctx.migrationPromise)
      return
    } finally {
      this.startupReconnectInFlight = false
    }
  }

  async disconnect(options?: { invalidateFastToken?: boolean; purgeData?: boolean }): Promise<void> {
    this.connectGeneration += 1
    this.connectInFlight = false
    this.awaitingBridgeInitInConnect = false
    const jid = this.accountJid
    const mdsFlushPromise = this.flushPendingPrivateMdsDisplayed()
    this.clearAllPrivateMdsTimers()
    this.lastPublishedPrivateMds.clear()
    this.roomReadConsentInFlight.clear()
    this.roomReadConsentLastFetchedAt.clear()
    this.roomReadForegroundPending.clear()
    this.roomReadForegroundRefreshInFlight = null
    this.cancelStartupReconnect()
    this.connected = false
    this.lastPresenceKey = null
    this.authenticatedEmittedForSession = false
    this.e2eeReadyEmittedForSession = false
    this.adminDiscoveryStartedForSession = false
    this.capabilitiesAndPushDiscoveredForSession = false
    if (this.capsPushTimer !== null) {
      clearTimeout(this.capsPushTimer)
      this.capsPushTimer = null
    }
    this.lastHydratedSnapshotRef = null
    this.rawStanzaCaptureEnabled = false
    this.trackedActiveChatId = null
    this.trackedActiveRoomJid = null
    this.activeConversationMamQueried.clear()
    this.activeConversationMamInFlight.clear()
    this.trackedRoomSupportsMam.clear()
    this.roomReadSentWatermarks.clear()
    this.activeHydrationGeneration.clear()
    this.rejectAllPendingRoomJoins('Disconnected')
    this.presenceActor.send({ type: 'DISCONNECT' })
    this.sdkStores.connection.getState().setStatus('disconnected')
    this.sdkStores.connection.getState().setConnectionSecurity({ status: 'disconnected' })

    if (!jid) return
    if (mdsFlushPromise) {
      let mdsFlushTimer: ReturnType<typeof setTimeout> | null = null
      await Promise.race([
        mdsFlushPromise,
        new Promise<void>(resolve => {
          mdsFlushTimer = setTimeout(resolve, 500)
        }),
      ])
      if (mdsFlushTimer !== null) clearTimeout(mdsFlushTimer)
    }
    const invalidateFastToken = Boolean(options?.invalidateFastToken)
    if (options?.purgeData || invalidateFastToken) {
      this.lastConnectOptions = null
      deleteFastToken(jid)
    }
    try {
      if (options?.purgeData) {
        await this.bridge.dispatch({
          type: 'removeAccount',
          account_jid: jid,
          purge_data: true,
          preserve_openpgp_keys: true,
          ...(invalidateFastToken ? { invalidate_fast_token: true } : {}),
        })
      } else if (invalidateFastToken) {
        await this.bridge.dispatch({
          type: 'removeAccount',
          account_jid: jid,
          purge_data: false,
          preserve_openpgp_keys: true,
          invalidate_fast_token: true,
        })
      } else {
        await this.bridge.dispatch({
          type: 'disconnect',
          account_jid: jid,
        })
      }
    } finally {
      this.sdkStores.connection.getState().setConnectionSecurity({ status: 'disconnected' })
    }
  }

  cancelReconnect(): void {
    if (!this.accountJid) return
    void this.disconnect().catch(() => {})
  }

  async setPresence(show?: PresenceShow | null, status?: string | null, priority?: number | null): Promise<void> {
    if (!this.accountJid) return
    const normalizedShow = (show as string | null | undefined) === 'online' ? null : (show ?? null)
    await this.bridge.dispatch({
      type: 'setPresence',
      account_jid: this.accountJid,
      show: normalizedShow,
      status: status ?? null,
      priority: priority ?? null,
    })
  }

  setClientState(state: ClientState): void {
    if (!this.accountJid) return
    const active = state === 'active'
    void this.bridge
      .dispatch({
        type: 'setCsi',
        account_jid: this.accountJid,
        active,
      })
      .catch(() => {})
  }

  async notifySystemState(
    state: 'awake' | 'sleeping' | 'asleep' | 'visible' | 'hidden' | 'foreground' | 'idle' | 'active',
    _durationMs?: number,
  ): Promise<void> {
    if (!this.accountJid || this.destroyed) return
    if (state === 'hidden' || state === 'sleeping' || state === 'asleep') {
      this.setClientState('inactive')
    } else if (state === 'visible' || state === 'awake' || state === 'foreground' || state === 'active') {
      this.setClientState('active')
      if (this.autoReconnectCheck?.() !== false) {
        if (this.nudgeStartupReconnect()) {
          return
        }
        // Always probe via `verifyConnection` (even while `this.connected === true`) so silent
        // half-open WebSockets on PWA/mobile are detected within 5s and backoff timers wake immediately.
        await this.bridge
          .dispatch({
            type: 'verifyConnection',
            account_jid: this.accountJid,
            force_ping: true,
          })
          .catch(async () => {
            if (!this.connected && !this.destroyed && this.accountJid) {
              await this.bridge
                .dispatch({ type: 'connect', account_jid: this.accountJid })
                .catch(() => {})
            }
          })
      }
    }
  }

  handleKeepaliveTick(_displayActive?: boolean, _sleptMs?: number): void {
    // Rust yakyu-core manages Stream Management keepalive and reconnection natively.
  }

  persistSmState(): void {
    // Rust yakyu-core persists XEP-0198 SM state in SQLite/IndexedDB automatically.
  }

  async flushStateSnapshot(): Promise<void> {
    // Rust yakyu-core writes every state mutation durably before emitting CoreEvents.
  }

  setupBindings(): void {
    if (!this.bridgeUnsubscribe && !this.destroyed) {
      this.attachSubscriptions()
    }
  }

  setE2EEStorageBackend(): void {
    // Rust yakyu-core owns OpenPGP key & trust storage.
  }

  async sendRawXml(xml: string): Promise<void> {
    if (!this.accountJid) return
    await this.bridge.dispatch({
      type: 'sendRawXml',
      account_jid: this.accountJid,
      xml,
    })
  }

  getStreamManagementState(): null {
    return null
  }

  async whenSentAcknowledged(): Promise<void> {
    // Rust core dispatches and tracks XEP-0198 acknowledgements natively.
  }

  async retryPendingDecrypts(): Promise<void> {
    if (!this.accountJid) return
    const targetAccount = this.accountJid
    const snapshotStartedJoinSeq = getLiveMucJoinSeq(this.sdkStores)
    const snap = await this.bridge.getSnapshot(targetAccount).catch(() => null)
    if (this.destroyed || this.accountJid !== targetAccount) return
    const acc = snap?.accounts.find(a => canonicalBareJid(a.accountJid) === targetAccount)
    if (acc) this.hydrateFromSnapshot(acc, { snapshotStartedJoinSeq })
  }

  /**
   * Re-fetch narrow MAM window for cached room messages rejected due to missing sender real JID
   * (called by `RoomView.tsx` once the room is joined & non-anonymous).
   */
  async healMissingRealJidRoomMessages(
    roomJid: string,
    candidates: readonly (SdkRoomMessage | string)[],
  ): Promise<number> {
    const cleanRoom = canonicalBareJid(roomJid)
    if (this.destroyed || !this.accountJid || !cleanRoom || candidates.length === 0) return 0

    const resident = this.sdkStores.room.getState().messages.get(cleanRoom) ?? []
    const resolvedCandidates: SdkRoomMessage[] = []
    for (const item of candidates) {
      if (typeof item === 'string') {
        const match = resident.find(
          m => m.id === item || m.stanzaId === item || m.originId === item,
        )
        if (match) resolvedCandidates.push(match)
      } else {
        resolvedCandidates.push(item)
      }
    }
    const poisoned = resolvedCandidates.filter(
      m =>
        m.securityContext?.trust === 'rejected' &&
        (m.securityContext.notes?.some(
          n =>
            n === 'The room did not establish the sender’s real JID' ||
            n === "The room did not establish the sender's real JID",
        ) ??
          true),
    )
    if (poisoned.length === 0) return 0

    let minTs = Infinity
    let maxTs = -Infinity
    const poisonedByStanzaId = new Map<string, SdkRoomMessage>()
    const poisonedById = new Map<string, SdkRoomMessage>()
    for (const m of poisoned) {
      const ts = m.timestamp instanceof Date ? m.timestamp.getTime() : Number(m.timestamp)
      if (Number.isFinite(ts)) {
        if (ts < minTs) minTs = ts
        if (ts > maxTs) maxTs = ts
      }
      if (m.stanzaId) poisonedByStanzaId.set(m.stanzaId, m)
      if (m.id) poisonedById.set(m.id, m)
    }
    if (!Number.isFinite(minTs) || !Number.isFinite(maxTs)) return 0

    const start = new Date(Math.max(minTs - 60_000, maxTs - 24 * 60 * 60 * 1000))
    const end = new Date(maxTs + 60_000)
    const accountJid = this.accountJid
    const mamResult = await this.messages.queryRoomMAM({
      roomJid: cleanRoom,
      start,
      end,
      max: 100,
    })
    if (this.destroyed || this.accountJid !== accountJid) return 0

    let healed = 0
    for (const fresh of mamResult.messages) {
      if (
        !fresh.securityContext ||
        fresh.securityContext.trust === 'rejected' ||
        fresh.contentAvailability?.state === 'failed' ||
        fresh.contentAvailability?.state === 'waiting'
      ) {
        continue
      }
      const target =
        (fresh.stanzaId ? poisonedByStanzaId.get(fresh.stanzaId) : undefined) ??
        (fresh.id ? poisonedById.get(fresh.id) : undefined)
      if (!target) continue

      const updates: Partial<SdkRoomMessage> = {
        body: fresh.body,
        from: fresh.from,
        securityContext: fresh.securityContext,
        contentAvailability: fresh.contentAvailability,
        encryptedPayload: fresh.encryptedPayload,
        ...(fresh.attachment ? { attachment: fresh.attachment } : {}),
        ...(fresh.replyTo ? { replyTo: fresh.replyTo } : {}),
      }
      this.runCoreProjection(() => {
        this.sdkStores.room.getState().updateMessage(cleanRoom, target.id, updates)
      }, false)
      this.syncTrackedRoomBaseline(cleanRoom)
      this.emitSDK('room:message-updated', {
        roomJid: cleanRoom,
        messageId: target.stanzaId ?? target.id,
        updates,
      })
      healed += 1
    }
    return healed
  }

  async getArchivingPreferences(): Promise<ArchivingPreferences> {
    return this.server.getArchivingPreferences()
  }

  async setArchivingPreferences(prefs: ArchivingPreferences): Promise<ArchivingPreferences> {
    return this.server.setArchivingPreferences(prefs)
  }

  destroy(): void {
    if (this.destroyed) return
    this.connectGeneration += 1
    this.connectInFlight = false
    this.awaitingBridgeInitInConnect = false
    this.cancelStartupReconnect()
    this.flushPendingDrafts()
    void this.flushPendingPrivateMdsDisplayed()
    this.destroyed = true
    this.lastConnectOptions = null
    this.adminRequestGeneration += 1
    this.clearAllDraftTimers()
    this.clearAllPrivateMdsTimers()
    this.lastPublishedPrivateMds.clear()
    if (this.avatarHydrationTimer !== null) {
      clearTimeout(this.avatarHydrationTimer)
      this.avatarHydrationTimer = null
    }
    if (this.savedSyncTimer !== null) {
      clearTimeout(this.savedSyncTimer)
      this.savedSyncTimer = null
    }
    this.pinnedSyncEpoch += 1
    this.pinnedPublishing = false
    this.pinnedInFlight = undefined
    this.clearPinnedTimers()
    if (this.adminDiscoveryTimer !== null) {
      clearTimeout(this.adminDiscoveryTimer)
      this.adminDiscoveryTimer = null
    }
    if (this.capsPushTimer !== null) {
      clearTimeout(this.capsPushTimer)
      this.capsPushTimer = null
    }
    this.avatarQueue.length = 0
    this.avatarInFlight.clear()
    this.avatarNetworkInFlight.clear()
    this.avatarLastRefreshAt.clear()
    this.avatarHydratedHashes.clear()
    this.avatarCachedMisses.clear()
    this.avatarNetworkFetchedJids.clear()
    this.avatarRetryTargets.clear()
    this.previewRoomMessageInFlight.clear()
    this.roomReadConsentInFlight.clear()
    this.roomReadConsentLastFetchedAt.clear()
    this.roomReadForegroundPending.clear()
    this.roomReadForegroundRefreshInFlight = null
    this.localSnapshotHydratedListeners.clear()
    this.rejectAllPendingRoomJoins('Client destroyed')
    this.roomReadListeners.clear()
    this.roomReadSuppressedOff.clear()
    this.roomReadSentWatermarks.clear()
    this.roomReadSaving.clear()
    this.roomReadErrors.clear()
    this.roomReadSharingCache.clear()
    this.roomReadPeerPositions.clear()
    this.roomReadBadges.clear()
    this.roomReadBadgeRooms.clear()
    this.bridgeUnsubscribe?.()
    this.bridgeUnsubscribe = null
    this.presenceUnsubscribe?.unsubscribe()
    this.presenceUnsubscribe = null
    this.chatStoreUnsubscribe?.()
    this.chatStoreUnsubscribe = null
    this.roomStoreUnsubscribe?.()
    this.roomStoreUnsubscribe = null
    this.savedStoreUnsubscribe?.()
    this.savedStoreUnsubscribe = null
    this.pinnedStoreUnsubscribe?.()
    this.pinnedStoreUnsubscribe = null
    this.connectionStoreUnsubscribe?.()
    this.connectionStoreUnsubscribe = null
    this.encryptionSettingsUnsubscribe?.()
    this.encryptionSettingsUnsubscribe = null
    this.roomOpenPgpPrefUnsubscribe?.()
    this.roomOpenPgpPrefUnsubscribe = null
    this.consoleStoreUnsubscribe?.()
    this.consoleStoreUnsubscribe = null
    this.onlineListenerUnsubscribe?.()
    this.onlineListenerUnsubscribe = null
    clearPendingMucOccupants(this.sdkStores)
    this.trackedActiveChatId = null
    this.trackedActiveRoomJid = null
    this.activeConversationMamQueried.clear()
    this.activeConversationMamInFlight.clear()
    this.trackedRoomSupportsMam.clear()
    this.activeHydrationGeneration.clear()
    this.trackedRoomRequireOpenPgp.clear()
    this.checkedEncryptedMessageKeys.clear()
    this.inflightSavedOps.clear()
    this.bridgeSdkEventHandlers.clear()
    this.stanzaListeners.clear()
    const shellInternal = this.shellClient as unknown as {
      roomReadMarkers?: { cancelPending(): void } | undefined
    }
    shellInternal.roomReadMarkers?.cancelPending()
    this.bridgeAccountScope.invalidate()
    void this.e2ee.shutdown()
    this.shellClient.destroy()
  }

  private isOpenPgpRequiredRoom(roomJid: string): boolean {
    if (!this.accountJid) return false
    return (
      roomRequiresOpenPgp(this.accountJid, roomJid) ||
      this.e2ee.isRoomOpenPgpRequired(roomJid)
    )
  }

  private async shouldEncryptConversation(targetJid: string, isGroupchat: boolean): Promise<boolean> {
    if (!this.accountJid) return false

    if (isGroupchat) {
      if (this.isOpenPgpRequiredRoom(targetJid)) {
        if (!isOpenpgpEnabled(this.accountJid)) {
          throw new Error('OpenPGP is required in this room, but OpenPGP is disabled')
        }
        return true
      }
      return false
    }

    if (!isOpenpgpEnabled(this.accountJid)) return false

    if (this.e2ee.isForcedPlaintext({ kind: 'direct', peer: targetJid })) {
      return false
    }

    const security = await this.e2ee
      .getConversationSecurity({ kind: 'direct', peer: targetJid })
      .catch(() => ({
        kind: 'unusable' as const,
        protocolId: 'openpgp',
        displayName: 'OpenPGP',
        problems: [],
      }))
    if (security.kind === 'encrypted') return true
    if (security.kind === 'unsupported' || security.kind === 'plaintextForced') return false
    // Fail closed (`encrypt: true`) for locked / needsDecision / unusable peers when strict policy is active.
    return this.e2ee.getSendPolicy() === 'strict'
  }

  // ---------------------------------------------------------------------------
  // Domain Namespaces (XMPPClient compatible)
  // ---------------------------------------------------------------------------

  private resolveIsGroupchat(targetJid: string, explicit?: boolean): boolean {
    if (explicit !== undefined) return explicit
    if (this.sdkStores.chat.getState().hasConversation(targetJid)) return false
    return this.sdkStores.room.getState().rooms.has(targetJid)
  }

  private resolveWhisperRouting(
    roomJid: string,
    targetId: string | { id: string; stanzaId?: string; originId?: string },
  ): {
    recipient: string
    referenceId: string
    nick: string
    messageId: string
    originalBody?: string
  } | null {
    const roomState = this.sdkStores.room.getState()
    const lookupId = typeof targetId === 'string' ? targetId : targetId.id
    const msg =
      roomState.getMessage(roomJid, lookupId) ??
      (typeof targetId === 'object' && targetId.originId
        ? roomState.getMessage(roomJid, targetId.originId)
        : undefined)
    if (!msg?.isPrivate || !msg.whisperWith) return null

    const occupants = roomState.getRoom(roomJid)?.occupants
    let nick: string | null = null
    if (msg.whisperWithOccupantId && occupants) {
      for (const [occNick, occ] of occupants) {
        if (occ.occupantId === msg.whisperWithOccupantId) {
          nick = occNick
          break
        }
      }
    } else if (occupants?.has(msg.whisperWith)) {
      nick = msg.whisperWith
    }
    if (!nick) {
      throw new WhisperCounterpartGoneError(roomJid, msg.whisperWith)
    }

    return {
      recipient: `${roomJid}/${nick}`,
      referenceId: msg.originId ?? lookupId,
      nick,
      messageId: msg.id,
      originalBody: msg.originalBody ?? msg.body,
    }
  }

  readonly connection = {
    isConnected: () => this.isConnected(),
    getStatus: () => this.sdkStores.connection.getState().status,
    getStreamManagementState: () => null,
    reconnectForPolicyChange: () => {
      if (!this.accountJid || this.destroyed) return
      const savedOptions = this.lastConnectOptions
      void (async () => {
        try {
          await this.disconnect()
          if (this.destroyed) return
          if (savedOptions) {
            await this.connect(savedOptions)
          }
        } catch {
          // connect() already updates connectionStore error & errorKind.
        }
      })()
    },
  }

  readonly messages = {
    sendMessage: async (
      to: string,
      body: string,
      options?: SendMessageOptions & {
        isGroupchat?: boolean
        encrypt?: boolean
        thread?: string
        allowPqcDowngrade?: boolean
        mentionAll?: boolean
        existingId?: string
      },
    ): Promise<string> => {
      const targetJid = canonicalBareJid(to)
      // Cancel any queued non-empty draft sync so a stale timer can never re-persist the sent text.
      const pendingDraft = this.draftTimers.get(targetJid)
      if (pendingDraft) {
        clearTimeout(pendingDraft.timer)
        this.draftTimers.delete(targetJid)
        if (pendingDraft.text === null) {
          void this.messages.setDraft(targetJid, null).catch(() => {})
        }
      }
      const isGroupchat = this.resolveIsGroupchat(targetJid, options?.isGroupchat)
      if (isGroupchat && options?.encrypt === false && this.isOpenPgpRequiredRoom(targetJid)) {
        throw new Error('Plaintext send blocked: OpenPGP is required in this room')
      }
      if (
        isGroupchat &&
        this.isOpenPgpRequiredRoom(targetJid) &&
        options?.attachment &&
        !attachmentIsFullyEncrypted(options.attachment)
      ) {
        throw new E2EEPluginError(
          'permanent',
          'room-attachment-unencrypted',
          'OpenPGP rooms require an encrypted file upload',
        )
      }
      const encrypt =
        options?.encrypt ?? (await this.shouldEncryptConversation(targetJid, isGroupchat))

      if (!encrypt) {
        const errorTarget = isGroupchat
          ? { kind: 'muc' as const, room: targetJid, participants: [] }
          : { kind: 'direct' as const, peer: targetJid }
        // Guard: a forward whose source came from an encrypted chat carries that plaintext in its
        // body and copy; it never leaves unencrypted, whatever made the encryption step skip.
        if (options?.forwarded?.fromEncrypted) {
          throw new E2EEEncryptionRequiredError(errorTarget)
        }
        // Guard: an encrypted attachment or thumbnail carries AES-256-GCM key material (ESFS / aesgcm://).
        // Never let it leave in a plaintext stanza.
        if (attachmentHasEncryption(options?.attachment)) {
          throw new E2EEEncryptionRequiredError(errorTarget)
        }
      }

      // Defense-in-depth alongside Rust Core: strip bare attachment URL echoed as message body so
      // ciphertext/OOB download URLs never render as raw text beneath the media preview.
      const sanitizedBody =
        options?.attachment && body.trim() === options.attachment.url.trim() ? '' : body

      const forcedPlaintext =
        !isGroupchat && this.e2ee.isForcedPlaintext({ kind: 'direct', peer: targetJid })
      const references = toMessageReferenceRecords(options?.references)
      const mentionAll = options?.mentionAll ?? (isGroupchat && detectMentionAll(references, targetJid))

      const res = await this.bridge.dispatch<MessageRecord | string | null | undefined>({
        type: 'sendMessage',
        account_jid: this.accountJid,
        to: targetJid,
        body: sanitizedBody,
        is_groupchat: isGroupchat,
        encrypt,
        reply_to: options?.replyTo
          ? {
              id: isGroupchat ? (options.replyTo.stanzaId ?? options.replyTo.id) : options.replyTo.id,
              to: options.replyTo.to ?? null,
            }
          : null,
        reply_fallback_author: options?.replyTo?.fallback?.author ?? null,
        reply_fallback_body: options?.replyTo?.fallback?.body ?? null,
        reply_from_encrypted: Boolean(options?.replyTo?.fallback?.fromEncrypted),
        attachments: toAttachmentRecords(options?.attachment),
        forwarded: toForwardedCopyRecord(options?.forwarded),
        references,
        mention_all: mentionAll,
        thread: options?.thread ?? null,
        allow_pqc_downgrade: options?.allowPqcDowngrade ?? forcedPlaintext,
        existing_id: options?.existingId ?? null,
      })
      if (typeof res === 'string') return res
      return res?.id ?? ''
    },

    sendCorrection: async (
      to: string,
      targetId: string | { id: string; stanzaId?: string; originId?: string },
      newBody: string,
      attachmentOrOptions?:
        | FileAttachment
        | {
            isGroupchat?: boolean
            encrypt?: boolean
            attachment?: FileAttachment
            references?: MessageReference[]
            forwarded?: SendMessageOptions['forwarded']
          },
      extraOptions?: {
        isGroupchat?: boolean
        encrypt?: boolean
        references?: MessageReference[]
        forwarded?: SendMessageOptions['forwarded']
      },
    ): Promise<void> => {
      const targetJid = canonicalBareJid(to)
      const isAttArg = isFileAttachmentArg(attachmentOrOptions)
      const options = isAttArg ? extraOptions : attachmentOrOptions
      const resolvedAttachment = isAttArg ? attachmentOrOptions : attachmentOrOptions?.attachment
      const resolvedReferences = options?.references
      const resolvedForwarded = options?.forwarded
      const isGroupchat = this.resolveIsGroupchat(targetJid, options?.isGroupchat)
      const whisper = isGroupchat ? this.resolveWhisperRouting(targetJid, targetId) : null
      if (whisper) {
        if (this.isOpenPgpRequiredRoom(targetJid)) {
          throw new Error('OpenPGP is required in this room; plaintext whispers are blocked')
        }
        if (resolvedForwarded?.fromEncrypted || attachmentHasEncryption(resolvedAttachment)) {
          throw new E2EEEncryptionRequiredError({
            kind: 'muc',
            room: targetJid,
            participants: [],
          })
        }
        const editId = `edit-${Date.now()}-${generateRandomSlug(6)}`
        await this.server.sendRawXml(
          `<message type="chat" to="${escapeXmlAttr(whisper.recipient)}" id="${editId}">` +
            `<origin-id xmlns="urn:xmpp:sid:0" id="${editId}"/>` +
            `<body>${escapeXmlText(newBody)}</body>` +
            `<replace xmlns="urn:xmpp:message-correct:0" id="${escapeXmlAttr(whisper.referenceId)}"/>` +
            `<x xmlns="${NS_MUC_USER}"/>` +
            `<no-store xmlns="urn:xmpp:hints"/>` +
            `</message>`,
        )
        this.runCoreProjection(() => {
          this.sdkStores.room.getState().updateMessage(targetJid, whisper.messageId, {
            body: newBody,
            isEdited: true,
            ...(whisper.originalBody !== undefined ? { originalBody: whisper.originalBody } : {}),
          })
        })
        return
      }
      const resolvedId = typeof targetId === 'string' ? targetId : (targetId.originId ?? targetId.id)
      if (isGroupchat && options?.encrypt === false && this.isOpenPgpRequiredRoom(targetJid)) {
        throw new Error('Plaintext correction blocked: OpenPGP is required in this room')
      }
      const encrypt =
        options?.encrypt ?? (await this.shouldEncryptConversation(targetJid, isGroupchat))
      if (
        !encrypt &&
        (resolvedForwarded?.fromEncrypted || attachmentHasEncryption(resolvedAttachment))
      ) {
        const errorTarget = isGroupchat
          ? { kind: 'muc' as const, room: targetJid, participants: [] }
          : { kind: 'direct' as const, peer: targetJid }
        throw new E2EEEncryptionRequiredError(errorTarget)
      }

      await this.bridge.dispatch({
        type: 'editMessage',
        account_jid: this.accountJid,
        to: targetJid,
        target_id: resolvedId,
        new_body: newBody,
        is_groupchat: isGroupchat,
        encrypt,
        attachments: toAttachmentRecords(resolvedAttachment),
        references: toMessageReferenceRecords(resolvedReferences),
        forwarded: toForwardedCopyRecord(resolvedForwarded),
      })
    },

    sendRetraction: async (
      to: string,
      targetId: string | { id: string; stanzaId?: string; originId?: string },
      options?: { isGroupchat?: boolean; encrypt?: boolean },
    ): Promise<void> => {
      const targetJid = canonicalBareJid(to)
      const isGroupchat = this.resolveIsGroupchat(targetJid, options?.isGroupchat)
      const whisper = isGroupchat ? this.resolveWhisperRouting(targetJid, targetId) : null
      if (whisper) {
        if (this.isOpenPgpRequiredRoom(targetJid)) {
          throw new Error('OpenPGP is required in this room; plaintext whispers are blocked')
        }
        const retractId = `retract-${Date.now()}-${generateRandomSlug(6)}`
        await this.server.sendRawXml(
          `<message type="chat" to="${escapeXmlAttr(whisper.recipient)}" id="${retractId}">` +
            `<origin-id xmlns="urn:xmpp:sid:0" id="${retractId}"/>` +
            `<body>This person attempted to retract a previous message, but it&apos;s unsupported by your client.</body>` +
            `<retract xmlns="urn:xmpp:message-retract:1" id="${escapeXmlAttr(whisper.referenceId)}"/>` +
            `<fallback xmlns="urn:xmpp:fallback:0" for="urn:xmpp:message-retract:1"/>` +
            `<x xmlns="${NS_MUC_USER}"/>` +
            `<no-store xmlns="urn:xmpp:hints"/>` +
            `</message>`,
        )
        this.runCoreProjection(() => {
          this.sdkStores.room.getState().updateMessage(targetJid, whisper.messageId, {
            isRetracted: true,
            retractedAt: new Date(),
            body: '',
          })
        })
        return
      }
      const resolvedId =
        typeof targetId === 'string'
          ? targetId
          : (isGroupchat ? (targetId.stanzaId ?? targetId.originId ?? targetId.id) : (targetId.originId ?? targetId.id))
      if (isGroupchat && options?.encrypt === false && this.isOpenPgpRequiredRoom(targetJid)) {
        throw new Error('Plaintext retraction blocked: OpenPGP is required in this room')
      }
      const encrypt =
        options?.encrypt ?? (await this.shouldEncryptConversation(targetJid, isGroupchat))

      await this.bridge.dispatch({
        type: 'retractMessage',
        account_jid: this.accountJid,
        to: targetJid,
        target_id: resolvedId,
        is_groupchat: isGroupchat,
        encrypt,
      })
    },

    sendReaction: async (
      to: string,
      targetId: string | { id: string; stanzaId?: string; originId?: string },
      emojis: string[],
      options?: { isGroupchat?: boolean; encrypt?: boolean },
    ): Promise<void> => {
      const targetJid = canonicalBareJid(to)
      const isGroupchat = this.resolveIsGroupchat(targetJid, options?.isGroupchat)
      const whisper = isGroupchat ? this.resolveWhisperRouting(targetJid, targetId) : null
      if (whisper) {
        if (this.isOpenPgpRequiredRoom(targetJid)) {
          throw new Error('OpenPGP is required in this room; plaintext whispers are blocked')
        }
        const reactId = `react-${Date.now()}-${generateRandomSlug(6)}`
        const reactionItems = emojis.map(e => `<reaction>${escapeXmlText(e)}</reaction>`).join('')
        await this.server.sendRawXml(
          `<message type="chat" to="${escapeXmlAttr(whisper.recipient)}" id="${reactId}">` +
            `<origin-id xmlns="urn:xmpp:sid:0" id="${reactId}"/>` +
            `<reactions xmlns="urn:xmpp:reactions:0" id="${escapeXmlAttr(whisper.referenceId)}">${reactionItems}</reactions>` +
            `<x xmlns="${NS_MUC_USER}"/>` +
            `<no-store xmlns="urn:xmpp:hints"/>` +
            `</message>`,
        )
        const ownNick =
          this.sdkStores.room.getState().getRoom(targetJid)?.nickname ??
          getLocalPart(this.accountJid) ??
          ''
        if (ownNick) {
          this.runCoreProjection(() => {
            this.sdkStores.room
              .getState()
              .updateReactions(targetJid, whisper.messageId, ownNick, emojis)
          })
        }
        return
      }
      const resolvedId =
        typeof targetId === 'string'
          ? targetId
          : (isGroupchat ? (targetId.stanzaId ?? targetId.id) : (targetId.originId ?? targetId.id))
      if (isGroupchat && options?.encrypt === false && this.isOpenPgpRequiredRoom(targetJid)) {
        throw new Error('Plaintext reaction blocked: OpenPGP is required in this room')
      }
      const encrypt =
        options?.encrypt ?? (await this.shouldEncryptConversation(targetJid, isGroupchat))

      await this.bridge.dispatch({
        type: 'sendReaction',
        account_jid: this.accountJid,
        to: targetJid,
        target_id: resolvedId,
        emojis,
        is_groupchat: isGroupchat,
        encrypt,
      })
    },

    sendChatState: async (
      to: string,
      state: ChatStateNotification,
      optionsOrOnWritten?: { isGroupchat?: boolean } | (() => void),
      maybeOnWritten?: () => void,
    ): Promise<void> => {
      if (this.chatStatesAllowedCheck && !this.chatStatesAllowedCheck(this.accountJid)) {
        return
      }
      const options = typeof optionsOrOnWritten === 'function' ? undefined : optionsOrOnWritten
      const onWritten = typeof optionsOrOnWritten === 'function' ? optionsOrOnWritten : maybeOnWritten
      const targetJid = canonicalBareJid(to)
      const isGroupchat = this.resolveIsGroupchat(targetJid, options?.isGroupchat)
      await this.bridge.dispatch({
        type: 'sendChatState',
        account_jid: this.accountJid,
        to: targetJid,
        state: state as ChatState,
        is_groupchat: isGroupchat,
      })
      onWritten?.()
    },

    markDisplayed: async (
      conversationJid: string,
      stanzaId: string,
      isGroupchat?: boolean,
    ): Promise<void> => {
      if (!stanzaId) return
      const convJid = canonicalBareJid(conversationJid)
      const group = isGroupchat ?? this.sdkStores.room.getState().rooms.has(convJid)
      await this.bridge.dispatch({
        type: 'markDisplayed',
        account_jid: this.accountJid,
        conversation_jid: convJid,
        stanza_id: stanzaId,
        is_groupchat: group,
      })
    },

    markConversationRead: async (conversationJid: string): Promise<void> => {
      const convJid = canonicalBareJid(conversationJid)
      await this.bridge.dispatch({
        type: 'markConversationRead',
        account_jid: this.accountJid,
        conversation_jid: convJid,
      })
    },

    markAllRead: async (): Promise<void> => {
      await this.bridge.dispatch({
        type: 'markAllRead',
        account_jid: this.accountJid,
      })
    },

    queryMAM: async (options: {
      with?: string
      start?: Date | string
      end?: Date | string
      before?: string
      after?: string
      max?: number
      maxAutoPages?: number
    } = {}) => {
      const targetAccount = this.accountJid
      const targetJid = options.with ? canonicalBareJid(options.with) : null
      const max = options.max ?? 50
      let startIso = options.start instanceof Date ? options.start.toISOString() : (options.start ?? null)
      let endIso = options.end instanceof Date ? options.end.toISOString() : (options.end ?? null)
      // Match XEP-0313 / SDK MAM.ts default: when no cursor (`before`/`after`) or `start` is given,
      // send `before: ''` (<before/>) so the server returns the NEWEST page instead of oldest!
      let effectiveBefore: string | null =
        options.before !== undefined
          ? options.before
          : options.after === undefined && options.start === undefined
            ? ''
            : null
      let isForwardWalk = options.after !== undefined || (options.start !== undefined && effectiveBefore === null)
      const maxAutoPages =
        isForwardWalk && typeof options.maxAutoPages === 'number' && options.maxAutoPages > 1
          ? Math.floor(options.maxAutoPages)
          : 1

      type MamFetchResp = {
        messages?: MessageRecord[]
        receivedCount?: number
        complete?: boolean
        first?: string
        last?: string
        rsm?: { first?: string | null; last?: string | null; count?: number | null }
      }

      if (targetJid) {
        this.sdkStores.chat.getState().setMAMError(targetJid, null)
        this.sdkStores.chat.getState().setMAMLoading(targetJid, true)
      }

      try {
        let currentAfter: string | null = options.after ?? null
        let currentBefore: string | null = effectiveBefore
        let degradedToFetchLatest = false
        let pagesFetched = 0
        let backwardSignalPages = 0
        let res: MamFetchResp | undefined
        let firstPageFirst: string | undefined
        let lastPageLast: string | undefined
        let collectedInlineMessages: MessageRecord[] | null = null

        while (true) {
          try {
            res = await this.bridge.dispatch<MamFetchResp>({
              type: 'fetchMam',
              account_jid: targetAccount,
              with: targetJid,
              start: startIso,
              end: endIso,
              before: currentBefore,
              after: currentAfter,
              max,
            })
            if (this.destroyed || this.accountJid !== targetAccount) {
              return { messages: [], complete: true, page: {} }
            }
          } catch (err) {
            if (this.destroyed || this.accountJid !== targetAccount) {
              return { messages: [], complete: true, page: {} }
            }
            const hasPurgeableAnchor =
              pagesFetched === 0 &&
              !degradedToFetchLatest &&
              Boolean(currentAfter || (currentBefore !== null && currentBefore !== ''))
            if (targetJid && hasPurgeableAnchor && isMamItemNotFoundError(err)) {
              if (currentAfter) {
                this.emitSDK('chat:history-anchor-purged', {
                  conversationId: targetJid,
                  after: currentAfter,
                })
              } else if (currentBefore) {
                this.emitSDK('chat:history-coverage-purged', {
                  conversationId: targetJid,
                  before: currentBefore,
                })
              }
              degradedToFetchLatest = true
              currentBefore = ''
              effectiveBefore = ''
              currentAfter = null
              startIso = null
              endIso = null
              isForwardWalk = false
              continue
            }
            if (targetJid) {
              this.sdkStores.chat
                .getState()
                .setMAMError(targetJid, err instanceof Error ? err.message : String(err))
            }
            throw err
          }

          pagesFetched += 1
          const pageFirst = res?.rsm?.first ?? res?.first ?? undefined
          const pageLast = res?.rsm?.last ?? res?.last ?? undefined
          if (isForwardWalk) {
            if (firstPageFirst === undefined && pageFirst !== undefined) {
              firstPageFirst = pageFirst
            }
            if (pageLast !== undefined) {
              lastPageLast = pageLast
            }
          } else {
            if (pageFirst !== undefined) {
              firstPageFirst = pageFirst
            }
            if (lastPageLast === undefined && pageLast !== undefined) {
              lastPageLast = pageLast
            }
          }
          if (Array.isArray(res?.messages)) {
            if (collectedInlineMessages === null) {
              collectedInlineMessages = [...res.messages]
            } else {
              collectedInlineMessages.push(...res.messages)
            }
          }

          if (isForwardWalk) {
            if (
              res?.complete !== false ||
              pagesFetched >= maxAutoPages ||
              !pageLast ||
              pageLast === currentAfter
            ) {
              break
            }
            currentAfter = pageLast
          } else {
            const pageReturnedZeroMessages = Array.isArray(res?.messages)
              ? res.messages.length === 0
              : typeof res?.receivedCount === 'number'
                ? res.receivedCount === 0
                : false
            const isSignalOnlyPage =
              pageReturnedZeroMessages &&
              res?.complete === false &&
              Boolean(pageFirst) &&
              pageFirst !== currentBefore
            if (!isSignalOnlyPage || backwardSignalPages >= MAX_SIGNAL_ONLY_BACKWARD_PAGES) {
              break
            }
            backwardSignalPages += 1
            currentBefore = pageFirst!
          }
        }

        let rows: SdkMessage[]
        if (collectedInlineMessages !== null) {
          rows = collectedInlineMessages.map(mapChatMessageRecord)
        } else if (targetJid) {
          const startMs = degradedToFetchLatest ? null : parseTimestampMs(options.start)
          const endMs = degradedToFetchLatest ? null : parseTimestampMs(options.end)
          const existing = this.sdkStores.chat.getState().messages.get(targetJid) ?? []
          if (!degradedToFetchLatest && options.after) {
            const anchor = existing.find(
              m => m.stanzaId === options.after || m.id === options.after,
            )
            const anchorTsMs = anchor ? anchor.timestamp.getTime() : null
            const fetchLimit = Math.max(max * pagesFetched + 50, 200)
            const loaded = await this.messages
              .loadMessages(targetJid, endMs !== null ? endMs + 1 : null, fetchLimit)
              .catch(() => [] as MessageRecord[])
            if (this.destroyed || this.accountJid !== targetAccount) {
              return { messages: [], complete: true, page: {} }
            }
            const sortedLoaded = loaded
              .slice()
              .sort((a, b) => a.timestamp_ms - b.timestamp_ms || a.id.localeCompare(b.id))
            let afterSlice = sortedLoaded
            const anchorIdx = sortedLoaded.findIndex(
              r => r.stanza_id === options.after || r.id === options.after,
            )
            if (anchorIdx >= 0) {
              afterSlice = sortedLoaded.slice(anchorIdx + 1)
            } else if (anchor && anchorTsMs !== null) {
              afterSlice = sortedLoaded.filter(
                r =>
                  r.id !== anchor.id &&
                  r.stanza_id !== options.after &&
                  (r.timestamp_ms > anchorTsMs ||
                    (r.timestamp_ms === anchorTsMs && r.id.localeCompare(anchor.id) > 0)),
              )
            }
            rows = afterSlice
              .filter(r => {
                if (startMs !== null && r.timestamp_ms < startMs) return false
                if (endMs !== null && r.timestamp_ms > endMs) return false
                return true
              })
              .map(mapChatMessageRecord)
          } else {
            let beforeTsMs: number | null = endMs !== null ? endMs + 1 : null
            let beforeId: string | null = null
            if (!degradedToFetchLatest && beforeTsMs === null && options.before) {
              const anchor = existing.find(
                m => m.stanzaId === options.before || m.id === options.before,
              )
              if (anchor) {
                beforeTsMs = anchor.timestamp.getTime()
                beforeId = anchor.id
              } else if (existing.length > 0) {
                beforeTsMs = existing[0].timestamp.getTime()
                beforeId = existing[0].id
              }
            }
            const loaded = await this.messages
              .loadMessages(targetJid, beforeTsMs, Math.max(max * pagesFetched, 100), beforeId)
              .catch(() => [] as MessageRecord[])
            if (this.destroyed || this.accountJid !== targetAccount) {
              return { messages: [], complete: true, page: {} }
            }
            rows = loaded
              .filter(r => {
                if (startMs !== null && r.timestamp_ms < startMs) return false
                if (endMs !== null && r.timestamp_ms > endMs) return false
                return true
              })
              .map(mapChatMessageRecord)
          }
        } else {
          rows = []
        }
        if (this.destroyed || this.accountJid !== targetAccount) {
          return { messages: [], complete: true, page: {} }
        }
        const complete = res?.complete ?? true
        const page = {
          first: firstPageFirst,
          last: lastPageLast,
        }
        if (targetJid) {
          const isFetchLatest =
            degradedToFetchLatest ||
            (effectiveBefore === '' && !options.after && !options.start && !options.end)
          const direction =
            degradedToFetchLatest ||
            effectiveBefore !== null ||
            (options.end !== undefined && !options.start && !options.after)
              ? 'backward'
              : 'forward'
          this.sdkStores.chat.getState().mergeMAMMessages(
            targetJid,
            rows,
            page,
            complete,
            direction,
            { isFetchLatest },
          )
        }
        return {
          messages: rows,
          complete,
          page,
          ...(degradedToFetchLatest ? { degradedToFetchLatest: true } : {}),
        }
      } finally {
        if (targetJid && !this.destroyed && this.accountJid === targetAccount) {
          this.sdkStores.chat.getState().setMAMLoading(targetJid, false)
        }
      }
    },

    queryRoomMAM: async (
      roomJidOrOptions:
        | string
        | {
            roomJid: string
            start?: Date | string
            end?: Date | string
            before?: string
            after?: string
            max?: number
            maxAutoPages?: number
          },
      maybeOptions?: {
        start?: Date | string
        end?: Date | string
        before?: string
        after?: string
        max?: number
        maxAutoPages?: number
      },
    ) => {
      const targetAccount = this.accountJid
      const roomJid =
        typeof roomJidOrOptions === 'string' ? roomJidOrOptions : roomJidOrOptions.roomJid
      const options =
        typeof roomJidOrOptions === 'string' ? (maybeOptions ?? {}) : roomJidOrOptions
      const cleanRoom = canonicalBareJid(roomJid)
      const max = typeof options.max === 'number' ? options.max : 50
      let startIso = options.start instanceof Date ? options.start.toISOString() : (options.start ?? null)
      let endIso = options.end instanceof Date ? options.end.toISOString() : (options.end ?? null)
      let effectiveBefore: string | null =
        options.before !== undefined
          ? options.before
          : options.after === undefined && options.start === undefined
            ? ''
            : null
      let isForwardWalk = options.after !== undefined || (options.start !== undefined && effectiveBefore === null)
      const maxAutoPages =
        isForwardWalk && typeof options.maxAutoPages === 'number' && options.maxAutoPages > 1
          ? Math.floor(options.maxAutoPages)
          : 1

      type MamFetchResp = {
        messages?: MessageRecord[]
        receivedCount?: number
        complete?: boolean
        first?: string
        last?: string
        rsm?: { first?: string | null; last?: string | null; count?: number | null }
      }

      this.sdkStores.room.getState().setRoomMAMError(cleanRoom, null)
      this.sdkStores.room.getState().setRoomMAMLoading(cleanRoom, true)

      try {
        let currentAfter: string | null = options.after ?? null
        let currentBefore: string | null = effectiveBefore
        let degradedToFetchLatest = false
        let pagesFetched = 0
        let backwardSignalPages = 0
        let res: MamFetchResp | undefined
        let firstPageFirst: string | undefined
        let lastPageLast: string | undefined
        let collectedInlineMessages: MessageRecord[] | null = null

        while (true) {
          try {
            res = await this.bridge.dispatch<MamFetchResp>({
              type: 'fetchMam',
              account_jid: targetAccount,
              archive_jid: cleanRoom,
              start: startIso,
              end: endIso,
              before: currentBefore,
              after: currentAfter,
              max,
            })
            if (this.destroyed || this.accountJid !== targetAccount) {
              return { messages: [], complete: true, page: {} }
            }
          } catch (err) {
            if (this.destroyed || this.accountJid !== targetAccount) {
              return { messages: [], complete: true, page: {} }
            }
            const hasPurgeableAnchor =
              pagesFetched === 0 &&
              !degradedToFetchLatest &&
              Boolean(currentAfter || (currentBefore !== null && currentBefore !== ''))
            if (hasPurgeableAnchor && isMamItemNotFoundError(err)) {
              if (currentAfter) {
                this.emitSDK('room:history-anchor-purged', {
                  roomJid: cleanRoom,
                  after: currentAfter,
                })
              } else if (currentBefore) {
                this.emitSDK('room:history-coverage-purged', {
                  roomJid: cleanRoom,
                  before: currentBefore,
                })
              }
              degradedToFetchLatest = true
              currentBefore = ''
              effectiveBefore = ''
              currentAfter = null
              startIso = null
              endIso = null
              isForwardWalk = false
              continue
            }
            this.sdkStores.room
              .getState()
              .setRoomMAMError(cleanRoom, err instanceof Error ? err.message : String(err))
            throw err
          }

          pagesFetched += 1
          const pageFirst = res?.rsm?.first ?? res?.first ?? undefined
          const pageLast = res?.rsm?.last ?? res?.last ?? undefined
          if (isForwardWalk) {
            if (firstPageFirst === undefined && pageFirst !== undefined) {
              firstPageFirst = pageFirst
            }
            if (pageLast !== undefined) {
              lastPageLast = pageLast
            }
          } else {
            if (pageFirst !== undefined) {
              firstPageFirst = pageFirst
            }
            if (lastPageLast === undefined && pageLast !== undefined) {
              lastPageLast = pageLast
            }
          }
          if (Array.isArray(res?.messages)) {
            if (collectedInlineMessages === null) {
              collectedInlineMessages = [...res.messages]
            } else {
              collectedInlineMessages.push(...res.messages)
            }
          }

          if (isForwardWalk) {
            if (
              res?.complete !== false ||
              pagesFetched >= maxAutoPages ||
              !pageLast ||
              pageLast === currentAfter
            ) {
              break
            }
            currentAfter = pageLast
          } else {
            const pageReturnedZeroMessages = Array.isArray(res?.messages)
              ? res.messages.length === 0
              : typeof res?.receivedCount === 'number'
                ? res.receivedCount === 0
                : false
            const isSignalOnlyPage =
              pageReturnedZeroMessages &&
              res?.complete === false &&
              Boolean(pageFirst) &&
              pageFirst !== currentBefore
            if (!isSignalOnlyPage || backwardSignalPages >= MAX_SIGNAL_ONLY_BACKWARD_PAGES) {
              break
            }
            backwardSignalPages += 1
            currentBefore = pageFirst!
          }
        }

        const existingRoom = this.sdkStores.room.getState().getRoom(cleanRoom)
        const mapRoomMsg = (r: MessageRecord) =>
          mapRoomMessageRecordWithOwnNick(r, existingRoom?.nickname, existingRoom?.occupantIdToNick)
        let rows: SdkRoomMessage[]
        if (collectedInlineMessages !== null) {
          rows = collectedInlineMessages.map(mapRoomMsg)
        } else {
          const startMs = degradedToFetchLatest ? null : parseTimestampMs(options.start)
          const endMs = degradedToFetchLatest ? null : parseTimestampMs(options.end)
          const existing = this.sdkStores.room.getState().messages.get(cleanRoom) ?? []
          if (!degradedToFetchLatest && options.after) {
            const anchor = existing.find(
              m => m.stanzaId === options.after || m.id === options.after,
            )
            const anchorTsMs = anchor ? anchor.timestamp.getTime() : null
            const fetchLimit = Math.max(max * pagesFetched + 50, 200)
            const loaded = await this.messages
              .loadMessages(cleanRoom, endMs !== null ? endMs + 1 : null, fetchLimit)
              .catch(() => [] as MessageRecord[])
            if (this.destroyed || this.accountJid !== targetAccount) {
              return { messages: [], complete: true, page: {} }
            }
            const sortedLoaded = loaded
              .slice()
              .sort((a, b) => a.timestamp_ms - b.timestamp_ms || a.id.localeCompare(b.id))
            let afterSlice = sortedLoaded
            const anchorIdx = sortedLoaded.findIndex(
              r => r.stanza_id === options.after || r.id === options.after,
            )
            if (anchorIdx >= 0) {
              afterSlice = sortedLoaded.slice(anchorIdx + 1)
            } else if (anchor && anchorTsMs !== null) {
              afterSlice = sortedLoaded.filter(
                r =>
                  r.id !== anchor.id &&
                  r.stanza_id !== options.after &&
                  (r.timestamp_ms > anchorTsMs ||
                    (r.timestamp_ms === anchorTsMs && r.id.localeCompare(anchor.id) > 0)),
              )
            }
            rows = afterSlice
              .filter(r => {
                if (startMs !== null && r.timestamp_ms < startMs) return false
                if (endMs !== null && r.timestamp_ms > endMs) return false
                return true
              })
              .map(mapRoomMsg)
          } else {
            let beforeTsMs: number | null = endMs !== null ? endMs + 1 : null
            let beforeId: string | null = null
            if (!degradedToFetchLatest && beforeTsMs === null && options.before) {
              const anchor = existing.find(
                m => m.stanzaId === options.before || m.id === options.before,
              )
              if (anchor) {
                beforeTsMs = anchor.timestamp.getTime()
                beforeId = anchor.id
              } else if (existing.length > 0) {
                beforeTsMs = existing[0].timestamp.getTime()
                beforeId = existing[0].id
              }
            }
            const loaded = await this.messages
              .loadMessages(cleanRoom, beforeTsMs, Math.max(max * pagesFetched, 100), beforeId)
              .catch(() => [] as MessageRecord[])
            if (this.destroyed || this.accountJid !== targetAccount) {
              return { messages: [], complete: true, page: {} }
            }
            rows = loaded
              .filter(r => {
                if (startMs !== null && r.timestamp_ms < startMs) return false
                if (endMs !== null && r.timestamp_ms > endMs) return false
                return true
              })
              .map(mapRoomMsg)
          }
        }
        if (this.destroyed || this.accountJid !== targetAccount) {
          return { messages: [], complete: true, page: {} }
        }
        const complete = res?.complete ?? true
        const page = {
          first: firstPageFirst,
          last: lastPageLast,
        }
        const isFetchLatest =
          degradedToFetchLatest ||
          (effectiveBefore === '' && !options.after && !options.start && !options.end)
        const direction =
          degradedToFetchLatest ||
          effectiveBefore !== null ||
          (options.end !== undefined && !options.start && !options.after)
            ? 'backward'
            : 'forward'
        this.sdkStores.room.getState().mergeRoomMAMMessages(
          cleanRoom,
          rows,
          page,
          complete,
          direction,
          { isFetchLatest },
        )
        return {
          messages: rows,
          complete,
          page,
          ...(degradedToFetchLatest ? { degradedToFetchLatest: true } : {}),
        }
      } finally {
        if (!this.destroyed && this.accountJid === targetAccount) {
          this.sdkStores.room.getState().setRoomMAMLoading(cleanRoom, false)
        }
      }
    },

    refreshHistory: async (
      conversationId: string,
      opts?:
        | number
        | {
            max?: number
            stitchReadPointer?: boolean
            before?: string
            after?: string
            start?: Date | string
            end?: Date | string
            maxAutoPages?: number
          },
    ) => {
      const targetJid = canonicalBareJid(conversationId)
      const optsObj = typeof opts === 'object' && opts !== null ? opts : undefined
      const max =
        typeof opts === 'number'
          ? opts
          : typeof optsObj?.max === 'number'
            ? optsObj.max
            : 50
      const paging = {
        max,
        ...(optsObj?.before !== undefined ? { before: optsObj.before } : {}),
        ...(optsObj?.after !== undefined ? { after: optsObj.after } : {}),
        ...(optsObj?.start !== undefined ? { start: optsObj.start } : {}),
        ...(optsObj?.end !== undefined ? { end: optsObj.end } : {}),
        ...(optsObj?.maxAutoPages !== undefined ? { maxAutoPages: optsObj.maxAutoPages } : {}),
      }
      if (this.sdkStores.room.getState().rooms.has(targetJid)) {
        return this.messages.queryRoomMAM(targetJid, paging)
      }
      return this.messages.queryMAM({ with: targetJid, ...paging })
    },

    loadMessages: async (
      conversationJid: string,
      beforeTimestampMs?: number | null,
      limit = 50,
      beforeId?: string | null,
    ): Promise<MessageRecord[]> => {
      const res = await this.bridge.dispatch<MessageRecord[]>({
        type: 'loadMessages',
        account_jid: this.accountJid,
        conversation_jid: canonicalBareJid(conversationJid),
        before_timestamp_ms: beforeTimestampMs ?? null,
        ...(beforeId ? { before_id: beforeId } : {}),
        limit,
      })
      return Array.isArray(res) ? res : []
    },

    searchMessages: async (
      queryOrOptions: string | HistorySearchOptions,
      legacyOptions?: { conversationJid?: string; limit?: number },
    ): Promise<HistoryResult | MessageRecord[]> => {
      if (typeof queryOrOptions === 'string') {
        const res = await this.bridge.dispatch<MessageRecord[]>({
          type: 'searchMessages',
          account_jid: this.accountJid,
          query: queryOrOptions,
          conversation_jid: legacyOptions?.conversationJid
            ? canonicalBareJid(legacyOptions.conversationJid)
            : null,
          limit: legacyOptions?.limit ?? 50,
        })
        return Array.isArray(res) ? res : []
      }

      const opts = queryOrOptions
      const localRes = await this.bridge.dispatch<MessageRecord[]>({
        type: 'searchMessages',
        account_jid: this.accountJid,
        query: opts.query,
        conversation_jid: opts.with ? canonicalBareJid(opts.with) : null,
        limit: opts.max ?? 50,
      })
      const startMs = opts.start ? Date.parse(opts.start) : Number.NaN
      const endMs = opts.end ? Date.parse(opts.end) : Number.NaN
      const knownRooms = this.sdkStores.room.getState().rooms
      const localRows = (Array.isArray(localRes) ? localRes : [])
        .filter(r => {
          if (
            knownRooms.has(canonicalBareJid(r.conversation_jid)) ||
            r.sender_nick !== null ||
            r.occupant_id !== null
          ) {
            return false
          }
          if (Number.isFinite(startMs) && r.timestamp_ms < startMs) return false
          if (Number.isFinite(endMs) && r.timestamp_ms > endMs) return false
          return true
        })
        .map(mapChatMessageRecord)

      if (this.connected && this.accountJid && opts.query && this.supportsMamFulltextSearch()) {
        try {
          const remote = await this.executeMamFulltextQuery({
            query: opts.query,
            withJid: opts.with ? canonicalBareJid(opts.with) : undefined,
            start: opts.start,
            end: opts.end,
            before: opts.before,
            max: opts.max ?? 50,
          })
          const merged = new Map<string, SdkMessage>()
          for (const m of remote.chatMessages) {
            merged.set(m.stanzaId ?? m.id, m)
          }
          if (!opts.before) {
            for (const m of localRows) {
              const key = m.stanzaId ?? m.id
              if (!merged.has(key)) merged.set(key, m)
            }
          }
          const rows = [...merged.values()].sort(
            (a, b) => a.timestamp.getTime() - b.timestamp.getTime(),
          )
          return {
            messages: rows,
            complete: remote.complete,
            page: remote.page,
          }
        } catch {
          // Fall back to local search when server rejects fulltext IQ.
        }
      }

      return {
        messages: localRows,
        complete: true,
        page: {
          first: localRows[0]?.stanzaId ?? localRows[0]?.id,
          last: localRows[localRows.length - 1]?.stanzaId ?? localRows[localRows.length - 1]?.id,
        },
      }
    },

    searchRoomMessages: async (
      options: RoomHistorySearchOptions,
    ): Promise<{
      messages: SdkRoomMessage[]
      complete: boolean
      page: { first?: string; last?: string }
    }> => {
      const cleanRoom = canonicalBareJid(options.roomJid)
      const localRes = await this.bridge.dispatch<MessageRecord[]>({
        type: 'searchMessages',
        account_jid: this.accountJid,
        query: options.query,
        conversation_jid: cleanRoom,
        limit: options.max ?? 50,
      })
      const startMs = options.start ? Date.parse(options.start) : Number.NaN
      const endMs = options.end ? Date.parse(options.end) : Number.NaN
      const existingRoom = this.sdkStores.room.getState().getRoom(cleanRoom)
      const localRows = (Array.isArray(localRes) ? localRes : [])
        .filter(r => {
          if (Number.isFinite(startMs) && r.timestamp_ms < startMs) return false
          if (Number.isFinite(endMs) && r.timestamp_ms > endMs) return false
          return true
        })
        .map(r =>
          mapRoomMessageRecordWithOwnNick(r, existingRoom?.nickname, existingRoom?.occupantIdToNick),
        )

      if (this.connected && this.accountJid && options.query && this.supportsMamFulltextSearch()) {
        try {
          const remote = await this.executeMamFulltextQuery({
            query: options.query,
            archiveJid: cleanRoom,
            start: options.start,
            end: options.end,
            before: options.before,
            max: options.max ?? 50,
            ownNick: existingRoom?.nickname,
          })
          const merged = new Map<string, SdkRoomMessage>()
          for (const m of remote.roomMessages) {
            merged.set(m.stanzaId ?? m.id, m)
          }
          if (!options.before) {
            for (const m of localRows) {
              const key = m.stanzaId ?? m.id
              if (!merged.has(key)) merged.set(key, m)
            }
          }
          const rows = [...merged.values()].sort(
            (a, b) => a.timestamp.getTime() - b.timestamp.getTime(),
          )
          return {
            messages: rows,
            complete: remote.complete,
            page: remote.page,
          }
        } catch {
          // Fall back to local search when room archive rejects fulltext IQ.
        }
      }

      return {
        messages: localRows,
        complete: true,
        page: {
          first: localRows[0]?.stanzaId ?? localRows[0]?.id,
          last: localRows[localRows.length - 1]?.stanzaId ?? localRows[localRows.length - 1]?.id,
        },
      }
    },

    searchConversationHistory: async (
      options: HistoryPagingSearchOptions,
      signal?: AbortSignal,
    ): Promise<HistoryResult> => {
      if (signal?.aborted) {
        return { messages: [], complete: true, page: {} }
      }
      const targetJid = options.with ? canonicalBareJid(options.with) : null
      const res = await this.bridge.dispatch<MessageRecord[]>({
        type: 'searchMessages',
        account_jid: this.accountJid,
        query: options.query,
        conversation_jid: targetJid,
        limit: options.maxResults ?? 100,
      })
      if (signal?.aborted) {
        return { messages: [], complete: true, page: {} }
      }
      const startMs = options.start ? Date.parse(options.start) : Number.NaN
      const endMs = options.end ? Date.parse(options.end) : Number.NaN
      let rows = (Array.isArray(res) ? res : [])
        .filter(r => {
          if (Number.isFinite(startMs) && r.timestamp_ms < startMs) return false
          if (Number.isFinite(endMs) && r.timestamp_ms > endMs) return false
          return true
        })
        .map(mapChatMessageRecord)
      if (options.filter) {
        rows = rows.filter(options.filter)
      }
      return {
        messages: rows,
        complete: true,
        page: {
          first: rows[0]?.stanzaId ?? rows[0]?.id,
          last: rows[rows.length - 1]?.stanzaId ?? rows[rows.length - 1]?.id,
        },
      }
    },

    sendLinkPreview: async (
      to: string,
      targetId:
        | string
        | { id: string; stanzaId?: string; originId?: string; securityContext?: unknown },
      preview: LinkPreview,
      isGroupchat?: boolean,
    ): Promise<void> => {
      const targetJid = canonicalBareJid(to)
      const group = this.resolveIsGroupchat(targetJid, isGroupchat)
      if (group && this.isOpenPgpRequiredRoom(targetJid)) {
        throw new Error('OpenPGP is required in this room; plaintext link previews are blocked')
      }
      const resolvedId =
        typeof targetId === 'string'
          ? targetId
          : group
            ? (targetId.stanzaId ?? targetId.originId ?? targetId.id)
            : (targetId.originId ?? targetId.stanzaId ?? targetId.id)

      let targetIsEncrypted =
        typeof targetId === 'object' && targetId !== null && Boolean(targetId.securityContext)
      if (!targetIsEncrypted) {
        const matchRow = (m: {
          id: string
          stanzaId?: string
          originId?: string
          securityContext?: unknown
        }) =>
          m.id === resolvedId ||
          m.originId === resolvedId ||
          m.stanzaId === resolvedId ||
          (typeof targetId === 'object' && targetId !== null && m.id === targetId.id)
        if (group) {
          const roomMsgs = this.sdkStores.room.getState().messages.get(targetJid) ?? []
          targetIsEncrypted = Boolean(roomMsgs.find(matchRow)?.securityContext)
        } else {
          const convMsgs = this.sdkStores.chat.getState().messages.get(targetJid) ?? []
          targetIsEncrypted = Boolean(convMsgs.find(matchRow)?.securityContext)
        }
      }

      const encrypt = await this.shouldEncryptConversation(targetJid, group)
      if (targetIsEncrypted && !encrypt) {
        const errorTarget = group
          ? { kind: 'muc' as const, room: targetJid, participants: [] }
          : { kind: 'direct' as const, peer: targetJid }
        throw new E2EEEncryptionRequiredError(errorTarget)
      }

      await this.bridge.dispatch({
        type: 'sendLinkPreview',
        account_jid: this.accountJid,
        to: targetJid,
        target_id: resolvedId,
        url: preview.url,
        title: preview.title ?? null,
        description: preview.description ?? null,
        image_url: preview.image ?? null,
        site_name: preview.siteName ?? null,
        is_groupchat: group,
        encrypt,
      })
    },

    sendPoll: async (
      to: string,
      question: string,
      options: string[],
      multipleOrSettings: boolean | Partial<PollSettings> = false,
      isGroupchat?: boolean,
      extra?: {
        description?: string
        deadline?: string
        customEmojis?: string[]
      },
    ): Promise<string> => {
      const targetJid = canonicalBareJid(to)
      const group = this.resolveIsGroupchat(targetJid, isGroupchat)
      if (group && this.isOpenPgpRequiredRoom(targetJid)) {
        throw new Error('OpenPGP is required in this room; plaintext polls are blocked')
      }
      if (!group && (await this.shouldEncryptConversation(targetJid, false))) {
        throw new E2EEEncryptionRequiredError({ kind: 'direct', peer: targetJid })
      }
      const multiple =
        typeof multipleOrSettings === 'boolean'
          ? multipleOrSettings
          : Boolean(multipleOrSettings?.allowMultiple)
      const hideResults =
        typeof multipleOrSettings === 'object' && multipleOrSettings !== null
          ? Boolean(multipleOrSettings.hideResultsBeforeVote)
          : false
      const res = await this.bridge.dispatch<{ id?: string; pollId?: string } | string | null | undefined>({
        type: 'sendPoll',
        account_jid: this.accountJid,
        to: targetJid,
        question,
        options,
        multiple,
        is_groupchat: group,
        description: extra?.description ?? null,
        deadline: extra?.deadline ?? null,
        hide_results: hideResults,
        custom_emojis: extra?.customEmojis ?? [],
      })
      if (typeof res === 'string') return res
      return res?.id ?? res?.pollId ?? ''
    },

    votePoll: async (
      to: string,
      pollId: string,
      optionIds: string[],
      isGroupchat?: boolean,
    ): Promise<void> => {
      const targetJid = canonicalBareJid(to)
      const group = this.resolveIsGroupchat(targetJid, isGroupchat)
      if (group && this.isOpenPgpRequiredRoom(targetJid)) {
        throw new Error('OpenPGP is required in this room; plaintext poll votes are blocked')
      }
      if (!group && (await this.shouldEncryptConversation(targetJid, false))) {
        throw new E2EEEncryptionRequiredError({ kind: 'direct', peer: targetJid })
      }
      await this.bridge.dispatch({
        type: 'votePoll',
        account_jid: this.accountJid,
        to: targetJid,
        poll_id: pollId,
        option_ids: optionIds,
        is_groupchat: group,
      })
    },

    closePoll: async (to: string, pollId: string, isGroupchat?: boolean): Promise<void> => {
      const targetJid = canonicalBareJid(to)
      const group = this.resolveIsGroupchat(targetJid, isGroupchat)
      if (group && this.isOpenPgpRequiredRoom(targetJid)) {
        throw new Error('OpenPGP is required in this room; plaintext poll closes are blocked')
      }
      if (!group && (await this.shouldEncryptConversation(targetJid, false))) {
        throw new E2EEEncryptionRequiredError({ kind: 'direct', peer: targetJid })
      }
      await this.bridge.dispatch({
        type: 'closePoll',
        account_jid: this.accountJid,
        to: targetJid,
        poll_id: pollId,
        is_groupchat: group,
      })
    },

    saveMessage: async (params: {
      conversationJid: string
      messageId: string
      body: string
      sender: string
      encrypt?: boolean
      to?: string
      isGroupchat?: boolean
      sentAtMs?: number
      stanzaId?: string
      originId?: string
      occupantId?: string
      sourceEncrypted?: boolean
    }): Promise<SavedMessageItem> => {
      const convJid = canonicalBareJid(params.conversationJid)
      const isGroupchat = params.isGroupchat ?? this.resolveIsGroupchat(convJid)
      return this.bridge.dispatch<SavedMessageItem>({
        type: 'saveMessage',
        account_jid: this.accountJid,
        conversation_jid: convJid,
        message_id: params.messageId,
        body: params.body,
        sender: params.sender,
        encrypt: params.encrypt ?? true,
        to: params.to ?? null,
        is_groupchat: isGroupchat,
        sent_at_ms: params.sentAtMs ?? null,
        stanza_id: params.stanzaId ?? null,
        origin_id: params.originId ?? null,
        occupant_id: params.occupantId ?? null,
        source_encrypted: Boolean(params.sourceEncrypted),
      })
    },

    removeSavedMessage: async (itemId: string): Promise<void> => {
      await this.bridge.dispatch({
        type: 'removeSavedMessage',
        account_jid: this.accountJid,
        item_id: itemId,
      })
    },

    listSavedMessages: async (): Promise<SavedMessageItem[]> => {
      const res = await this.bridge.dispatch<SavedMessageItem[]>({
        type: 'listSavedMessages',
        account_jid: this.accountJid,
      })
      return Array.isArray(res) ? res : []
    },

    updateConversationPrefs: async (
      conversationJid: string,
      prefs: {
        pinned?: boolean | null
        muted?: boolean | null
        archived?: boolean | null
        notifyLevel?: string | null
        roomRequireOpenPgp?: boolean | null
      },
    ): Promise<void> => {
      const convJid = canonicalBareJid(conversationJid)
      await this.bridge.dispatch({
        type: 'updateConversationPrefs',
        account_jid: this.accountJid,
        conversation_jid: convJid,
        pinned: prefs.pinned ?? null,
        muted: prefs.muted ?? null,
        archived: prefs.archived ?? null,
        notify_level: prefs.notifyLevel ?? null,
        ...(prefs.roomRequireOpenPgp !== undefined
          ? { room_require_openpgp: prefs.roomRequireOpenPgp }
          : {}),
        is_groupchat: this.resolveIsGroupchat(convJid),
      })
    },

    setDraft: async (conversationJid: string, draftText: string | null): Promise<void> => {
      if (this.destroyed) return
      const targetAccount = this.accountJid
      const convJid = canonicalBareJid(conversationJid)
      this.inFlightDraftCounts.set(convJid, (this.inFlightDraftCounts.get(convJid) ?? 0) + 1)
      try {
        await this.bridge.dispatch({
          type: 'setDraft',
          account_jid: targetAccount,
          conversation_jid: convJid,
          draft_text: draftText,
          is_groupchat: this.resolveIsGroupchat(convJid),
        })
      } finally {
        if (!this.destroyed && this.accountJid === targetAccount) {
          const cur = this.inFlightDraftCounts.get(convJid) ?? 0
          if (cur <= 1) {
            this.inFlightDraftCounts.delete(convJid)
          } else {
            this.inFlightDraftCounts.set(convJid, cur - 1)
          }
        }
      }
    },

    setForcedPlaintext: async (conversationJid: string, forced: boolean): Promise<void> => {
      const convJid = canonicalBareJid(conversationJid)
      this.e2ee.setForcedPlaintext({ kind: 'direct', peer: convJid }, forced)
    },

    resendMessage: async (
      to: string,
      bodyOrMessage:
        | string
        | {
            body: string
            attachment?: FileAttachment
            forwarded?: SendMessageOptions['forwarded']
            references?: MessageReference[]
          },
      messageId?: string,
      attachment?: FileAttachment,
      references?: MessageReference[] | unknown,
      forwarded?: SendMessageOptions['forwarded'],
      wasEncrypted?: boolean,
    ): Promise<string> => {
      const targetJid = canonicalBareJid(to)
      const isGroupchat = this.resolveIsGroupchat(targetJid)
      const body = typeof bodyOrMessage === 'string' ? bodyOrMessage : bodyOrMessage.body
      const resolvedAttachment =
        attachment ?? (typeof bodyOrMessage === 'string' ? undefined : bodyOrMessage.attachment)
      const resolvedForwarded =
        forwarded ?? (typeof bodyOrMessage === 'string' ? undefined : bodyOrMessage.forwarded)
      const resolvedReferences =
        (Array.isArray(references) ? (references as MessageReference[]) : undefined) ??
        (typeof bodyOrMessage === 'string' ? undefined : bodyOrMessage.references)
      const encrypt = await this.shouldEncryptConversation(targetJid, isGroupchat)
      if (
        !encrypt &&
        (wasEncrypted ||
          resolvedForwarded?.fromEncrypted ||
          attachmentHasEncryption(resolvedAttachment))
      ) {
        const errorTarget = isGroupchat
          ? { kind: 'muc' as const, room: targetJid, participants: [] }
          : { kind: 'direct' as const, peer: targetJid }
        throw new E2EEEncryptionRequiredError(errorTarget)
      }
      return this.messages.sendMessage(to, body, {
        ...(resolvedAttachment ? { attachment: resolvedAttachment } : {}),
        ...(resolvedForwarded ? { forwarded: resolvedForwarded } : {}),
        ...(resolvedReferences ? { references: resolvedReferences } : {}),
        ...(messageId ? { existingId: messageId } : {}),
        encrypt,
      })
    },

    sendEasterEgg: async (to: string, animation: string, isGroupchat?: boolean): Promise<void> => {
      const target = canonicalBareJid(to)
      if (!target || !animation) return
      const isRoom =
        typeof isGroupchat === 'boolean'
          ? isGroupchat
          : this.sdkStores.room.getState().rooms.has(target)
      // Never leak a cleartext <easter-egg/> stanza when the conversation is OpenPGP-encrypted.
      if (isRoom && this.isOpenPgpRequiredRoom(target)) {
        throw new E2EEEncryptionRequiredError({ kind: 'muc', room: target, participants: [] })
      }
      if (!isRoom && (await this.shouldEncryptConversation(target, false))) {
        throw new E2EEEncryptionRequiredError({ kind: 'direct', peer: target })
      }
      const msgType = isRoom ? 'groupchat' : 'chat'
      const stanzaId = `egg-${Date.now()}-${generateRandomSlug(6)}`
      await this.server.sendRawXml(
        `<message type="${msgType}" to="${escapeXmlAttr(target)}" id="${stanzaId}">` +
          `<no-store xmlns="urn:xmpp:hints"/>` +
          `<easter-egg xmlns="urn:fluux:easter-egg:0" animation="${escapeXmlAttr(animation)}"/>` +
          `</message>`,
      )
      if (isRoom) {
        this.emitSDK('room:animation', { roomJid: target, animation, senderNick: '' })
      } else {
        this.emitSDK('chat:animation', {
          conversationId: target,
          animation,
          senderJid: canonicalBareJid(this.accountJid),
        })
      }
    },
    catchUpTo: async (
      conversationId: string,
      atOrMax?: string | number,
      _oldestCached?: string,
    ): Promise<boolean> => {
      const max = typeof atOrMax === 'number' && Number.isFinite(atOrMax) ? atOrMax : 50
      const res = await this.messages.refreshHistory(conversationId, { max })
      return res.messages.length > 0
    },

    fetchContextAround: async (
      conversationId: string,
      at: string,
      size = 50,
    ): Promise<{ messages: Array<SdkMessage | SdkRoomMessage>; complete: boolean }> => {
      const convJid = canonicalBareJid(conversationId)
      const isRoom = this.sdkStores.room.getState().rooms.has(convJid)
      const atMs = Date.parse(at)
      const beforeMs = Number.isFinite(atMs) ? atMs + 60 * 60 * 1000 : null
      let localMapped: Array<SdkMessage | SdkRoomMessage> = []
      try {
        const localRows = await this.messages.loadMessages(convJid, beforeMs, size)
        if (localRows.length > 0) {
          const sorted = localRows
            .slice()
            .sort((a, b) => a.timestamp_ms - b.timestamp_ms || a.id.localeCompare(b.id))
          const existingRoom = isRoom ? this.sdkStores.room.getState().getRoom(convJid) : undefined
          localMapped = sorted.map(r =>
            isRoom
              ? mapRoomMessageRecordWithOwnNick(
                  r,
                  existingRoom?.nickname,
                  existingRoom?.occupantIdToNick,
                )
              : mapChatMessageRecord(r),
          )
          const coversAt =
            !Number.isFinite(atMs)
              ? sorted.length >= size
              : sorted.length >= size &&
                sorted[0].timestamp_ms <= atMs &&
                sorted[sorted.length - 1].timestamp_ms >= atMs
          if (coversAt) {
            // Never claim `complete: true` from a local SQLite slice.
            return { messages: localMapped, complete: false }
          }
        }
      } catch {
        // Fall through to MAM fetch.
      }
      try {
        const endIso = Number.isFinite(atMs)
          ? new Date(atMs + 60 * 60 * 1000).toISOString()
          : undefined
        if (isRoom) {
          const res = await this.messages.queryRoomMAM({ roomJid: convJid, end: endIso, before: '', max: size })
          return {
            messages: res.messages.length > 0 ? res.messages : localMapped,
            complete: res.messages.length > 0 ? res.complete : false,
          }
        }
        const res = await this.messages.queryMAM({ with: convJid, end: endIso, before: '', max: size })
        return {
          messages: res.messages.length > 0 ? res.messages : localMapped,
          complete: res.messages.length > 0 ? res.complete : false,
        }
      } catch {
        return { messages: localMapped, complete: false }
      }
    },

    locateChatMessage: async (
      conversationId: string,
      ref: { id?: string; stanzaId?: string; originId?: string; sentAt?: number; from?: string },
    ): Promise<
      | { kind: 'found'; message: SdkMessage; source: 'resident' | 'cache' | 'archive' }
      | { kind: 'absent' }
      | { kind: 'unknown' }
    > => {
      const targetAccount = this.accountJid
      const convJid = canonicalBareJid(conversationId)
      const expectedFrom = ref.from ? canonicalBareJid(ref.from) : null
      const matches = (m: SdkMessage): boolean => {
        if (expectedFrom && canonicalBareJid(m.from) !== expectedFrom) return false
        if (ref.stanzaId && m.stanzaId && m.stanzaId !== ref.stanzaId) return false
        if (ref.stanzaId && m.stanzaId === ref.stanzaId) return true
        if (ref.originId && m.originId === ref.originId) return true
        if (ref.id && (m.id === ref.id || m.originId === ref.id || m.stanzaId === ref.id)) return true
        return false
      }
      const projectChatContext = (items: SdkMessage[]) => {
        if (items.length === 0 || this.destroyed || this.accountJid !== targetAccount) return
        this.runCoreProjection(() => {
          const chatState = this.sdkStores.chat.getState()
          for (const msg of items) {
            chatState.addMessage(msg, { isLiveArrival: false })
          }
        }, false)
        this.syncTrackedChatBaseline(convJid)
      }

      const resident = (this.sdkStores.chat.getState().messages.get(convJid) ?? []).find(matches)
      if (resident) {
        if (resident.isRetracted) return { kind: 'absent' }
        return { kind: 'found', message: resident, source: 'resident' }
      }

      try {
        const beforeMs = typeof ref.sentAt === 'number' ? ref.sentAt + 60_000 : null
        const cached = (await this.messages.loadMessages(convJid, beforeMs, 100)).map(
          mapChatMessageRecord,
        )
        if (this.destroyed || this.accountJid !== targetAccount) return { kind: 'unknown' }
        const cacheHit = cached.find(matches)
        if (cacheHit) {
          if (cacheHit.isRetracted) return { kind: 'absent' }
          projectChatContext(cached)
          return { kind: 'found', message: cacheHit, source: 'cache' }
        }
      } catch {
        if (this.destroyed || this.accountJid !== targetAccount) return { kind: 'unknown' }
        // Fall through to MAM query.
      }

      try {
        const endIso =
          typeof ref.sentAt === 'number' ? new Date(ref.sentAt + 60_000).toISOString() : undefined
        const pageSize = 50
        const archive = await this.messages.queryMAM({ with: convJid, end: endIso, before: '', max: pageSize })
        if (this.destroyed || this.accountJid !== targetAccount) return { kind: 'unknown' }
        const archiveHit = archive.messages.find(matches)
        if (archiveHit) {
          if (archiveHit.isRetracted) return { kind: 'absent' }
          projectChatContext(archive.messages)
          return { kind: 'found', message: archiveHit, source: 'archive' }
        }
        // Only claim 'absent' when MAM confirmed full archive exhaustion (not a bounded slice).
        const fullArchiveExhausted = !endIso && archive.complete && archive.messages.length < pageSize
        return fullArchiveExhausted ? { kind: 'absent' } : { kind: 'unknown' }
      } catch {
        return { kind: 'unknown' }
      }
    },

    locateRoomMessage: async (
      roomJid: string,
      stanzaId: string,
    ): Promise<
      | { kind: 'found'; message: SdkRoomMessage; source: 'resident' | 'cache' | 'archive' }
      | { kind: 'absent' }
      | { kind: 'unknown' }
    > => {
      const targetAccount = this.accountJid
      const cleanRoom = canonicalBareJid(roomJid)
      const room = this.sdkStores.room.getState().rooms.get(cleanRoom)
      if (!room || !room.joined) {
        return { kind: 'unknown' }
      }
      const matches = (m: SdkRoomMessage): boolean => {
        if (m.isPrivate) return false
        if (m.stanzaId && m.stanzaId !== stanzaId) return false
        return m.stanzaId === stanzaId || m.originId === stanzaId || m.id === stanzaId
      }
      const projectRoomContext = (items: SdkRoomMessage[]) => {
        if (items.length === 0 || this.destroyed || this.accountJid !== targetAccount) return
        this.runCoreProjection(() => {
          const roomState = this.sdkStores.room.getState()
          for (const msg of items) {
            if (!msg.isPrivate) {
              roomState.addMessage(cleanRoom, msg, { isLiveArrival: false, incrementUnread: false })
            }
          }
        }, false)
        this.syncTrackedRoomBaseline(cleanRoom)
      }

      const resident = (this.sdkStores.room.getState().messages.get(cleanRoom) ?? []).find(matches)
      if (resident) {
        if (resident.isRetracted) return { kind: 'absent' }
        return { kind: 'found', message: resident, source: 'resident' }
      }

      try {
        const existingRoom = this.sdkStores.room.getState().getRoom(cleanRoom)
        const cached = (await this.messages.loadMessages(cleanRoom, null, 100)).map(r =>
          mapRoomMessageRecordWithOwnNick(r, existingRoom?.nickname, existingRoom?.occupantIdToNick),
        )
        if (this.destroyed || this.accountJid !== targetAccount) return { kind: 'unknown' }
        const cacheHit = cached.find(matches)
        if (cacheHit) {
          if (cacheHit.isRetracted) return { kind: 'absent' }
          projectRoomContext(cached)
          return { kind: 'found', message: cacheHit, source: 'cache' }
        }
      } catch {
        if (this.destroyed || this.accountJid !== targetAccount) return { kind: 'unknown' }
        // Fall through to MAM query.
      }

      try {
        const pageSize = 50
        const archive = await this.messages.queryRoomMAM({ roomJid: cleanRoom, max: pageSize })
        if (this.destroyed || this.accountJid !== targetAccount) return { kind: 'unknown' }
        const archiveHit = archive.messages.find(matches)
        if (archiveHit) {
          if (archiveHit.isRetracted) return { kind: 'absent' }
          projectRoomContext(archive.messages)
          return { kind: 'found', message: archiveHit, source: 'archive' }
        }
        return archive.complete && archive.messages.length < pageSize
          ? { kind: 'absent' }
          : { kind: 'unknown' }
      } catch {
        return { kind: 'unknown' }
      }
    },

    readRoomMessagePreview: async (
      roomJid: string,
      stanzaId: string,
      signal?: AbortSignal,
    ): Promise<{ kind: 'found'; message: SdkRoomMessage } | { kind: 'absent' } | { kind: 'unknown' }> => {
      if (signal?.aborted) return { kind: 'unknown' }
      const cleanRoom = canonicalBareJid(roomJid)
      const room = this.sdkStores.room.getState().rooms.get(cleanRoom)
      if (!room || !room.joined) {
        return { kind: 'unknown' }
      }
      const matches = (m: SdkRoomMessage): boolean => {
        if (m.isPrivate) return false
        if (m.stanzaId && m.stanzaId !== stanzaId) return false
        return m.stanzaId === stanzaId || m.originId === stanzaId || m.id === stanzaId
      }

      // 1. Resident read-only lookup
      const resident = (this.sdkStores.room.getState().messages.get(cleanRoom) ?? []).find(matches)
      if (resident) {
        if (resident.isRetracted) return { kind: 'absent' }
        return { kind: 'found', message: resident }
      }

      // Deduplicate concurrent preview lookups for the same (room, stanzaId) so
      // multiple quote/link previews share a single SQLite/MAM IPC chain.
      const targetAccount = this.accountJid
      const dedupeKey = `${targetAccount}::${cleanRoom}::${stanzaId}`
      const existingInFlight = this.previewRoomMessageInFlight.get(dedupeKey)
      const inFlight =
        existingInFlight ??
        (() => {
          const run = (async (): Promise<
            { kind: 'found'; message: SdkRoomMessage } | { kind: 'absent' } | { kind: 'unknown' }
          > => {
            // 2. Local SQLite/IndexedDB read-only lookup (NEVER mutates roomStore.messages)
            const mapRow = (r: MessageRecord) =>
              mapRoomMessageRecordWithOwnNick(r, room.nickname, room.occupantIdToNick)
            try {
              const cached = (await this.messages.loadMessages(cleanRoom, null, 100)).map(mapRow)
              if (this.destroyed || this.accountJid !== targetAccount) return { kind: 'unknown' }
              const cacheHit = cached.find(matches)
              if (cacheHit) {
                if (cacheHit.isRetracted) return { kind: 'absent' }
                return { kind: 'found', message: cacheHit }
              }
            } catch {
              // Fall through to bounded MAM preview lookup.
            }

            // 3. Bounded backward MAM lookup directly via `fetchMam` WITHOUT mutating `roomStore.messages`
            type MamFetchResp = {
              messages?: MessageRecord[]
              complete?: boolean
              first?: string
              last?: string
              rsm?: { first?: string | null; last?: string | null; count?: number | null }
            }
            const pageSize = 50
            let currentBefore = ''
            try {
              for (let pageIdx = 0; pageIdx < MAX_PREVIEW_MAM_PAGES; pageIdx += 1) {
                if (this.destroyed || this.accountJid !== targetAccount) return { kind: 'unknown' }
                const res = await this.bridge.dispatch<MamFetchResp>({
                  type: 'fetchMam',
                  account_jid: targetAccount,
                  archive_jid: cleanRoom,
                  before: currentBefore,
                  max: pageSize,
                })
                if (this.destroyed || this.accountJid !== targetAccount) return { kind: 'unknown' }
                const mapped = Array.isArray(res?.messages) ? res.messages.map(mapRow) : []
                const hit = mapped.find(matches)
                if (hit) {
                  if (hit.isRetracted) return { kind: 'absent' }
                  return { kind: 'found', message: hit }
                }
                if (res?.complete === true) {
                  return { kind: 'absent' }
                }
                const nextBefore =
                  res?.rsm?.first ??
                  res?.first ??
                  (Array.isArray(res?.messages) && res.messages.length > 0
                    ? (res.messages[0].stanza_id ?? undefined)
                    : undefined)
                if (!nextBefore || nextBefore === currentBefore) {
                  break
                }
                currentBefore = nextBefore
              }
              return { kind: 'unknown' }
            } catch {
              return { kind: 'unknown' }
            }
          })().finally(() => {
            if (this.previewRoomMessageInFlight.get(dedupeKey) === run) {
              this.previewRoomMessageInFlight.delete(dedupeKey)
            }
          })
          this.previewRoomMessageInFlight.set(dedupeKey, run)
          return run
        })()

      if (!signal) return inFlight
      if (signal.aborted) return { kind: 'unknown' }
      return new Promise(resolve => {
        const onAbort = () => resolve({ kind: 'unknown' })
        signal.addEventListener('abort', onAbort, { once: true })
        inFlight.then(
          result => {
            signal.removeEventListener('abort', onAbort)
            resolve(signal.aborted ? { kind: 'unknown' } : result)
          },
          () => {
            signal.removeEventListener('abort', onAbort)
            resolve({ kind: 'unknown' })
          },
        )
      })
    },

    resolveRoomMessagePreviewTarget: async (
      message: SdkRoomMessage,
      reference: string,
      signal?: AbortSignal,
    ): Promise<{ kind: 'found'; message: SdkRoomMessage } | { kind: 'absent' } | { kind: 'unknown' }> => {
      if (signal?.aborted) return { kind: 'unknown' }
      if (message.isPrivate || message.isRetracted) return { kind: 'absent' }
      if (
        reference === message.stanzaId ||
        reference === message.id ||
        reference === message.originId
      ) {
        return { kind: 'found', message }
      }
      return { kind: 'absent' }
    },
  }

  readonly rooms = {
    joinRoom: async (
      roomJid: string,
      nick: string,
      options?: { password?: string; maxHistory?: number; isQuickChat?: boolean },
    ): Promise<void> => {
      const cleanRoom = canonicalBareJid(roomJid)
      const isQuickChat = options?.isQuickChat ?? (cleanRoom.startsWith('quickchat-') ? true : undefined)
      // Immediately reflect joining phase on roomStore before network round-trip.
      this.runCoreProjection(() => {
        const roomState = this.sdkStores.room.getState()
        const existing = roomState.getRoom(cleanRoom)
        if (existing) {
          roomState.updateRoom(cleanRoom, {
            isJoining: true,
            nickname: nick,
            ...(isQuickChat !== undefined ? { isQuickChat } : {}),
          })
        } else {
          roomState.addRoom({
            jid: cleanRoom,
            name: getLocalPart(cleanRoom) || cleanRoom,
            nickname: nick,
            joined: false,
            isJoining: true,
            isBookmarked: false,
            ...(isQuickChat !== undefined ? { isQuickChat } : {}),
            occupants: new Map(),
            unreadCount: 0,
            mentionsCount: 0,
            typingUsers: new Set(),
          })
        }
      })

      let resolveJoin!: () => void
      let rejectJoin!: (err: Error) => void
      const joinPromise = new Promise<void>((resolve, reject) => {
        resolveJoin = resolve
        rejectJoin = reject
      })
      // Prevent unhandled rejection if no caller awaits `joinResult()`.
      joinPromise.catch(() => {})
      const prevPending = this.pendingRoomJoins.get(cleanRoom)
      const entry = {
        promise: joinPromise,
        resolve: resolveJoin,
        reject: rejectJoin,
        passwordSent: Boolean(options?.password),
        password: options?.password,
        isQuickChat,
        settled: false,
      }
      if (prevPending && !prevPending.settled) {
        // Chain superseded caller's `joinResult()` to the replacement join's real outcome
        // rather than falsely resolving before the server replies.
        entry.promise.then(
          () => {
            if (!prevPending.settled) {
              prevPending.settled = true
              prevPending.resolve()
            }
          },
          (err: Error) => {
            if (!prevPending.settled) {
              prevPending.settled = true
              prevPending.reject(err)
            }
          },
        )
      }
      this.pendingRoomJoins.set(cleanRoom, entry)

      try {
        await this.bridge.dispatch({
          type: 'joinMuc',
          account_jid: this.accountJid,
          room_jid: cleanRoom,
          nick,
          password: options?.password ?? null,
          max_stanzas: options?.maxHistory ?? null,
        })
        // Keep `entry` pending until the server replies with `mucJoined`,
        // a `muc_presence_*` error, `mucLeft`, or disconnect/destroy.
      } catch (err) {
        this.runCoreProjection(() => {
          const roomState = this.sdkStores.room.getState()
          if (roomState.getRoom(cleanRoom)) {
            roomState.updateRoom(cleanRoom, { isJoining: false })
          }
        })
        const joinErr =
          err instanceof RoomJoinError
            ? err
            : new RoomJoinError(
                cleanRoom,
                'undefined-condition',
                undefined,
                err instanceof Error ? err.message : String(err),
                { passwordSent: entry.passwordSent },
              )
        if (this.pendingRoomJoins.get(cleanRoom) === entry) {
          this.pendingRoomJoins.delete(cleanRoom)
          if (!entry.settled) {
            entry.settled = true
            entry.reject(joinErr)
          }
        }
        throw err
      }
    },

    joinResult: async (roomJid?: string): Promise<void> => {
      if (!roomJid) return
      const cleanRoom = canonicalBareJid(roomJid)
      const pending = this.pendingRoomJoins.get(cleanRoom)
      if (pending) {
        return pending.promise
      }
    },

    leaveRoom: async (roomJid: string, status?: string): Promise<void> => {
      const cleanRoom = canonicalBareJid(roomJid)
      this.flushPendingPrivateMdsDisplayed(cleanRoom)
      await this.bridge.dispatch({
        type: 'leaveMuc',
        account_jid: this.accountJid,
        room_jid: cleanRoom,
        status: status ?? null,
      })
    },

    sendWhisper: async (
      roomJid: string,
      nick: string,
      body: string,
      options?: { attachment?: FileAttachment },
    ): Promise<string> => {
      const cleanRoom = canonicalBareJid(roomJid)
      if (this.isOpenPgpRequiredRoom(cleanRoom)) {
        throw new Error('OpenPGP is required in this room; plaintext whispers are blocked')
      }
      if (attachmentHasEncryption(options?.attachment)) {
        throw new Error('Cannot send encrypted attachment in a plaintext MUC whisper')
      }
      const res = await this.bridge.dispatch<string | { id?: string } | null>({
        type: 'sendMucWhisper',
        account_jid: this.accountJid,
        room_jid: cleanRoom,
        nick,
        body,
        attachments: toAttachmentRecords(options?.attachment),
      })
      if (typeof res === 'string' && res) return res
      if (res && typeof res === 'object' && typeof res.id === 'string' && res.id) return res.id
      return `whisper-${Date.now()}-${generateRandomSlug(6)}`
    },

    sendWhisperChatState: async (
      roomJid: string,
      nick: string,
      state: ChatStateNotification,
    ): Promise<void> => {
      if (this.chatStatesAllowedCheck && !this.chatStatesAllowedCheck(this.accountJid)) {
        return
      }
      await this.bridge.dispatch({
        type: 'sendWhisperChatState',
        account_jid: this.accountJid,
        room_jid: canonicalBareJid(roomJid),
        nick,
        state: state as ChatState,
      })
    },

    declineInvitation: async (
      roomJid: string,
      _inviterJid?: string,
      _reason?: string,
    ): Promise<void> => {
      const cleanRoom = canonicalBareJid(roomJid)
      await this.bridge.dispatch({
        type: 'declineMucInvitation',
        account_jid: this.accountJid,
        room_jid: cleanRoom,
      })
      this.sdkStores.events.getState().removeMucInvitation(cleanRoom)
    },

    setSubject: async (roomJid: string, subject: string): Promise<void> => {
      await this.bridge.dispatch({
        type: 'setMucSubject',
        account_jid: this.accountJid,
        room_jid: canonicalBareJid(roomJid),
        subject,
      })
    },

    moderateMessage: async (
      roomJid: string,
      stanzaId: string,
      reason?: string,
    ): Promise<void> => {
      await this.bridge.dispatch({
        type: 'moderateMessage',
        account_jid: this.accountJid,
        room_jid: canonicalBareJid(roomJid),
        stanza_id: stanzaId,
        reason: reason ?? null,
      })
    },

    fetchBookmarks: async (): Promise<{ bookmarks: MucBookmarkRecord[]; roomsToAutojoin: string[] }> => {
      const list = await this.bridge.dispatch<MucBookmarkRecord[]>({
        type: 'listBookmarks',
        account_jid: this.accountJid,
      })
      const bookmarks = Array.isArray(list) ? list : []
      return {
        bookmarks,
        roomsToAutojoin: bookmarks.filter(b => b.autojoin).map(b => b.room_jid),
      }
    },

    setBookmark: async (
      roomJid: string,
      options: {
        name?: string
        nick?: string
        autojoin?: boolean
        password?: string
        notifyLevel?: string
      },
    ): Promise<void> => {
      const cleanRoom = canonicalBareJid(roomJid)
      const existing = this.sdkStores.room.getState().getRoom(cleanRoom)
      const resolvedPassword =
        options.password !== undefined
          ? options.password || null
          : (existing?.password ?? null)
      const resolvedNotifyLevel =
        options.notifyLevel !== undefined
          ? options.notifyLevel || null
          : existing?.notifyAllPersistent
            ? 'all'
            : existing?.notifyOffPersistent
              ? 'none'
              : null
      await this.bridge.dispatch({
        type: 'saveBookmark',
        account_jid: this.accountJid,
        bookmark: {
          room_jid: cleanRoom,
          name: options.name ?? existing?.name ?? null,
          nick: options.nick ?? existing?.bookmarkNick ?? existing?.nickname ?? null,
          autojoin: options.autojoin ?? existing?.autojoin ?? true,
          password: resolvedPassword,
          notify_level: resolvedNotifyLevel,
        },
      })
    },

    removeBookmark: async (roomJid: string): Promise<void> => {
      await this.bridge.dispatch({
        type: 'removeBookmark',
        account_jid: this.accountJid,
        room_jid: canonicalBareJid(roomJid),
      })
    },

    createRoom: async (
      roomJid: string,
      nick: string,
      config?: {
        name?: string
        description?: string
        isPublic?: boolean
        membersOnly?: boolean
        persistent?: boolean
        extraFields?: Record<string, string | string[]>
      },
      options?: { invitees?: string[] },
    ): Promise<void> => {
      const cleanRoom = canonicalBareJid(roomJid)
      const persistent = config?.persistent ?? true
      await this.bridge.dispatch({
        type: 'createRoom',
        account_jid: this.accountJid,
        room_jid: cleanRoom,
        nick,
        name: config?.name ?? null,
        members_only: config?.membersOnly ?? false,
        persistent,
        is_public: config?.isPublic ?? null,
        allow_invites: false,
      })
      if (persistent && !cleanRoom.startsWith('quickchat-')) {
        await this.rooms
          .setBookmark(cleanRoom, {
            name: config?.name || cleanRoom,
            nick,
            autojoin: true,
          })
          .catch(() => {})
      }
      if (options?.invitees && options.invitees.length > 0) {
        await this.rooms.sendMediatedInvitations(cleanRoom, options.invitees)
      }
    },

    createQuickChat: async (
      nickname: string,
      topic?: string,
      invitees?: string[],
      locale?: string,
    ): Promise<string> => {
      if (!this.accountJid) {
        throw new Error('Not connected')
      }
      const domain = this.accountJid.split('@')[1] ?? ''
      const mucService = this.mucServiceJid || (domain ? `conference.${domain}` : '')
      if (!mucService) {
        throw new Error('MUC service not available')
      }
      const roomJid = canonicalBareJid(`quickchat-${generateRandomSlug(12)}@${mucService}`)
      const cleanTopic = topic?.trim()
      const inviteeNames = (invitees ?? [])
        .map(j => canonicalBareJid(j).split('@')[0])
        .filter(Boolean)
      const now = new Date()
      const dateStr = now.toLocaleDateString(locale || undefined, { month: 'short', day: 'numeric' })
      const timeStr = now.toLocaleTimeString(locale || undefined, { hour: 'numeric', minute: '2-digit' })
      const roomName =
        cleanTopic ||
        (inviteeNames.length > 0
          ? `${inviteeNames.slice(0, 3).join(', ')}${inviteeNames.length > 3 ? ` +${inviteeNames.length - 3}` : ''} - ${dateStr}`
          : `Quick Chat - ${dateStr}, ${timeStr}`)

      await this.bridge.dispatch({
        type: 'createRoom',
        account_jid: this.accountJid,
        room_jid: roomJid,
        nick: nickname,
        name: roomName || null,
        members_only: false,
        persistent: false,
        is_public: false,
        allow_invites: true,
      })

      this.runCoreProjection(() => {
        const roomState = this.sdkStores.room.getState()
        if (roomState.getRoom(roomJid)) {
          roomState.updateRoom(roomJid, { isQuickChat: true, name: roomName || roomJid })
        } else {
          roomState.addRoom({
            jid: roomJid,
            name: roomName || roomJid,
            nickname,
            joined: true,
            isBookmarked: false,
            isQuickChat: true,
            occupants: new Map(),
            unreadCount: 0,
            mentionsCount: 0,
            typingUsers: new Set(),
          })
        }
      })

      if (invitees && invitees.length > 0) {
        await this.rooms.sendMediatedInvitations(
          roomJid,
          invitees,
          cleanTopic ? `Join quick chat: ${cleanTopic}` : undefined,
          undefined,
          true,
        )
      }

      return roomJid
    },

    destroyRoom: async (
      roomJid: string,
      reason?: string,
      _alternateRoomJid?: string,
    ): Promise<void> => {
      const cleanRoom = canonicalBareJid(roomJid)
      await this.bridge.dispatch({
        type: 'destroyRoom',
        account_jid: this.accountJid,
        room_jid: cleanRoom,
        reason: reason ?? null,
      })
      await this.rooms.removeBookmark(cleanRoom).catch(() => {})
      this.sdkStores.room.getState().removeRoom(cleanRoom)
      this.sdkStores.pinned.getState().unpin(cleanRoom)
    },

    queryRoomFeatures: async (roomJid: string): Promise<RoomFeatures> => {
      const info = await this.bridge.dispatch<RoomInfoResponse>({
        type: 'getRoomInfo',
        account_jid: this.accountJid,
        room_jid: canonicalBareJid(roomJid),
      })
      const features = info?.features ?? []
      const identities = info?.identities ?? []
      const isMembersOnly = features.includes('muc_membersonly') && !features.includes('muc_open')
      const isNonAnonymous = features.includes('muc_nonanonymous')
      const isIrcGateway = identities.some(
        i => i.category === 'conference' && (i.type ?? i.identity_type) === 'irc',
      )
      return {
        name: info?.name ?? undefined,
        supportsMAM: features.includes(NS_MAM_2),
        supportsReactions: features.includes('urn:xmpp:occupant-id:0') || isNonAnonymous,
        supportsHats: features.includes('urn:xmpp:hats:0'),
        isNonAnonymous,
        isPrivate: isMembersOnly || features.includes('muc_hidden'),
        isMembersOnly,
        isIrcGateway,
        supportsModeration: features.includes('urn:xmpp:message-moderate:1'),
      }
    },

    refreshRoomFeatures: async (roomJid: string): Promise<RoomFeatures> => {
      const cleanRoom = canonicalBareJid(roomJid)
      const features = await this.rooms.queryRoomFeatures(cleanRoom)
      this.runCoreProjection(() => {
        this.sdkStores.room.getState().updateRoom(cleanRoom, features)
      })
      this.roomReadMarkers.roomChanged(cleanRoom)
      return features
    },

    browsePublicRooms: async (serviceJid?: string): Promise<BrowsePublicRoomsResponse> => {
      return this.bridge.dispatch<BrowsePublicRoomsResponse>({
        type: 'browsePublicRooms',
        account_jid: this.accountJid,
        service_jid: serviceJid ?? null,
      })
    },

    inviteToRoom: async (
      roomJid: string,
      inviteeJid: string,
      reason?: string,
      password?: string,
      isQuickChat?: boolean,
    ): Promise<void> => {
      const cleanRoom = canonicalBareJid(roomJid)
      try {
        await this.bridge.dispatch({
          type: 'inviteToRoom',
          account_jid: this.accountJid,
          room_jid: cleanRoom,
          invitee_jid: canonicalBareJid(inviteeJid),
          reason: reason ?? null,
          password: password ?? null,
          is_quick_chat: Boolean(isQuickChat || cleanRoom.startsWith('quickchat-')),
        })
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err)
        const conditionMatch = message.match(
          /\b(forbidden|not-allowed|item-not-found|not-authorized|registration-required|bad-request|conflict|service-unavailable)\b/i,
        )
        const condition = conditionMatch ? conditionMatch[1].toLowerCase() : 'undefined-condition'
        const errorType: XMPPErrorType =
          condition === 'forbidden' || condition === 'not-authorized' || condition === 'registration-required'
            ? 'auth'
            : condition === 'bad-request'
              ? 'modify'
              : 'cancel'
        this.emitSDK('room:invite-error', {
          roomJid: cleanRoom,
          error: message,
          condition,
          errorType,
        })
        throw err
      }
    },

    sendMediatedInvitation: async (
      roomJid: string,
      inviteeJid: string,
      reason?: string,
      password?: string,
      isQuickChat?: boolean,
    ): Promise<void> => {
      await this.rooms.inviteToRoom(roomJid, inviteeJid, reason, password, isQuickChat)
    },

    sendMediatedInvitations: async (
      roomJid: string,
      invitees: string[],
      reason?: string,
      password?: string,
      isQuickChat?: boolean,
    ): Promise<void> => {
      await Promise.all(
        invitees.map(jid => this.rooms.inviteToRoom(roomJid, jid, reason, password, isQuickChat)),
      )
    },

    changeNick: async (roomJid: string, newNick: string): Promise<void> => {
      await this.bridge.dispatch({
        type: 'changeMucNick',
        account_jid: this.accountJid,
        room_jid: canonicalBareJid(roomJid),
        new_nick: newNick,
      })
    },

    setAffiliation: async (
      roomJid: string,
      targetJid: string,
      affiliation: RoomAffiliation,
      reason?: string,
    ): Promise<void> => {
      await this.bridge.dispatch({
        type: 'setMucAffiliation',
        account_jid: this.accountJid,
        room_jid: canonicalBareJid(roomJid),
        target_jid: canonicalBareJid(targetJid),
        affiliation,
        reason: reason ?? null,
      })
    },

    setRole: async (
      roomJid: string,
      nick: string,
      role: RoomRole,
      reason?: string,
    ): Promise<void> => {
      await this.bridge.dispatch({
        type: 'setMucRole',
        account_jid: this.accountJid,
        room_jid: canonicalBareJid(roomJid),
        nick,
        role,
        reason: reason ?? null,
      })
    },

    queryAffiliationList: async (
      roomJid: string,
      affiliation: RoomAffiliation,
    ): Promise<RoomMember[]> => {
      const items = await this.bridge.dispatch<MucAffiliationItem[]>({
        type: 'queryMucAffiliations',
        account_jid: this.accountJid,
        room_jid: canonicalBareJid(roomJid),
        affiliation,
      })
      return (Array.isArray(items) ? items : [])
        .filter((i): i is MucAffiliationItem & { jid: string } => Boolean(i.jid))
        .map(i => ({
          jid: canonicalBareJid(i.jid),
          ...(i.nick ? { nick: i.nick } : {}),
          affiliation: (i.affiliation ?? affiliation) as RoomAffiliation,
        }))
    },

    queryRoomMembers: async (roomJid: string): Promise<RoomMember[]> => {
      const cleanRoom = canonicalBareJid(roomJid)
      const affiliations: RoomAffiliation[] = ['member', 'admin', 'owner']
      const seen = new Map<string, RoomMember>()
      for (const affiliation of affiliations) {
        try {
          const items = await this.rooms.queryAffiliationList(cleanRoom, affiliation)
          for (const item of items) {
            seen.set(item.jid, item)
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err)
          if (msg.includes('forbidden')) {
            break
          }
        }
      }
      const members = [...seen.values()]
      this.runCoreProjection(() => {
        if (members.length > 0) {
          this.sdkStores.room.getState().mergeRoomMembers(cleanRoom, members)
        } else {
          this.sdkStores.room.getState().updateRoom(cleanRoom, { affiliatedMembers: [] })
        }
      })
      return members
    },

    queryRoomOpenPgpRecipients: async (roomJid: string): Promise<string[]> => {
      const cleanRoom = canonicalBareJid(roomJid)
      if (!this.sdkStores.room.getState().getRoom(cleanRoom)?.joined) {
        throw new Error('Join the room before using OpenPGP')
      }
      const features = await this.rooms.refreshRoomFeatures(cleanRoom)
      if (!features?.isMembersOnly || !features.isNonAnonymous || features.isIrcGateway) {
        throw new Error('OpenPGP requires a members-only room that exposes real JIDs')
      }
      // Propagate affiliation query errors (e.g. <forbidden/>) so OpenPGP fails closed.
      const [owners, admins, members] = await Promise.all([
        this.rooms.queryAffiliationList(cleanRoom, 'owner'),
        this.rooms.queryAffiliationList(cleanRoom, 'admin'),
        this.rooms.queryAffiliationList(cleanRoom, 'member'),
      ])
      const mergedMembers = [...owners, ...admins, ...members]
      if (mergedMembers.length > 0) {
        this.runCoreProjection(() => {
          this.sdkStores.room.getState().mergeRoomMembers(cleanRoom, mergedMembers)
        })
      }
      const room = this.sdkStores.room.getState().getRoom(cleanRoom)
      if (!room?.joined) {
        throw new Error('The room was left during OpenPGP membership discovery')
      }
      const recipients = new Set(
        mergedMembers.map(m => canonicalBareJid(m.jid)).filter(Boolean),
      )
      if (
        !recipients.has(this.accountJid) ||
        [...room.occupants.values()].some(
          occ => !occ.jid || !recipients.has(canonicalBareJid(occ.jid)),
        )
      ) {
        throw new Error('The room’s OpenPGP recipient list is incomplete')
      }
      return [...recipients].sort()
    },

    setRoomNotifyLevel: async (roomJid: string, level: string): Promise<void> => {
      await this.messages.updateConversationPrefs(roomJid, { notifyLevel: level })
    },

    setRoomNotifyAll: async (roomJid: string, notifyAll: boolean): Promise<void> => {
      await this.messages.updateConversationPrefs(roomJid, {
        notifyLevel: notifyAll ? 'all' : 'mentions',
      })
    },

    resync: async (): Promise<void> => {
      await this.rooms.fetchBookmarks()
    },

    roomExists: async (roomJid: string): Promise<boolean> => {
      try {
        await this.rooms.queryRoomFeatures(roomJid)
        return true
      } catch {
        return false
      }
    },

    domainHostsRooms: async (domain: string): Promise<boolean> => {
      try {
        const info = await this.server.queryDiscoInfo(domain)
        return info.features.includes('http://jabber.org/protocol/muc')
      } catch {
        return false
      }
    },

    submitRoomConfig: async (
      roomJid: string,
      values: Record<string, string | string[]>,
    ): Promise<void> => {
      const cleanRoom = canonicalBareJid(roomJid)
      const formXml = buildDataFormSubmitXml({
        FORM_TYPE: 'http://jabber.org/protocol/muc#roomconfig',
        ...values,
      })
      const iqId = `room-cfg-${Date.now()}-${generateRandomSlug(6)}`
      const iqXml =
        `<iq type="set" to="${escapeXmlAttr(cleanRoom)}" id="${iqId}">` +
        `<query xmlns="${NS_MUC_OWNER}">${formXml}</query>` +
        `</iq>`
      await this.server.sendRawIq(iqXml)
    },
    approveVoiceRequest: async (request: RoomVoiceRequest): Promise<void> => {
      const cleanRoom = canonicalBareJid(request.roomJid)
      const formXml = buildDataFormSubmitXml({
        FORM_TYPE: 'http://jabber.org/protocol/muc#request',
        'muc#role': 'participant',
        'muc#jid': request.jid,
        'muc#roomnick': request.nick,
        'muc#request_allow': 'true',
      })
      await this.server.sendRawXml(
        `<message to="${escapeXmlAttr(cleanRoom)}" id="${escapeXmlAttr(request.id)}">${formXml}</message>`,
      )
      this.sdkStores.events.getState().removeVoiceRequest(cleanRoom, request.id)
    },
    dismissVoiceRequest: async (roomJid: string, requestId: string): Promise<void> => {
      this.sdkStores.events.getState().removeVoiceRequest(canonicalBareJid(roomJid), requestId)
    },
    requestVoice: async (roomJid: string): Promise<void> => {
      const cleanRoom = canonicalBareJid(roomJid)
      const formXml = buildDataFormSubmitXml({
        FORM_TYPE: 'http://jabber.org/protocol/muc#request',
        'muc#role': 'participant',
      })
      const id = `voice_${Date.now()}_${generateRandomSlug(6)}`
      await this.server.sendRawXml(
        `<message to="${escapeXmlAttr(cleanRoom)}" id="${id}">${formXml}</message>`,
      )
    },
    listHats: async (roomJid: string): Promise<Hat[]> => {
      const cleanRoom = canonicalBareJid(roomJid)
      const iqId = `hat_list_${Date.now()}_${generateRandomSlug(6)}`
      const replyXml = await this.server.sendRawIq(
        `<iq type="set" to="${escapeXmlAttr(cleanRoom)}" id="${iqId}">` +
          `<command xmlns="${NS_COMMANDS}" action="execute" node="urn:xmpp:hats:commands:list"/>` +
          `</iq>`,
      )
      const root = parseXmlElement(replyXml)
      const cmdEl = firstDirectChild(root, 'command', NS_COMMANDS) ?? firstDirectChild(root, 'command')
      const formEl = firstDirectChild(cmdEl, 'x', 'jabber:x:data') ?? firstDirectChild(cmdEl, 'x')
      if (!formEl) return []
      const items = directChildrenByName(formEl, 'item')
      const hats: Hat[] = []
      for (const item of items) {
        const fields = directChildrenByName(item, 'field')
        const getVal = (name: string) =>
          fields.find(f => f.getAttribute('var') === name)?.getElementsByTagName('value')[0]?.textContent?.trim()
        const uri = getVal('hats#uri') ?? getVal('uri')
        const title = getVal('hats#title') ?? getVal('title')
        const hueRaw = getVal('hats#hue') ?? getVal('hue')
        if (uri && title) {
          const hue = hueRaw !== undefined && hueRaw !== '' && Number.isFinite(Number(hueRaw)) ? Number(hueRaw) : undefined
          hats.push({ uri, title, ...(hue !== undefined ? { hue } : {}) })
        }
      }
      return hats
    },
    createHat: async (roomJid: string, title: string, uri: string, hue?: number): Promise<void> => {
      const cleanRoom = canonicalBareJid(roomJid)
      const fields: Record<string, string> = {
        FORM_TYPE: 'urn:xmpp:hats:0',
        'hats#title': title,
        'hats#uri': uri,
        ...(hue !== undefined ? { 'hats#hue': String(hue) } : {}),
      }
      const iqId = `hat_create_${Date.now()}_${generateRandomSlug(6)}`
      await this.server.sendRawIq(
        `<iq type="set" to="${escapeXmlAttr(cleanRoom)}" id="${iqId}">` +
          `<command xmlns="${NS_COMMANDS}" action="execute" node="urn:xmpp:hats:commands:create">` +
          `${buildDataFormSubmitXml(fields)}` +
          `</command></iq>`,
      )
    },
    destroyHat: async (roomJid: string, uri: string): Promise<void> => {
      const cleanRoom = canonicalBareJid(roomJid)
      const iqId = `hat_destroy_${Date.now()}_${generateRandomSlug(6)}`
      await this.server.sendRawIq(
        `<iq type="set" to="${escapeXmlAttr(cleanRoom)}" id="${iqId}">` +
          `<command xmlns="${NS_COMMANDS}" action="execute" node="urn:xmpp:hats:commands:destroy">` +
          `${buildDataFormSubmitXml({ FORM_TYPE: 'urn:xmpp:hats:0', 'hats#uri': uri })}` +
          `</command></iq>`,
      )
    },
    assignHat: async (roomJid: string, userJid: string, hatUri: string): Promise<void> => {
      const cleanRoom = canonicalBareJid(roomJid)
      const iqId = `hat_assign_${Date.now()}_${generateRandomSlug(6)}`
      await this.server.sendRawIq(
        `<iq type="set" to="${escapeXmlAttr(cleanRoom)}" id="${iqId}">` +
          `<command xmlns="${NS_COMMANDS}" action="execute" node="urn:xmpp:hats:commands:assign">` +
          `${buildDataFormSubmitXml({ FORM_TYPE: 'urn:xmpp:hats:0', 'hats#jid': canonicalBareJid(userJid), 'hats#uri': hatUri })}` +
          `</command></iq>`,
      )
    },
    unassignHat: async (roomJid: string, userJid: string, hatUri: string): Promise<void> => {
      const cleanRoom = canonicalBareJid(roomJid)
      const iqId = `hat_unassign_${Date.now()}_${generateRandomSlug(6)}`
      await this.server.sendRawIq(
        `<iq type="set" to="${escapeXmlAttr(cleanRoom)}" id="${iqId}">` +
          `<command xmlns="${NS_COMMANDS}" action="execute" node="urn:xmpp:hats:commands:unassign">` +
          `${buildDataFormSubmitXml({ FORM_TYPE: 'urn:xmpp:hats:0', 'hats#jid': canonicalBareJid(userJid), 'hats#uri': hatUri })}` +
          `</command></iq>`,
      )
    },
    listHatAssignments: async (
      roomJid: string,
    ): Promise<Array<{ jid: string; uri: string; title: string; hue?: number }>> => {
      const cleanRoom = canonicalBareJid(roomJid)
      const iqId = `hat_assigned_${Date.now()}_${generateRandomSlug(6)}`
      const replyXml = await this.server.sendRawIq(
        `<iq type="set" to="${escapeXmlAttr(cleanRoom)}" id="${iqId}">` +
          `<command xmlns="${NS_COMMANDS}" action="execute" node="urn:xmpp:hats:commands:list-assigned"/>` +
          `</iq>`,
      )
      const root = parseXmlElement(replyXml)
      const cmdEl = firstDirectChild(root, 'command', NS_COMMANDS) ?? firstDirectChild(root, 'command')
      const formEl = firstDirectChild(cmdEl, 'x', 'jabber:x:data') ?? firstDirectChild(cmdEl, 'x')
      if (!formEl) return []
      const items = directChildrenByName(formEl, 'item')
      const assignments: Array<{ jid: string; uri: string; title: string; hue?: number }> = []
      for (const item of items) {
        const fields = directChildrenByName(item, 'field')
        const getVal = (name: string) =>
          fields.find(f => f.getAttribute('var') === name)?.getElementsByTagName('value')[0]?.textContent?.trim()
        const jid = getVal('hats#jid') ?? getVal('jid')
        const uri = getVal('hats#uri') ?? getVal('uri')
        const title = getVal('hats#title') ?? getVal('title') ?? ''
        const hueRaw = getVal('hats#hue') ?? getVal('hue')
        if (jid && uri) {
          const hue = hueRaw !== undefined && hueRaw !== '' && Number.isFinite(Number(hueRaw)) ? Number(hueRaw) : undefined
          assignments.push({ jid, uri, title, ...(hue !== undefined ? { hue } : {}) })
        }
      }
      return assignments
    },
  }

  readonly contacts = {
    fetchRoster: async (): Promise<void> => {
      await this.bridge.dispatch({
        type: 'refreshRoster',
        account_jid: this.accountJid,
      })
    },

    addContact: async (jid: string, name?: string, groups: string[] = []): Promise<void> => {
      await this.bridge.dispatch({
        type: 'addContact',
        account_jid: this.accountJid,
        jid: canonicalBareJid(jid),
        name: name ?? null,
        groups,
      })
    },

    removeContact: async (jid: string): Promise<void> => {
      await this.bridge.dispatch({
        type: 'removeContact',
        account_jid: this.accountJid,
        jid: canonicalBareJid(jid),
      })
    },

    renameContact: async (jid: string, name: string | null, groups: string[] = []): Promise<void> => {
      await this.bridge.dispatch({
        type: 'renameContact',
        account_jid: this.accountJid,
        jid: canonicalBareJid(jid),
        name,
        groups,
      })
    },

    acceptSubscription: async (jid: string): Promise<void> => {
      const clean = canonicalBareJid(jid)
      await this.bridge.dispatch({
        type: 'respondSubscription',
        account_jid: this.accountJid,
        jid: clean,
        approve: true,
      })
      this.sdkStores.events.getState().removeSubscriptionRequest(clean)
    },

    rejectSubscription: async (jid: string): Promise<void> => {
      const clean = canonicalBareJid(jid)
      await this.bridge.dispatch({
        type: 'respondSubscription',
        account_jid: this.accountJid,
        jid: clean,
        approve: false,
      })
      this.sdkStores.events.getState().removeSubscriptionRequest(clean)
    },

    setPresence: async (show?: PresenceShow | null, status?: string, priority?: number): Promise<void> => {
      await this.setPresence(show ?? null, status ?? null, priority ?? null)
    },

    canAuthorizePresence: () => true,

    setPresenceSharing: async (jid: string, allow: boolean): Promise<void> => {
      await this.bridge.dispatch({
        type: 'respondSubscription',
        account_jid: this.accountJid,
        jid: canonicalBareJid(jid),
        approve: allow,
      })
    },

    getLocalTimeOffset: async (targetJid: string): Promise<number | null> => {
      try {
        const res = await this.bridge.dispatch<EntityTimeResponse | null>({
          type: 'queryEntityTime',
          account_jid: this.accountJid,
          target_jid: targetJid,
        })
        if (!res || typeof res.tzo !== 'string') return null
        return parseTzoMinutes(res.tzo)
      } catch {
        return null
      }
    },

    queryLastActivity: async (targetJid: string): Promise<LastActivityResponse | null> => {
      try {
        return await this.bridge.dispatch<LastActivityResponse>({
          type: 'queryLastActivity',
          account_jid: this.accountJid,
          target_jid: targetJid,
        })
      } catch {
        return null
      }
    },

    refreshLastActivity: async (targetJid: string): Promise<LastActivityResponse | null> => {
      const targetAccount = this.accountJid
      const cleanJid = canonicalBareJid(targetJid)
      const res = await this.contacts.queryLastActivity(cleanJid)
      if (this.destroyed || this.accountJid !== targetAccount) return null
      if (res && typeof res.seconds === 'number' && Number.isFinite(res.seconds)) {
        const lastSeen = new Date(Date.now() - res.seconds * 1000)
        this.sdkStores.roster.getState().updateContact(cleanJid, { lastSeen })
      }
      return res
    },
  }

  readonly blocking = {
    fetchBlocklist: async (): Promise<string[]> => {
      const targetAccount = this.accountJid
      if (!targetAccount || !this.connected) {
        return this.sdkStores.blocking.getState().getBlockedJids()
      }
      try {
        const iqId = `blocklist-${Date.now()}-${generateRandomSlug(6)}`
        const replyXml = await this.server.sendRawIq(
          `<iq type="get" id="${iqId}"><blocklist xmlns="urn:xmpp:blocking"/></iq>`,
        )
        if (this.destroyed || this.accountJid !== targetAccount) return []
        const root = parseXmlElement(replyXml)
        const listEl = firstDirectChild(root, 'blocklist', 'urn:xmpp:blocking') ?? firstDirectChild(root, 'blocklist')
        if (listEl) {
          const jids = directChildrenByName(listEl, 'item')
            .map(el => canonicalBareJid(el.getAttribute('jid') ?? ''))
            .filter(Boolean)
          this.sdkStores.blocking.getState().setBlocklist(jids)
          return jids
        }
      } catch {
        if (this.destroyed || this.accountJid !== targetAccount) return []
        // Fall back to cached store when server does not support XEP-0191.
      }
      return this.sdkStores.blocking.getState().getBlockedJids()
    },

    isBlocked: (jid: string): boolean => {
      return this.sdkStores.blocking.getState().isBlocked(canonicalBareJid(jid))
    },

    blockJid: async (jidOrJids: string | string[]): Promise<void> => {
      const list = Array.isArray(jidOrJids) ? jidOrJids : [jidOrJids]
      for (const jid of list) {
        await this.bridge.dispatch({
          type: 'blockJid',
          account_jid: this.accountJid,
          jid: canonicalBareJid(jid),
        })
      }
    },

    unblockJid: async (jidOrJids: string | string[]): Promise<void> => {
      const list = Array.isArray(jidOrJids) ? jidOrJids : [jidOrJids]
      for (const jid of list) {
        await this.bridge.dispatch({
          type: 'unblockJid',
          account_jid: this.accountJid,
          jid: canonicalBareJid(jid),
        })
      }
    },

    unblockAll: async (): Promise<void> => {
      const blocked = this.sdkStores.blocking.getState().getBlockedJids()
      await Promise.all(blocked.map(jid => this.blocking.unblockJid(jid)))
    },
  }

  readonly profile = {
    fetchAvatarData: async (jid: string): Promise<unknown> => {
      return this.bridge.dispatch({
        type: 'fetchAvatar',
        account_jid: this.accountJid,
        jid: canonicalBareJid(jid),
      })
    },

    fetchOwnAvatar: async (options?: { force?: boolean }): Promise<string | null> => {
      const targetAccount = this.accountJid
      if (!targetAccount) return null
      const res = await this.bridge
        .dispatch({
          type: 'fetchAvatar',
          account_jid: targetAccount,
          jid: targetAccount,
          force: Boolean(options?.force),
        })
        .catch(() => null)
      if (this.destroyed || this.accountJid !== targetAccount) return null
      const { dataUrl, hash } = normalizeAvatarResponse(res)
      if (dataUrl) {
        this.sdkStores.connection.getState().setOwnAvatar(dataUrl, hash)
      }
      return dataUrl
    },

    refreshContactAvatar: async (
      jid: string,
      options?: { force?: boolean; minIntervalMs?: number },
    ): Promise<string | null> => {
      const targetAccount = this.accountJid
      const clean = canonicalBareJid(jid)
      if (!clean || !targetAccount) return null
      const force = Boolean(options?.force)
      if (!force) {
        if (this.avatarCachedMisses.has(clean)) {
          return null
        }
        const minIntervalMs = options?.minIntervalMs ?? DEFAULT_AVATAR_REFRESH_INTERVAL_MS
        const lastRefresh = this.avatarLastRefreshAt.get(clean)
        if (lastRefresh !== undefined && Date.now() - lastRefresh < minIntervalMs) {
          if (clean === targetAccount) {
            return this.sdkStores.connection.getState().ownAvatar ?? null
          }
          return (
            this.sdkStores.roster.getState().getContact(clean)?.avatar ??
            this.sdkStores.room.getState().rooms.get(clean)?.avatar ??
            null
          )
        }
      } else {
        this.avatarCachedMisses.delete(clean)
      }
      let fetchFailed = false
      const res = await this.bridge
        .dispatch({
          type: 'fetchAvatar',
          account_jid: targetAccount,
          jid: clean,
          force,
        })
        .catch(() => {
          fetchFailed = true
          if (!this.destroyed && this.accountJid === targetAccount) {
            this.avatarRetryTargets.add(clean)
          }
          return null
        })
      if (this.destroyed || this.accountJid !== targetAccount) return null
      if (!fetchFailed) {
        this.avatarLastRefreshAt.set(clean, Date.now())
      }
      const { dataUrl, hash } = normalizeAvatarResponse(res)
      if (dataUrl) {
        this.avatarRetryTargets.delete(clean)
        if (clean === targetAccount) {
          this.sdkStores.connection.getState().setOwnAvatar(dataUrl, hash)
        }
        if (this.sdkStores.room.getState().rooms.has(clean)) {
          this.runCoreProjection(() => {
            this.sdkStores.room.getState().updateRoom(clean, {
              avatar: dataUrl,
              ...(hash ? { avatarHash: hash } : {}),
            })
          })
        }
        if (this.sdkStores.roster.getState().hasContact(clean)) {
          this.sdkStores.roster.getState().updateAvatar(clean, dataUrl, hash ?? undefined)
        } else {
          this.sdkStores.roster.getState().queueAvatar(clean, dataUrl, hash ?? undefined)
        }
        return dataUrl
      }
      return null
    },

    fetchOccupantAvatar: async (
      roomJid: string,
      nick: string,
      avatarHash?: string,
      realJid?: string,
      occupantId?: string,
    ): Promise<void> => {
      const targetAccount = this.accountJid
      if (!targetAccount) return
      const cleanRoom = canonicalBareJid(roomJid)
      const primaryTarget = realJid ? canonicalBareJid(realJid) : `${cleanRoom}/${nick}`
      let res = await this.bridge
        .dispatch({
          type: 'fetchAvatar',
          account_jid: targetAccount,
          jid: primaryTarget,
        })
        .catch(() => null)
      if (this.destroyed || this.accountJid !== targetAccount) return
      let parsed = normalizeAvatarResponse(res)
      let resolvedFromRealJid = Boolean(realJid && parsed.dataUrl)
      if (!parsed.dataUrl && realJid) {
        res = await this.bridge
          .dispatch({
            type: 'fetchAvatar',
            account_jid: targetAccount,
            jid: `${cleanRoom}/${nick}`,
          })
          .catch(() => null)
        if (this.destroyed || this.accountJid !== targetAccount) return
        parsed = normalizeAvatarResponse(res)
        resolvedFromRealJid = false
      }
      if (parsed.dataUrl) {
        this.runCoreProjection(() => {
          this.sdkStores.room
            .getState()
            .updateOccupantAvatar(
              cleanRoom,
              nick,
              parsed.dataUrl,
              parsed.hash ?? avatarHash ?? null,
              occupantId,
            )
        })
        if (
          resolvedFromRealJid &&
          realJid &&
          this.sdkStores.roster.getState().hasContact(canonicalBareJid(realJid))
        ) {
          this.sdkStores.roster
            .getState()
            .updateAvatar(canonicalBareJid(realJid), parsed.dataUrl, parsed.hash ?? undefined)
        }
      }
    },

    fetchOwnProfile: async (): Promise<void> => {
      const targetAccount = this.accountJid
      if (!targetAccount) return
      const res = await this.bridge
        .dispatch<{
          fullName?: string
          full_name?: string
          nickname?: string
          org?: string
          email?: string
          country?: string
        } | null>({
          type: 'fetchVcard',
          account_jid: targetAccount,
          jid: targetAccount,
        })
        .catch(() => null)
      if (this.destroyed || this.accountJid !== targetAccount) return
      if (!res) return
      const details: ProfileDetails = {
        fullName: res.fullName ?? res.full_name,
        org: res.org,
        email: res.email,
        country: res.country,
      }
      this.sdkStores.connection.getState().setOwnProfileDetails(details)
      if (res.nickname) {
        this.sdkStores.connection.getState().setOwnNickname(res.nickname)
      }
    },

    fetchOwnProfileDetails: async (): Promise<ProfileDetails | null> => {
      return this.profile.fetchProfileDetails(this.accountJid)
    },

    fetchProfileDetails: async (jid: string): Promise<ProfileDetails | null> => {
      const res = await this.bridge.dispatch<{
        fullName?: string
        full_name?: string
        org?: string
        email?: string
        country?: string
      } | null>({
        type: 'fetchVcard',
        account_jid: this.accountJid,
        jid: canonicalBareJid(jid),
      })
      if (!res) return null
      return {
        fullName: res.fullName ?? res.full_name,
        org: res.org,
        email: res.email,
        country: res.country,
      }
    },

    fetchContactNickname: async (jid: string): Promise<string | null> => {
      const targetJid = canonicalBareJid(jid)
      if (!targetJid) return null
      if (this.accountJid && this.connected) {
        try {
          const iqId = `nick-get-${Date.now()}-${generateRandomSlug(6)}`
          const replyXml = await this.server.sendRawIq(
            `<iq type="get" to="${escapeXmlAttr(targetJid)}" id="${iqId}">` +
              `<pubsub xmlns="${NS_PEP_PREFIX}">` +
              `<items node="${NS_NICK}" max_items="1"/>` +
              `</pubsub></iq>`,
          )
          const root = parseXmlElement(replyXml)
          const pubsub = firstDirectChild(root, 'pubsub')
          const itemsEl = firstDirectChild(pubsub, 'items')
          const itemEl = firstDirectChild(itemsEl, 'item')
          const nickEl =
            firstDirectChild(itemEl, 'nick', NS_NICK) ?? firstDirectChild(itemEl, 'nick')
          const pepNick = nickEl?.textContent?.trim()
          if (pepNick) {
            return pepNick
          }
        } catch {
          // Fall back to vCard fullName when PEP nick is absent or forbidden.
        }
      }
      const details = await this.profile.fetchProfileDetails(targetJid).catch(() => null)
      return details?.fullName ?? null
    },

    publishOwnNickname: async (nickname: string): Promise<void> => {
      await this.bridge.dispatch({
        type: 'setOwnNickname',
        account_jid: this.accountJid,
        nickname,
      })
      this.sdkStores.connection.getState().setOwnNickname(nickname)
    },

    clearOwnNickname: async (): Promise<void> => {
      await this.bridge.dispatch({
        type: 'setOwnNickname',
        account_jid: this.accountJid,
        nickname: null,
      })
      this.sdkStores.connection.getState().setOwnNickname(null)
    },

    publishOwnAvatar: async (
      imageData: string,
      contentType: string,
      width?: number,
      height?: number,
    ): Promise<void> => {
      const { base64, contentType: resolvedType, dataUrl } = stripBase64DataUrl(
        imageData,
        contentType || 'image/png',
      )
      await this.bridge.dispatch({
        type: 'setOwnAvatar',
        account_jid: this.accountJid,
        data_base64: base64,
        content_type: resolvedType,
        width: width ?? null,
        height: height ?? null,
      })
      this.sdkStores.connection.getState().setOwnAvatar(dataUrl, null)
    },

    clearOwnAvatar: async (): Promise<void> => {
      await this.bridge.dispatch({
        type: 'clearOwnAvatar',
        account_jid: this.accountJid,
      })
      this.sdkStores.connection.getState().setOwnAvatar(null, null)
    },

    publishOwnProfileDetails: async (details: ProfileDetails & { nickname?: string; note?: string }): Promise<void> => {
      await this.bridge.dispatch({
        type: 'setOwnVcard',
        account_jid: this.accountJid,
        full_name: details.fullName ?? null,
        nickname: details.nickname ?? null,
        note: details.note ?? null,
        email: details.email ?? null,
        org: details.org ?? null,
        country: details.country ?? null,
      })
      this.sdkStores.connection.getState().setOwnProfileDetails(details)
    },

    changePassword: async (newPassword: string): Promise<void> => {
      await this.bridge.dispatch({
        type: 'changePassword',
        account_jid: this.accountJid,
        new_password: newPassword,
      })
    },

    restoreOwnAvatarFromCache: async (_avatarHash?: string): Promise<boolean> => {
      if (this.destroyed || !this.accountJid) return false
      const targetAccount = this.accountJid
      const res = await this.bridge
        .dispatch({
          type: 'fetchAvatar',
          account_jid: targetAccount,
          jid: targetAccount,
          cache_only: true,
        })
        .catch(() => null)
      if (this.destroyed || this.accountJid !== targetAccount) return false
      const { dataUrl, hash } = normalizeAvatarResponse(res)
      if (!dataUrl) return false
      this.sdkStores.connection.getState().setOwnAvatar(dataUrl, hash)
      return true
    },

    restoreContactAvatarFromCache: async (jid: string, _avatarHash?: string): Promise<boolean> => {
      const clean = canonicalBareJid(jid)
      if (this.destroyed || !clean || !this.accountJid) return false
      const targetAccount = this.accountJid
      const res = await this.bridge
        .dispatch({
          type: 'fetchAvatar',
          account_jid: targetAccount,
          jid: clean,
          cache_only: true,
        })
        .catch(() => null)
      if (this.destroyed || this.accountJid !== targetAccount) return false
      const { dataUrl, hash } = normalizeAvatarResponse(res)
      if (!dataUrl) return false
      this.sdkStores.roster.getState().updateAvatar(clean, dataUrl, hash ?? undefined)
      return true
    },

    restoreRoomAvatarFromCache: async (roomJid: string, _avatarHash?: string): Promise<boolean> => {
      const clean = canonicalBareJid(roomJid)
      if (this.destroyed || !clean || !this.accountJid) return false
      const targetAccount = this.accountJid
      const res = await this.bridge
        .dispatch({
          type: 'fetchAvatar',
          account_jid: targetAccount,
          jid: clean,
          cache_only: true,
        })
        .catch(() => null)
      if (this.destroyed || this.accountJid !== targetAccount) return false
      const { dataUrl, hash } = normalizeAvatarResponse(res)
      if (!dataUrl) return false
      this.runCoreProjection(() => {
        this.sdkStores.room.getState().updateRoom(clean, {
          avatar: dataUrl,
          ...(hash ? { avatarHash: hash } : {}),
        })
      })
      return true
    },

    refreshAllAvatarBlobUrls: async (): Promise<void> => {
      await this.profile.restoreOwnAvatarFromCache().catch(() => false)
    },

    resumeAvatarRetries: (): void => {
      if (this.destroyed || !this.accountJid || this.avatarRetryTargets.size === 0) return
      const pending = [...this.avatarRetryTargets]
      this.avatarRetryTargets.clear()
      for (const target of pending) {
        this.avatarNetworkFetchedJids.delete(target)
        this.avatarCachedMisses.delete(target)
        this.avatarLastRefreshAt.delete(target)
      }
      void this.runTwoPhaseAvatarHydration(this.accountJid, pending)
    },

    setRoomAvatar: async (roomJid: string, imageData: string, mimeType: string): Promise<void> => {
      const clean = canonicalBareJid(roomJid)
      const { base64, contentType, dataUrl } = stripBase64DataUrl(imageData, mimeType || 'image/png')
      const iqId = `room-avatar-${Date.now()}-${generateRandomSlug(6)}`
      const iqXml =
        `<iq type="set" to="${escapeXmlAttr(clean)}" id="${iqId}">` +
        `<vCard xmlns="${NS_VCARD_TEMP}"><PHOTO><TYPE>${escapeXmlText(contentType)}</TYPE>` +
        `<BINVAL>${escapeXmlText(base64)}</BINVAL></PHOTO></vCard>` +
        `</iq>`
      await this.server.sendRawIq(iqXml)
      this.runCoreProjection(() => {
        this.sdkStores.room.getState().updateRoom(clean, { avatar: dataUrl })
      })
    },

    clearRoomAvatar: async (roomJid: string): Promise<void> => {
      const clean = canonicalBareJid(roomJid)
      const iqId = `room-avatar-clear-${Date.now()}-${generateRandomSlug(6)}`
      const iqXml =
        `<iq type="set" to="${escapeXmlAttr(clean)}" id="${iqId}">` +
        `<vCard xmlns="${NS_VCARD_TEMP}"/>` +
        `</iq>`
      await this.server.sendRawIq(iqXml)
      this.runCoreProjection(() => {
        this.sdkStores.room.getState().updateRoom(clean, { avatar: undefined, avatarHash: undefined })
      })
    },

    fetchAppearance: async (): Promise<AppearanceSettings | null> => {
      if (!this.accountJid || !this.connected) return null
      const iqId = `appearance_get_${Date.now()}_${generateRandomSlug(6)}`
      try {
        const replyXml = await this.server.sendRawIq(
          `<iq type="get" id="${iqId}">` +
            `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
            `<items node="urn:xmpp:fluux:appearance:0"><item id="current"/></items>` +
            `</pubsub></iq>`,
        )
        const root = parseXmlElement(replyXml)
        const pubsub = firstDirectChild(root, 'pubsub')
        const itemsEl = firstDirectChild(pubsub, 'items')
        const item = firstDirectChild(itemsEl, 'item')
        const appearance =
          firstDirectChild(item, 'appearance', 'urn:xmpp:fluux:appearance:0') ??
          firstDirectChild(item, 'appearance')
        if (!appearance) return null
        const mode =
          firstDirectChild(appearance, 'mode')?.textContent?.trim() ||
          firstDirectChild(appearance, 'theme')?.textContent?.trim()
        if (!mode) return null
        const settings: AppearanceSettings = { mode }
        const themeId = firstDirectChild(appearance, 'themeId')?.textContent?.trim()
        if (themeId) settings.themeId = themeId
        const fontSize = firstDirectChild(appearance, 'fontSize')?.textContent?.trim()
        if (fontSize && Number.isFinite(Number(fontSize))) settings.fontSize = Number(fontSize)
        const accentPreset = firstDirectChild(appearance, 'accentPreset')?.textContent?.trim()
        if (accentPreset) settings.accentPreset = accentPreset
        return settings
      } catch {
        return null
      }
    },

    setAppearance: async (settings: AppearanceSettings): Promise<void> => {
      if (!this.accountJid || !this.connected) return
      const parts = [`<mode>${escapeXmlText(settings.mode)}</mode>`]
      if (settings.themeId) parts.push(`<themeId>${escapeXmlText(settings.themeId)}</themeId>`)
      if (settings.fontSize != null) parts.push(`<fontSize>${escapeXmlText(String(settings.fontSize))}</fontSize>`)
      if (settings.accentPreset) parts.push(`<accentPreset>${escapeXmlText(settings.accentPreset)}</accentPreset>`)
      const iqId = `appearance_set_${Date.now()}_${generateRandomSlug(6)}`
      await this.server.sendRawIq(
        `<iq type="set" id="${iqId}">` +
          `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
          `<publish node="urn:xmpp:fluux:appearance:0">` +
          `<item id="current"><appearance xmlns="urn:xmpp:fluux:appearance:0">${parts.join('')}</appearance></item>` +
          `</publish>` +
          `<publish-options>${buildDataFormSubmitXml({
            FORM_TYPE: 'http://jabber.org/protocol/pubsub#publish-options',
            'pubsub#access_model': 'whitelist',
            'pubsub#persist_items': 'true',
          })}</publish-options>` +
          `</pubsub></iq>`,
      )
    },
  }

  readonly server = {
    requestUploadSlot: async (
      filename: string,
      size: number,
      contentType: string,
      options?: { suggestedRetentionSeconds?: number },
    ): Promise<UploadSlot> => {
      const cachedService = this.sdkStores.connection.getState().httpUploadService?.jid ?? null
      const res = await this.bridge.dispatch<UploadSlotResponse>({
        type: 'requestUploadSlot',
        account_jid: this.accountJid,
        filename,
        size,
        content_type: contentType,
        upload_service_jid: cachedService,
        suggested_retention_seconds: options?.suggestedRetentionSeconds ?? null,
      })
      if (res.uploadServiceJid && !cachedService) {
        this.sdkStores.connection.getState().setHttpUploadService({ jid: res.uploadServiceJid })
      }
      return {
        putUrl: res.putUrl,
        getUrl: res.getUrl,
        headers: res.headers,
        appliedRetentionSeconds: res.appliedRetentionSeconds,
      }
    },

    discoverHttpUploadService: async (): Promise<HttpUploadService | null> => {
      const existing = this.sdkStores.connection.getState().httpUploadService
      if (existing) return existing
      const snap = await this.bridge.getSnapshot(this.accountJid).catch(() => null)
      const acc = snap?.accounts.find(a => canonicalBareJid(a.accountJid) === this.accountJid)
      if (acc?.uploadServiceJid) {
        const svc: HttpUploadService = {
          jid: acc.uploadServiceJid,
          ...(acc.uploadMaxFileSize !== undefined ? { maxFileSize: acc.uploadMaxFileSize } : {}),
          ...(acc.uploadSupportsRetention ? { supportsRetention: true } : {}),
        }
        this.sdkStores.connection.getState().setHttpUploadService(svc)
        return svc
      }
      return null
    },

    fetchServerInfo: async (): Promise<DiscoInfoResponse> => {
      const domain = this.accountJid.split('@')[1] ?? ''
      return this.server.queryDiscoInfo(domain)
    },

    checkPepSupport: async (): Promise<boolean> => {
      const features = this.sdkStores.connection.getState().serverInfo?.features ?? []
      if (features.some(f => f.startsWith(NS_PEP_PREFIX))) return true
      if (!this.accountJid) return false
      try {
        const info = await this.server.queryDiscoInfo(this.accountJid)
        return info.features.some(f => f.startsWith(NS_PEP_PREFIX))
      } catch {
        return true
      }
    },

    queryDiscoInfo: async (targetJid: string, node?: string): Promise<DiscoInfoResponse> => {
      return this.bridge.dispatch<DiscoInfoResponse>({
        type: 'queryDiscoInfo',
        account_jid: this.accountJid,
        target_jid: targetJid,
        node: node ?? null,
      })
    },

    getArchivingPreferences: async (): Promise<ArchivingPreferences> => {
      const res = await this.bridge.dispatch<ArchivingPreferencesResponse>({
        type: 'getArchivingPreferences',
        account_jid: this.accountJid,
      })
      return {
        default: parseArchivingDefault(res?.defaultPolicy ?? res?.default_policy),
        always: res?.always ?? [],
        never: res?.never ?? [],
      }
    },

    setArchivingPreferences: async (prefs: ArchivingPreferences): Promise<ArchivingPreferences> => {
      const res = await this.bridge.dispatch<ArchivingPreferencesResponse>({
        type: 'setArchivingPreferences',
        account_jid: this.accountJid,
        default_policy: prefs.default,
        always: prefs.always,
        never: prefs.never,
      })
      return {
        default: parseArchivingDefault(res?.defaultPolicy ?? res?.default_policy ?? prefs.default),
        always: res?.always ?? prefs.always,
        never: res?.never ?? prefs.never,
      }
    },

    sendRawIq: async (iqXml: string): Promise<string> => {
      const res = await this.bridge.dispatch<string | { xml?: string; replyXml?: string } | null>({
        type: 'sendRawIq',
        account_jid: this.accountJid,
        iq_xml: iqXml,
      })
      if (typeof res === 'string') return res
      if (res && typeof res === 'object') {
        if (typeof res.xml === 'string') return res.xml
        if (typeof res.replyXml === 'string') return res.replyXml
      }
      return ''
    },

    sendRawIqs: async (
      iqXmls: string[],
      timeoutMs?: number,
    ): Promise<Array<{ id: string; ok: boolean; xml?: string; error?: string }>> => {
      if (iqXmls.length === 0) return []
      try {
        const res = await this.bridge.dispatch<{
          results?: Array<{ id?: string; ok?: boolean; xml?: string; error?: string }>
        } | null>({
          type: 'sendRawIqs',
          account_jid: this.accountJid,
          iq_xmls: iqXmls,
          ...(timeoutMs !== undefined ? { timeout_ms: timeoutMs } : {}),
        })
        if (res && Array.isArray(res.results)) {
          return res.results.map(item => ({
            id: typeof item?.id === 'string' ? item.id : '',
            ok: Boolean(item?.ok),
            ...(typeof item?.xml === 'string' ? { xml: item.xml } : {}),
            ...(typeof item?.error === 'string' ? { error: item.error } : {}),
          }))
        }
      } catch (err) {
        if (!isUnsupportedCommandError(err)) {
          throw err
        }
      }
      return Promise.all(
        iqXmls.map(async iqXml => {
          try {
            const xml = await this.server.sendRawIq(iqXml)
            return { id: '', ok: Boolean(xml), xml }
          } catch (err) {
            return {
              id: '',
              ok: false,
              error: err instanceof Error ? err.message : String(err),
            }
          }
        }),
      )
    },

    sendRawXml: async (xml: string): Promise<void> => {
      await this.sendRawXml(xml)
    },
  }

  private collectAllRoomIgnoredJids(override?: {
    roomJid: string
    users: ReadonlyArray<{ identifier: string; jid?: string }>
  }): string[] {
    const union = new Set<string>()
    const allRooms = this.sdkStores.ignore.getState().ignoredUsers
    const overrideRoom = override ? canonicalBareJid(override.roomJid) : null
    for (const [scopeKey, list] of Object.entries(allRooms)) {
      if (scopeKey === '*') continue
      const cleanScope = canonicalBareJid(scopeKey)
      if (overrideRoom && cleanScope === overrideRoom) continue
      for (const user of list) {
        const jid = user.jid ?? user.identifier
        if (jid) union.add(canonicalBareJid(jid))
      }
    }
    if (override) {
      for (const user of override.users) {
        const jid = user.jid ?? user.identifier
        if (jid) union.add(canonicalBareJid(jid))
      }
    }
    return [...union]
  }

  readonly ignore = {
    getIgnoredUsers: async (): Promise<string[]> => {
      const res = await this.bridge.dispatch<string[]>({
        type: 'getIgnoredUsers',
        account_jid: this.accountJid,
      })
      return Array.isArray(res) ? res : []
    },

    fetchIgnoredUsersForRoom: async (roomJid: string) => {
      const cleanRoom = canonicalBareJid(roomJid)
      const serverJids = await this.ignore.getIgnoredUsers()
      const existing = this.sdkStores.ignore.getState().getIgnoredForRoom(cleanRoom)
      if (serverJids.length > 0 && existing.length === 0) {
        const mapped = serverJids.map(jid => {
          const clean = canonicalBareJid(jid)
          const at = clean.indexOf('@')
          return {
            identifier: clean,
            displayName: at > 0 ? clean.slice(0, at) : clean,
            jid: clean,
          }
        })
        this.sdkStores.ignore.getState().setIgnoredForRoom(cleanRoom, mapped)
      }
      return this.sdkStores.ignore.getState().getIgnoredForRoom(cleanRoom)
    },

    setIgnoredUsers: async (
      roomJidOrJids: string | string[],
      users?: Array<{ identifier: string; displayName?: string; jid?: string }>,
    ): Promise<void> => {
      if (Array.isArray(roomJidOrJids)) {
        await this.bridge.dispatch({
          type: 'setIgnoredUsers',
          account_jid: this.accountJid,
          jids: roomJidOrJids.map(canonicalBareJid),
        })
        return
      }
      const cleanRoom = canonicalBareJid(roomJidOrJids)
      const normalized = (users ?? []).map(u => ({
        identifier: u.identifier,
        displayName: u.displayName ?? u.identifier,
        ...(u.jid ? { jid: canonicalBareJid(u.jid) } : {}),
      }))
      this.sdkStores.ignore.getState().setIgnoredForRoom(cleanRoom, normalized)
      const union = this.collectAllRoomIgnoredJids({ roomJid: cleanRoom, users: normalized })
      await this.bridge.dispatch({
        type: 'setIgnoredUsers',
        account_jid: this.accountJid,
        jids: union,
      })
    },

    removeIgnoredUsers: async (roomJid: string, identifiers?: string[]): Promise<void> => {
      const cleanRoom = canonicalBareJid(roomJid)
      const currentRoomUsers = this.sdkStores.ignore.getState().getIgnoredForRoom(cleanRoom)
      let remainingRoomUsers: typeof currentRoomUsers
      if (!identifiers) {
        remainingRoomUsers = []
      } else {
        const removeSet = new Set(identifiers.map(canonicalBareJid))
        remainingRoomUsers = currentRoomUsers.filter(
          u =>
            !removeSet.has(canonicalBareJid(u.identifier)) &&
            !(u.jid && removeSet.has(canonicalBareJid(u.jid))),
        )
      }
      this.sdkStores.ignore.getState().setIgnoredForRoom(cleanRoom, remainingRoomUsers)
      const union = this.collectAllRoomIgnoredJids({
        roomJid: cleanRoom,
        users: remainingRoomUsers,
      })
      await this.bridge.dispatch({
        type: 'setIgnoredUsers',
        account_jid: this.accountJid,
        jids: union,
      })
    },
  }

  readonly poll = {
    sendPoll: (
      to: string,
      question: string,
      options: string[],
      settingsOrMultiple: boolean | Partial<PollSettings> = false,
      description?: string,
      deadline?: string,
      customEmojis?: string[],
    ): Promise<string> =>
      this.messages.sendPoll(to, question, options, settingsOrMultiple, undefined, {
        description,
        deadline,
        customEmojis,
      }),

    vote: async (
      roomJid: string,
      messageId: string,
      optionEmojiOrIds: string | string[],
      currentMyReactions: string[] = [],
      poll?: PollData,
      isClosed?: boolean,
    ): Promise<void> => {
      if (isClosed) {
        throw new Error('Poll is closed — voting is no longer allowed')
      }
      if (poll && isPollExpired(poll)) {
        throw new Error('Poll has expired — voting is no longer allowed')
      }
      let optionIds: string[]
      if (Array.isArray(optionEmojiOrIds)) {
        optionIds = optionEmojiOrIds
      } else {
        const emoji = optionEmojiOrIds
        if (poll?.settings?.allowMultiple) {
          optionIds = enforceMultiVote(currentMyReactions, emoji)
        } else {
          const pollEmojis = poll ? getPollOptionEmojis(poll) : [emoji]
          optionIds = enforceSingleVote(currentMyReactions, emoji, pollEmojis)
        }
      }
      await this.messages.votePoll(roomJid, messageId, optionIds, true)
    },

    votePoll: (to: string, pollId: string, optionIds: string[]) =>
      this.messages.votePoll(to, pollId, optionIds),

    closePoll: async (to: string, pollId: string): Promise<string | null> => {
      await this.messages.closePoll(to, pollId)
      return pollId
    },
  }

  readonly push = {
    queryServices: async (): Promise<WebPushService[]> => {
      const targetAccount = this.accountJid
      if (!targetAccount) return []
      const iqId = `webpush_svc_${Date.now()}_${generateRandomSlug(6)}`
      try {
        const replyXml = await this.server.sendRawIq(
          `<iq type="get" id="${iqId}"><services xmlns="p1:push:webpush"/></iq>`,
        )
        if (this.destroyed || this.accountJid !== targetAccount) return []
        const root = parseXmlElement(replyXml)
        const servicesEl =
          firstDirectChild(root, 'services', 'p1:push:webpush') ??
          firstDirectChild(root, 'services')
        const services: WebPushService[] = servicesEl
          ? directChildrenByName(servicesEl, 'service')
              .map(el => ({
                vapidKey: el.getAttribute('vapid') ?? '',
                appId: el.getAttribute('appid') ?? '',
              }))
              .filter(s => Boolean(s.vapidKey && s.appId))
          : []
        this.sdkStores.connection
          .getState()
          .setWebPushServicesAndStatus(services, services.length > 0 ? 'available' : 'unavailable')
        this.emitSDK('connection:webpush-services', { services })
        return services
      } catch {
        if (this.destroyed || this.accountJid !== targetAccount) return []
        this.sdkStores.connection.getState().setWebPushServicesAndStatus([], 'unavailable')
        this.emitSDK('connection:webpush-services', { services: [] })
        return []
      }
    },

    registerSubscription: async (
      endpoint: string,
      p256dh: string,
      auth: string,
      appId: string,
    ): Promise<void> => {
      if (!this.accountJid) throw new Error('Not connected')
      const notificationId = `${endpoint}#${p256dh}#${auth}`
      const iqId = `webpush_reg_${Date.now()}_${generateRandomSlug(6)}`
      await this.server.sendRawIq(
        `<iq type="set" id="${iqId}">` +
          `<push xmlns="p1:push">` +
          `<body send="all" groupchat="true" from="name"/>` +
          `<offline>true</offline>` +
          `<notification>` +
          `<type>webpush</type>` +
          `<id>${escapeXmlText(notificationId)}</id>` +
          `</notification>` +
          `<appid>${escapeXmlText(appId)}</appid>` +
          `</push></iq>`,
      )
      this.sdkStores.connection.getState().setWebPushStatus('registered')
      this.emitSDK('connection:webpush-status', { status: 'registered' })
    },

    disableSubscription: async (
      appId: string,
      notificationType: string,
      deviceToken: string,
    ): Promise<void> => {
      if (!this.accountJid) throw new Error('Not connected')
      const iqId = `webpush_dis_${Date.now()}_${generateRandomSlug(6)}`
      await this.server.sendRawIq(
        `<iq type="set" id="${iqId}">` +
          `<disable xmlns="p1:push">` +
          `<appid>${escapeXmlText(appId)}</appid>` +
          `<notification>` +
          `<type>${escapeXmlText(notificationType)}</type>` +
          `<id>${escapeXmlText(deviceToken)}</id>` +
          `</notification>` +
          `</disable></iq>`,
      )
      this.sdkStores.connection.getState().setWebPushStatus('disabled')
      this.emitSDK('connection:webpush-status', { status: 'disabled' })
    },

    checkSupport: async (): Promise<boolean> => {
      const targetAccount = this.accountJid
      if (!targetAccount) return false
      const iqId = `push_disco_${Date.now()}_${generateRandomSlug(6)}`
      let supported = false
      try {
        const replyXml = await this.server.sendRawIq(
          `<iq type="get" to="${escapeXmlAttr(targetAccount)}" id="${iqId}">` +
            `<query xmlns="${NS_DISCO_INFO}"/>` +
            `</iq>`,
        )
        if (this.destroyed || this.accountJid !== targetAccount) return false
        const root = parseXmlElement(replyXml)
        const query = firstDirectChild(root, 'query', NS_DISCO_INFO) ?? firstDirectChild(root, 'query')
        supported = directChildrenByName(query, 'feature').some(
          el => el.getAttribute('var') === 'urn:xmpp:push:0',
        )
      } catch {
        if (this.destroyed || this.accountJid !== targetAccount) return false
        supported = false
      }
      if (this.destroyed || this.accountJid !== targetAccount) return false
      const status = supported ? 'available' : 'unsupported'
      this.sdkStores.connection.getState().setPushStatus(status)
      this.emitSDK('connection:push-status', { status })
      return supported
    },

    enable: async (registration?: PushAppServerRegistration): Promise<void> => {
      if (!this.accountJid || !registration) return
      const iqId = `push_enable_${Date.now()}_${generateRandomSlug(6)}`
      const optionsXml = registration.secret
        ? buildDataFormSubmitXml({
            FORM_TYPE: 'http://jabber.org/protocol/pubsub#publish-options',
            secret: registration.secret,
          })
        : ''
      try {
        await this.server.sendRawIq(
          `<iq type="set" id="${iqId}">` +
            `<enable xmlns="urn:xmpp:push:0" jid="${escapeXmlAttr(registration.jid)}" node="${escapeXmlAttr(registration.node)}">` +
            `${optionsXml}</enable></iq>`,
        )
      } catch (err) {
        this.sdkStores.connection.getState().setPushStatus('failed')
        this.emitSDK('connection:push-status', { status: 'failed' })
        throw err
      }
      this.sdkStores.connection.getState().setPushStatus('enabled')
      this.emitSDK('connection:push-status', { status: 'enabled' })
    },

    disable: async (
      registration?: PushAppServerRegistration,
      timeoutMs?: number,
      options?: { preserveStatus?: boolean },
    ): Promise<void> => {
      if (!this.accountJid || !registration) return
      const iqId = `push_disable_${Date.now()}_${generateRandomSlug(6)}`
      const iqXml =
        `<iq type="set" id="${iqId}">` +
        `<disable xmlns="urn:xmpp:push:0" jid="${escapeXmlAttr(registration.jid)}" node="${escapeXmlAttr(registration.node)}"/>` +
        `</iq>`
      const sendPromise =
        timeoutMs && timeoutMs > 0
          ? this.server.sendRawIqs([iqXml], timeoutMs).then(([res]) => {
              if (!res?.ok) throw new Error(res?.error || 'Push disable failed')
              return res.xml ?? ''
            })
          : this.server.sendRawIq(iqXml)
      if (timeoutMs && timeoutMs > 0) {
        let timer: ReturnType<typeof setTimeout> | undefined
        try {
          await Promise.race([
            sendPromise,
            new Promise<void>((_resolve, reject) => {
              timer = setTimeout(() => reject(new Error('Push disable timed out')), timeoutMs)
            }),
          ])
        } finally {
          if (timer !== undefined) clearTimeout(timer)
        }
      } else {
        await sendPromise
      }
      if (!options?.preserveStatus) {
        this.sdkStores.connection.getState().setPushStatus('available')
        this.emitSDK('connection:push-status', { status: 'available' })
      }
    },

    registerDevice: async (
      request: PushDeviceRegistrationRequest,
    ): Promise<PushAppServerRegistration> => {
      const iqId = `push_reg_${Date.now()}_${generateRandomSlug(6)}`
      const formXml = buildDataFormSubmitXml({
        'device-id': request.deviceId,
        token: request.token,
      })
      try {
        const replyXml = await this.server.sendRawIq(
          `<iq type="set" to="${escapeXmlAttr(request.appServer)}" id="${iqId}">` +
            `<command xmlns="${NS_COMMANDS}" node="${escapeXmlAttr(request.command)}" action="execute">` +
            `${formXml}</command></iq>`,
        )
        const root = parseXmlElement(replyXml)
        const cmdEl = firstDirectChild(root, 'command', NS_COMMANDS) ?? firstDirectChild(root, 'command')
        const formEl = firstDirectChild(cmdEl, 'x', 'jabber:x:data') ?? firstDirectChild(cmdEl, 'x')
        const form = formEl ? parseDataFormElement(formEl) : undefined
        const node = form ? getDataFormFieldValue(form, 'node') : undefined
        if (!form || !node) {
          throw new Error(`Push app server ${request.appServer} returned no node`)
        }
        const secret = getDataFormFieldValue(form, 'secret')
        return {
          jid: getDataFormFieldValue(form, 'jid') || request.appServer,
          node,
          ...(secret ? { secret } : {}),
        }
      } catch (err) {
        this.sdkStores.connection.getState().setPushStatus('failed')
        this.emitSDK('connection:push-status', { status: 'failed' })
        throw err
      }
    },

    unregisterDevice: async (
      request: PushDeviceUnregistrationRequest,
      timeoutMs = 1500,
    ): Promise<void> => {
      if (!this.accountJid) return
      const perStepTimeout = timeoutMs > 0 ? Math.max(500, Math.min(timeoutMs, 4_000)) : undefined
      const run = async (): Promise<void> => {
        let node = 'unregister-push'
        try {
          const discoId = `push_unreg_disco_${Date.now()}_${generateRandomSlug(6)}`
          const discoIq =
            `<iq type="get" to="${escapeXmlAttr(request.appServer)}" id="${discoId}">` +
            `<query xmlns="${NS_DISCO_ITEMS}" node="${NS_COMMANDS}"/>` +
            `</iq>`
          const [discoOutcome] = await this.server.sendRawIqs([discoIq], perStepTimeout)
          const discoXml = discoOutcome?.ok ? (discoOutcome.xml ?? '') : ''
          const root = parseXmlElement(discoXml)
          const query = firstDirectChild(root, 'query', NS_DISCO_ITEMS) ?? firstDirectChild(root, 'query')
          const nodes = directChildrenByName(query, 'item')
            .filter(el => !el.getAttribute('jid') || el.getAttribute('jid') === request.appServer)
            .map(el => el.getAttribute('node') ?? '')
          node = ['unregister-push-apns', 'unregister-push'].find(c => nodes.includes(c)) ?? node
        } catch {
          // Non-fatal gateway command discovery.
        }
        try {
          const iqId = `push_unreg_${Date.now()}_${generateRandomSlug(6)}`
          const formXml = buildDataFormSubmitXml({
            'device-id': request.deviceId,
            ...(request.token ? { token: request.token } : {}),
          })
          const unregIq =
            `<iq type="set" to="${escapeXmlAttr(request.appServer)}" id="${iqId}">` +
            `<command xmlns="${NS_COMMANDS}" node="${escapeXmlAttr(node)}" action="execute">` +
            `${formXml}</command></iq>`
          await this.server.sendRawIqs([unregIq], perStepTimeout)
        } catch {
          // Non-fatal on logout.
        }
      }
      if (timeoutMs > 0) {
        let timer: ReturnType<typeof setTimeout> | undefined
        try {
          await Promise.race([
            run(),
            new Promise<void>(resolve => {
              timer = setTimeout(resolve, timeoutMs)
            }),
          ])
        } finally {
          if (timer !== undefined) clearTimeout(timer)
        }
      } else {
        await run()
      }
    },
  }

  readonly roomReadMarkers = {
    subscribe: (listener: () => void): (() => void) => {
      this.roomReadListeners.add(listener)
      return () => {
        this.roomReadListeners.delete(listener)
      }
    },
    getConsent: (): RoomReadConsent => {
      if (this.accountJid && this.roomReadConsentAccount !== this.accountJid) {
        this.loadRoomReadConsentForAccount(this.accountJid)
      }
      if (!this.roomReadConsentCache) {
        const rooms = [...this.roomReadEnabledRooms].sort()
        this.roomReadConsentCache = Object.freeze({
          enabled: rooms.length > 0,
          rooms,
        })
      }
      return this.roomReadConsentCache
    },
    isEnabledFor: (roomJid: string): boolean => {
      if (this.accountJid && this.roomReadConsentAccount !== this.accountJid) {
        this.loadRoomReadConsentForAccount(this.accountJid)
      }
      return this.roomReadEnabledRooms.has(canonicalBareJid(roomJid))
    },
    sharingState: (
      roomJid: string,
    ): { enabled: boolean; saving: boolean; foregroundPending?: boolean; error?: 'remote' | 'local' | 'upgrade' } => {
      const cleanRoom = canonicalBareJid(roomJid)
      const enabled = this.roomReadMarkers.isEnabledFor(cleanRoom)
      const saving = this.roomReadSaving.has(cleanRoom)
      const error = this.roomReadErrors.get(cleanRoom)
      const foregroundPending = !saving && !error && this.roomReadForegroundPending.has(cleanRoom)
      if (!saving && !error && !foregroundPending) {
        return enabled ? ROOM_SHARING_ENABLED : ROOM_SHARING_DISABLED
      }
      const prev = this.roomReadSharingCache.get(cleanRoom)
      if (
        prev &&
        prev.enabled === enabled &&
        prev.saving === saving &&
        prev.error === error &&
        Boolean(prev.foregroundPending) === foregroundPending
      ) {
        return prev
      }
      const next = Object.freeze({
        enabled,
        saving,
        ...(foregroundPending ? { foregroundPending: true } : {}),
        ...(error ? { error } : {}),
      })
      this.roomReadSharingCache.set(cleanRoom, next)
      return next
    },
    watchConsent: (roomJid: string): (() => void) => {
      if (this.accountJid && this.roomReadConsentAccount !== this.accountJid) {
        this.loadRoomReadConsentForAccount(this.accountJid)
      }
      void this.roomReadMarkers.refreshConsent(roomJid).catch(() => {})
      return () => {}
    },
    setRoomEnabled: async (roomJid: string, enabled: boolean): Promise<boolean> => {
      const cleanRoom = canonicalBareJid(roomJid)
      if (!cleanRoom) return false
      this.roomReadSaving.add(cleanRoom)
      this.roomReadErrors.delete(cleanRoom)
      this.notifyRoomReadListeners()
      let ok = true
      try {
        if (this.accountJid && this.connected) {
          const published = await this.publishRoomReadPreference(cleanRoom, enabled)
          if (!published) {
            this.roomReadErrors.set(cleanRoom, 'remote')
            ok = false
          }
        }
        if (ok || !enabled) {
          if (enabled) {
            this.roomReadEnabledRooms.add(cleanRoom)
            this.roomReadSuppressedOff.delete(cleanRoom)
          } else {
            this.roomReadEnabledRooms.delete(cleanRoom)
            if (!ok) {
              // Remote Off save failed: durably suppress Off until server confirms Off/absent.
              this.roomReadSuppressedOff.add(cleanRoom)
            } else {
              this.roomReadSuppressedOff.delete(cleanRoom)
            }
          }
          this.persistRoomReadConsent()
        }
      } finally {
        this.roomReadSaving.delete(cleanRoom)
        this.roomReadConsentLastFetchedAt.delete(cleanRoom)
        this.roomReadMarkers.roomChanged(cleanRoom)
        this.notifyRoomReadListeners()
      }
      return ok
    },
    setEnabled: async (enabled: boolean): Promise<boolean> => {
      if (!enabled) {
        const prevRooms = [...this.roomReadEnabledRooms]
        this.roomReadEnabledRooms.clear()
        this.persistRoomReadConsent()
        for (const r of prevRooms) {
          this.roomReadErrors.delete(r)
          this.roomReadConsentLastFetchedAt.delete(r)
          this.roomReadMarkers.roomChanged(r)
        }
        this.notifyRoomReadListeners()
        if (this.accountJid && this.connected && prevRooms.length > 0) {
          const results = await Promise.all(
            prevRooms.map(async room => ({
              room,
              published: await this.publishRoomReadPreference(room, false).catch(() => false),
            })),
          )
          let suppressionChanged = false
          for (const { room, published } of results) {
            if (!published) {
              this.roomReadSuppressedOff.add(room)
              suppressionChanged = true
            } else if (this.roomReadSuppressedOff.delete(room)) {
              suppressionChanged = true
            }
          }
          if (suppressionChanged) {
            this.persistRoomReadConsent()
          }
        }
        return true
      }

      const roomState = this.sdkStores.room.getState()
      const candidates: string[] = []
      for (const [jid, room] of roomState.rooms.entries()) {
        const cleanRoom = canonicalBareJid(jid)
        if (room.joined && this.roomReadMarkers.mayQualify(cleanRoom)) {
          candidates.push(cleanRoom)
        }
      }
      if (candidates.length === 0) {
        for (const jid of roomState.rooms.keys()) {
          candidates.push(canonicalBareJid(jid))
        }
      }
      let allOk = true
      for (const cleanRoom of candidates) {
        const saved = await this.roomReadMarkers.setRoomEnabled(cleanRoom, true)
        if (!saved) allOk = false
      }
      return allOk
    },
    readers: (roomJid: string, row: MessageRowRef | string): readonly RoomReader[] => {
      const cleanRoom = canonicalBareJid(roomJid)
      const roomBadges = this.roomReadBadges.get(cleanRoom)
      if (!roomBadges || roomBadges.size === 0) return EMPTY_ROOM_READERS
      if (typeof row === 'string') {
        return roomBadges.get(row) ?? EMPTY_ROOM_READERS
      }
      if (row.stanzaId) {
        const byStanza = roomBadges.get(row.stanzaId)
        if (byStanza) return byStanza
      }
      if (row.id) {
        const byId = roomBadges.get(row.id)
        if (byId) return byId
      }
      return EMPTY_ROOM_READERS
    },
    showsBadges: (roomJid: string): boolean => {
      const cleanRoom = canonicalBareJid(roomJid)
      return this.roomReadBadgeRooms.has(cleanRoom)
    },
    viewed: async (
      roomJid: string,
      row: SdkRoomMessage,
      viewCurrent: () => boolean = () => true,
    ): Promise<void> => {
      const cleanRoom = canonicalBareJid(roomJid)
      if (
        !viewCurrent() ||
        !this.roomReadMarkers.isEnabledFor(cleanRoom) ||
        !this.roomReadMarkers.eligible(cleanRoom) ||
        row.isOutgoing ||
        row.isPrivate ||
        row.systemEvent
      ) {
        return
      }
      const stanzaId = row.stanzaId
      if (!stanzaId) return
      const candidateTs =
        row.timestamp instanceof Date ? row.timestamp.getTime() : Number(row.timestamp) || 0
      const prevSent = this.roomReadSentWatermarks.get(cleanRoom)
      if (prevSent) {
        if (prevSent.archiveId === stanzaId) return
        const cmp = this.compareRoomMessageOrder(
          cleanRoom,
          stanzaId,
          prevSent.archiveId,
          candidateTs,
          prevSent.timestampMs,
        )
        if (cmp <= 0) return
      }
      this.roomReadSentWatermarks.set(cleanRoom, {
        archiveId: stanzaId,
        timestampMs: candidateTs,
      })
      try {
        await this.bridge.dispatch({
          type: 'sendRoomReadMarker',
          account_jid: this.accountJid,
          room_jid: cleanRoom,
          stanza_id: stanzaId,
        })
      } catch {
        // Restore previous watermark only if no newer watermark superseded it.
        const current = this.roomReadSentWatermarks.get(cleanRoom)
        if (current?.archiveId === stanzaId) {
          if (prevSent) {
            this.roomReadSentWatermarks.set(cleanRoom, prevSent)
          } else {
            this.roomReadSentWatermarks.delete(cleanRoom)
          }
        }
      }
    },
    mayQualify: (roomJid: string): boolean => {
      const cleanRoom = canonicalBareJid(roomJid)
      const room = this.sdkStores.room.getState().getRoom(cleanRoom)
      if (!room?.joined || room.isJoining) return false
      if (
        room.isPrivate === false ||
        room.isNonAnonymous === false ||
        room.supportsMAM === false ||
        room.isIrcGateway === true
      ) {
        return false
      }
      return room.occupants.size < ROOM_MARKER_OCCUPANT_LIMIT
    },
    eligible: (roomJid: string): boolean => {
      const cleanRoom = canonicalBareJid(roomJid)
      const room = this.sdkStores.room.getState().getRoom(cleanRoom)
      if (!room?.joined || room.isJoining) return false
      if (
        room.isNonAnonymous !== true ||
        room.supportsMAM !== true ||
        room.isPrivate === false ||
        room.isIrcGateway === true
      ) {
        return false
      }
      if (room.occupants.size === 0 || room.occupants.size >= ROOM_MARKER_OCCUPANT_LIMIT) {
        return false
      }
      const own = room.occupants.get(room.nickname) ?? room.selfOccupant
      if (!own?.occupantId) return false
      for (const occ of room.occupants.values()) {
        if (!occ.occupantId) return false
      }
      return true
    },
    ensureEligible: async (roomJid: string): Promise<boolean> => {
      const cleanRoom = canonicalBareJid(roomJid)
      if (!this.roomReadMarkers.mayQualify(cleanRoom)) return false
      if (this.roomReadMarkers.eligible(cleanRoom)) return true
      const room = this.sdkStores.room.getState().getRoom(cleanRoom)
      if (room && (room.isNonAnonymous === undefined || room.supportsMAM === undefined)) {
        await this.rooms.refreshRoomFeatures(cleanRoom).catch(() => null)
      }
      this.roomReadMarkers.roomChanged(cleanRoom)
      return this.roomReadMarkers.eligible(cleanRoom)
    },
    refreshConsent: async (roomJid: string, options?: { force?: boolean }): Promise<void> => {
      const cleanRoom = canonicalBareJid(roomJid)
      if (!cleanRoom || !this.accountJid || !this.connected || this.roomReadSaving.has(cleanRoom)) {
        return
      }
      const force = Boolean(options?.force)
      if (!force) {
        const existing = this.roomReadConsentInFlight.get(cleanRoom)
        if (existing) return existing
        const lastFetched = this.roomReadConsentLastFetchedAt.get(cleanRoom)
        if (lastFetched !== undefined && Date.now() - lastFetched < ROOM_READ_CONSENT_TTL_MS) {
          return
        }
      }
      const targetAccount = this.accountJid
      const run = (async () => {
        const result = await this.readRoomReadPreference(cleanRoom)
        if (this.destroyed || this.accountJid !== targetAccount) return
        if (result.status === 'unavailable') return
        this.roomReadConsentLastFetchedAt.set(cleanRoom, Date.now())
        const remoteEnabled = result.status === 'confirmed' ? result.enabled : false
        if (this.roomReadSuppressedOff.has(cleanRoom)) {
          if (remoteEnabled) {
            // Server still holds stale "on" after a failed Off save: keep Off durably suppressed.
            return
          }
          this.roomReadSuppressedOff.delete(cleanRoom)
          this.roomReadEnabledRooms.delete(cleanRoom)
          this.roomReadErrors.delete(cleanRoom)
          this.persistRoomReadConsent()
          this.roomReadMarkers.roomChanged(cleanRoom)
          this.notifyRoomReadListeners()
          return
        }
        const nextEnabled = remoteEnabled
        const wasEnabled = this.roomReadEnabledRooms.has(cleanRoom)
        const hadError = this.roomReadErrors.delete(cleanRoom)
        if (nextEnabled) {
          this.roomReadEnabledRooms.add(cleanRoom)
        } else {
          this.roomReadEnabledRooms.delete(cleanRoom)
        }
        if (nextEnabled !== wasEnabled || hadError) {
          this.persistRoomReadConsent()
          this.roomReadMarkers.roomChanged(cleanRoom)
          this.notifyRoomReadListeners()
        }
      })().finally(() => {
        if (this.roomReadConsentInFlight.get(cleanRoom) === run) {
          this.roomReadConsentInFlight.delete(cleanRoom)
        }
      })
      this.roomReadConsentInFlight.set(cleanRoom, run)
      return run
    },
    roomChanged: (roomJid: string): void => {
      const cleanRoom = canonicalBareJid(roomJid)
      if (!cleanRoom) return
      const room = this.sdkStores.room.getState().getRoom(cleanRoom)
      const before = this.roomReadBadges.get(cleanRoom) ?? new Map<string, readonly RoomReader[]>()
      const after = new Map<string, RoomReader[]>()
      const wasEligible = this.roomReadBadgeRooms.has(cleanRoom)
      const isEligible = Boolean(room && this.roomReadMarkers.eligible(cleanRoom))
      if (isEligible) {
        this.roomReadBadgeRooms.add(cleanRoom)
      } else {
        this.roomReadBadgeRooms.delete(cleanRoom)
      }
      if (room && isEligible) {
        const ownOccId = room.occupants.get(room.nickname)?.occupantId ?? room.selfOccupant?.occupantId
        const positions = this.roomReadPeerPositions.get(cleanRoom)
        const residentMsgs = this.sdkStores.room.getState().messages.get(cleanRoom) ?? []
        if (positions && positions.size > 0) {
          const occupantById = new Map<string, { nick: string; avatar?: string }>()
          for (const occ of room.occupants.values()) {
            if (occ.occupantId) {
              occupantById.set(occ.occupantId, { nick: occ.nick, avatar: occ.avatar })
            }
          }
          for (const [occId, pos] of positions.entries()) {
            if (!occId || occId === ownOccId) continue
            const liveOcc = occupantById.get(occId)
            if (!liveOcc) continue
            const reader: RoomReader = {
              occupantId: occId,
              nick: liveOcc.nick,
              ...(liveOcc.avatar ? { avatar: liveOcc.avatar } : {}),
            }
            const keys = new Set<string>([pos.archiveId])
            const matchedMsg = residentMsgs.find(
              m => m.stanzaId === pos.archiveId || m.id === pos.archiveId,
            )
            if (matchedMsg) {
              if (matchedMsg.id) keys.add(matchedMsg.id)
              if (matchedMsg.stanzaId) keys.add(matchedMsg.stanzaId)
            }
            for (const key of keys) {
              const list = after.get(key) ?? []
              if (!list.some(r => r.occupantId === occId)) {
                list.push(reader)
              }
              after.set(key, list)
            }
          }
        }
      }

      let changed = wasEligible !== isEligible || before.size !== after.size
      const next = new Map<string, readonly RoomReader[]>()
      for (const [key, readers] of after.entries()) {
        const held = before.get(key)
        if (held && areRoomReadersEqual(held, readers)) {
          next.set(key, held)
        } else {
          next.set(key, Object.freeze(readers))
          changed = true
        }
      }
      this.roomReadBadges.set(cleanRoom, next)
      if (changed) {
        this.notifyRoomReadListeners()
      }
    },
    reload: async (): Promise<void> => {
      this.roomReadConsentLastFetchedAt.clear()
      this.roomReadConsentInFlight.clear()
      this.roomReadForegroundPending.clear()
      this.roomReadForegroundRefreshInFlight = null
      if (this.accountJid) {
        this.roomReadConsentAccount = null
        this.loadRoomReadConsentForAccount(this.accountJid)
        this.notifyRoomReadListeners()
      }
    },
    refreshForegroundConsent: async (options?: { force?: boolean }): Promise<void> => {
      if (!this.accountJid || !this.connected) return
      const force = Boolean(options?.force)
      if (!force && this.roomReadForegroundRefreshInFlight) {
        return this.roomReadForegroundRefreshInFlight
      }
      const now = Date.now()
      const rooms = [...this.sdkStores.room.getState().rooms.keys()]
        .map(canonicalBareJid)
        .filter(r => {
          if (!r || this.roomReadSaving.has(r)) return false
          if (force) return true
          if (this.roomReadConsentInFlight.has(r)) return false
          const lastFetched = this.roomReadConsentLastFetchedAt.get(r)
          return lastFetched === undefined || now - lastFetched >= ROOM_READ_CONSENT_TTL_MS
        })
      if (rooms.length === 0) return
      if (rooms.length === 1) {
        const onlyRoom = rooms[0]
        this.roomReadForegroundPending.add(onlyRoom)
        this.notifyRoomReadListeners()
        try {
          await this.roomReadMarkers.refreshConsent(onlyRoom, { force }).catch(() => {})
        } finally {
          this.roomReadForegroundPending.delete(onlyRoom)
          this.notifyRoomReadListeners()
        }
        return
      }
      const targetAccount = this.accountJid
      for (const room of rooms) this.roomReadForegroundPending.add(room)
      this.notifyRoomReadListeners()
      const run = (async () => {
        const entries: Array<{ room: string; iqXml: string }> = []
        for (let i = 0; i < rooms.length; i += 1) {
          const cleanRoom = rooms[i]
          const node = await roomReadPreferenceNodeName(cleanRoom)
          if (!node) continue
          const itemId = roomReadPreferenceItemId(cleanRoom)
          const iqId = `room-pref-get-${Date.now()}-${i}-${generateRandomSlug(6)}`
          entries.push({
            room: cleanRoom,
            iqXml:
              `<iq type="get" to="${escapeXmlAttr(targetAccount)}" id="${iqId}">` +
              `<pubsub xmlns="${NS_PEP_PREFIX}">` +
              `<items node="${escapeXmlAttr(node)}"><item id="${escapeXmlAttr(itemId)}"/></items>` +
              `</pubsub></iq>`,
          })
        }
        if (entries.length === 0 || this.destroyed || this.accountJid !== targetAccount || !this.connected) {
          return
        }
        let outcomes: Array<{ id: string; ok: boolean; xml?: string; error?: string }> = []
        try {
          outcomes = await this.server.sendRawIqs(
            entries.map(e => e.iqXml),
            ADMIN_STATS_PRIMARY_TIMEOUT_MS,
          )
        } catch {
          return
        }
        if (this.destroyed || this.accountJid !== targetAccount) return
        const fetchedAt = Date.now()
        let anyChanged = false
        for (let i = 0; i < entries.length; i += 1) {
          const cleanRoom = entries[i].room
          if (this.roomReadSaving.has(cleanRoom)) continue
          const outcome = outcomes[i]
          const result = this.parseRoomReadPreferenceOutcome(cleanRoom, outcome)
          if (result.status === 'unavailable') continue
          this.roomReadConsentLastFetchedAt.set(cleanRoom, fetchedAt)
          const remoteEnabled = result.status === 'confirmed' ? result.enabled : false
          if (this.roomReadSuppressedOff.has(cleanRoom)) {
            if (remoteEnabled) {
              continue
            }
            this.roomReadSuppressedOff.delete(cleanRoom)
            this.roomReadEnabledRooms.delete(cleanRoom)
            this.roomReadErrors.delete(cleanRoom)
            anyChanged = true
            this.roomReadMarkers.roomChanged(cleanRoom)
            continue
          }
          const nextEnabled = remoteEnabled
          const wasEnabled = this.roomReadEnabledRooms.has(cleanRoom)
          const hadError = this.roomReadErrors.delete(cleanRoom)
          if (nextEnabled) {
            this.roomReadEnabledRooms.add(cleanRoom)
          } else {
            this.roomReadEnabledRooms.delete(cleanRoom)
          }
          if (nextEnabled !== wasEnabled || hadError) {
            anyChanged = true
            this.roomReadMarkers.roomChanged(cleanRoom)
          }
        }
        if (anyChanged) {
          this.persistRoomReadConsent()
          this.notifyRoomReadListeners()
        }
      })().finally(() => {
        if (this.roomReadForegroundRefreshInFlight === run) {
          this.roomReadForegroundRefreshInFlight = null
        }
        let cleared = false
        for (const room of rooms) {
          if (this.roomReadForegroundPending.delete(room)) cleared = true
        }
        if (cleared) this.notifyRoomReadListeners()
      })
      this.roomReadForegroundRefreshInFlight = run
      return run
    },
    suspendViewing: async (): Promise<void> => {},
    invalidateSession: async (clearSuppression = false): Promise<void> => {
      this.roomReadSaving.clear()
      this.roomReadErrors.clear()
      this.roomReadSharingCache.clear()
      this.roomReadConsentInFlight.clear()
      this.roomReadConsentLastFetchedAt.clear()
      this.roomReadForegroundPending.clear()
      this.roomReadForegroundRefreshInFlight = null
      if (clearSuppression) {
        this.roomReadSuppressedOff.clear()
        this.roomReadSentWatermarks.clear()
        this.roomReadPeerPositions.clear()
        this.roomReadBadges.clear()
        this.roomReadBadgeRooms.clear()
        this.persistRoomReadConsent()
      }
      this.notifyRoomReadListeners()
    },
    resumeLifecycle: (): void => {},
    cancelPending: (): void => {},
    refreshSession: async (invalidate = true): Promise<void> => {
      if (invalidate) {
        await this.roomReadMarkers.invalidateSession(false)
      }
      await this.roomReadMarkers.reload()
    },
  }

  readonly admin = {
    discoverAdminCommands: async (): Promise<AdminCommand[]> => {
      const domain = this.getAdminDomain()
      if (!domain) return []
      const gen = this.adminRequestGeneration
      const adminStore = this.sdkStores.admin.getState()
      adminStore.setIsDiscovering(true)
      try {
        const iqId = `admin-disco-${Date.now()}-${generateRandomSlug(6)}`
        const iqXml =
          `<iq type="get" to="${escapeXmlAttr(domain)}" id="${iqId}">` +
          `<query xmlns="${NS_DISCO_ITEMS}" node="${NS_COMMANDS}"/>` +
          `</iq>`
        const replyXml = await this.server.sendRawIq(iqXml)
        if (this.destroyed || gen !== this.adminRequestGeneration) return []
        const { isAdmin, commands, allNodes } = extractAdminCommandsFromDiscoXml(replyXml)
        this.discoveredAdminNodes = allNodes
        this.sdkStores.admin.getState().setIsAdmin(isAdmin)
        this.sdkStores.admin.getState().setCommands(commands)
        this.emitSDK('admin:is-admin', { isAdmin })
        this.emitSDK('admin:commands', { commands })
        return commands
      } catch {
        if (this.destroyed || gen !== this.adminRequestGeneration) return []
        this.discoveredAdminNodes = null
        this.sdkStores.admin.getState().setIsAdmin(false)
        this.sdkStores.admin.getState().setCommands([])
        this.emitSDK('admin:is-admin', { isAdmin: false })
        this.emitSDK('admin:commands', { commands: [] })
        return []
      } finally {
        if (!this.destroyed && gen === this.adminRequestGeneration) {
          this.sdkStores.admin.getState().setIsDiscovering(false)
        }
      }
    },

    executeAdminCommand: async (
      node: string,
      action: 'execute' | 'next' | 'prev' | 'complete' | 'cancel' = 'execute',
      sessionId?: string,
      formData?: Record<string, string | string[]>,
    ): Promise<AdminSession> => {
      const domain = this.getAdminDomain()
      if (!domain) throw new Error('Not connected')
      const gen = this.adminRequestGeneration
      this.sdkStores.admin.getState().setIsExecuting(true)
      try {
        const sessionAttr = sessionId ? ` sessionid="${escapeXmlAttr(sessionId)}"` : ''
        const formXml =
          formData && Object.keys(formData).length > 0 ? buildDataFormSubmitXml(formData) : ''
        const iqId = `admin-cmd-${Date.now()}-${generateRandomSlug(6)}`
        const iqXml =
          `<iq type="set" to="${escapeXmlAttr(domain)}" id="${iqId}">` +
          `<command xmlns="${NS_COMMANDS}" node="${escapeXmlAttr(node)}" action="${escapeXmlAttr(action)}"${sessionAttr}>` +
          `${formXml}</command></iq>`
        const replyXml = await this.server.sendRawIq(iqXml)
        if (this.destroyed || gen !== this.adminRequestGeneration) {
          throw new DOMException('Admin request cancelled', 'AbortError')
        }
        const parsed = parseAdminCommandResponseXml(replyXml, node, sessionId)
        if (!parsed) {
          throw new Error('Invalid command response')
        }
        this.sdkStores.admin.getState().setCurrentSession(parsed.session)
        this.emitSDK('admin:session', { session: parsed.session })
        return parsed.session
      } catch (err) {
        if (!this.destroyed && gen === this.adminRequestGeneration) {
          const message = err instanceof Error ? err.message : 'Command failed'
          const errorSession: AdminSession = {
            sessionId: sessionId || '',
            node,
            status: 'canceled',
            note: { type: 'error', text: message },
          }
          this.sdkStores.admin.getState().setCurrentSession(errorSession)
          this.emitSDK('admin:session', { session: errorSession })
        }
        throw err
      } finally {
        if (!this.destroyed && gen === this.adminRequestGeneration) {
          this.sdkStores.admin.getState().setIsExecuting(false)
        }
      }
    },

    cancelAdminCommand: async (): Promise<void> => {
      const session = this.sdkStores.admin.getState().getCurrentSession()
      if (!session || session.status !== 'executing') {
        this.sdkStores.admin.getState().setCurrentSession(null)
        return
      }
      try {
        await this.admin.executeAdminCommand(session.node, 'cancel', session.sessionId)
      } catch {
        // Ignore server cancel errors.
      }
      this.sdkStores.admin.getState().setCurrentSession(null)
    },

    discoverMucService: async (): Promise<string | null> => {
      if (this.destroyed) return null
      const targetAccount = this.accountJid
      const gen = this.adminRequestGeneration
      const existing = this.sdkStores.admin.getState().getMucServiceJid() ?? this.mucServiceJid
      if (existing) {
        this.sdkStores.admin.getState().setMucServiceJid(existing)
        return existing
      }
      const domain = this.getAdminDomain()
      if (!domain) return null
      try {
        const iqId = `muc-disco-${Date.now()}-${generateRandomSlug(6)}`
        const [itemsOutcome] = await this.server.sendRawIqs(
          [
            `<iq type="get" to="${escapeXmlAttr(domain)}" id="${iqId}">` +
              `<query xmlns="${NS_DISCO_ITEMS}"/></iq>`,
          ],
          ADMIN_STATS_PRIMARY_TIMEOUT_MS,
        )
        if (this.destroyed || gen !== this.adminRequestGeneration || this.accountJid !== targetAccount) {
          return null
        }
        const replyXml = itemsOutcome?.ok ? (itemsOutcome.xml ?? '') : ''
        const root = parseXmlElement(replyXml)
        const query = firstDirectChild(root, 'query', NS_DISCO_ITEMS) ?? firstDirectChild(root, 'query')
        const candidateJids: string[] = []
        for (const item of directChildrenByName(query, 'item')) {
          const serviceJid = item.getAttribute('jid')
          if (!serviceJid || candidateJids.includes(serviceJid)) continue
          candidateJids.push(serviceJid)
        }
        if (candidateJids.length === 0) return null
        // Prioritize likely MUC subdomains first and pipeline all disco#info probes in one RTT.
        candidateJids.sort((a, b) => Number(isLikelyMucServiceJid(b)) - Number(isLikelyMucServiceJid(a)))
        const infoIqs = candidateJids.map(
          (serviceJid, idx) =>
            `<iq type="get" to="${escapeXmlAttr(serviceJid)}" id="muc-info-${idx}-${generateRandomSlug(6)}">` +
            `<query xmlns="${NS_DISCO_INFO}"/></iq>`,
        )
        const outcomes = await this.server.sendRawIqs(infoIqs, ADMIN_STATS_PRIMARY_TIMEOUT_MS)
        if (this.destroyed || gen !== this.adminRequestGeneration || this.accountJid !== targetAccount) {
          return null
        }
        for (let i = 0; i < candidateJids.length; i += 1) {
          const outcome = outcomes[i]
          if (!outcome?.ok || !outcome.xml) continue
          const infoRoot = parseXmlElement(outcome.xml)
          const infoQuery =
            firstDirectChild(infoRoot, 'query', NS_DISCO_INFO) ?? firstDirectChild(infoRoot, 'query')
          if (!infoQuery) continue
          const isMuc =
            directChildrenByName(infoQuery, 'identity').some(
              el => el.getAttribute('category') === 'conference',
            ) ||
            directChildrenByName(infoQuery, 'feature').some(
              el => el.getAttribute('var') === 'http://jabber.org/protocol/muc',
            )
          if (isMuc) {
            const serviceJid = candidateJids[i]
            this.mucServiceJid = serviceJid
            this.sdkStores.admin.getState().setMucServiceJid(serviceJid)
            return serviceJid
          }
        }
      } catch {
        // Ignore discovery failure.
      }
      return null
    },

    fetchRoomList: async (
      mucServiceJid?: string,
      page?: PageRequest,
    ): Promise<{ rooms: AdminRoom[]; pagination: PageInfo }> => {
      if (!this.accountJid) throw new Error('Not connected')
      const mucJid =
        mucServiceJid ||
        this.sdkStores.admin.getState().getMucServiceJid() ||
        this.mucServiceJid ||
        (await this.admin.discoverMucService())

      if (!mucJid) {
        const fallback = await this.rooms.browsePublicRooms()
        return {
          rooms: (fallback.rooms ?? []).map(r => ({
            jid: r.jid,
            name: r.name || getLocalPart(r.jid),
          })),
          pagination: {},
        }
      }

      const rsmXml = buildRsmXml(page)
      const iqId = `admin-rooms-${Date.now()}-${generateRandomSlug(6)}`
      const iqXml =
        `<iq type="get" to="${escapeXmlAttr(mucJid)}" id="${iqId}">` +
        `<query xmlns="${NS_DISCO_ITEMS}">${rsmXml}</query></iq>`
      const replyXml = await this.server.sendRawIq(iqXml)
      const root = parseXmlElement(replyXml)
      const query = firstDirectChild(root, 'query', NS_DISCO_ITEMS) ?? firstDirectChild(root, 'query')
      if (!query) {
        throw new Error('Invalid response: no query element')
      }
      const pagination = parseRsmElement(
        firstDirectChild(query, 'set', NS_RSM) ?? firstDirectChild(query, 'set'),
      )
      const rooms: AdminRoom[] = []
      const seen = new Set<string>()
      for (const item of directChildrenByName(query, 'item')) {
        const jid = item.getAttribute('jid')
        if (!jid || seen.has(jid)) continue
        seen.add(jid)
        const name = item.getAttribute('name') || getLocalPart(jid)
        rooms.push({ jid, name })
      }
      return { rooms, pagination }
    },

    fetchRoomOptions: async (roomJid: string): Promise<DataForm> => {
      const cleanRoom = canonicalBareJid(roomJid)
      const iqId = `room-opts-${Date.now()}-${generateRandomSlug(6)}`
      const replyXml = await this.server.sendRawIq(
        `<iq type="get" to="${escapeXmlAttr(cleanRoom)}" id="${iqId}">` +
          `<query xmlns="${NS_MUC_OWNER}"/></iq>`,
      )
      const root = parseXmlElement(replyXml)
      const query = firstDirectChild(root, 'query', NS_MUC_OWNER) ?? firstDirectChild(root, 'query')
      const formEl = firstDirectChild(query, 'x', NS_DATA_FORMS) ?? firstDirectChild(query, 'x')
      if (!formEl) {
        throw new Error('Room did not return a configuration form')
      }
      return parseDataFormElement(formEl)
    },

    fetchUserList: async (
      vhost?: string,
      page?: PageRequest,
    ): Promise<{ users: AdminUser[]; pagination: PageInfo }> => {
      const domain = vhost || this.getAdminDomain()
      if (!domain) throw new Error('Not connected')
      const node = `${NS_ADMIN}#get-registered-users-list`
      const step1Id = `admin-users-1-${Date.now()}-${generateRandomSlug(6)}`
      const step1Xml = await this.server.sendRawIq(
        `<iq type="set" to="${escapeXmlAttr(domain)}" id="${step1Id}">` +
          `<command xmlns="${NS_COMMANDS}" node="${escapeXmlAttr(node)}" action="execute"/>` +
          `</iq>`,
      )
      let parsed = parseAdminCommandResponseXml(step1Xml, node)
      if (!parsed) throw new Error('Invalid response: no command element')

      if (parsed.session.status === 'executing') {
        const rsmXml = buildRsmXml(page)
        const step2Id = `admin-users-2-${Date.now()}-${generateRandomSlug(6)}`
        const step2Xml = await this.server.sendRawIq(
          `<iq type="set" to="${escapeXmlAttr(domain)}" id="${step2Id}">` +
            `<command xmlns="${NS_COMMANDS}" node="${escapeXmlAttr(node)}" action="complete" sessionid="${escapeXmlAttr(parsed.session.sessionId)}">` +
            `<x xmlns="${NS_DATA_FORMS}" type="submit"/>${rsmXml}</command></iq>`,
        )
        parsed = parseAdminCommandResponseXml(step2Xml, node, parsed.session.sessionId)
        if (!parsed) throw new Error('Invalid response: no command element after complete')
      }

      const form = parsed.session.form
      const users: AdminUser[] = []
      if (form) {
        let jids = getDataFormFieldValues(form, 'registereduserjids')
        if (jids.length === 0) jids = getDataFormFieldValues(form, 'accountjids')
        if (jids.length === 0) jids = getDataFormFieldValues(form, 'userjids')
        for (const jid of jids) {
          if (jid) {
            users.push({ jid, username: getLocalPart(jid) })
          }
        }
      }
      return { users, pagination: parsed.pagination }
    },

    fetchAllUsers: async (
      vhost?: string,
    ): Promise<{ users: AdminUser[]; truncated: boolean }> => {
      const all: AdminUser[] = []
      let after: string | undefined
      let truncated = false
      const maxPages = Math.ceil(ADMIN_MAX_USERS / ADMIN_USER_PAGE_SIZE) + 2
      for (let pageIdx = 0; pageIdx < maxPages; pageIdx += 1) {
        const { users, pagination } = await this.admin.fetchUserList(vhost, {
          max: ADMIN_USER_PAGE_SIZE,
          ...(after ? { after } : {}),
        })
        all.push(...users)
        if (all.length >= ADMIN_MAX_USERS) {
          all.length = ADMIN_MAX_USERS
          truncated = true
          break
        }
        if (users.length === 0 || !pagination.last) break
        after = pagination.last
      }
      return { users: all, truncated }
    },

    fetchOnlineUserJids: async (vhost?: string): Promise<Set<string>> => {
      const domain = vhost || this.getAdminDomain()
      if (!domain) return new Set()
      const node = `${NS_ADMIN}#get-online-users-list`
      try {
        const step1Id = `admin-online-1-${Date.now()}-${generateRandomSlug(6)}`
        const step1Xml = await this.server.sendRawIq(
          `<iq type="set" to="${escapeXmlAttr(domain)}" id="${step1Id}">` +
            `<command xmlns="${NS_COMMANDS}" node="${escapeXmlAttr(node)}" action="execute"/>` +
            `</iq>`,
        )
        let parsed = parseAdminCommandResponseXml(step1Xml, node)
        if (!parsed) return new Set()
        if (parsed.session.status === 'executing') {
          const step2Id = `admin-online-2-${Date.now()}-${generateRandomSlug(6)}`
          const step2Xml = await this.server.sendRawIq(
            `<iq type="set" to="${escapeXmlAttr(domain)}" id="${step2Id}">` +
              `<command xmlns="${NS_COMMANDS}" node="${escapeXmlAttr(node)}" action="complete" sessionid="${escapeXmlAttr(parsed.session.sessionId)}">` +
              `<x xmlns="${NS_DATA_FORMS}" type="submit"/></command></iq>`,
          )
          parsed = parseAdminCommandResponseXml(step2Xml, node, parsed.session.sessionId)
          if (!parsed) return new Set()
        }
        const form = parsed.session.form
        if (!form) return new Set()
        let jids = getDataFormFieldValues(form, 'onlineuserjids')
        if (jids.length === 0) jids = getDataFormFieldValues(form, 'accountjids')
        if (jids.length === 0) jids = getDataFormFieldValues(form, 'userjids')
        return new Set(jids.filter(Boolean).map(j => getBareJid(j)))
      } catch {
        return new Set()
      }
    },

    fetchServerStats: async (_vhost?: string): Promise<ServerStats> => {
      if (this.inFlightServerStats) return this.inFlightServerStats
      const gen = this.adminRequestGeneration
      const task = this.collectAdminServerStats(gen).finally(() => {
        if (this.inFlightServerStats === task) {
          this.inFlightServerStats = null
        }
      })
      this.inFlightServerStats = task
      return task
    },

    fetchVhosts: async (): Promise<string[]> => {
      const currentDomain = this.getAdminDomain()
      if (!currentDomain) throw new Error('Not connected')
      const gen = this.adminRequestGeneration
      const vhosts: string[] = [currentDomain]
      try {
        const iqId = `admin-vhosts-${Date.now()}-${generateRandomSlug(6)}`
        const [itemsOutcome] = await this.server.sendRawIqs(
          [
            `<iq type="get" to="${escapeXmlAttr(currentDomain)}" id="${iqId}">` +
              `<query xmlns="${NS_DISCO_ITEMS}"/></iq>`,
          ],
          ADMIN_STATS_PRIMARY_TIMEOUT_MS,
        )
        const replyXml = itemsOutcome?.ok ? (itemsOutcome.xml ?? '') : ''
        const root = parseXmlElement(replyXml)
        const query = firstDirectChild(root, 'query', NS_DISCO_ITEMS) ?? firstDirectChild(root, 'query')
        const candidateDomains: string[] = []
        for (const item of directChildrenByName(query, 'item')) {
          const jid = item.getAttribute('jid')
          const node = item.getAttribute('node')
          if (node || !jid) continue
          if (
            !jid.includes('@') &&
            !isLikelyNonVhostServiceJid(jid) &&
            !vhosts.includes(jid) &&
            !candidateDomains.includes(jid)
          ) {
            candidateDomains.push(jid)
          }
        }
        if (candidateDomains.length > 0) {
          const probeIqs = candidateDomains.map(
            (jid, idx) =>
              `<iq type="get" to="${escapeXmlAttr(jid)}" id="vhost-chk-${idx}-${generateRandomSlug(6)}">` +
              `<query xmlns="${NS_DISCO_ITEMS}" node="${NS_COMMANDS}"/></iq>`,
          )
          const probeOutcomes = await this.server.sendRawIqs(
            probeIqs,
            ADMIN_STATS_FOLLOWUP_TIMEOUT_MS,
          )
          for (let i = 0; i < candidateDomains.length; i += 1) {
            const outcome = probeOutcomes[i]
            if (!outcome?.ok || !outcome.xml) continue
            const { allNodes } = extractAdminCommandsFromDiscoXml(outcome.xml)
            if (allNodes.size > 0) {
              vhosts.push(candidateDomains[i])
            }
          }
        }
      } catch {
        // Fallback to current domain only.
      }
      if (this.destroyed || gen !== this.adminRequestGeneration) return vhosts
      this.sdkStores.admin.getState().setVhosts(vhosts)
      if (!this.sdkStores.admin.getState().selectedVhost && vhosts.length > 0) {
        this.sdkStores.admin.getState().setSelectedVhost(vhosts[0])
      }
      return vhosts
    },

    fetchLastActivity: async (targetJid: string): Promise<LastActivityResult> => {
      const bare = canonicalBareJid(targetJid)
      try {
        const iqId = `admin-last-${Date.now()}-${generateRandomSlug(6)}`
        const [outcome] = await this.server.sendRawIqs(
          [
            `<iq type="get" to="${escapeXmlAttr(bare)}" id="${iqId}">` +
              `<query xmlns="${NS_LAST}"/></iq>`,
          ],
          ADMIN_STATS_PRIMARY_TIMEOUT_MS,
        )
        if (!outcome?.ok || !outcome.xml) {
          const msg = outcome?.error ?? ''
          return {
            seconds: null,
            unsupported: msg.includes('feature-not-implemented'),
          }
        }
        const root = parseXmlElement(outcome.xml)
        const query = firstDirectChild(root, 'query', NS_LAST) ?? firstDirectChild(root, 'query')
        const rawSeconds = query?.getAttribute('seconds')
        if (rawSeconds == null) return { seconds: null, unsupported: false }
        const seconds = parseInt(rawSeconds, 10)
        return { seconds: Number.isFinite(seconds) ? seconds : null, unsupported: false }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        return {
          seconds: null,
          unsupported: msg.includes('feature-not-implemented'),
        }
      }
    },

    fetchUserLastLogin: async (targetJid: string, lang?: string): Promise<string | null> => {
      const form = await this.executeTwoStepAdminCommand(
        `${NS_ADMIN}#get-user-lastlogin`,
        { accountjid: canonicalBareJid(targetJid) },
        lang,
      )
      if (!form) return null
      return getDataFormFieldValue(form, 'lastlogin') ?? null
    },

    fetchUserLastLoginActivity: async (
      targetJid: string,
      lang?: string,
    ): Promise<LastActivityResult> => {
      const raw = await this.admin.fetchUserLastLogin(targetJid, lang)
      if (raw == null) return { seconds: null, unsupported: false, raw: null }
      const ms = parseAdminLastLoginTimestamp(raw)
      if (ms == null) return { seconds: null, unsupported: false, raw }
      const seconds = Math.max(0, Math.floor((Date.now() - ms) / 1000))
      return { seconds, unsupported: false, raw }
    },
  }

  // ---------------------------------------------------------------------------
  // Internal Bridge, Presence & Reverse Store-to-Core Subscriptions
  // ---------------------------------------------------------------------------

  private runCoreProjection(fn: () => void, syncBaselines = true): void {
    this.coreProjectionDepth += 1
    try {
      fn()
    } finally {
      this.coreProjectionDepth -= 1
      if (this.coreProjectionDepth === 0 && syncBaselines) {
        this.syncTrackedStoreBaselines()
      }
    }
  }

  private syncPresenceActorConnectWithoutDispatch(): void {
    this.suppressingPresenceSync = true
    try {
      this.presenceActor.send({ type: 'CONNECT' })
      const snap = this.presenceActor.getSnapshot()
      const stateValue = snap.value as PresenceStateValue
      if (stateValue !== 'disconnected') {
        const show = getPresenceShowFromState(stateValue)
        const statusMessage = (snap.context as PresenceContext).statusMessage ?? null
        this.lastPresenceKey = `${show ?? 'online'}|${statusMessage ?? ''}`
      }
    } finally {
      this.suppressingPresenceSync = false
    }
  }

  private syncE2EEPluginRegistrationState(accountJid: string): void {
    const bare = canonicalBareJid(accountJid)
    if (!bare) return
    const enabled = isOpenpgpEnabled(bare)
    this.lastOpenpgpEnabled = enabled
    if (enabled) {
      this.e2ee.registerPlugin()
    } else {
      this.e2ee.unregisterPlugin('openpgp')
    }
    this.syncSavedSealState()
  }

  private syncSavedSealState(): void {
    const prev = this.sdkStores.saved.getState().sealState
    const next = this.e2ee.selfSealState()
    if (prev !== next) {
      this.runCoreProjection(() => {
        this.sdkStores.saved.getState().setSealState(next)
      })
    }
    if (prev !== 'ready' && next === 'ready' && this.connected) {
      this.savedHydratedForJid = null
      void this.hydrateSavedMessages()
      this.handleSavedStoreMutation()
    }
  }

  private hasPendingOrInFlightDraft(jid: string): boolean {
    const clean = canonicalBareJid(jid)
    return (
      this.draftTimers.has(jid) ||
      this.draftTimers.has(clean) ||
      (this.inFlightDraftCounts.get(clean) ?? 0) > 0
    )
  }

  private clearAllDraftTimers(): void {
    for (const entry of this.draftTimers.values()) {
      clearTimeout(entry.timer)
    }
    this.draftTimers.clear()
    this.inFlightDraftCounts.clear()
  }

  private flushPendingDrafts(accountJidOverride?: string): void {
    const targetAccount = canonicalBareJid(accountJidOverride ?? this.accountJid)
    if (!targetAccount || this.draftTimers.size === 0) return
    const pending = [...this.draftTimers.entries()]
    this.draftTimers.clear()
    for (const [convId, entry] of pending) {
      clearTimeout(entry.timer)
      const cleanConv = canonicalBareJid(convId)
      this.inFlightDraftCounts.set(cleanConv, (this.inFlightDraftCounts.get(cleanConv) ?? 0) + 1)
      void this.bridge
        .dispatch({
          type: 'setDraft',
          account_jid: targetAccount,
          conversation_jid: cleanConv,
          draft_text: entry.text,
          is_groupchat: this.resolveIsGroupchat(cleanConv),
        })
        .catch(() => {})
        .finally(() => {
          if (!this.destroyed && this.accountJid === targetAccount) {
            const cur = this.inFlightDraftCounts.get(cleanConv) ?? 0
            if (cur <= 1) {
              this.inFlightDraftCounts.delete(cleanConv)
            } else {
              this.inFlightDraftCounts.set(cleanConv, cur - 1)
            }
          }
        })
    }
  }

  private scheduleDraftSync(convId: string, text: string | null): void {
    const existing = this.draftTimers.get(convId)
    if (existing !== undefined) {
      clearTimeout(existing.timer)
    }
    const timer = setTimeout(() => {
      this.draftTimers.delete(convId)
      if (this.destroyed || !this.accountJid) return
      void this.messages.setDraft(convId, text).catch(() => {})
    }, DRAFT_DEBOUNCE_MS)
    this.draftTimers.set(convId, { timer, text })
  }

  private loadRoomReadConsentForAccount(accountJid: string): void {
    const bare = canonicalBareJid(accountJid)
    if (!bare || this.roomReadConsentAccount === bare) return
    this.roomReadConsentAccount = bare
    this.roomReadEnabledRooms.clear()
    this.roomReadSuppressedOff.clear()
    this.roomReadSaving.clear()
    this.roomReadErrors.clear()
    this.roomReadSharingCache.clear()
    this.roomReadPeerPositions.clear()
    this.roomReadBadges.clear()
    this.roomReadBadgeRooms.clear()
    this.roomReadConsentCache = null
    if (typeof localStorage !== 'undefined') {
      try {
        const rawSuppressed = localStorage.getItem(`${ROOM_READ_SUPPRESSED_OFF_PREFIX}${bare}`)
        if (rawSuppressed) {
          const parsedSuppressed = JSON.parse(rawSuppressed) as unknown
          if (Array.isArray(parsedSuppressed)) {
            for (const room of parsedSuppressed) {
              if (typeof room === 'string' && room) {
                this.roomReadSuppressedOff.add(canonicalBareJid(room))
              }
            }
          }
        }
        const raw = localStorage.getItem(`${ROOM_READ_CONSENT_PREFIX}${bare}`)
        if (raw) {
          const parsed = JSON.parse(raw) as unknown
          if (Array.isArray(parsed)) {
            for (const room of parsed) {
              if (typeof room === 'string' && room) {
                const clean = canonicalBareJid(room)
                if (!this.roomReadSuppressedOff.has(clean)) {
                  this.roomReadEnabledRooms.add(clean)
                }
              }
            }
          }
        }
      } catch {
        // Ignore unreadable localStorage entries.
      }
    }
  }

  private parseRoomReadPreferenceOutcome(
    cleanRoom: string,
    outcome: { ok: boolean; xml?: string; error?: string } | undefined,
  ): { status: 'confirmed'; enabled: boolean } | { status: 'absent' | 'unavailable' } {
    if (!outcome) return { status: 'unavailable' }
    if (!outcome.ok || !outcome.xml) {
      return (outcome.error ?? '').includes('item-not-found')
        ? { status: 'absent' }
        : { status: 'unavailable' }
    }
    const root = parseXmlElement(outcome.xml)
    if (!root) return { status: 'unavailable' }
    if (root.getAttribute('type') === 'error') {
      const errEl = firstDirectChild(root, 'error')
      const notFound = errEl && firstDirectChild(errEl, 'item-not-found')
      return notFound ? { status: 'absent' } : { status: 'unavailable' }
    }
    const pubsub = firstDirectChild(root, 'pubsub')
    const itemsEl = firstDirectChild(pubsub, 'items')
    if (!itemsEl) return { status: 'absent' }
    const itemEl = firstDirectChild(itemsEl, 'item')
    if (!itemEl) return { status: 'absent' }
    const settingEl =
      firstDirectChild(itemEl, 'setting', ROOM_READ_PREFERENCE_NS) ??
      firstDirectChild(itemEl, 'setting') ??
      firstDirectChild(itemEl, 'preference', ROOM_READ_PREFERENCE_NS) ??
      firstDirectChild(itemEl, 'preference')
    if (!settingEl) return { status: 'unavailable' }
    let roomAttr = settingEl.getAttribute('room')
    if (!roomAttr) {
      const rawItemId = itemEl.getAttribute('id')
      if (rawItemId) {
        try {
          const parsedId = JSON.parse(rawItemId) as unknown
          if (Array.isArray(parsedId) && typeof parsedId[0] === 'string') {
            roomAttr = canonicalBareJid(parsedId[0])
          }
        } catch {
          // ignore malformed item id
        }
      }
    }
    const keyAttr = settingEl.getAttribute('key') ?? settingEl.getAttribute('setting')
    const valAttr = settingEl.getAttribute('value')
    if (
      (roomAttr && canonicalBareJid(roomAttr) !== cleanRoom) ||
      keyAttr !== ROOM_READ_PREFERENCE_SETTING ||
      (valAttr !== 'on' && valAttr !== 'off')
    ) {
      return { status: 'unavailable' }
    }
    return { status: 'confirmed', enabled: valAttr === 'on' }
  }

  private async readRoomReadPreference(
    roomJid: string,
  ): Promise<{ status: 'confirmed'; enabled: boolean } | { status: 'absent' | 'unavailable' }> {
    const cleanRoom = canonicalBareJid(roomJid)
    const node = await roomReadPreferenceNodeName(cleanRoom)
    if (!node || !this.accountJid || !this.connected) return { status: 'unavailable' }
    const itemId = roomReadPreferenceItemId(cleanRoom)
    const iqId = `room-pref-get-${Date.now()}-${generateRandomSlug(6)}`
    try {
      const replyXml = await this.server.sendRawIq(
        `<iq type="get" to="${escapeXmlAttr(this.accountJid)}" id="${iqId}">` +
          `<pubsub xmlns="${NS_PEP_PREFIX}">` +
          `<items node="${escapeXmlAttr(node)}"><item id="${escapeXmlAttr(itemId)}"/></items>` +
          `</pubsub></iq>`,
      )
      return this.parseRoomReadPreferenceOutcome(cleanRoom, { ok: true, xml: replyXml })
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      return msg.includes('item-not-found') ? { status: 'absent' } : { status: 'unavailable' }
    }
  }

  private async publishRoomReadPreference(roomJid: string, enabled: boolean): Promise<boolean> {
    const cleanRoom = canonicalBareJid(roomJid)
    const node = await roomReadPreferenceNodeName(cleanRoom)
    if (!node || !this.accountJid || !this.connected) return false
    const itemId = roomReadPreferenceItemId(cleanRoom)
    const iqId = `room-pref-set-${Date.now()}-${generateRandomSlug(6)}`
    const iqXml =
      `<iq type="set" id="${iqId}">` +
      `<pubsub xmlns="${NS_PEP_PREFIX}">` +
      `<publish node="${escapeXmlAttr(node)}">` +
      `<item id="${escapeXmlAttr(itemId)}">` +
      `<setting xmlns="${ROOM_READ_PREFERENCE_NS}" room="${escapeXmlAttr(cleanRoom)}" key="${ROOM_READ_PREFERENCE_SETTING}" value="${enabled ? 'on' : 'off'}"/>` +
      `</item>` +
      `</publish>` +
      `<publish-options>${buildDataFormSubmitXml({
        FORM_TYPE: `${NS_PEP_PREFIX}#publish-options`,
        'pubsub#persist_items': 'true',
        'pubsub#access_model': 'whitelist',
        'pubsub#publish_model': 'publishers',
      })}</publish-options>` +
      `</pubsub></iq>`
    try {
      await this.server.sendRawIq(iqXml)
      return true
    } catch {
      return false
    }
  }

  private compareRoomMessageOrder(
    roomJid: string,
    candidateArchiveId: string,
    existingArchiveId: string,
    candidateTsMs?: number,
    existingTsMs?: number,
  ): number {
    if (candidateArchiveId === existingArchiveId) return 0
    const msgs = this.sdkStores.room.getState().messages.get(roomJid) ?? []
    const candIdx = msgs.findIndex(
      m => m.stanzaId === candidateArchiveId || m.id === candidateArchiveId,
    )
    const existIdx = msgs.findIndex(
      m => m.stanzaId === existingArchiveId || m.id === existingArchiveId,
    )
    if (candIdx >= 0 && existIdx >= 0) {
      const cTs = msgs[candIdx].timestamp.getTime()
      const eTs = msgs[existIdx].timestamp.getTime()
      if (Number.isFinite(cTs) && Number.isFinite(eTs) && cTs !== eTs) {
        return cTs - eTs
      }
      return candIdx - existIdx
    }
    const resolvedCandTs =
      candIdx >= 0 ? msgs[candIdx].timestamp.getTime() : candidateTsMs
    const resolvedExistTs =
      existIdx >= 0 ? msgs[existIdx].timestamp.getTime() : existingTsMs
    if (
      typeof resolvedCandTs === 'number' &&
      Number.isFinite(resolvedCandTs) &&
      resolvedCandTs > 0 &&
      typeof resolvedExistTs === 'number' &&
      Number.isFinite(resolvedExistTs) &&
      resolvedExistTs > 0 &&
      resolvedCandTs !== resolvedExistTs
    ) {
      return resolvedCandTs - resolvedExistTs
    }
    return 1
  }

  private schedulePrivateMdsDisplayed(conversationJid: string, stanzaId: string): void {
    const cleanConv = canonicalBareJid(conversationJid)
    if (!cleanConv || !stanzaId || !this.accountJid || !this.connected || this.destroyed) return
    const existing = this.privateMdsTimers.get(cleanConv)
    if (!existing && this.lastPublishedPrivateMds.get(cleanConv) === stanzaId) return
    if (existing) {
      clearTimeout(existing.timer)
    }
    const timer = setTimeout(() => {
      const current = this.privateMdsTimers.get(cleanConv)
      if (!current || current.timer !== timer) return
      this.privateMdsTimers.delete(cleanConv)
      void this.publishPrivateMdsDisplayed(cleanConv, current.stanzaId)
    }, PRIVATE_MDS_DEBOUNCE_MS)
    this.privateMdsTimers.set(cleanConv, { timer, stanzaId })
  }

  private flushPendingPrivateMdsDisplayed(conversationJid?: string): Promise<void> | null {
    if (conversationJid !== undefined) {
      const cleanConv = canonicalBareJid(conversationJid)
      const entry = this.privateMdsTimers.get(cleanConv)
      if (!entry) return null
      clearTimeout(entry.timer)
      this.privateMdsTimers.delete(cleanConv)
      return this.publishPrivateMdsDisplayed(cleanConv, entry.stanzaId)
    }
    if (this.privateMdsTimers.size === 0) return null
    const pending = [...this.privateMdsTimers.entries()]
    this.privateMdsTimers.clear()
    const promises: Promise<void>[] = []
    for (const [cleanConv, entry] of pending) {
      clearTimeout(entry.timer)
      promises.push(this.publishPrivateMdsDisplayed(cleanConv, entry.stanzaId))
    }
    return Promise.allSettled(promises).then(() => undefined)
  }

  private clearAllPrivateMdsTimers(): void {
    for (const entry of this.privateMdsTimers.values()) {
      clearTimeout(entry.timer)
    }
    this.privateMdsTimers.clear()
  }

  private async publishPrivateMdsDisplayed(conversationJid: string, stanzaId: string): Promise<void> {
    const cleanConv = canonicalBareJid(conversationJid)
    if (!cleanConv || !stanzaId || !this.accountJid || !this.connected || this.destroyed) return
    const targetAccount = this.accountJid
    const pending = this.privateMdsTimers.get(cleanConv)
    if (pending) {
      clearTimeout(pending.timer)
      this.privateMdsTimers.delete(cleanConv)
    }
    if (this.lastPublishedPrivateMds.get(cleanConv) === stanzaId) return
    const prevPublished = this.lastPublishedPrivateMds.get(cleanConv)
    this.lastPublishedPrivateMds.set(cleanConv, stanzaId)
    const iqId = `mds-pub-${Date.now()}-${generateRandomSlug(6)}`
    const publishOptionsXml = buildDataFormSubmitXml({
      FORM_TYPE: `${NS_PEP_PREFIX}#publish-options`,
      'pubsub#persist_items': 'true',
      'pubsub#max_items': 'max',
      'pubsub#access_model': 'whitelist',
      'pubsub#send_last_published_item': 'never',
    })
    const iqXml =
      `<iq type="set" id="${iqId}">` +
      `<pubsub xmlns="${NS_PEP_PREFIX}">` +
      `<publish node="${NS_MDS}">` +
      `<item id="${escapeXmlAttr(cleanConv)}">` +
      `<displayed xmlns="${NS_MDS}">` +
      `<stanza-id xmlns="urn:xmpp:sid:0" id="${escapeXmlAttr(stanzaId)}" by="${escapeXmlAttr(cleanConv)}"/>` +
      `</displayed>` +
      `</item>` +
      `</publish>` +
      `<publish-options>${publishOptionsXml}</publish-options>` +
      `</pubsub></iq>`
    try {
      await this.server.sendRawIq(iqXml)
    } catch {
      if (this.destroyed || this.accountJid !== targetAccount) return
      if (this.lastPublishedPrivateMds.get(cleanConv) === stanzaId) {
        if (prevPublished !== undefined) {
          this.lastPublishedPrivateMds.set(cleanConv, prevPublished)
        } else {
          this.lastPublishedPrivateMds.delete(cleanConv)
        }
      }
    }
  }

  private supportsMamFulltextSearch(): boolean {
    const conn = this.sdkStores.connection.getState()
    if (conn.mamFulltextSearch) return true
    const features = conn.serverInfo?.features ?? []
    return features.includes(NS_FULLTEXT) || features.includes(`${NS_MAM_2}#extended`)
  }

  private async executeMamFulltextQuery(params: {
    query: string
    withJid?: string
    archiveJid?: string
    start?: string
    end?: string
    before?: string
    max: number
    ownNick?: string
  }): Promise<{
    chatMessages: SdkMessage[]
    roomMessages: SdkRoomMessage[]
    complete: boolean
    page: { first?: string; last?: string }
  }> {
    const queryId = `mam_ft_${Date.now()}_${generateRandomSlug(6)}`
    const iqId = `iq_${queryId}`
    const fields: string[] = [
      `<field var="FORM_TYPE" type="hidden"><value>${NS_MAM_2}</value></field>`,
      `<field var="${escapeXmlAttr(MAM_FULLTEXT_FIELD)}"><value>${escapeXmlText(params.query)}</value></field>`,
    ]
    if (params.withJid) {
      fields.push(`<field var="with"><value>${escapeXmlText(params.withJid)}</value></field>`)
    }
    if (params.start) {
      fields.push(`<field var="start"><value>${escapeXmlText(params.start)}</value></field>`)
    }
    if (params.end) {
      fields.push(`<field var="end"><value>${escapeXmlText(params.end)}</value></field>`)
    }
    const beforeXml = params.before ? `<before>${escapeXmlText(params.before)}</before>` : '<before/>'
    const toAttr = params.archiveJid ? ` to="${escapeXmlAttr(params.archiveJid)}"` : ''
    const iqXml =
      `<iq type="set"${toAttr} id="${escapeXmlAttr(iqId)}">` +
      `<query xmlns="${NS_MAM_2}" queryid="${escapeXmlAttr(queryId)}">` +
      `<x xmlns="${NS_DATA_FORMS}" type="submit">${fields.join('')}</x>` +
      `<set xmlns="${NS_RSM}"><max>${Math.max(1, Math.floor(params.max))}</max>${beforeXml}</set>` +
      `</query></iq>`

    const chatMessages: SdkMessage[] = []
    const roomMessages: SdkRoomMessage[] = []
    const isRoom = Boolean(params.archiveJid)
    const collector = (dir: 'incoming' | 'outgoing', xml: string) => {
      if (dir !== 'incoming' || !xml.includes(queryId) || !xml.includes(NS_MAM_2)) return
      const root = parseXmlElement(xml)
      if (!root || root.localName !== 'message') return
      const resultEl =
        firstDirectChild(root, 'result', NS_MAM_2) ?? firstDirectChild(root, 'result')
      if (!resultEl || resultEl.getAttribute('queryid') !== queryId) return
      const archiveId = resultEl.getAttribute('id') ?? undefined
      const forwardedEl = firstDirectChild(resultEl, 'forwarded')
      if (!forwardedEl) return
      const delayEl = firstDirectChild(forwardedEl, 'delay')
      const stamp = delayEl?.getAttribute('stamp')
      const ts = stamp && Number.isFinite(Date.parse(stamp)) ? new Date(stamp) : new Date()
      const innerMsg = firstDirectChild(forwardedEl, 'message')
      if (!innerMsg) return
      const body = firstDirectChild(innerMsg, 'body')?.textContent ?? ''
      if (!body) return
      const from = innerMsg.getAttribute('from') ?? ''
      const to = innerMsg.getAttribute('to') ?? ''
      const originIdEl = firstDirectChild(innerMsg, 'origin-id')
      const originId = originIdEl?.getAttribute('id') ?? undefined
      const id = innerMsg.getAttribute('id') || originId || archiveId || `ft-${generateRandomSlug(8)}`
      if (isRoom && params.archiveJid) {
        const slash = from.indexOf('/')
        const nick = slash >= 0 ? from.slice(slash + 1) : from
        const occupantIdEl = firstDirectChild(innerMsg, 'occupant-id')
        const occupantId = occupantIdEl?.getAttribute('id') ?? undefined
        roomMessages.push({
          type: 'groupchat',
          id,
          stanzaId: archiveId,
          originId: originId ?? id,
          occupantId,
          roomJid: params.archiveJid,
          from,
          nick,
          body,
          timestamp: ts,
          isOutgoing: Boolean(params.ownNick && nick === params.ownNick),
        })
      } else {
        const fromBare = canonicalBareJid(from)
        const toBare = canonicalBareJid(to)
        const isOutgoing = fromBare === this.accountJid
        const convId = isOutgoing ? toBare : fromBare
        chatMessages.push({
          type: 'chat',
          id,
          stanzaId: archiveId,
          originId: originId ?? id,
          conversationId: convId,
          from: fromBare,
          ...(toBare ? { to: toBare } : {}),
          body,
          timestamp: ts,
          isOutgoing,
        })
      }
    }

    const unsubStanza = this.onStanza(collector)
    try {
      const replyXml = await this.server.sendRawIq(iqXml)
      const root = parseXmlElement(replyXml)
      const finEl = firstDirectChild(root, 'fin', NS_MAM_2) ?? firstDirectChild(root, 'fin')
      const complete = finEl?.getAttribute('complete') === 'true'
      const setEl = firstDirectChild(finEl, 'set', NS_RSM) ?? firstDirectChild(finEl, 'set')
      const rsm = parseRsmElement(setEl)
      return {
        chatMessages,
        roomMessages,
        complete,
        page: {
          ...(rsm.first ? { first: rsm.first } : {}),
          ...(rsm.last ? { last: rsm.last } : {}),
        },
      }
    } finally {
      unsubStanza()
    }
  }

  private observeIncomingRoomReadMarker(stanzaXml: string): void {
    const root = parseXmlElement(stanzaXml)
    if (!root || root.localName !== 'message') return
    if (root.getAttribute('type') !== 'groupchat') return
    if (firstDirectChild(root, 'body')) return
    const displayedEl =
      firstDirectChild(root, 'displayed', NS_CHAT_MARKERS) ??
      firstDirectChild(root, 'displayed')
    const archiveId = displayedEl?.getAttribute('id')?.trim()
    if (!archiveId) return
    const from = root.getAttribute('from') ?? ''
    const slash = from.indexOf('/')
    if (slash <= 0 || slash + 1 >= from.length) return
    const roomJid = canonicalBareJid(from.slice(0, slash))
    const nick = from.slice(slash + 1)
    const room = this.sdkStores.room.getState().getRoom(roomJid)
    if (!room) return
    const occIdEl =
      firstDirectChild(root, 'occupant-id', NS_OCCUPANT_ID) ??
      firstDirectChild(root, 'occupant-id')
    const occupantId = occIdEl?.getAttribute('id')?.trim() || room.occupants.get(nick)?.occupantId
    if (!occupantId) return
    const ownOccId = room.occupants.get(room.nickname)?.occupantId ?? room.selfOccupant?.occupantId
    if (occupantId === ownOccId || nick === room.nickname) return

    let roomMap = this.roomReadPeerPositions.get(roomJid)
    if (!roomMap) {
      roomMap = new Map()
      this.roomReadPeerPositions.set(roomJid, roomMap)
    }
    const msgs = this.sdkStores.room.getState().messages.get(roomJid) ?? []
    const matchedCand = msgs.find(m => m.stanzaId === archiveId || m.id === archiveId)
    const candTs = matchedCand ? matchedCand.timestamp.getTime() : undefined
    const prev = roomMap.get(occupantId)
    if (prev) {
      if (prev.archiveId === archiveId) return
      const cmp = this.compareRoomMessageOrder(
        roomJid,
        archiveId,
        prev.archiveId,
        candTs,
        prev.timestampMs,
      )
      if (cmp <= 0) return
    }
    roomMap.set(occupantId, {
      archiveId,
      nick,
      ...(candTs !== undefined ? { timestampMs: candTs } : {}),
    })
    this.roomReadMarkers.roomChanged(roomJid)
  }

  private observeIncomingInviteError(stanzaXml: string): void {
    const root = parseXmlElement(stanzaXml)
    if (!root || root.localName !== 'message') return
    if (root.getAttribute('type') !== 'error') return
    const from = root.getAttribute('from') ?? ''
    const roomJid = canonicalBareJid(from)
    if (!roomJid) return
    const mucUser = firstDirectChild(root, 'x', NS_MUC_USER) ?? firstDirectChild(root, 'x')
    const inviteEl = firstDirectChild(mucUser, 'invite')
    if (!inviteEl) return
    const errEl = firstDirectChild(root, 'error')
    if (!errEl) return
    const rawType = errEl.getAttribute('type') ?? 'cancel'
    const errorType: XMPPErrorType =
      rawType === 'auth' ||
      rawType === 'cancel' ||
      rawType === 'continue' ||
      rawType === 'modify' ||
      rawType === 'wait'
        ? rawType
        : 'cancel'
    let condition = 'undefined-condition'
    let text = ''
    for (let i = 0; i < errEl.children.length; i += 1) {
      const child = errEl.children[i]
      if (child.localName === 'text') {
        text = child.textContent?.trim() ?? ''
      } else if (child.localName) {
        condition = child.localName
      }
    }
    this.emitSDK('room:invite-error', {
      roomJid,
      error: text || condition,
      condition,
      errorType,
    })
  }

  private persistRoomReadConsent(): void {
    this.roomReadConsentCache = null
    const account = this.accountJid ? canonicalBareJid(this.accountJid) : null
    if (!account || typeof localStorage === 'undefined') return
    try {
      localStorage.setItem(
        `${ROOM_READ_CONSENT_PREFIX}${account}`,
        JSON.stringify([...this.roomReadEnabledRooms].sort()),
      )
      const suppressed = [...this.roomReadSuppressedOff].sort()
      if (suppressed.length > 0) {
        localStorage.setItem(
          `${ROOM_READ_SUPPRESSED_OFF_PREFIX}${account}`,
          JSON.stringify(suppressed),
        )
      } else {
        localStorage.removeItem(`${ROOM_READ_SUPPRESSED_OFF_PREFIX}${account}`)
      }
    } catch {
      // Best-effort persistence.
    }
  }

  private notifyRoomReadListeners(): void {
    for (const listener of [...this.roomReadListeners]) {
      try {
        listener()
      } catch {
        // Isolate subscriber exceptions.
      }
    }
  }

  private getAdminDomain(): string | null {
    const jid = this.getJid()
    if (!jid) return null
    return getDomain(jid) || null
  }

  private isAdminCommandAdvertised(node: string): boolean {
    return !this.discoveredAdminNodes || this.discoveredAdminNodes.size === 0 || this.discoveredAdminNodes.has(node)
  }

  private async executeTwoStepAdminCommand(
    node: string,
    overrides?: Record<string, string | string[]>,
    lang?: string,
  ): Promise<DataForm | null> {
    const domain = this.getAdminDomain()
    if (!domain) return null
    const langAttr = lang ? ` xml:lang="${escapeXmlAttr(lang)}"` : ''
    try {
      const step1Id = `admin-2s-1-${Date.now()}-${generateRandomSlug(6)}`
      const step1Xml = await this.server.sendRawIq(
        `<iq type="set" to="${escapeXmlAttr(domain)}" id="${step1Id}"${langAttr}>` +
          `<command xmlns="${NS_COMMANDS}" node="${escapeXmlAttr(node)}" action="execute"/>` +
          `</iq>`,
      )
      const step1 = parseAdminCommandResponseXml(step1Xml, node)
      if (!step1) return null
      if (step1.session.status === 'completed') {
        return step1.session.form ?? null
      }
      if (step1.session.status === 'executing' && step1.session.form) {
        const submitData: Record<string, string | string[]> = {}
        for (const field of step1.session.form.fields) {
          if (!field.var || field.type === 'fixed') continue
          const val = overrides?.[field.var] !== undefined ? overrides[field.var] : field.value
          if (val !== undefined) {
            submitData[field.var] = val
          }
        }
        const step2Id = `admin-2s-2-${Date.now()}-${generateRandomSlug(6)}`
        const step2Xml = await this.server.sendRawIq(
          `<iq type="set" to="${escapeXmlAttr(domain)}" id="${step2Id}"${langAttr}>` +
            `<command xmlns="${NS_COMMANDS}" node="${escapeXmlAttr(node)}" sessionid="${escapeXmlAttr(step1.session.sessionId)}" action="complete">` +
            `${buildDataFormSubmitXml(submitData)}</command></iq>`,
        )
        return parseAdminCommandResponseXml(step2Xml, node, step1.session.sessionId)?.session.form ?? null
      }
      return step1.session.form ?? null
    } catch {
      return null
    }
  }

  private async collectAdminServerStats(gen: number): Promise<ServerStats> {
    const stats: ServerStats = { fetchedAt: Date.now() }
    const domain = this.getAdminDomain()
    if (!domain) {
      if (!this.destroyed && gen === this.adminRequestGeneration) {
        this.sdkStores.admin.getState().setServerStats(stats)
        this.emitSDK('admin:server-stats', { stats })
      }
      return stats
    }

    const parseCount = (value: string | undefined): number | undefined => {
      if (value == null || value === '') return undefined
      const n = parseInt(value, 10)
      return Number.isNaN(n) ? undefined : n
    }
    const buildStep2Submit = (
      form: DataForm,
      overrides?: Record<string, string | string[]>,
    ): string => {
      const submitData: Record<string, string | string[]> = {}
      for (const field of form.fields) {
        if (!field.var || field.type === 'fixed') continue
        const val = overrides?.[field.var] !== undefined ? overrides[field.var] : field.value
        if (val !== undefined) {
          submitData[field.var] = val
        }
      }
      return buildDataFormSubmitXml(submitData)
    }
    const parseOnlineUserCount = (form: DataForm | undefined): number | undefined => {
      if (!form) return undefined
      let jids = getDataFormFieldValues(form, 'onlineuserjids')
      if (jids.length === 0) jids = getDataFormFieldValues(form, 'accountjids')
      if (jids.length === 0) jids = getDataFormFieldValues(form, 'userjids')
      const unique = new Set(jids.filter(Boolean).map(j => getBareJid(j)))
      return unique.size > 0 ? unique.size : undefined
    }
    const parseUptimeFromApiForm = (form: DataForm | undefined): number | null => {
      if (!form) return null
      for (const field of form.fields) {
        if (field.type === 'fixed' || field.type === 'hidden' || field.var === 'name') continue
        const raw = Array.isArray(field.value) ? field.value[0] : field.value
        const n = raw != null ? parseInt(raw, 10) : NaN
        if (!Number.isNaN(n)) return n
      }
      return null
    }

    // Batch 1: Pipeline ALL primary stats probes into ONE single network RTT with bounded timeout.
    type Batch1Kind =
      | 'regUsers'
      | 'onlineSessions'
      | 'onlineUsers'
      | 'onlineRooms'
      | 'apiUptime'
      | 'lastActivity'
      | 'version'
      | 'vhostsDisco'
    const batch1Kinds: Batch1Kind[] = []
    const batch1Iqs: string[] = []
    const pushBatch1 = (kind: Batch1Kind, xml: string) => {
      batch1Kinds.push(kind)
      batch1Iqs.push(xml)
    }

    if (this.isAdminCommandAdvertised(`${NS_ADMIN}#get-registered-users-num`)) {
      const node = `${NS_ADMIN}#get-registered-users-num`
      pushBatch1(
        'regUsers',
        `<iq type="set" to="${escapeXmlAttr(domain)}" id="admin-reg-${Date.now()}-${generateRandomSlug(6)}">` +
          `<command xmlns="${NS_COMMANDS}" node="${escapeXmlAttr(node)}" action="execute"/></iq>`,
      )
    }
    if (this.isAdminCommandAdvertised(`${NS_ADMIN}#get-online-users-num`)) {
      const node = `${NS_ADMIN}#get-online-users-num`
      pushBatch1(
        'onlineSessions',
        `<iq type="set" to="${escapeXmlAttr(domain)}" id="admin-sess-${Date.now()}-${generateRandomSlug(6)}">` +
          `<command xmlns="${NS_COMMANDS}" node="${escapeXmlAttr(node)}" action="execute"/></iq>`,
      )
    }
    if (this.isAdminCommandAdvertised(`${NS_ADMIN}#get-online-users-list`)) {
      const node = `${NS_ADMIN}#get-online-users-list`
      pushBatch1(
        'onlineUsers',
        `<iq type="set" to="${escapeXmlAttr(domain)}" id="admin-online-1-${Date.now()}-${generateRandomSlug(6)}">` +
          `<command xmlns="${NS_COMMANDS}" node="${escapeXmlAttr(node)}" action="execute"/></iq>`,
      )
    }
    if (this.isAdminCommandAdvertised('api-commands/muc_online_rooms_count')) {
      const node = 'api-commands/muc_online_rooms_count'
      pushBatch1(
        'onlineRooms',
        `<iq type="set" to="${escapeXmlAttr(domain)}" id="admin-rooms-1-${Date.now()}-${generateRandomSlug(6)}">` +
          `<command xmlns="${NS_COMMANDS}" node="${escapeXmlAttr(node)}" action="execute"/></iq>`,
      )
    }
    if (this.isAdminCommandAdvertised('api-commands/stats')) {
      const node = 'api-commands/stats'
      pushBatch1(
        'apiUptime',
        `<iq type="set" to="${escapeXmlAttr(domain)}" id="admin-uptime-1-${Date.now()}-${generateRandomSlug(6)}">` +
          `<command xmlns="${NS_COMMANDS}" node="${escapeXmlAttr(node)}" action="execute"/></iq>`,
      )
    }
    pushBatch1(
      'lastActivity',
      `<iq type="get" to="${escapeXmlAttr(domain)}" id="admin-last-${Date.now()}-${generateRandomSlug(6)}">` +
        `<query xmlns="${NS_LAST}"/></iq>`,
    )
    pushBatch1(
      'version',
      `<iq type="get" to="${escapeXmlAttr(domain)}" id="admin-ver-${Date.now()}-${generateRandomSlug(6)}">` +
        `<query xmlns="${NS_VERSION}"/></iq>`,
    )
    pushBatch1(
      'vhostsDisco',
      `<iq type="get" to="${escapeXmlAttr(domain)}" id="admin-vhosts-${Date.now()}-${generateRandomSlug(6)}">` +
        `<query xmlns="${NS_DISCO_ITEMS}"/></iq>`,
    )

    let batch1Outcomes: Array<{ id: string; ok: boolean; xml?: string; error?: string }> = []
    try {
      batch1Outcomes = await this.server.sendRawIqs(batch1Iqs, ADMIN_STATS_PRIMARY_TIMEOUT_MS)
    } catch {
      batch1Outcomes = []
    }
    if (this.destroyed || gen !== this.adminRequestGeneration) return stats

    type Batch2Task =
      | { kind: 'onlineUsers2'; sessionId: string }
      | { kind: 'onlineRooms2'; sessionId: string }
      | { kind: 'apiUptime2'; sessionId: string }
      | { kind: 'vhostProbe'; jid: string }
    const batch2Tasks: Batch2Task[] = []
    const batch2Iqs: string[] = []
    const vhosts: string[] = [domain]
    let apiUptimeSeconds: number | null = null
    let lastActivitySeconds: number | null = null
    let onlineUsersCount: number | undefined

    for (let i = 0; i < batch1Kinds.length; i += 1) {
      const kind = batch1Kinds[i]
      const outcome = batch1Outcomes[i]
      if (!outcome?.ok || !outcome.xml) continue

      if (kind === 'regUsers') {
        const parsed = parseAdminCommandResponseXml(
          outcome.xml,
          `${NS_ADMIN}#get-registered-users-num`,
        )
        const count = parseCount(
          parsed?.session.form
            ? getDataFormFieldValue(parsed.session.form, 'registeredusersnum')
            : undefined,
        )
        if (count !== undefined) stats.registeredUsers = count
      } else if (kind === 'onlineSessions') {
        const parsed = parseAdminCommandResponseXml(
          outcome.xml,
          `${NS_ADMIN}#get-online-users-num`,
        )
        const count = parseCount(
          parsed?.session.form
            ? getDataFormFieldValue(parsed.session.form, 'onlineusersnum')
            : undefined,
        )
        if (count !== undefined) stats.onlineSessions = count
      } else if (kind === 'onlineUsers') {
        const node = `${NS_ADMIN}#get-online-users-list`
        const parsed = parseAdminCommandResponseXml(outcome.xml, node)
        if (parsed?.session.status === 'executing' && parsed.session.sessionId) {
          batch2Tasks.push({ kind: 'onlineUsers2', sessionId: parsed.session.sessionId })
          batch2Iqs.push(
            `<iq type="set" to="${escapeXmlAttr(domain)}" id="admin-online-2-${Date.now()}-${generateRandomSlug(6)}">` +
              `<command xmlns="${NS_COMMANDS}" node="${escapeXmlAttr(node)}" action="complete" sessionid="${escapeXmlAttr(parsed.session.sessionId)}">` +
              `<x xmlns="${NS_DATA_FORMS}" type="submit"/></command></iq>`,
          )
        } else {
          onlineUsersCount = parseOnlineUserCount(parsed?.session.form)
        }
      } else if (kind === 'onlineRooms') {
        const node = 'api-commands/muc_online_rooms_count'
        const parsed = parseAdminCommandResponseXml(outcome.xml, node)
        if (parsed?.session.status === 'executing' && parsed.session.form && parsed.session.sessionId) {
          batch2Tasks.push({ kind: 'onlineRooms2', sessionId: parsed.session.sessionId })
          batch2Iqs.push(
            `<iq type="set" to="${escapeXmlAttr(domain)}" id="admin-rooms-2-${Date.now()}-${generateRandomSlug(6)}">` +
              `<command xmlns="${NS_COMMANDS}" node="${escapeXmlAttr(node)}" action="complete" sessionid="${escapeXmlAttr(parsed.session.sessionId)}">` +
              `${buildStep2Submit(parsed.session.form, { service: 'global' })}</command></iq>`,
          )
        } else if (parsed?.session.form) {
          const v =
            getDataFormFieldValue(parsed.session.form, 'count') ??
            getDataFormFieldValue(parsed.session.form, 'onlineroomsnum') ??
            getDataFormFieldValue(parsed.session.form, 'rooms')
          const count = parseCount(v)
          if (count !== undefined) stats.onlineRooms = count
        }
      } else if (kind === 'apiUptime') {
        const node = 'api-commands/stats'
        const parsed = parseAdminCommandResponseXml(outcome.xml, node)
        if (parsed?.session.status === 'executing' && parsed.session.form && parsed.session.sessionId) {
          batch2Tasks.push({ kind: 'apiUptime2', sessionId: parsed.session.sessionId })
          batch2Iqs.push(
            `<iq type="set" to="${escapeXmlAttr(domain)}" id="admin-uptime-2-${Date.now()}-${generateRandomSlug(6)}">` +
              `<command xmlns="${NS_COMMANDS}" node="${escapeXmlAttr(node)}" action="complete" sessionid="${escapeXmlAttr(parsed.session.sessionId)}">` +
              `${buildStep2Submit(parsed.session.form, { name: 'uptimeseconds' })}</command></iq>`,
          )
        } else {
          apiUptimeSeconds = parseUptimeFromApiForm(parsed?.session.form)
        }
      } else if (kind === 'lastActivity') {
        const root = parseXmlElement(outcome.xml)
        const query = firstDirectChild(root, 'query', NS_LAST) ?? firstDirectChild(root, 'query')
        const rawSeconds = query?.getAttribute('seconds')
        if (rawSeconds != null) {
          const parsedSec = parseInt(rawSeconds, 10)
          if (Number.isFinite(parsedSec) && parsedSec >= 0) {
            lastActivitySeconds = parsedSec
          }
        }
      } else if (kind === 'version') {
        const root = parseXmlElement(outcome.xml)
        const query = firstDirectChild(root, 'query', NS_VERSION) ?? firstDirectChild(root, 'query')
        if (query) {
          const name = firstDirectChild(query, 'name')?.textContent?.trim() ?? ''
          const ver = firstDirectChild(query, 'version')?.textContent?.trim() ?? ''
          const combined = [name, ver].filter(Boolean).join(' ').trim()
          if (combined) stats.version = combined
        }
      } else if (kind === 'vhostsDisco') {
        const root = parseXmlElement(outcome.xml)
        const query =
          firstDirectChild(root, 'query', NS_DISCO_ITEMS) ?? firstDirectChild(root, 'query')
        const seenCandidates = new Set<string>(vhosts)
        for (const item of directChildrenByName(query, 'item')) {
          const jid = item.getAttribute('jid')
          const node = item.getAttribute('node')
          if (node || !jid || jid.includes('@') || seenCandidates.has(jid)) continue
          if (isLikelyNonVhostServiceJid(jid)) continue
          seenCandidates.add(jid)
          batch2Tasks.push({ kind: 'vhostProbe', jid })
          batch2Iqs.push(
            `<iq type="get" to="${escapeXmlAttr(jid)}" id="vhost-chk-${batch2Tasks.length}-${generateRandomSlug(6)}">` +
              `<query xmlns="${NS_DISCO_ITEMS}" node="${NS_COMMANDS}"/></iq>`,
          )
        }
      }
    }

    if (stats.onlineSessions === 0) {
      stats.onlineUsers = 0
    } else if (onlineUsersCount !== undefined) {
      stats.onlineUsers = onlineUsersCount
    }
    const primaryUptime = apiUptimeSeconds ?? lastActivitySeconds
    if (primaryUptime != null) stats.uptimeSeconds = primaryUptime
    stats.vhostCount = vhosts.length
    stats.fetchedAt = Date.now()

    // Publish primary stats IMMEDIATELY after Batch 1 (1 RTT!) so overview cards render
    // right away without blocking behind step-2 commands or secondary vhost probes.
    this.sdkStores.admin.getState().setVhosts(vhosts)
    if (!this.sdkStores.admin.getState().selectedVhost && vhosts.length > 0) {
      this.sdkStores.admin.getState().setSelectedVhost(vhosts[0])
    }
    this.sdkStores.admin.getState().setServerStats({ ...stats })

    if (batch2Iqs.length > 0) {
      let batch2Outcomes: Array<{ id: string; ok: boolean; xml?: string; error?: string }> = []
      try {
        batch2Outcomes = await this.server.sendRawIqs(batch2Iqs, ADMIN_STATS_FOLLOWUP_TIMEOUT_MS)
      } catch {
        batch2Outcomes = []
      }
      if (this.destroyed || gen !== this.adminRequestGeneration) return stats

      for (let i = 0; i < batch2Tasks.length; i += 1) {
        const task = batch2Tasks[i]
        const outcome = batch2Outcomes[i]
        if (!outcome?.ok || !outcome.xml) continue

        if (task.kind === 'onlineUsers2') {
          const parsed = parseAdminCommandResponseXml(
            outcome.xml,
            `${NS_ADMIN}#get-online-users-list`,
            task.sessionId,
          )
          const count = parseOnlineUserCount(parsed?.session.form)
          if (stats.onlineSessions !== 0 && count !== undefined) {
            stats.onlineUsers = count
          }
        } else if (task.kind === 'onlineRooms2') {
          const parsed = parseAdminCommandResponseXml(
            outcome.xml,
            'api-commands/muc_online_rooms_count',
            task.sessionId,
          )
          if (parsed?.session.form) {
            const v =
              getDataFormFieldValue(parsed.session.form, 'count') ??
              getDataFormFieldValue(parsed.session.form, 'onlineroomsnum') ??
              getDataFormFieldValue(parsed.session.form, 'rooms')
            const count = parseCount(v)
            if (count !== undefined) stats.onlineRooms = count
          }
        } else if (task.kind === 'apiUptime2') {
          const parsed = parseAdminCommandResponseXml(
            outcome.xml,
            'api-commands/stats',
            task.sessionId,
          )
          const uptime = parseUptimeFromApiForm(parsed?.session.form)
          if (uptime != null) stats.uptimeSeconds = uptime
        } else if (task.kind === 'vhostProbe') {
          const { allNodes } = extractAdminCommandsFromDiscoXml(outcome.xml)
          if (allNodes.size > 0 && !vhosts.includes(task.jid)) {
            vhosts.push(task.jid)
          }
        }
      }

      stats.vhostCount = vhosts.length
      stats.fetchedAt = Date.now()
      this.sdkStores.admin.getState().setVhosts(vhosts)
      this.sdkStores.admin.getState().setServerStats({ ...stats })
    }

    this.emitSDK('admin:server-stats', { stats })
    return stats
  }

  private enqueueAvatarFetch(key: string, task: () => Promise<void>): void {
    if (this.destroyed || this.avatarInFlight.has(key)) return
    this.avatarInFlight.add(key)
    const runner = async () => {
      try {
        if (!this.destroyed) {
          await task()
        }
      } catch {
        // Avatar hydration is strictly best-effort.
      } finally {
        this.avatarInFlight.delete(key)
        this.avatarActiveCount = Math.max(0, this.avatarActiveCount - 1)
        this.pumpAvatarQueue()
      }
    }
    this.avatarQueue.push(runner)
    this.pumpAvatarQueue()
  }

  private pumpAvatarQueue(): void {
    while (
      !this.destroyed &&
      this.avatarActiveCount < MAX_CONCURRENT_AVATAR_FETCHES &&
      this.avatarQueue.length > 0
    ) {
      const next = this.avatarQueue.shift()
      if (!next) break
      this.avatarActiveCount += 1
      void next()
    }
  }

  private deferBackgroundAvatarHydration(snapshot?: AccountSnapshot): void {
    if (this.destroyed || !this.accountJid) return
    if (this.avatarHydrationTimer !== null) {
      clearTimeout(this.avatarHydrationTimer)
    }
    this.avatarHydrationTimer = setTimeout(() => {
      this.avatarHydrationTimer = null
      if (!this.destroyed) {
        this.scheduleBackgroundAvatarHydration(snapshot)
      }
    }, 0)
  }

  private rejectAllPendingRoomJoins(reason: string): void {
    for (const [roomJid, entry] of this.pendingRoomJoins.entries()) {
      if (!entry.settled) {
        entry.settled = true
        entry.reject(new RoomJoinError(roomJid, 'disconnected', undefined, reason))
      }
    }
    this.pendingRoomJoins.clear()
  }

  private isAvatarHydrated(cleanJid: string, expectedHash?: string | null): boolean {
    const stored = this.avatarHydratedHashes.get(cleanJid)
    if (stored === undefined) return false
    const expected = expectedHash?.trim() ?? ''
    if (expected && stored !== expected) {
      return false
    }
    return true
  }

  private parseBatchAvatarResponse(
    raw: unknown,
  ): { entries: Map<string, { dataUrl: string | null; hash: string | null }>; cachedMisses: string[] } | null {
    if (!raw || typeof raw !== 'object') return null
    const obj = raw as Partial<GetCachedAvatarsResponse> & Record<string, unknown>
    const cachedMisses = Array.isArray(obj.cachedMisses)
      ? obj.cachedMisses
          .filter((x): x is string => typeof x === 'string' && x.length > 0)
          .map(canonicalBareJid)
      : []
    const sourceMap: Record<string, unknown> =
      obj.avatars && typeof obj.avatars === 'object' && !Array.isArray(obj.avatars)
        ? (obj.avatars as Record<string, unknown>)
        : obj
    const entries = new Map<string, { dataUrl: string | null; hash: string | null }>()
    for (const [rawJid, payload] of Object.entries(sourceMap)) {
      if (rawJid === 'cachedMisses' || rawJid === 'avatars') continue
      const clean = canonicalBareJid(rawJid)
      if (!clean) continue
      const normalized = normalizeAvatarResponse(payload as CachedAvatarEntry | null)
      entries.set(clean, normalized)
    }
    return { entries, cachedMisses }
  }

  private applyAvatarBatchToStores(
    entries: ReadonlyMap<string, { dataUrl: string | null; hash: string | null }>,
  ): Set<string> {
    const hydrated = new Set<string>()
    if (this.destroyed || entries.size === 0) return hydrated

    const rosterState = this.sdkStores.roster.getState()
    const roomState = this.sdkStores.room.getState()
    let nextContacts: typeof rosterState.contacts | null = null
    const queuedContacts: Array<{ jid: string; dataUrl: string; hash: string | null }> = []
    const roomUpdates: Array<{ jid: string; dataUrl: string; hash: string | null }> = []

    for (const [clean, { dataUrl, hash }] of entries) {
      if (!dataUrl) continue
      let applied = false

      if (clean === this.accountJid) {
        this.sdkStores.connection.getState().setOwnAvatar(dataUrl, hash)
        applied = true
      }
      if (roomState.rooms.has(clean)) {
        roomUpdates.push({ jid: clean, dataUrl, hash })
        applied = true
      }
      const existingContact = rosterState.contacts.get(clean)
      if (existingContact) {
        if (!nextContacts) {
          nextContacts = new Map(rosterState.contacts)
        }
        nextContacts.set(clean, {
          ...existingContact,
          avatar: dataUrl,
          avatarHash: hash ?? existingContact.avatarHash,
        })
        applied = true
      } else if (clean !== this.accountJid && !roomState.rooms.has(clean)) {
        // Non-roster 1:1 peer: `rosterStore.queueAvatar` stores it in `nonRosterAvatars`
        // (and auto-promotes if the peer is later added to the roster).
        queuedContacts.push({ jid: clean, dataUrl, hash })
        applied = true
      }

      if (applied) {
        hydrated.add(clean)
        this.avatarHydratedHashes.set(clean, hash ?? '')
        this.avatarCachedMisses.delete(clean)
        this.avatarRetryTargets.delete(clean)
      }
    }

    if (nextContacts) {
      this.sdkStores.roster.setState({ contacts: nextContacts })
    }
    for (const item of queuedContacts) {
      this.sdkStores.roster.getState().queueAvatar(item.jid, item.dataUrl, item.hash ?? undefined)
    }
    if (roomUpdates.length > 0) {
      this.runCoreProjection(() => {
        const rooms = this.sdkStores.room.getState()
        for (const item of roomUpdates) {
          rooms.updateRoom(item.jid, {
            avatar: item.dataUrl,
            ...(item.hash ? { avatarHash: item.hash } : {}),
          })
        }
      })
    }

    return hydrated
  }

  private scheduleBackgroundAvatarHydration(snapshot?: AccountSnapshot): void {
    if (this.destroyed || !this.accountJid) return
    const targetAccount = this.accountJid

    const targetHashes = new Map<string, string>()
    const considerTarget = (rawJid: string, hasRenderedAvatar: boolean, expectedHash?: string | null) => {
      const clean = canonicalBareJid(rawJid)
      if (!clean) return
      const hash = expectedHash?.trim() ?? ''
      const storedHash = this.avatarHydratedHashes.get(clean)
      if (hash && storedHash !== undefined && storedHash !== hash) {
        // Advertised avatar hash changed mid-session: invalidate cached negative/network state.
        this.avatarHydratedHashes.delete(clean)
        this.avatarCachedMisses.delete(clean)
        this.avatarNetworkFetchedJids.delete(clean)
        this.avatarLastRefreshAt.delete(clean)
      }
      if (!hasRenderedAvatar || !this.isAvatarHydrated(clean, hash || null)) {
        if (!targetHashes.get(clean)) {
          targetHashes.set(clean, hash)
        }
      }
    }

    const connState = this.sdkStores.connection.getState()
    considerTarget(targetAccount, Boolean(connState.ownAvatar), connState.ownAvatarHash)

    // Roster contacts
    const rosterState = this.sdkStores.roster.getState()
    for (const item of snapshot?.roster ?? []) {
      const clean = canonicalBareJid(item.jid)
      const existing = rosterState.getContact(clean)
      considerTarget(clean, Boolean(existing?.avatar), item.avatar_hash ?? existing?.avatarHash)
    }
    for (const [jid, contact] of rosterState.contacts.entries()) {
      considerTarget(jid, Boolean(contact.avatar), contact.avatarHash)
    }

    // 1:1 conversations
    for (const conv of snapshot?.conversations ?? []) {
      if (conv.kind === 'chat') {
        const clean = canonicalBareJid(conv.jid)
        const existing = rosterState.getContact(clean)
        const hasAvatar = Boolean(existing?.avatar || rosterState.getAvatar?.(clean))
        considerTarget(clean, hasAvatar, conv.avatar_hash ?? existing?.avatarHash)
      }
    }
    for (const convJid of this.sdkStores.chat.getState().conversations.keys()) {
      const clean = canonicalBareJid(convJid)
      const existing = rosterState.getContact(clean)
      const hasAvatar = Boolean(existing?.avatar || rosterState.getAvatar?.(clean))
      considerTarget(clean, hasAvatar, existing?.avatarHash)
    }

    // MUC rooms
    const roomState = this.sdkStores.room.getState()
    for (const bm of snapshot?.bookmarks ?? []) {
      const clean = canonicalBareJid(bm.room_jid)
      const existing = roomState.rooms.get(clean)
      considerTarget(clean, Boolean(existing?.avatar), existing?.avatarHash)
    }
    for (const conv of snapshot?.conversations ?? []) {
      if (conv.kind === 'groupchat') {
        const clean = canonicalBareJid(conv.jid)
        const existing = roomState.rooms.get(clean)
        considerTarget(clean, Boolean(existing?.avatar), conv.avatar_hash ?? existing?.avatarHash)
      }
    }
    for (const [roomJid, room] of roomState.rooms.entries()) {
      considerTarget(roomJid, Boolean(room.avatar), room.avatarHash)
    }

    const candidates = [...targetHashes.entries()]
      .filter(([jid, expectedHash]) => !this.isAvatarHydrated(jid, expectedHash || null) && !this.avatarCachedMisses.has(jid))
      .map(([jid]) => jid)
    if (candidates.length === 0) return

    void this.runTwoPhaseAvatarHydration(targetAccount, candidates, targetHashes)
  }

  private async runTwoPhaseAvatarHydration(
    targetAccount: string,
    candidates: string[],
    expectedHashes?: ReadonlyMap<string, string>,
  ): Promise<void> {
    if (this.destroyed || this.accountJid !== targetAccount || candidates.length === 0) return

    // Phase 1 (instant, <5ms, 1 IPC call): read all cached avatars locally in ONE batch.
    // Never blocks behind slow remote network IQs.
    const resolvedInCache = new Set<string>()
    try {
      const cacheRes = await this.bridge.dispatch<unknown>({
        type: 'getCachedAvatars',
        account_jid: targetAccount,
        jids: candidates,
      })
      if (this.destroyed || this.accountJid !== targetAccount) return
      const parsed = this.parseBatchAvatarResponse(cacheRes)
      if (parsed) {
        for (const miss of parsed.cachedMisses) {
          this.avatarCachedMisses.add(miss)
        }
        this.applyAvatarBatchToStores(parsed.entries)
        for (const [jid, entry] of parsed.entries) {
          if (entry.dataUrl) {
            const expected = expectedHashes?.get(jid) ?? ''
            if (!expected || entry.hash === expected) {
              resolvedInCache.add(jid)
            }
          }
        }
      }
    } catch {
      // Legacy mock bridges may not implement `getCachedAvatars`; fall through cleanly.
    }

    // Phase 2 (remote network only, strictly separated from local cache):
    // Fetch ONLY JIDs that were neither resolved in Phase 1 nor negatively cached.
    if (this.destroyed || this.accountJid !== targetAccount || !this.connected) return

    const networkNeeded = candidates.filter(
      jid =>
        !resolvedInCache.has(jid) &&
        !this.isAvatarHydrated(jid, expectedHashes?.get(jid) ?? null) &&
        !this.avatarCachedMisses.has(jid) &&
        !this.avatarNetworkFetchedJids.has(jid) &&
        !this.avatarNetworkInFlight.has(jid),
    )
    if (networkNeeded.length === 0) return

    for (const jid of networkNeeded) {
      this.avatarNetworkInFlight.add(jid)
    }
    try {
      for (let i = 0; i < networkNeeded.length; i += AVATAR_NETWORK_BATCH_SIZE) {
        if (this.destroyed || this.accountJid !== targetAccount) return
        if (!this.connected) {
          for (const remaining of networkNeeded.slice(i)) {
            this.avatarRetryTargets.add(remaining)
          }
          return
        }
        const chunk = networkNeeded.slice(i, i + AVATAR_NETWORK_BATCH_SIZE)
        let unsupportedBatch = false
        const forceChunk = chunk.some(jid => {
          const expected = expectedHashes?.get(jid) ?? ''
          const cachedHash = this.avatarHydratedHashes.get(jid) ?? ''
          return Boolean(expected && cachedHash && cachedHash !== expected)
        })
        try {
          const batchRes = await this.bridge.dispatch<unknown>({
            type: 'fetchAvatarsBatch',
            account_jid: targetAccount,
            jids: chunk,
            force: forceChunk,
          })
          if (this.destroyed || this.accountJid !== targetAccount) return
          const parsed = this.parseBatchAvatarResponse(batchRes)
          if (parsed) {
            for (const jid of chunk) {
              this.avatarNetworkFetchedJids.add(jid)
            }
            for (const miss of parsed.cachedMisses) {
              this.avatarCachedMisses.add(miss)
            }
            this.applyAvatarBatchToStores(parsed.entries)
          } else {
            // Legacy mock bridge returned null/undefined for unknown command type.
            unsupportedBatch = true
          }
        } catch (err) {
          if (this.destroyed || this.accountJid !== targetAccount) return
          if (isUnsupportedCommandError(err)) {
            unsupportedBatch = true
          } else {
            // Transient transport/network/disconnect failure: queue chunk for retry on reconnect
            // without falling back to N individual `fetchAvatar` calls or marking fetched.
            for (const jid of chunk) {
              this.avatarRetryTargets.add(jid)
            }
            continue
          }
        }

        if (unsupportedBatch) {
          // Fallback ONLY for legacy mock bridges that do not support `fetchAvatarsBatch`.
          for (const jid of chunk) {
            this.avatarNetworkFetchedJids.add(jid)
            const key = `net:${jid}`
            this.enqueueAvatarFetch(key, async () => {
              if (this.destroyed || this.accountJid !== targetAccount) return
              if (jid === targetAccount) {
                const fetched = await this.profile.fetchOwnAvatar()
                if (this.destroyed || this.accountJid !== targetAccount) return
                if (fetched) {
                  this.avatarHydratedHashes.set(jid, this.sdkStores.connection.getState().ownAvatarHash ?? '')
                }
              } else {
                const fetched = await this.profile.refreshContactAvatar(jid)
                if (this.destroyed || this.accountJid !== targetAccount) return
                const inRoster = this.sdkStores.roster.getState().hasContact(jid)
                const inRoom = this.sdkStores.room.getState().rooms.has(jid)
                if (fetched && (inRoster || inRoom) && !this.avatarRetryTargets.has(jid)) {
                  const hash =
                    this.sdkStores.roster.getState().getContact(jid)?.avatarHash ??
                    this.sdkStores.room.getState().rooms.get(jid)?.avatarHash ??
                    ''
                  this.avatarHydratedHashes.set(jid, hash)
                }
              }
            })
          }
        }
      }
    } finally {
      if (!this.destroyed && this.accountJid === targetAccount) {
        for (const jid of networkNeeded) {
          this.avatarNetworkInFlight.delete(jid)
        }
      }
    }
  }

  private emitAuthenticatedOnce(jid: string): void {
    if (this.authenticatedEmittedForSession) return
    this.authenticatedEmittedForSession = true
    this.emitSDK('connection:authenticated', {
      jid: canonicalBareJid(jid || this.accountJid),
      authentication: this.lastAuthMethod
        ? {
            method: this.lastAuthMethod,
            mechanism:
              this.lastAuthMethod === 'password' ? 'SCRAM-SHA-256' : 'HT-SHA-256-NONE',
          }
        : null,
    })
  }

  private emitE2EEReadyOnce(): void {
    if (this.e2eeReadyEmittedForSession || !this.accountJid) return
    this.e2eeReadyEmittedForSession = true
    this.emitSDK('e2ee:manager-ready', { accountJid: this.accountJid })
  }

  private syncChatConversationsBaseline(
    chatState = this.sdkStores.chat.getState(),
  ): void {
    this.lastChatConversationsRef = chatState.conversations
    this.lastChatMetaRef = chatState.conversationMeta
    this.lastChatMessagesRef = chatState.messages
    this.trackedChatIds.clear()
    this.trackedChatUnread.clear()
    this.trackedChatReadPtr.clear()
    this.trackedChatPinned.clear()
    this.trackedChatMuted.clear()
    for (const [id, conv] of chatState.conversations) {
      const cid = canonicalBareJid(id)
      const meta = chatState.conversationMeta.get(id)
      const ptr = meta?.readPointer ?? conv.readPointer
      this.trackedChatIds.add(cid)
      this.trackedChatUnread.set(cid, conv.unreadCount ?? 0)
      this.trackedChatReadPtr.set(cid, readPointerId(ptr))
      this.trackedChatPinned.set(cid, Boolean((conv as { pinned?: boolean }).pinned))
      this.trackedChatMuted.set(cid, Boolean((conv as { muted?: boolean }).muted))
    }
  }

  private syncChatArchivedBaseline(
    chatState = this.sdkStores.chat.getState(),
  ): void {
    this.lastChatArchivedRef = chatState.archivedConversations
    this.trackedChatArchived.clear()
    for (const id of chatState.archivedConversations) {
      this.trackedChatArchived.add(canonicalBareJid(id))
    }
  }

  private syncChatDraftsBaseline(
    chatState = this.sdkStores.chat.getState(),
  ): void {
    this.lastChatDraftsRef = chatState.drafts
    this.trackedChatDrafts.clear()
    for (const [id, draft] of chatState.drafts) {
      this.trackedChatDrafts.set(canonicalBareJid(id), draft)
    }
  }

  private syncRoomMetaBaseline(
    roomState = this.sdkStores.room.getState(),
  ): void {
    this.lastRoomRoomsRef = roomState.rooms
    this.lastRoomMetaRef = roomState.roomMeta
    this.lastRoomMessagesRef = roomState.messages
    this.trackedRoomIds.clear()
    this.trackedRoomUnread.clear()
    this.trackedRoomReadPtr.clear()
    this.trackedRoomMuted.clear()
    this.trackedRoomSupportsMam.clear()
    for (const [id, room] of roomState.rooms) {
      const rid = canonicalBareJid(id)
      const meta = roomState.roomMeta.get(id)
      const ptr = meta?.readPointer ?? room.readPointer
      this.trackedRoomIds.add(rid)
      this.trackedRoomUnread.set(rid, room.unreadCount ?? 0)
      this.trackedRoomReadPtr.set(rid, readPointerId(ptr))
      this.trackedRoomMuted.set(rid, Boolean(room.muted))
      this.trackedRoomSupportsMam.set(rid, room.supportsMAM === true)
    }
  }

  private syncRoomDraftsBaseline(
    roomState = this.sdkStores.room.getState(),
  ): void {
    this.lastRoomDraftsRef = roomState.drafts
    this.trackedRoomDrafts.clear()
    for (const [id, draft] of roomState.drafts) {
      this.trackedRoomDrafts.set(canonicalBareJid(id), draft)
    }
  }

  private syncSavedBaseline(): void {
    const savedState = this.sdkStores.saved.getState()
    this.trackedSavedIds.clear()
    for (const id of Object.keys(savedState.entries)) {
      this.trackedSavedIds.add(id)
    }
  }

  private syncTrackedChatBaseline(rawJid: string): void {
    const cid = canonicalBareJid(rawJid)
    if (!cid) return
    const chatState = this.sdkStores.chat.getState()
    this.lastChatConversationsRef = chatState.conversations
    this.lastChatMetaRef = chatState.conversationMeta
    this.lastChatMessagesRef = chatState.messages
    this.lastChatArchivedRef = chatState.archivedConversations
    this.lastChatDraftsRef = chatState.drafts

    const conv = chatState.conversations.get(cid)
    if (conv) {
      const meta = chatState.conversationMeta.get(cid)
      const ptr = meta?.readPointer ?? conv.readPointer
      this.trackedChatIds.add(cid)
      this.trackedChatUnread.set(cid, conv.unreadCount ?? 0)
      this.trackedChatReadPtr.set(cid, readPointerId(ptr))
      this.trackedChatPinned.set(cid, Boolean((conv as { pinned?: boolean }).pinned))
      this.trackedChatMuted.set(cid, Boolean((conv as { muted?: boolean }).muted))
    } else {
      this.trackedChatIds.delete(cid)
      this.trackedChatUnread.delete(cid)
      this.trackedChatReadPtr.delete(cid)
      this.trackedChatPinned.delete(cid)
      this.trackedChatMuted.delete(cid)
    }

    if (chatState.archivedConversations.has(cid)) {
      this.trackedChatArchived.add(cid)
    } else {
      this.trackedChatArchived.delete(cid)
    }

    const draft = chatState.drafts.get(cid)
    if (draft !== undefined) {
      this.trackedChatDrafts.set(cid, draft)
    } else {
      this.trackedChatDrafts.delete(cid)
    }
  }

  private syncTrackedRoomBaseline(rawJid: string): void {
    const rid = canonicalBareJid(rawJid)
    if (!rid) return
    const roomState = this.sdkStores.room.getState()
    this.lastRoomRoomsRef = roomState.rooms
    this.lastRoomMetaRef = roomState.roomMeta
    this.lastRoomMessagesRef = roomState.messages
    this.lastRoomDraftsRef = roomState.drafts

    const room = roomState.rooms.get(rid)
    if (room) {
      const meta = roomState.roomMeta.get(rid)
      const ptr = meta?.readPointer ?? room.readPointer
      this.trackedRoomIds.add(rid)
      this.trackedRoomUnread.set(rid, room.unreadCount ?? 0)
      this.trackedRoomReadPtr.set(rid, readPointerId(ptr))
      this.trackedRoomMuted.set(rid, Boolean(room.muted))
      this.trackedRoomSupportsMam.set(rid, room.supportsMAM === true)
    } else {
      this.trackedRoomIds.delete(rid)
      this.trackedRoomUnread.delete(rid)
      this.trackedRoomReadPtr.delete(rid)
      this.trackedRoomMuted.delete(rid)
      this.trackedRoomSupportsMam.delete(rid)
    }

    const draft = roomState.drafts.get(rid)
    if (draft !== undefined) {
      this.trackedRoomDrafts.set(rid, draft)
    } else {
      this.trackedRoomDrafts.delete(rid)
    }
  }

  private maybeAutoFetchActiveMam(kind: 'chat' | 'room', rawTargetJid: string): void {
    if (this.destroyed || !this.accountJid || !this.connected) return
    const targetJid = canonicalBareJid(rawTargetJid)
    if (!targetJid) return
    const key = `${kind}:${targetJid}`
    if (this.activeConversationMamQueried.has(key) || this.activeConversationMamInFlight.has(key)) {
      return
    }
    const accountJid = this.accountJid
    if (kind === 'chat') {
      if (!this.supportsMAM()) return
      const chatState = this.sdkStores.chat.getState()
      const activeNow = chatState.activeConversationId
      if (!activeNow || canonicalBareJid(activeNow) !== targetJid) return
      const mamState = chatState.getMAMQueryState(targetJid)
      if (mamState.isCaughtUpToLive || mamState.isLoading) return
      const resident = chatState.messages.get(targetJid) ?? []
      if (resident.length > 0) return

      this.activeConversationMamInFlight.add(key)
      void this.messages
        .queryMAM({ with: targetJid, max: 50 })
        .then(() => {
          if (!this.destroyed && this.accountJid === accountJid) {
            this.activeConversationMamQueried.add(key)
          }
        })
        .catch(() => {})
        .finally(() => {
          this.activeConversationMamInFlight.delete(key)
        })
    } else {
      const roomState = this.sdkStores.room.getState()
      const activeNow = roomState.activeRoomJid
      if (!activeNow || canonicalBareJid(activeNow) !== targetJid) return
      const room = roomState.getRoom(targetJid)
      if (!room || !room.joined || room.isQuickChat || room.supportsMAM !== true) return
      const mamState = roomState.getRoomMAMQueryState(targetJid)
      if (mamState.isCaughtUpToLive || mamState.isLoading) return
      const resident = roomState.messages.get(targetJid) ?? []
      if (resident.length > 0) return

      this.activeConversationMamInFlight.add(key)
      void this.messages
        .queryRoomMAM(targetJid, { max: 50 })
        .then(() => {
          if (!this.destroyed && this.accountJid === accountJid) {
            this.activeConversationMamQueried.add(key)
          }
        })
        .catch(() => {})
        .finally(() => {
          this.activeConversationMamInFlight.delete(key)
        })
    }
  }

  private hydrateActiveConversationFromCore(kind: 'chat' | 'room', rawTargetJid: string): void {
    if (this.destroyed || !this.accountJid) return
    const targetJid = canonicalBareJid(rawTargetJid)
    if (!targetJid) return
    const accountJid = this.accountJid
    const key = `${kind}:${targetJid}`
    const gen = (this.activeHydrationGeneration.get(key) ?? 0) + 1
    this.activeHydrationGeneration.set(key, gen)

    void this.messages
      .loadMessages(targetJid, null, 50)
      .then(records => {
        if (
          this.destroyed ||
          this.accountJid !== accountJid ||
          this.activeHydrationGeneration.get(key) !== gen
        ) {
          return
        }
        if (records.length === 0) {
          this.maybeAutoFetchActiveMam(kind, targetJid)
          return
        }
        const sorted = records
          .slice()
          .sort((a, b) => a.timestamp_ms - b.timestamp_ms || a.id.localeCompare(b.id))

        if (kind === 'chat') {
          const activeNow = this.sdkStores.chat.getState().activeConversationId
          if (!activeNow || canonicalBareJid(activeNow) !== targetJid) return
          const mapped = sorted.map(mapChatMessageRecord)
          this.runCoreProjection(() => {
            this.sdkStores.chat.setState(state => {
              const existing = state.messages.get(targetJid) ?? []
              if (existing.length > 0 && state.windowAtLiveEdge.get(targetJid) === false) {
                return state
              }
              const merged = mergeChatMessagesNonTruncating(existing, mapped, {
                preserveNewerInMemory: true,
              })
              const hadParked = state.windowAtLiveEdge.get(targetJid) === false
              const equivalent = areProjectedMessageListsEquivalent(existing, merged)
              if (!hadParked && equivalent) {
                return state
              }
              const nextMessages = equivalent
                ? state.messages
                : new Map(state.messages).set(targetJid, merged)
              if (hadParked) {
                const nextLiveEdge = new Map(state.windowAtLiveEdge)
                nextLiveEdge.delete(targetJid)
                return { messages: nextMessages, windowAtLiveEdge: nextLiveEdge }
              }
              return { messages: nextMessages }
            })
          }, false)
          persistMessagesToIndexedDbCache('chat', accountJid, this.sdkStores, targetJid, mapped)
          this.syncTrackedChatBaseline(targetJid)
        } else {
          const roomState = this.sdkStores.room.getState()
          const activeNow = roomState.activeRoomJid
          if (!activeNow || canonicalBareJid(activeNow) !== targetJid) return
          const existingRoom = roomState.getRoom(targetJid)
          if (!existingRoom) return
          const mapped = sorted.map(r =>
            mapRoomMessageRecordWithOwnNick(r, existingRoom.nickname, existingRoom.occupantIdToNick),
          )
          this.runCoreProjection(() => {
            this.sdkStores.room.setState(state => {
              const existing = state.messages.get(targetJid) ?? []
              if (existing.length > 0 && state.windowAtLiveEdge.get(targetJid) === false) {
                return state
              }
              const merged = mergeRoomMessagesNonTruncating(existing, mapped, {
                preserveNewerInMemory: true,
              })
              const hadParked = state.windowAtLiveEdge.get(targetJid) === false
              const equivalent = areProjectedMessageListsEquivalent(existing, merged)
              if (!hadParked && equivalent) {
                return state
              }
              const nextMessages = equivalent
                ? state.messages
                : new Map(state.messages).set(targetJid, merged)
              if (hadParked) {
                const nextLiveEdge = new Map(state.windowAtLiveEdge).set(targetJid, true)
                return { messages: nextMessages, windowAtLiveEdge: nextLiveEdge }
              }
              return { messages: nextMessages }
            })
          }, false)
          persistMessagesToIndexedDbCache('room', accountJid, this.sdkStores, targetJid, mapped)
          this.syncTrackedRoomBaseline(targetJid)
        }
      })
      .catch(() => {})
  }

  private syncTrackedStoreBaselines(): void {
    const chatState = this.sdkStores.chat.getState()
    this.syncChatConversationsBaseline(chatState)
    this.syncChatArchivedBaseline(chatState)
    this.syncChatDraftsBaseline(chatState)

    const roomState = this.sdkStores.room.getState()
    this.syncRoomMetaBaseline(roomState)
    this.syncRoomDraftsBaseline(roomState)

    this.syncSavedBaseline()
  }

  private redactSavedEntriesForRetractedMessage(
    convJid: string,
    ref: { id?: string; stanzaId?: string; originId?: string },
  ): void {
    if (this.destroyed || !convJid) return
    const savedStore = this.sdkStores.saved.getState()
    const matchingIds: string[] = []
    for (const entry of Object.values(savedStore.entries)) {
      if (entry.deleted) continue
      if (canonicalBareJid(entry.conversationJid) !== convJid) continue
      const matches =
        (ref.stanzaId &&
          (entry.stanzaId === ref.stanzaId || entry.messageId === ref.stanzaId)) ||
        (ref.originId &&
          (entry.originId === ref.originId || entry.messageId === ref.originId)) ||
        (ref.id &&
          (entry.messageId === ref.id ||
            entry.stanzaId === ref.id ||
            entry.originId === ref.id))
      if (matches) {
        matchingIds.push(entry.id)
      }
    }
    for (const entryId of matchingIds) {
      // Call outside `runCoreProjection` so `savedStore.subscribe` triggers `handleSavedStoreMutation()`
      // to republish the stripped (`deleted: true, text: ''`) tombstone to PEP immediately.
      this.sdkStores.saved.getState().markDeleted(entryId)
    }
  }

  private handleSavedStoreMutation(): void {
    if (this.coreProjectionDepth > 0 || this.destroyed || !this.accountJid || !this.connected) return
    const targetAccount = this.accountJid
    const state = this.sdkStores.saved.getState()
    const currentEntries = state.entries

    // Sync pending/new saves (`save` -> CoreCommand::SaveMessage)
    for (const [id, op] of Object.entries(state.pending)) {
      const rev = state.revisions[id] ?? 0
      const opKey = `${op}:${rev}`
      if (this.inflightSavedOps.get(id) === opKey) continue
      this.inflightSavedOps.set(id, opKey)

      if (op === 'publish') {
        const entry = currentEntries[id]
        if (!entry) {
          this.inflightSavedOps.delete(id)
          continue
        }
        const sealState = this.e2ee.selfSealState()
        if (sealState === 'locked') {
          // Never upload cleartext while the vault is locked, conflicted, or awaiting recovery;
          // pending entry will flush automatically once `syncSavedSealState()` observes `'ready'`.
          this.inflightSavedOps.delete(id)
          continue
        }
        if (sealState === 'unavailable' && entry.encrypted) {
          this.inflightSavedOps.delete(id)
          continue
        }
        const encrypt = sealState === 'ready'
        void this.messages
          .saveMessage({
            conversationJid: entry.conversationJid,
            messageId: entry.messageId ?? entry.stanzaId ?? entry.id,
            body: entry.text,
            sender: entry.from,
            encrypt,
            to: entry.to,
            isGroupchat: entry.type === 'groupchat',
            sentAtMs: entry.sentAt,
            stanzaId: entry.stanzaId,
            originId: entry.originId,
            occupantId: entry.occupantId,
            sourceEncrypted: Boolean(entry.encrypted),
          })
          .then(saved => {
            if (this.destroyed || this.accountJid !== targetAccount) return
            this.runCoreProjection(() => {
              const savedStore = this.sdkStores.saved.getState()
              let finalId = id
              const expectedMsgId = entry.messageId ?? entry.stanzaId ?? entry.id
              const savedMatchesEntry = !saved?.messageId || saved.messageId === expectedMsgId
              if (saved?.itemId && saved.itemId !== id && savedMatchesEntry) {
                savedStore.reid(id, saved.itemId)
                const afterReid = this.sdkStores.saved.getState()
                if (!afterReid.entries[id] && afterReid.entries[saved.itemId]) {
                  finalId = saved.itemId
                }
              }
              const currentStore = this.sdkStores.saved.getState()
              currentStore.confirm(finalId, 'publish')
              currentStore.settle(finalId, 'publish', finalId === id ? rev : undefined)
            })
          })
          .catch(err => {
            if (this.destroyed || this.accountJid !== targetAccount) return
            if (isDefinitiveSavedRefusal(err)) {
              this.runCoreProjection(() => {
                this.sdkStores.saved.getState().refuse(id, 'publish', rev)
              })
            }
          })
          .finally(() => {
            if (this.accountJid === targetAccount && this.inflightSavedOps.get(id) === opKey) {
              this.inflightSavedOps.delete(id)
            }
          })
      } else if (op === 'retract') {
        void this.messages
          .removeSavedMessage(id)
          .then(() => {
            if (this.destroyed || this.accountJid !== targetAccount) return
            this.runCoreProjection(() => {
              const savedStore = this.sdkStores.saved.getState()
              savedStore.confirm(id, 'retract')
              savedStore.settle(id, 'retract', rev)
            })
          })
          .catch(err => {
            if (this.destroyed || this.accountJid !== targetAccount) return
            if (isMamItemNotFoundError(err)) {
              this.runCoreProjection(() => {
                const savedStore = this.sdkStores.saved.getState()
                savedStore.confirm(id, 'retract')
                savedStore.settle(id, 'retract', rev)
              })
            } else if (isDefinitiveSavedRefusal(err)) {
              this.runCoreProjection(() => {
                this.sdkStores.saved.getState().refuse(id, 'retract', rev)
              })
            }
          })
          .finally(() => {
            if (this.accountJid === targetAccount && this.inflightSavedOps.get(id) === opKey) {
              this.inflightSavedOps.delete(id)
            }
          })
      }
    }

    this.syncSavedBaseline()
  }

  private reconcileStaleEncryptedMessages(
    kind: 'chat' | 'room',
    targetJid: string,
    messages: readonly (SdkMessage | SdkRoomMessage)[],
  ): void {
    if (this.destroyed || !this.accountJid || messages.length === 0) return
    const cleanTarget = canonicalBareJid(targetJid)
    const stale: Array<SdkMessage | SdkRoomMessage> = []
    for (const msg of messages) {
      if (!msg.encryptedPayload && msg.contentAvailability?.state !== 'failed') continue
      const key = `${kind}:${cleanTarget}:${msg.id}`
      if (this.checkedEncryptedMessageKeys.has(key)) continue
      this.checkedEncryptedMessageKeys.add(key)
      stale.push(msg)
    }
    if (stale.length === 0) return

    const staleIds = new Set<string>()
    let newestTsMs = 0
    for (const msg of stale) {
      if (msg.id) staleIds.add(msg.id)
      if (msg.stanzaId) staleIds.add(msg.stanzaId)
      if (msg.originId) staleIds.add(msg.originId)
      const ts = msg.timestamp instanceof Date ? msg.timestamp.getTime() : Number(msg.timestamp)
      if (Number.isFinite(ts) && ts > newestTsMs) newestTsMs = ts
    }
    const accountJid = this.accountJid
    const limit = Math.max(stale.length + 50, 100)
    void this.messages
      .loadMessages(cleanTarget, newestTsMs > 0 ? newestTsMs + 1 : null, limit)
      .then(records => {
        if (this.destroyed || this.accountJid !== accountJid || records.length === 0) return
        const existingRoom = kind === 'room' ? this.sdkStores.room.getState().getRoom(cleanTarget) : undefined
        const toHeal: MessageRecord[] = []
        for (const rec of records) {
          const matchesStale =
            staleIds.has(rec.id) ||
            (rec.stanza_id != null && staleIds.has(rec.stanza_id)) ||
            (rec.origin_id != null && staleIds.has(rec.origin_id))
          if (!matchesStale) continue
          const mapped =
            kind === 'room'
              ? mapRoomMessageRecordWithOwnNick(rec, existingRoom?.nickname, existingRoom?.occupantIdToNick)
              : mapChatMessageRecord(rec)
          if (mapped.encryptedPayload || mapped.contentAvailability?.state === 'failed') continue
          toHeal.push(rec)
        }
        if (toHeal.length === 0) return
        this.runCoreProjection(() => {
          for (const rec of toHeal) {
            applyEventToSdkStores(
              {
                type: 'messageUpdated',
                account_jid: accountJid,
                conversation_jid: cleanTarget,
                message: rec,
              },
              this.sdkStores,
              accountJid,
            )
          }
        }, false)
        if (kind === 'room') {
          this.syncTrackedRoomBaseline(cleanTarget)
        } else {
          this.syncTrackedChatBaseline(cleanTarget)
        }
      })
      .catch(() => {})
  }

  private handleChatStoreMutation(): void {
    if (this.coreProjectionDepth > 0 || this.destroyed || !this.accountJid) return
    const state = this.sdkStores.chat.getState()
    const nextActiveChatId = state.activeConversationId
      ? canonicalBareJid(state.activeConversationId)
      : null
    if (nextActiveChatId !== this.trackedActiveChatId) {
      this.trackedActiveChatId = nextActiveChatId
      if (nextActiveChatId) {
        this.hydrateActiveConversationFromCore('chat', nextActiveChatId)
      }
    }
    const messagesChanged = state.messages !== this.lastChatMessagesRef
    if (messagesChanged) {
      this.lastChatMessagesRef = state.messages
      const activeId = state.activeConversationId
      if (activeId) {
        const activeMsgs = state.messages.get(activeId) ?? []
        this.reconcileStaleEncryptedMessages('chat', activeId, activeMsgs)
      }
    }
    const convsChanged =
      state.conversations !== this.lastChatConversationsRef ||
      state.conversationMeta !== this.lastChatMetaRef
    const archivedChanged = state.archivedConversations !== this.lastChatArchivedRef
    const draftsChanged = state.drafts !== this.lastChatDraftsRef
    if (!convsChanged && !archivedChanged && !draftsChanged) {
      return
    }

    const deletedChatIds = new Set<string>()
    if (convsChanged) {
      const currentIds = new Set<string>()
      for (const [rawId, conv] of state.conversations) {
        const convId = canonicalBareJid(rawId)
        currentIds.add(convId)
        const meta = state.conversationMeta.get(rawId)
        const prevUnread = this.trackedChatUnread.get(convId) ?? 0
        const nextUnread = conv.unreadCount ?? 0
        const prevPtr = this.trackedChatReadPtr.get(convId) ?? null
        const ptr = meta?.readPointer ?? conv.readPointer
        const nextPtr = readPointerId(ptr)
        const nextArchiveId = readPointerArchiveId(ptr)

        if (prevUnread > 0 && nextUnread === 0) {
          void this.messages.markConversationRead(convId).catch(() => {})
          const msgs = state.messages.get(rawId) ?? []
          const latest = msgs.length > 0 ? msgs[msgs.length - 1] : conv.lastMessage
          // ONLY publish a server-assigned XEP-0359 stanzaId; never fabricate MDS with a client-local msg.id.
          const stanzaId = nextArchiveId ?? latest?.stanzaId ?? null
          if (stanzaId) {
            void this.messages.markDisplayed(convId, stanzaId, false).catch(() => {})
          }
        } else if (nextArchiveId && nextPtr !== prevPtr) {
          void this.messages.markDisplayed(convId, nextArchiveId, false).catch(() => {})
        }

        const prevPinned = this.trackedChatPinned.get(convId)
        const nextPinned = Boolean((conv as { pinned?: boolean }).pinned)
        const prevMuted = this.trackedChatMuted.get(convId)
        const nextMuted = Boolean((conv as { muted?: boolean }).muted)
        if (
          (prevPinned !== undefined && prevPinned !== nextPinned) ||
          (prevMuted !== undefined && prevMuted !== nextMuted)
        ) {
          void this.messages
            .updateConversationPrefs(convId, {
              ...(prevPinned !== nextPinned ? { pinned: nextPinned } : {}),
              ...(prevMuted !== nextMuted ? { muted: nextMuted } : {}),
            })
            .catch(() => {})
        }
      }

      // Deleted conversations
      for (const prevId of this.trackedChatIds) {
        if (!currentIds.has(prevId)) {
          deletedChatIds.add(prevId)
          const pending = this.draftTimers.get(prevId)
          if (pending) {
            clearTimeout(pending.timer)
            this.draftTimers.delete(prevId)
          }
          void this.bridge
            .dispatch({
              type: 'deleteConversation',
              account_jid: this.accountJid,
              conversation_jid: prevId,
            })
            .catch(() => {})
        }
      }

      this.syncChatConversationsBaseline(state)
    }

    if (archivedChanged) {
      const nextArchived = new Set<string>()
      for (const rawId of state.archivedConversations) {
        const convId = canonicalBareJid(rawId)
        nextArchived.add(convId)
        if (!this.trackedChatArchived.has(convId)) {
          void this.messages.updateConversationPrefs(convId, { archived: true }).catch(() => {})
        }
      }
      for (const prevArch of this.trackedChatArchived) {
        if (!nextArchived.has(prevArch) && this.trackedChatIds.has(prevArch)) {
          void this.messages.updateConversationPrefs(prevArch, { archived: false }).catch(() => {})
        }
      }
      this.syncChatArchivedBaseline(state)
    }

    if (draftsChanged) {
      // Draft changes (debounced so typing never floods IPC; also clears drafts for brand-new convs)
      const nextDraftIds = new Set<string>()
      for (const [rawId, draft] of state.drafts) {
        const convId = canonicalBareJid(rawId)
        nextDraftIds.add(convId)
        if (this.trackedChatDrafts.get(convId) !== draft) {
          this.scheduleDraftSync(convId, draft || null)
        }
      }
      for (const prevDraftId of this.trackedChatDrafts.keys()) {
        if (!nextDraftIds.has(prevDraftId) && !deletedChatIds.has(prevDraftId)) {
          this.scheduleDraftSync(prevDraftId, null)
        }
      }
      this.syncChatDraftsBaseline(state)
    }
  }

  private handleRoomStoreMutation(): void {
    if (this.coreProjectionDepth > 0 || this.destroyed || !this.accountJid) return
    const state = this.sdkStores.room.getState()
    const nextActiveRoomJid = state.activeRoomJid
      ? canonicalBareJid(state.activeRoomJid)
      : null
    if (nextActiveRoomJid !== this.trackedActiveRoomJid) {
      this.trackedActiveRoomJid = nextActiveRoomJid
      if (nextActiveRoomJid) {
        this.hydrateActiveConversationFromCore('room', nextActiveRoomJid)
      }
    }
    const messagesChanged = state.messages !== this.lastRoomMessagesRef
    if (messagesChanged) {
      this.lastRoomMessagesRef = state.messages
      const activeRoom = state.activeRoomJid
      if (activeRoom) {
        const activeMsgs = state.messages.get(activeRoom) ?? []
        this.reconcileStaleEncryptedMessages('room', activeRoom, activeMsgs)
      }
    }
    const roomsChanged =
      state.rooms !== this.lastRoomRoomsRef || state.roomMeta !== this.lastRoomMetaRef
    const draftsChanged = state.drafts !== this.lastRoomDraftsRef
    if (!roomsChanged && !draftsChanged) {
      return
    }

    if (roomsChanged) {
      for (const [rawId, room] of state.rooms) {
        const roomJid = canonicalBareJid(rawId)
        const meta = state.roomMeta.get(rawId)
        const prevUnread = this.trackedRoomUnread.get(roomJid) ?? 0
        const nextUnread = room.unreadCount ?? 0
        const prevPtr = this.trackedRoomReadPtr.get(roomJid) ?? null
        const ptr = meta?.readPointer ?? room.readPointer
        const nextPtr = readPointerId(ptr)
        const nextArchiveId = readPointerArchiveId(ptr)

        if (prevUnread > 0 && nextUnread === 0) {
          void this.messages.markConversationRead(roomJid).catch(() => {})
          const msgs = state.messages.get(rawId) ?? []
          const latest = msgs.length > 0 ? msgs[msgs.length - 1] : room.lastMessage
          // ONLY publish a server-assigned XEP-0359 stanzaId; never fabricate MDS with a client-local msg.id.
          const stanzaId = nextArchiveId ?? latest?.stanzaId ?? null
          if (stanzaId) {
            if (this.roomReadMarkers.isEnabledFor(roomJid)) {
              void this.messages.markDisplayed(roomJid, stanzaId, true).catch(() => {})
            } else {
              // Private XEP-0490 MDS sync MUST remain decoupled from public room read markers.
              void this.publishPrivateMdsDisplayed(roomJid, stanzaId)
            }
          }
        } else if (nextArchiveId && nextPtr !== prevPtr) {
          if (this.roomReadMarkers.isEnabledFor(roomJid)) {
            void this.messages.markDisplayed(roomJid, nextArchiveId, true).catch(() => {})
          } else {
            this.schedulePrivateMdsDisplayed(roomJid, nextArchiveId)
          }
        }

        const prevSupportsMam = this.trackedRoomSupportsMam.get(roomJid) === true
        const nextSupportsMam = room.supportsMAM === true
        if (!prevSupportsMam && nextSupportsMam && nextActiveRoomJid === roomJid) {
          this.maybeAutoFetchActiveMam('room', roomJid)
        }

        const prevMuted = this.trackedRoomMuted.get(roomJid)
        const nextMuted = Boolean(room.muted)
        if (prevMuted !== undefined && prevMuted !== nextMuted) {
          void this.messages.updateConversationPrefs(roomJid, { muted: nextMuted }).catch(() => {})
        }
      }
      this.syncRoomMetaBaseline(state)
    }

    if (draftsChanged) {
      // Draft changes (debounced; do NOT destructively deleteConversation when leaving a room)
      const nextDraftIds = new Set<string>()
      for (const [rawId, draft] of state.drafts) {
        const roomJid = canonicalBareJid(rawId)
        nextDraftIds.add(roomJid)
        if (this.trackedRoomDrafts.get(roomJid) !== draft) {
          this.scheduleDraftSync(roomJid, draft || null)
        }
      }
      for (const prevDraftId of this.trackedRoomDrafts.keys()) {
        if (!nextDraftIds.has(prevDraftId)) {
          this.scheduleDraftSync(prevDraftId, null)
        }
      }
      this.syncRoomDraftsBaseline(state)
    }
  }

  private attachSubscriptions(): void {
    this.bridgeUnsubscribe = this.bridge.subscribe(event => {
      this.handleCoreEvent(event)
    })

    this.presenceUnsubscribe = this.presenceActor.subscribe(snapshot => {
      if (this.suppressingPresenceSync || !this.connected || !this.accountJid) return
      const stateValue = snapshot.value as PresenceStateValue
      if (stateValue === 'disconnected') return
      const show = getPresenceShowFromState(stateValue)
      const statusMessage = (snapshot.context as PresenceContext).statusMessage ?? null
      const key = `${show ?? 'online'}|${statusMessage ?? ''}`
      if (key === this.lastPresenceKey) return
      this.lastPresenceKey = key
      void this.setPresence(show, statusMessage).catch(() => {})
    })

    this.chatStoreUnsubscribe = this.sdkStores.chat.subscribe(() => {
      this.handleChatStoreMutation()
    })
    this.roomStoreUnsubscribe = this.sdkStores.room.subscribe(() => {
      this.handleRoomStoreMutation()
    })
    this.savedStoreUnsubscribe = this.sdkStores.saved.subscribe(() => {
      this.handleSavedStoreMutation()
    })
    this.pinnedStoreUnsubscribe = this.sdkStores.pinned.subscribe((next, previous) => {
      if (this.destroyed || !this.accountJid) return
      if (next.pins !== previous.pins && next.dirty) {
        this.pinnedFailures = 0
        this.schedulePinnedPublish(1_000)
      }
    })
    this.lastServerSupportsMam = this.supportsMAM()
    this.connectionStoreUnsubscribe = this.sdkStores.connection.subscribe(() => {
      if (this.destroyed || !this.accountJid) return
      const nextSupportsMam = this.supportsMAM()
      const flippedTrue = !this.lastServerSupportsMam && nextSupportsMam
      this.lastServerSupportsMam = nextSupportsMam
      if (flippedTrue && this.connected) {
        const activeChat = this.sdkStores.chat.getState().activeConversationId
        if (activeChat) {
          this.maybeAutoFetchActiveMam('chat', activeChat)
        }
      }
    })
    this.consoleStoreUnsubscribe = this.sdkStores.console.subscribe(() => {
      this.syncRawStanzaCapture()
    })
    this.encryptionSettingsUnsubscribe = useEncryptionSettingsStore.subscribe(() => {
      if (this.destroyed || !this.accountJid) return
      const enabled = isOpenpgpEnabled(this.accountJid)
      if (enabled === this.lastOpenpgpEnabled) return
      this.syncE2EEPluginRegistrationState(this.accountJid)
    })
    if (typeof window !== 'undefined') {
      const handleOnline = () => {
        if (this.destroyed || !this.accountJid) return
        if (this.autoReconnectCheck?.() === false) return
        if (this.nudgeStartupReconnect()) return
        void this.bridge
          .dispatch({
            type: 'verifyConnection',
            account_jid: this.accountJid,
            force_ping: true,
          })
          .catch(() => {})
      }
      window.addEventListener('online', handleOnline)
      this.onlineListenerUnsubscribe = () => {
        window.removeEventListener('online', handleOnline)
      }

      const syncRoomOpenPgpPrefs = () => {
        if (this.destroyed || !this.accountJid) return
        for (const roomJid of this.sdkStores.room.getState().rooms.keys()) {
          const cleanRoom = canonicalBareJid(roomJid)
          const required = roomRequiresOpenPgp(this.accountJid, cleanRoom)
          if (this.trackedRoomRequireOpenPgp.get(cleanRoom) !== required) {
            this.trackedRoomRequireOpenPgp.set(cleanRoom, required)
            void this.messages
              .updateConversationPrefs(cleanRoom, { roomRequireOpenPgp: required })
              .catch(() => {})
          }
        }
      }
      window.addEventListener('fluux:room-openpgp-changed', syncRoomOpenPgpPrefs)
      window.addEventListener('storage', syncRoomOpenPgpPrefs)
      this.roomOpenPgpPrefUnsubscribe = () => {
        window.removeEventListener('fluux:room-openpgp-changed', syncRoomOpenPgpPrefs)
        window.removeEventListener('storage', syncRoomOpenPgpPrefs)
      }
    }
  }

  private handleCoreEvent(event: CoreEvent): void {
    if (this.destroyed || !this.accountJid) return

    if (event.type === 'snapshotReady') {
      const match = event.snapshot.accounts.find(a => canonicalBareJid(a.accountJid) === this.accountJid)
      if (match) {
        this.hydrateFromSnapshot(match, { snapshotGeneratedAtMs: event.snapshot.generatedAtMs })
      }
      return
    }

    if (event.type === 'workerRestarted') {
      this.rejectAllPendingRoomJoins('Worker restarted')
      if (this.awaitingBridgeInitInConnect) {
        return
      }
      const connStatus = this.sdkStores.connection.getState().status
      const wasConnectedOrConnecting =
        this.connected ||
        this.connectInFlight ||
        connStatus === 'online' ||
        connStatus === 'connecting' ||
        connStatus === 'reconnecting' ||
        this.startupReconnectContext !== null
      this.connected = false
      const targetJid = this.accountJid
      if (wasConnectedOrConnecting) {
        void this.connect({
          ...(this.lastConnectOptions ?? { jid: targetJid, server: '', password: '' }),
          deferConnectingStatus: true,
        }).catch(() => {})
      } else {
        const fallbackConfig: AccountConfig = {
          jid: targetJid,
          autoConnect: false,
        }
        void this.bridge
          .dispatch({ type: 'addAccount', config: fallbackConfig })
          .catch(() => {})
      }
      return
    }

    if (event.type === 'notification') {
      return
    }

    if (event.type === 'error') {
      if (event.account_jid && canonicalBareJid(event.account_jid) !== this.accountJid) return
      const mucErr = parseMucPresenceError(event.code, event.message)
      this.runCoreProjection(() => {
        applyEventToSdkStores(event, this.sdkStores, this.accountJid)
      }, Boolean(mucErr))
      if (mucErr) {
        const pending = this.pendingRoomJoins.get(mucErr.roomJid)
        if (pending) {
          this.pendingRoomJoins.delete(mucErr.roomJid)
          if (!pending.settled) {
            pending.settled = true
            pending.reject(
              new RoomJoinError(mucErr.roomJid, mucErr.condition, undefined, event.message, {
                passwordSent: pending.passwordSent,
              }),
            )
          }
        } else {
          const room = this.sdkStores.room.getState().getRoom(mucErr.roomJid)
          const joinErr = new RoomJoinError(
            mucErr.roomJid,
            mucErr.condition,
            undefined,
            event.message,
            { passwordSent: Boolean(room?.password) },
          )
          this.emitSDK('room:autojoin-error', {
            roomJid: mucErr.roomJid,
            reason: joinErr.reason,
            error: event.message,
            condition: mucErr.condition,
            errorType: joinErr.errorType,
          })
        }
      }
      return
    }

    if (canonicalBareJid(event.account_jid) !== this.accountJid) {
      return
    }

    // Snapshot previous reactions before store projection so `messageUpdated` can emit
    // live `chat:reactions` / `room:reactions` notifications when a peer adds new emojis.
    let prevUpdatedReactions: Record<string, string[]> | undefined
    let prevUpdatedMsgResident = false
    if (event.type === 'messageUpdated') {
      const convJid = canonicalBareJid(event.message.conversation_jid)
      const isRoomBefore =
        this.sdkStores.room.getState().rooms.has(convJid) ||
        event.message.sender_nick !== null ||
        event.message.occupant_id !== null
      const prevMsg = isRoomBefore
        ? this.sdkStores.room.getState().getMessage(convJid, event.message.id)
        : this.sdkStores.chat.getState().getMessage(convJid, event.message.id)
      prevUpdatedMsgResident = prevMsg !== undefined
      prevUpdatedReactions = prevMsg?.reactions
    }

    this.runCoreProjection(() => {
      applyEventToSdkStores(
        event,
        this.sdkStores,
        this.accountJid,
        jid => this.hasPendingOrInFlightDraft(jid),
        {
          wrapOccupantFlush: (roomJids, flush) => {
            if (this.destroyed) return
            this.runCoreProjection(flush, false)
            for (const rid of roomJids) {
              this.syncTrackedRoomBaseline(rid)
              this.roomReadMarkers.roomChanged(rid)
            }
          },
        },
      )
    }, false)

    // O(1) incremental baseline updates for single-entity events (full sweep reserved for snapshots).
    switch (event.type) {
      case 'messageReceived':
      case 'messageSent': {
        const convJid = canonicalBareJid(event.message.conversation_jid)
        if (this.sdkStores.room.getState().rooms.has(convJid)) {
          this.syncTrackedRoomBaseline(convJid)
          if (this.trackedChatIds.has(convJid)) this.syncTrackedChatBaseline(convJid)
        } else {
          this.syncTrackedChatBaseline(convJid)
        }
        break
      }
      case 'messageUpdated':
      case 'messageDeleted': {
        const convJid = canonicalBareJid(event.conversation_jid)
        if (this.sdkStores.room.getState().rooms.has(convJid)) {
          this.syncTrackedRoomBaseline(convJid)
        } else {
          this.syncTrackedChatBaseline(convJid)
        }
        break
      }
      case 'conversationUpdated': {
        const convJid = canonicalBareJid(event.conversation.jid)
        if (
          event.conversation.kind === 'groupchat' ||
          this.sdkStores.room.getState().rooms.has(convJid)
        ) {
          this.syncTrackedRoomBaseline(convJid)
          if (this.trackedChatIds.has(convJid)) this.syncTrackedChatBaseline(convJid)
        } else {
          this.syncTrackedChatBaseline(convJid)
        }
        break
      }
      case 'readMarkerUpdated': {
        const convJid = canonicalBareJid(event.marker.conversation_jid)
        if (this.sdkStores.room.getState().rooms.has(convJid)) {
          this.syncTrackedRoomBaseline(convJid)
        } else {
          this.syncTrackedChatBaseline(convJid)
        }
        break
      }
      case 'mucJoining':
      case 'mucJoined':
      case 'mucLeft':
      case 'mucSubjectChanged':
      case 'mucModerated': {
        const roomJid = canonicalBareJid(event.room_jid)
        this.syncTrackedRoomBaseline(roomJid)
        if (this.trackedChatIds.has(roomJid)) this.syncTrackedChatBaseline(roomJid)
        break
      }
      case 'mucOccupantUpdated': {
        const roomJid = canonicalBareJid(event.occupant.roomJid)
        if (this.trackedChatIds.has(roomJid)) this.syncTrackedChatBaseline(roomJid)
        break
      }
      case 'bookmarksUpdated': {
        this.syncRoomMetaBaseline()
        this.syncChatConversationsBaseline()
        break
      }
      case 'savedMessagesUpdated': {
        this.syncSavedBaseline()
        break
      }
      case 'pinnedConversationsUpdated': {
        this.handlePinnedConversationsUpdated(event.items ?? [])
        break
      }
      case 'connectionChanged': {
        if (event.status.state === 'disconnected') {
          this.syncRoomMetaBaseline()
        }
        break
      }
      default:
        break
    }

    this.e2ee.applyCoreEvent(event)

    switch (event.type) {
      case 'openPgpStatusChanged': {
        this.checkedEncryptedMessageKeys.clear()
        this.syncSavedSealState()
        break
      }

      case 'messageReceived': {
        if (
          event.from_archive !== true &&
          !event.message.outgoing &&
          this.sdkStores.connection.getState().windowVisible
        ) {
          const convJid = canonicalBareJid(event.message.conversation_jid)
          const isRoom =
            this.sdkStores.room.getState().rooms.has(convJid) ||
            event.message.sender_nick !== null ||
            event.message.occupant_id !== null
          const isActiveRead = isRoom
            ? this.sdkStores.room.getState().activeRoomJid === convJid &&
              (this.sdkStores.room.getState().rooms.get(convJid)?.unreadCount ?? 0) === 0
            : this.sdkStores.chat.getState().activeConversationId === convJid &&
              (this.sdkStores.chat.getState().conversations.get(convJid)?.unreadCount ?? 0) === 0
          if (isActiveRead) {
            void this.messages.markConversationRead(convJid).catch(() => {})
            if (event.message.stanza_id) {
              if (!isRoom || this.roomReadMarkers.isEnabledFor(convJid)) {
                void this.messages
                  .markDisplayed(convJid, event.message.stanza_id, isRoom)
                  .catch(() => {})
              } else {
                this.schedulePrivateMdsDisplayed(convJid, event.message.stanza_id)
              }
            }
          }
        }
        break
      }

      case 'messageUpdated': {
        const convJid = canonicalBareJid(event.message.conversation_jid)
        const isRoom =
          this.sdkStores.room.getState().rooms.has(convJid) ||
          event.message.sender_nick !== null ||
          event.message.occupant_id !== null
        const existingRoom = isRoom ? this.sdkStores.room.getState().getRoom(convJid) : undefined
        const projectedMsg = isRoom
          ? this.sdkStores.room.getState().getMessage(convJid, event.message.id)
          : this.sdkStores.chat.getState().getMessage(convJid, event.message.id)
        const mappedMsg =
          projectedMsg ??
          (isRoom
            ? mapRoomMessageRecordWithOwnNick(
                event.message,
                existingRoom?.nickname,
                existingRoom?.occupantIdToNick,
              )
            : mapChatMessageRecord(event.message))
        if (isRoom) {
          this.emitSDK('room:message-updated', {
            roomJid: convJid,
            messageId: event.message.id,
            updates: mappedMsg as SdkRoomMessage,
          })
        }
        if (event.message.retracted) {
          this.redactSavedEntriesForRetractedMessage(convJid, {
            id: event.message.id,
            stanzaId: event.message.stanza_id ?? undefined,
            originId: event.message.origin_id ?? undefined,
          })
        }
        const nextReactions = mappedMsg.reactions
        if (prevUpdatedMsgResident && nextReactions) {
          const isFromArchive = event.from_archive === true
          const rawReactions = event.message.reactions ?? []
          const prevByReactor = new Map<string, Set<string>>()
          if (prevUpdatedReactions) {
            for (const [emoji, reactors] of Object.entries(prevUpdatedReactions)) {
              for (const r of reactors) {
                let set = prevByReactor.get(r)
                if (!set) {
                  set = new Set()
                  prevByReactor.set(r, set)
                }
                set.add(emoji)
              }
            }
          }
          const nextByReactor = new Map<string, string[]>()
          for (const [emoji, reactors] of Object.entries(nextReactions)) {
            for (const r of reactors) {
              const list = nextByReactor.get(r) ?? []
              if (!list.includes(emoji)) list.push(emoji)
              nextByReactor.set(r, list)
            }
          }
          const nowMs = Date.now()
          for (const [reactor, allEmojis] of nextByReactor.entries()) {
            const prevSet = prevByReactor.get(reactor)
            const added = allEmojis.filter(e => !prevSet?.has(e))
            if (added.length === 0) continue
            const kept = allEmojis.filter(e => prevSet?.has(e))
            const orderedEmojis = [...added, ...kept]
            const addedSet = new Set(added)
            let latestReactionTs = 0
            for (const rec of rawReactions) {
              if (!addedSet.has(rec.emoji)) continue
              const matchesReactor = isRoom
                ? rec.sender === reactor ||
                  (existingRoom?.occupantIdToNick?.get(rec.sender) === reactor)
                : canonicalBareJid(rec.sender) === canonicalBareJid(reactor)
              if (matchesReactor && typeof rec.timestamp === 'number' && rec.timestamp > latestReactionTs) {
                latestReactionTs = rec.timestamp
              }
            }
            const isRecent =
              latestReactionTs <= 0 || nowMs - latestReactionTs <= LIVE_REACTION_MAX_AGE_MS
            const isLive = !isFromArchive && isRecent
            const eventTs = latestReactionTs > 0 ? new Date(latestReactionTs) : new Date()
            if (isRoom) {
              if (existingRoom && reactor === existingRoom.nickname) continue
              this.emitSDK('room:reactions', {
                roomJid: convJid,
                messageId: event.message.id,
                reactorNick: reactor,
                emojis: orderedEmojis,
                isLive,
                timestamp: eventTs,
              })
            } else {
              if (canonicalBareJid(reactor) === this.accountJid) continue
              this.emitSDK('chat:reactions', {
                conversationId: convJid,
                messageId: event.message.id,
                reactorJid: reactor,
                emojis: orderedEmojis,
                isLive,
                timestamp: eventTs,
              })
            }
          }
        }
        break
      }

      case 'mucModerated': {
        const roomJid = canonicalBareJid(event.room_jid)
        this.redactSavedEntriesForRetractedMessage(roomJid, {
          id: event.target_id,
          stanzaId: event.target_id,
        })
        break
      }

      case 'mucJoined': {
        const roomJid = canonicalBareJid(event.room_jid)
        const pending = this.pendingRoomJoins.get(roomJid)
        if (pending) {
          this.pendingRoomJoins.delete(roomJid)
          if (!pending.settled) {
            pending.settled = true
            pending.resolve()
          }
          // Auto-bookmark unbookmarked normal rooms with `autojoin: true` upon explicit user join
          // (and persist newly learned room passwords on existing bookmarks) so joined rooms stay
          // joined across refreshes and restarts without prompting "Join to participate" again.
          const joinedRoom = this.sdkStores.room.getState().getRoom(roomJid)
          const isQuickChat = Boolean(
            pending.isQuickChat || joinedRoom?.isQuickChat || roomJid.startsWith('quickchat-'),
          )
          if (this.connected && !isQuickChat && joinedRoom) {
            const acceptedPassword = pending.password
            const passwordIsNew = Boolean(acceptedPassword && acceptedPassword !== joinedRoom.password)
            if (!joinedRoom.isBookmarked) {
              void this.rooms
                .setBookmark(roomJid, {
                  name: joinedRoom.name || roomJid,
                  nick: event.nick,
                  autojoin: true,
                  ...(acceptedPassword ? { password: acceptedPassword } : {}),
                })
                .catch(() => {})
            } else if (passwordIsNew) {
              void this.rooms
                .setBookmark(roomJid, {
                  nick: event.nick,
                  password: acceptedPassword,
                })
                .catch(() => {})
            }
          }
        }
        this.roomReadMarkers.roomChanged(roomJid)
        if (this.sdkStores.room.getState().activeRoomJid === roomJid) {
          this.maybeAutoFetchActiveMam('room', roomJid)
        }
        break
      }

      case 'mucOccupantUpdated': {
        // Batched in `projectToSdkStores` (16ms); `wrapOccupantFlush` invokes
        // `roomReadMarkers.roomChanged(roomJid)` once per room per flush.
        break
      }

      case 'mucLeft': {
        const roomJid = canonicalBareJid(event.room_jid)
        const pending = this.pendingRoomJoins.get(roomJid)
        if (pending) {
          this.pendingRoomJoins.delete(roomJid)
          if (!pending.settled) {
            pending.settled = true
            pending.reject(new RoomJoinError(roomJid, 'cancel', 'cancel', 'Left room while joining'))
          }
        }
        this.roomReadMarkers.roomChanged(roomJid)
        break
      }

      case 'connectionChanged': {
        const mapped = mapCoreConnectionStatus(event.status)
        if (event.bound_jid) this.boundJid = event.bound_jid
        const wasConnected = this.connected
        this.connected = event.status.state === 'connected'
        if (
          this.connected &&
          this.bridge.kind === 'wasm-worker' &&
          this.accountJid &&
          event.fast_token?.token &&
          (this.rememberSession || hasFastToken(this.accountJid))
        ) {
          try {
            saveFastToken(this.accountJid, {
              mechanism: event.fast_token.mechanism || 'HT-SHA-256-NONE',
              token: event.fast_token.token,
              ...(event.fast_token.expiry ? { expiry: event.fast_token.expiry } : {}),
            })
            if (event.fast_token.userAgentId && typeof localStorage !== 'undefined') {
              localStorage.setItem('fluux:user-agent-id', event.fast_token.userAgentId)
            }
          } catch {
            // Ignore storage quota errors.
          }
        }
        if (this.connected && !wasConnected) {
          this.syncE2EEPluginRegistrationState(this.accountJid)
          this.syncPresenceActorConnectWithoutDispatch()
          this.emitAuthenticatedOnce(this.accountJid)
          this.emitE2EEReadyOnce()
          this.deferAdminCommandDiscovery()
          this.deferServerCapabilitiesAndPushDiscovery()
          this.profile.resumeAvatarRetries()
          this.deferBackgroundAvatarHydration()
          void this.hydrateSavedMessages()
          this.handleSavedStoreMutation()
          this.deferPinnedConversationsSync()
          const activeChat = this.sdkStores.chat.getState().activeConversationId
          if (activeChat) {
            this.maybeAutoFetchActiveMam('chat', activeChat)
          }
          const activeRoom = this.sdkStores.room.getState().activeRoomJid
          if (activeRoom) {
            this.maybeAutoFetchActiveMam('room', activeRoom)
          }
        } else if (!this.connected && wasConnected) {
          this.e2eeReadyEmittedForSession = false
          this.adminDiscoveryStartedForSession = false
          this.capabilitiesAndPushDiscoveredForSession = false
          if (event.status.state === 'disconnected') {
            this.authenticatedEmittedForSession = false
            this.pinnedHydratedForJid = null
            this.clearPinnedTimers()
            this.activeConversationMamQueried.clear()
            this.activeConversationMamInFlight.clear()
            this.rejectAllPendingRoomJoins('Disconnected')
            this.presenceActor.send({ type: 'DISCONNECT' })
          }
        }
        this.emitSDK('connection:status', {
          status: mapped.status === 'disconnected' ? 'offline' : mapped.status === 'verifying' ? 'online' : mapped.status,
          ...(mapped.error ? { error: mapped.error } : {}),
        })
        break
      }

      case 'rosterUpdated':
      case 'bookmarksUpdated': {
        this.deferBackgroundAvatarHydration()
        break
      }

      case 'serverCapabilitiesUpdated': {
        if (event.muc_service_jid) {
          this.mucServiceJid = event.muc_service_jid
        }
        break
      }

      case 'rawStanza': {
        const dir =
          event.direction === 'in' || event.direction === 'incoming'
            ? 'incoming'
            : 'outgoing'
        if (dir === 'incoming' && event.xml.includes(NS_CHAT_MARKERS) && event.xml.includes('displayed')) {
          try {
            this.observeIncomingRoomReadMarker(event.xml)
          } catch {
            // Ignore malformed room read markers.
          }
        }
        if (
          dir === 'incoming' &&
          (event.xml.includes('type="error"') || event.xml.includes("type='error'"))
        ) {
          if (event.xml.includes(NS_MUC_USER) && event.xml.includes('invite')) {
            try {
              this.observeIncomingInviteError(event.xml)
            } catch {
              // Ignore malformed invitation error stanzas.
            }
          }
        }
        if (dir === 'incoming' && event.xml.includes('urn:fluux:easter-egg:0')) {
          try {
            const root = parseXmlElement(event.xml)
            if (root?.localName === 'message') {
              const egg =
                firstDirectChild(root, 'easter-egg', 'urn:fluux:easter-egg:0') ??
                firstDirectChild(root, 'easter-egg')
              const animation = egg?.getAttribute('animation')?.trim()
              const from = root.getAttribute('from') ?? ''
              const msgType = root.getAttribute('type') ?? 'chat'
              if (animation && from) {
                if (msgType === 'groupchat') {
                  const slash = from.indexOf('/')
                  const roomJid = canonicalBareJid(slash >= 0 ? from.slice(0, slash) : from)
                  const senderNick = slash >= 0 ? from.slice(slash + 1) : ''
                  this.emitSDK('room:animation', { roomJid, animation, senderNick })
                } else {
                  const senderJid = canonicalBareJid(from)
                  this.emitSDK('chat:animation', {
                    conversationId: senderJid,
                    animation,
                    senderJid,
                  })
                }
              }
            }
          } catch {
            // Ignore malformed animation stanzas.
          }
        }
        for (const listener of [...this.stanzaListeners]) {
          try {
            listener(dir, event.xml)
          } catch {
            // Isolate raw stanza observer exceptions.
          }
        }
        break
      }
    }
  }
}

function attachmentHasEncryption(att?: FileAttachment): boolean {
  if (!att) return false
  return Boolean(
    att.encryption ||
      att.url.trim().toLowerCase().startsWith('aesgcm://') ||
      att.thumbnail?.encryption ||
      att.thumbnail?.uri?.trim().toLowerCase().startsWith('aesgcm://'),
  )
}

function attachmentIsFullyEncrypted(att: FileAttachment): boolean {
  const fileEncrypted = Boolean(
    att.encryption || att.url.trim().toLowerCase().startsWith('aesgcm://'),
  )
  const thumbEncrypted =
    !att.thumbnail ||
    Boolean(
      att.thumbnail.encryption ||
        att.thumbnail.uri?.trim().toLowerCase().startsWith('aesgcm://'),
    )
  return fileEncrypted && thumbEncrypted
}

/** Runtime type guard distinguishing Rust-Core-backed adapters from legacy JS `XMPPClient` instances. */
export function isCoreBridgeClientAdapter(client: unknown): client is CoreBridgeClientAdapter {
  return Boolean(
    client &&
      typeof client === 'object' &&
      (client as { isCoreBridgeAdapter?: unknown }).isCoreBridgeAdapter === true,
  )
}
