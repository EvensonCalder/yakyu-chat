// @scope.file sdk.core.modules.profile
// @hash sha256:df7b5006c222ee0b
// @ref default sdk.avatar.entity_state sha256:fd82181f5c418205
// @ref default sdk.avatar.persist_bytes sha256:6226fb432db29075
// @ref default sdk.avatar.retry sha256:cc7eb621e9f652f7
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.modules.pep_node sha256:d5cf519f33973d46
// @ref default sdk.utils.avatar_cache sha256:5cb3af3ed1bcba78
// @ref default sdk.utils.image_type sha256:5f6ab632f44f3f5e
// @ref default sdk.utils.unanswered_lookups sha256:4446376b64d6fce2
// @ref default sdk.utils.uuid sha256:b50b6d8792ea2067
// Manages user and room profiles across XEP-0084 PEP avatars, XEP-0054 vCard-temp metadata/avatars, XEP-0172 nicknames, private PEP appearance settings, and XEP-0077 password changes. Coordinates avatar blob caching, negative vCard caching, bounded retry scheduling, and session password adoption.

import { occupantAvatarKey, captureOccupantAvatar, snapshotOccupantAvatar, type AvatarVersion, type AvatarStateOwner } from '../../utils/avatarState'
import { xml } from '@xmpp/client'
import type { Element } from '@xmpp/client'
import { BaseModule, type ModuleDependencies } from './BaseModule'
import { PepNode, type PepCodec, type PepGetOptions, type PublishOptions } from './PepNode'
import { getBareJid, getLocalPart, getDomain, getResource } from '../jid'
import type { ProfileDetails } from '../types/roster'
import type { SDKEvents } from '../types'
import type { RoomOccupant } from '../types/room'
import { generateUUID } from '../../utils/uuid'
import {
  getCachedAvatar,
  getAvatarHash,
  cacheAvatar,
  saveAvatarHash,
  deleteAvatarHash,
  getAllAvatarHashes,
  tryGetAllAvatarHashes,
  saveRoomOccupantAvatarHash,
  getRoomOccupantAvatarHashes,
  seedRoomOccupantAvatarHashes,
  hasNoAvatar,
  hasNoAvatarForHash,
  markNoAvatar,
  clearNoAvatar,
  refreshAllBlobUrls,
  isPepForbiddenDomain,
  markPepForbiddenDomain,
  loadPepForbiddenDomains,
  type AvatarEntityType,
} from '../../utils/avatarCache'
import { RequestTimeoutError } from '../errors'
import { AVATAR_LOOKUP_TIMEOUT_MS, beginUnansweredLookup, clearUnansweredLookup, type UnansweredLookup } from '../../utils/unansweredLookups'
import { sniffImageMimeType } from '../../utils/imageType'
import {
  NS_NICK,
  NS_APPEARANCE,
  NS_VCARD_TEMP,
  NS_REGISTER,
  NS_AVATAR_METADATA,
  NS_AVATAR_DATA,
} from '../namespaces'

/**
 * Profile management module for user and room profiles.
 *
 * Handles profile-related operations including:
 * - XEP-0084: User Avatar (PEP-based avatars)
 * - XEP-0054: vCard-temp (legacy avatars for contacts and rooms)
 * - XEP-0172: User Nickname (PEP-based nicknames)
 * - XEP-0223: Private PEP storage (appearance settings)
 * - XEP-0077: In-Band Registration (password change)
 *
 * @remarks
 * Avatars are fetched via XEP-0084 PEP first, falling back to XEP-0054 vCard-temp.
 * Room avatars always use vCard-temp as MUC rooms don't support PEP.
 *
 * @example
 * ```typescript
 * declare const base64Data: string
 *
 * // Access via XMPPClient
 * client.profile.publishOwnAvatar(base64Data, 'image/png', 256, 256)
 * client.profile.publishOwnNickname('My Nickname')
 * client.profile.fetchOwnProfile()
 * client.profile.changePassword('newPassword')
 * ```
 *
 * @category Modules
 */
/** XEP-0172 and the appearance node each keep a single current value. */
const CURRENT_ITEM_ID = 'current'

type ProfileCompletion =
  | { event: 'connection:own-avatar'; payload: SDKEvents['connection:own-avatar']; accountJid: string | null }
  | { event: 'connection:own-profile'; payload: SDKEvents['connection:own-profile']; accountJid: string | null; replaceProfile?: boolean; hasPhoto?: boolean }
  | { event: 'contacts:avatar'; payload: SDKEvents['contacts:avatar']; restore?: boolean }
  | { event: 'room:occupant-avatar'; payload: SDKEvents['room:occupant-avatar']; realJid?: string }
  | { event: 'avatar:evidence'; payload: { jid: string; realJid?: string; hash?: string; stateJid?: string }; accountJid?: string }
  | { event: 'profile:photo'; payload: { jid: string } }

const PROFILE_REFRESH_MS = 5 * 60 * 1000
const VCARD_ABSENCE_TTL_MS = 24 * 60 * 60 * 1000

// Avatar lookups that time out or fail transiently are re-attempted from a
// single bounded timer. Without it a lookup whose cooldown has expired would
// wait for the contact to send another presence before being tried again.
const MAX_AVATAR_AUTO_RETRIES = 3
const MAX_PENDING_AVATAR_RETRIES = 200
const AVATAR_RETRY_CONCURRENCY = 3
const AVATAR_RETRY_FALLBACK_MS = 30_000
const AVATAR_RETRY_JITTER_MS = 250
const TRANSIENT_AVATAR_RETRY_MS = 5 * 60 * 1000
const OWN_AVATAR_RETRY_BASE_MS = 15_000
const RESTORE_MISSING_BLOB_DELAY_MS = 2_000

type AvatarRetryTask =
  | { kind: 'own'; retryAt: number; attempts: number }
  | { kind: 'contact'; jid: string; hash: string; retryAt: number; attempts: number }
  | { kind: 'contact-metadata'; jid: string; retryAt: number; attempts: number }
  | { kind: 'contact-vcard'; jid: string; retryAt: number; attempts: number }
  | { kind: 'room'; roomJid: string; hash?: string; retryAt: number; attempts: number }
  | { kind: 'occupant'; roomJid: string; nick: string; hash: string; realJid?: string; occupantId?: string; retryAt: number; attempts: number }

type AvatarRetryDraft = AvatarRetryTask extends infer T ? T extends unknown ? Omit<T, 'attempts'> : never : never

type AnnouncedAvatarOutcome =
  | { status: 'ok'; url: string }
  | { status: 'retry'; retryAt: number }
  | { status: 'definitive' }
  | { status: 'skip' }

function lookupRetryAt(lookup: UnansweredLookup): number {
  const next = lookup.nextRetryAt?.() ?? (Date.now() + AVATAR_RETRY_FALLBACK_MS)
  return Math.max(Date.now() + 1_000, next + AVATAR_RETRY_JITTER_MS)
}

function isDefinitiveVCardError(error: unknown): boolean {
  // iqCaller exposes the error stanza's condition. Free-form error text is
  // not a server response and cannot justify a durable negative cache entry.
  const condition = (error as { condition?: unknown } | null)?.condition
  return condition === 'service-unavailable' || condition === 'feature-not-implemented'
    || condition === 'item-not-found'
}

interface CachedProfileDetails {
  promise: Promise<ProfileDetails | null>
  expiresAt: number
  negative?: boolean
  negativeInvalidated?: boolean
  occupant?: RoomOccupant
}

/** What the appearance node stores. `mode` is required; the rest are optional. */
export interface AppearanceSettings {
  mode: string
  themeId?: string
  fontSize?: number
  accentPreset?: string
}

/** XEP-0223 private storage: owner-only, retained across sessions. */
const APPEARANCE_NODE_OPTIONS: PublishOptions = {
  persistItems: true,
  accessModel: 'whitelist',
}

/** XEP-0084 avatar nodes: public/open so federated clients can always fetch avatars. */
const AVATAR_NODE_OPTIONS: PublishOptions = {
  persistItems: true,
  accessModel: 'open',
}

function decodeBase64ToBytes(base64: string): Uint8Array {
  const clean = base64.replace(/\s+/g, '')
  const binary = atob(clean)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i)
  }
  return bytes
}

function sha1Fallback(data: Uint8Array): string {
  const len = data.length
  const bitLen = len * 8
  const paddedLen = Math.ceil((len + 9) / 64) * 64
  const buf = new Uint8Array(paddedLen)
  buf.set(data)
  buf[len] = 0x80
  const view = new DataView(buf.buffer)
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false)
  view.setUint32(paddedLen - 4, bitLen >>> 0, false)

  let h0 = 0x67452301
  let h1 = 0xefcdab89
  let h2 = 0x98badcfe
  let h3 = 0x10325476
  let h4 = 0xc3d2e1f0
  const w = new Uint32Array(80)

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4, false)
    for (let i = 16; i < 80; i++) {
      const n = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]
      w[i] = ((n << 1) | (n >>> 31)) >>> 0
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4
    for (let i = 0; i < 80; i++) {
      let f: number
      let k: number
      if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999 }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1 }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc }
      else { f = b ^ c ^ d; k = 0xca62c1d6 }
      const temp = ((((a << 5) | (a >>> 27)) >>> 0) + f + e + k + w[i]) >>> 0
      e = d; d = c; c = ((b << 30) | (b >>> 2)) >>> 0; b = a; a = temp
    }
    h0 = (h0 + a) >>> 0
    h1 = (h1 + b) >>> 0
    h2 = (h2 + c) >>> 0
    h3 = (h3 + d) >>> 0
    h4 = (h4 + e) >>> 0
  }
  return [h0, h1, h2, h3, h4].map(v => v.toString(16).padStart(8, '0')).join('')
}

async function computeAvatarSha1AndBytes(base64Data: string): Promise<{ hash: string; bytes: number }> {
  const raw = decodeBase64ToBytes(base64Data)
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const digest = await crypto.subtle.digest('SHA-1', raw as BufferSource)
    const hash = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('')
    return { hash, bytes: raw.length }
  }
  return { hash: sha1Fallback(raw), bytes: raw.length }
}

const appearanceCodec: PepCodec<AppearanceSettings> = {
  encode: (settings) => {
    const children = [xml('mode', {}, settings.mode)]
    if (settings.themeId) children.push(xml('themeId', {}, settings.themeId))
    if (settings.fontSize != null) children.push(xml('fontSize', {}, String(settings.fontSize)))
    if (settings.accentPreset) children.push(xml('accentPreset', {}, settings.accentPreset))
    return xml('appearance', { xmlns: NS_APPEARANCE }, ...children)
  },
  decode: (item) => {
    const appearance = item.getChild('appearance', NS_APPEARANCE)
    if (!appearance) return undefined
    // Appearance items published before the first public release name this
    // element `theme`. Both spellings are read so an upgrade keeps the user's
    // choice; publishing only ever writes `mode`.
    const mode = appearance.getChildText('mode') || appearance.getChildText('theme')
    if (!mode) return undefined
    const settings: AppearanceSettings = { mode }
    const themeId = appearance.getChildText('themeId')
    if (themeId) settings.themeId = themeId
    const fontSize = appearance.getChildText('fontSize')
    if (fontSize) settings.fontSize = Number(fontSize)
    const accentPreset = appearance.getChildText('accentPreset')
    if (accentPreset) settings.accentPreset = accentPreset
    return settings
  },
}

/** XEP-0084 data node: base64 payload keyed by the avatar's SHA-1. */
const avatarDataCodec: PepCodec<string> = {
  encode: (data) => xml('data', { xmlns: NS_AVATAR_DATA }, data),
  decode: (item) => item.getChild('data', NS_AVATAR_DATA)?.text() || undefined,
}

/** What XEP-0084's `<info/>` carries about the current avatar. */
export interface AvatarMetadata {
  /** SHA-1 of the image, and the item id on the data node. */
  hash: string
  mimeType?: string
  bytes?: number
}

/**
 * XEP-0084 metadata node.
 *
 * `null` is the published state "no avatar", which the XEP spells as a
 * `<metadata/>` with no `<info/>` (§4.2) rather than as an absent item. It is a
 * VALUE here because it is one on the wire: peers read it to drop the avatar
 * they hold. `undefined` stays reserved for an item that does not parse.
 */
const avatarMetadataCodec: PepCodec<AvatarMetadata | null> = {
  encode: (meta) => xml('metadata', { xmlns: NS_AVATAR_METADATA },
    ...(meta === null ? [] : [xml('info', {
      id: meta.hash,
      ...(meta.mimeType ? { type: meta.mimeType } : {}),
      ...(meta.bytes === undefined ? {} : { bytes: String(meta.bytes) }),
    })]),
  ),
  decode: (item) => {
    const metadata = item.getChild('metadata', NS_AVATAR_METADATA)
    if (!metadata) return undefined
    const info = metadata.getChild('info')
    if (!info) return null
    const hash = info.attrs.id
    if (!hash) return undefined
    const bytes = Number(info.attrs.bytes)
    return {
      hash,
      ...(info.attrs.type ? { mimeType: info.attrs.type } : {}),
      ...(Number.isFinite(bytes) && info.attrs.bytes ? { bytes } : {}),
    }
  },
}

/** Payload is the bare `<nick/>` text; the node carries no publish-options. */
const nickCodec: PepCodec<string> = {
  encode: (nickname) => xml('nick', { xmlns: NS_NICK }, nickname),
  decode: (item) => item.getChild('nick', NS_NICK)?.text() || undefined,
}

export class Profile extends BaseModule {
  private readonly nickNode: PepNode<string>
  private readonly appearanceNode: PepNode<AppearanceSettings>
  private readonly avatarDataNode: PepNode<string>
  private readonly avatarMetadataNode: PepNode<AvatarMetadata | null>
  private readonly profileDetailsCache = new Map<string, CachedProfileDetails>()
  private profileCacheAccount: string | null = null
  private readonly pendingAvatarRetries = new Map<string, AvatarRetryTask>()
  private readonly inFlightAvatarRetries = new Map<string, AvatarRetryTask>()
  private avatarRetryTimer: ReturnType<typeof setTimeout> | null = null
  private avatarRetryDraining = false

  constructor(deps: ModuleDependencies) {
    super(deps)
    this.nickNode = new PepNode(deps, NS_NICK, nickCodec)
    this.appearanceNode = new PepNode(deps, NS_APPEARANCE, appearanceCodec, APPEARANCE_NODE_OPTIONS)
    this.avatarDataNode = new PepNode(deps, NS_AVATAR_DATA, avatarDataCodec, AVATAR_NODE_OPTIONS)
    this.avatarMetadataNode = new PepNode(deps, NS_AVATAR_METADATA, avatarMetadataCodec, AVATAR_NODE_OPTIONS)
  }

  /**
   * Read a contact's XEP-0084 node, honouring what their server has already
   * told us.
   *
   * A deployment that refuses PEP avatar reads refuses them for every contact it
   * hosts, so the refusal is remembered per DOMAIN and skipped from then on.
   * Only a REFUSAL is remembered: a timeout says nothing about policy, and
   * treating one as a refusal would strand every contact on that domain at the
   * vCard fallback for the rest of the session.
   *
   * Returns an empty array for every non-answer, because the caller's response
   * is the same either way — fall back to vCard.
   */
  private async readContactAvatarNode<T>(
    node: PepNode<T, unknown>,
    contactBareJid: string,
    options: PepGetOptions = {},
  ): Promise<T[]> {
    const contactDomain = getDomain(contactBareJid)
    if (isPepForbiddenDomain(contactDomain)) return []

    const result = await node.get({ ...options, jid: contactBareJid })
    if (result.status === 'refused') {
      markPepForbiddenDomain(contactDomain).catch(() => {})
      return []
    }
    return result.status === 'ok' ? result.items : []
  }

  private avatarReadNode<T>(namespace: string, codec: PepCodec<T>, lookup: UnansweredLookup): PepNode<T> {
    return new PepNode({ ...this.deps, sendIQ: iq => lookup.read(() => this.deps.sendIQ(iq, AVATAR_LOOKUP_TIMEOUT_MS), iq.attrs.to) }, namespace, codec)
  }

  // ---------------------------------------------------------------------------
  // Bounded avatar retry scheduling
  // ---------------------------------------------------------------------------

  private avatarRetryAttempts(key: string): number {
    return (this.pendingAvatarRetries.get(key) ?? this.inFlightAvatarRetries.get(key))?.attempts ?? 0
  }

  private clearAvatarRetry(key: string): void {
    this.pendingAvatarRetries.delete(key)
    if (this.pendingAvatarRetries.size === 0 && this.avatarRetryTimer) {
      clearTimeout(this.avatarRetryTimer)
      this.avatarRetryTimer = null
    }
  }

  private scheduleAvatarRetry(key: string, task: AvatarRetryDraft, incrementAttempt = true): void {
    const existing = this.pendingAvatarRetries.get(key) ?? this.inFlightAvatarRetries.get(key)
    const sameLineage = existing !== undefined
      && existing.kind === task.kind
      && (('hash' in existing ? existing.hash : undefined) === ('hash' in task ? task.hash : undefined))
    const previous = sameLineage ? existing.attempts : 0
    const attempts = incrementAttempt ? previous + 1 : previous
    if (attempts > MAX_AVATAR_AUTO_RETRIES) {
      this.pendingAvatarRetries.delete(key)
      this.armAvatarRetryTimer()
      return
    }
    if (!this.pendingAvatarRetries.has(key) && this.pendingAvatarRetries.size >= MAX_PENDING_AVATAR_RETRIES) {
      const oldest = this.pendingAvatarRetries.keys().next().value
      if (oldest !== undefined) this.pendingAvatarRetries.delete(oldest)
    }
    this.pendingAvatarRetries.set(key, { ...task, attempts } as AvatarRetryTask)
    this.armAvatarRetryTimer()
  }

  private armAvatarRetryTimer(): void {
    if (this.avatarRetryTimer) {
      clearTimeout(this.avatarRetryTimer)
      this.avatarRetryTimer = null
    }
    if (this.pendingAvatarRetries.size === 0 || this.avatarRetryDraining || !this.deps.getXmpp()) return
    let next = Number.POSITIVE_INFINITY
    for (const task of this.pendingAvatarRetries.values()) next = Math.min(next, task.retryAt)
    const timer = setTimeout(() => {
      this.avatarRetryTimer = null
      void this.drainPendingAvatarRetries()
    }, Math.max(0, next - Date.now()))
    ;(timer as { unref?: () => void }).unref?.()
    this.avatarRetryTimer = timer
  }

  // @scope.begin sdk.avatar.retry kind=method
  // @hash sha256:cc7eb621e9f652f7
  // @implements spec.avatar sha256:fd553c19dd13d6db
  // @ref default sdk.avatar.entity_state sha256:fd82181f5c418205
  // @ref default sdk.core.modules.profile sha256:df7b5006c222ee0b
  // Recheck the current entity before retrying a lookup for a captured avatar.
  private async runAvatarRetry(task: AvatarRetryTask): Promise<void> {
    const stores = this.deps.stores
    switch (task.kind) {
      case 'own':
        await this.fetchOwnAvatar()
        return
      case 'contact': {
        const contact = stores?.roster.getContact(task.jid)
        if (contact?.avatarHash && contact.avatarHash !== task.hash) return
        if (contact?.avatar && contact.avatarHash === task.hash && !contact.avatar.startsWith('blob:')) return
        await this.fetchAvatarData(task.jid, task.hash, this.avatarState.snapshot()(task.jid, task.hash))
        return
      }
      case 'contact-metadata':
        if (stores?.roster.getContact(task.jid)?.avatar) return
        await this.fetchContactAvatarMetadata(task.jid)
        return
      case 'contact-vcard':
        if (stores?.roster.getContact(task.jid)?.avatar) return
        await this.fetchVCardAvatar(task.jid)
        return
      case 'room': {
        const room = stores?.room.getRoom(task.roomJid)
        if (!room) return
        if (room.avatar && (!task.hash || room.avatarHash === task.hash)) return
        await this.fetchRoomAvatar(task.roomJid, task.hash ?? room.avatarHash)
        return
      }
      case 'occupant': {
        const room = stores?.room.getRoom(task.roomJid)
        if (!room?.joined) return
        const nick = room.occupants.get(task.nick) ? task.nick
          : task.occupantId ? room.occupantIdToNick?.get(task.occupantId) : undefined
        const occupant = nick ? room.occupants.get(nick) : undefined
        if (!occupant || occupant.avatar || occupant.avatarHash !== task.hash) return
        const realJid = task.realJid ?? occupant.jid
        const occupantId = task.occupantId ?? occupant.occupantId
        await this.fetchOccupantAvatar(
          task.roomJid, occupant.nick, task.hash, realJid, occupantId,
          snapshotOccupantAvatar(this.avatarState.snapshot(), task.roomJid, occupant.nick, task.hash, realJid, occupantId),
        )
        return
      }
    }
  }

  // @scope.end sdk.avatar.retry

  private async drainPendingAvatarRetries(): Promise<void> {
    if (this.avatarRetryDraining || this.pendingAvatarRetries.size === 0 || !this.deps.getXmpp()) return
    this.avatarRetryDraining = true
    const batch: Array<[string, AvatarRetryTask]> = []
    try {
      const now = Date.now()
      for (const [key, task] of this.pendingAvatarRetries) {
        if (task.retryAt > now) continue
        batch.push([key, task])
        if (batch.length >= AVATAR_RETRY_CONCURRENCY) break
      }
      for (const [key, task] of batch) {
        this.pendingAvatarRetries.delete(key)
        this.inFlightAvatarRetries.set(key, task)
      }
      await Promise.allSettled(batch.map(([, task]) => this.runAvatarRetry(task)))
    } finally {
      for (const [key] of batch) this.inFlightAvatarRetries.delete(key)
      this.avatarRetryDraining = false
      this.armAvatarRetryTimer()
    }
  }

  /** Stop the retry timer while the stream is down; queued retries are kept. */
  pausePendingAvatarRetries(): void {
    if (this.avatarRetryTimer) {
      clearTimeout(this.avatarRetryTimer)
      this.avatarRetryTimer = null
    }
  }

  /** The stream is usable again: give stalled retries a fresh budget and re-arm. */
  resumeAvatarRetries(): void {
    const now = Date.now()
    for (const [key, task] of this.pendingAvatarRetries) {
      if (task.retryAt <= now) this.pendingAvatarRetries.set(key, { ...task, attempts: 0 })
    }
    this.armAvatarRetryTimer()
  }

  /** Drop every queued retry (session ended or client destroyed). */
  cancelPendingAvatarRetries(): void {
    if (this.avatarRetryTimer) {
      clearTimeout(this.avatarRetryTimer)
      this.avatarRetryTimer = null
    }
    this.pendingAvatarRetries.clear()
    this.inFlightAvatarRetries.clear()
  }

  // Note: PubSub events are now handled by the PubSub module.
  // Profile module focuses on outgoing operations (publish avatar, set nickname)
  // and data fetching (fetchAvatarData, fetchVCardAvatar, fetchRoomAvatar).


  /**
   * Fetch avatar data from PEP (XEP-0084) or VCard (XEP-0054).
   *
   * @param acceptedVersion - Recovery must carry the owner's accepted snapshot;
   *   omitting it admits the supplied hash as an announcement.
   */
  async fetchAvatarData(jid: string, hash: string, acceptedVersion?: AvatarVersion): Promise<void> {
    const bareJid = getBareJid(jid)
    const version = acceptedVersion ?? this.avatarState.capture(bareJid, hash)
    if (!version.current()) return
    await this.clearVCardNegativeCache(bareJid, undefined, hash)
    if (!version.current()) return
    const key = `contact:${bareJid}`
    let avatarUrl = await getCachedAvatar(hash)
    if (!version.current()) return
    if (!avatarUrl) {
      const outcome = await this.lookUpAnnouncedAvatar(bareJid, hash, 'contact', version)
      if (outcome.status === 'retry') this.scheduleAvatarRetry(key, { kind: 'contact', jid: bareJid, hash, retryAt: outcome.retryAt })
      else if (outcome.status === 'definitive') this.clearAvatarRetry(key)
      else if (outcome.status === 'ok') avatarUrl = outcome.url
    }
    if (avatarUrl) {
      this.clearAvatarRetry(key)
      await this.updateAvatar(bareJid, avatarUrl, hash, version)
    }
  }

  private async lookUpAnnouncedAvatar(
    jid: string,
    hash: string,
    kind: AvatarEntityType,
    version: AvatarVersion,
  ): Promise<AnnouncedAvatarOutcome> {
    const lookup = await beginUnansweredLookup(version.jid, hash, version)
    if (!version.current()) return { status: 'skip' }
    if (!lookup.allowed()) return { status: 'retry', retryAt: lookupRetryAt(lookup) }
    if (await hasNoAvatarForHash(version.jid, hash) || !version.current()) return { status: 'skip' }

    if (kind === 'contact') {
      const data = (await this.readContactAvatarNode(this.avatarReadNode(NS_AVATAR_DATA, avatarDataCodec, lookup), jid, { itemId: hash }))[0]
      if (!version.current()) return { status: 'skip' }
      if (data) {
        const avatarUrl = await cacheAvatar(hash, data, sniffImageMimeType(data) ?? 'image/png')
        if (!version.positive()) return { status: 'skip' }
        await lookup.answered()
        return version.current() ? { status: 'ok', url: avatarUrl } : { status: 'skip' }
      }
    }
    try {
      const iq = xml('iq', { type: 'get', to: jid, id: `vcard_${generateUUID()}` },
        xml('vCard', { xmlns: NS_VCARD_TEMP }))
      const vcard = (await lookup.read(() => this.deps.sendIQ(iq, AVATAR_LOOKUP_TIMEOUT_MS), iq.attrs.to)).getChild('vCard', NS_VCARD_TEMP)
      await lookup.answered()
      if (!version.current()) return { status: 'skip' }
      const photo = vcard?.getChild('PHOTO')
      const binval = photo?.getChildText('BINVAL')
      if (binval) {
        const avatar = await cacheAvatar(hash, binval.replace(/\s/g, ''), photo?.getChildText('TYPE') || 'image/png')
        if (!version.positive()) return { status: 'skip' }
        return version.current() ? { status: 'ok', url: avatar } : { status: 'skip' }
      }
      await markNoAvatar(version.jid, kind, 'definitive', version, hash)
      if (vcard && kind === 'contact' && version.jid === jid && version.current()) {
        await this.updateAvatar(jid, null, null, version.absence())
      }
      return { status: 'definitive' }
    } catch (error) {
      if (error instanceof RequestTimeoutError) return { status: 'retry', retryAt: lookupRetryAt(lookup) }
      if (isDefinitiveVCardError(error)) {
        await lookup.answered()
        await markNoAvatar(version.jid, kind, 'definitive', version, hash)
        return { status: 'definitive' }
      }
      await markNoAvatar(version.jid, kind, 'transient', version, hash)
      return { status: 'retry', retryAt: Date.now() + TRANSIENT_AVATAR_RETRY_MS + AVATAR_RETRY_JITTER_MS }
    }
  }

  /**
   * Fetch a contact's avatar metadata from XEP-0084 PEP.
   *
   * This is used when a contact's presence has an empty <photo/> element
   * in XEP-0153 (vcard-temp:x:update), indicating they may use XEP-0084
   * PEP-based avatars instead. Clients like Conversations use XEP-0084.
   *
   * @param jid - The contact's JID
   * @returns The avatar hash if found, null otherwise
   */
  async fetchContactAvatarMetadata(jid: string): Promise<string | null> {
    const bareJid = getBareJid(jid)
    const version = this.avatarState.capture(bareJid)
    const lookup = await beginUnansweredLookup(bareJid, undefined, version)
    if (!lookup.allowed()) {
      if (version.current()) this.scheduleAvatarRetry(`contact:${bareJid}`, { kind: 'contact-metadata', jid: bareJid, retryAt: lookupRetryAt(lookup) })
      return null
    }

    // Both confirmed absence and transient backoff suppress this query.
    if (await hasNoAvatar(bareJid) || !version.current()) {
      return null
    }

    // `null` is the contact stating they have no avatar; both it and an
    // unreadable node fall through to vCard.
    const hash = (await this.readContactAvatarNode(
      this.avatarReadNode(NS_AVATAR_METADATA, avatarMetadataCodec, lookup), bareJid, { maxItems: 1 },
    ))[0]?.hash

    if (!version.current()) return null
    if (!hash) {
      // No avatar via XEP-0084, or the server would not say — either way, fall
      // back to vCard-temp (XEP-0054).
      await this.fetchVCardAvatarForVersion(bareJid, version, lookup, 'contact-metadata')
      return null
    }

    await this.fetchAvatarData(bareJid, hash)
    return hash
  }

  private lastExplicitAvatarRefresh = new Map<string, number>()

  /**
   * Proactively refresh a contact's avatar from the server on explicit user
   * interaction (e.g. clicking their avatar to enlarge or opening their profile).
   * Clears any negative-absence cache entry first so newly uploaded avatars are
   * discovered immediately even when no PEP notification arrived. Throttled per
   * JID unless `force` is true.
   */
  async refreshContactAvatar(
    jid: string,
    options?: { force?: boolean; minIntervalMs?: number },
  ): Promise<string | null> {
    const bareJid = getBareJid(jid)
    if (!bareJid) return null
    const now = Date.now()
    const minIntervalMs = options?.minIntervalMs ?? 15_000
    const last = this.lastExplicitAvatarRefresh.get(bareJid) ?? 0
    if (!options?.force && now - last < minIntervalMs) return null
    this.lastExplicitAvatarRefresh.set(bareJid, now)
    const version = this.avatarState.capture(bareJid)
    await clearNoAvatar(bareJid, version).catch(() => {})
    return this.fetchContactAvatarMetadata(bareJid)
  }

  /**
   * Fetch the descriptive fields a JID publishes about itself.
   *
   * Carried over XEP-0054 vcard-temp. For a room occupant in an anonymous
   * room, pass the full occupant JID (room@conf/nick).
   * Concurrent reads share one query. Results and failures are cached in memory:
   * five minutes for populated profiles or ambiguous failures, 24 hours for
   * empty profiles or explicit absence. An avatar announcement invalidates negative
   * profile results.
   * All outcomes are memory-only, including definitive absence: the first read
   * after an application restart queries the server again.
   *
   * @param jid - The bare JID or full occupant JID to query
   * @returns The fields the server returned, or null if the query failed
   */
  async fetchProfileDetails(jid: string): Promise<ProfileDetails | null> {
    const account = this.deps.getCurrentJid()
    const bareAccount = account ? getBareJid(account) : null
    if (this.profileCacheAccount !== bareAccount) {
      this.profileDetailsCache.clear()
      this.profileCacheAccount = bareAccount
    }
    for (const [key, entry] of this.profileDetailsCache) {
      if (entry.expiresAt <= Date.now()) this.profileDetailsCache.delete(key)
    }
    // The full occupant JID is the query target; different nicks are not the room.
    let entry = this.profileDetailsCache.get(jid)
    if (entry && !this.isProfileOccupantCurrent(jid, entry)) {
      this.profileDetailsCache.delete(jid)
      entry = undefined
    }
    if (!entry) {
      const pending: CachedProfileDetails = {
        expiresAt: Infinity,
        occupant: this.getProfileOccupant(jid),
        promise: this.queryProfileDetails(jid).then(({ details, ttlMs }) => {
          pending.expiresAt = Date.now() + ttlMs
          pending.negative = details === null
          if (pending.negative && pending.negativeInvalidated && this.profileDetailsCache.get(jid) === pending) {
            this.profileDetailsCache.delete(jid)
          }
          return details
        }),
      }
      this.profileDetailsCache.set(jid, pending)
      entry = pending
    }
    const details = await entry.promise
    if (this.profileDetailsCache.get(jid) !== entry || !this.isProfileOccupantCurrent(jid, entry)) return null
    return details ? { ...details } : null
  }

  private async queryProfileDetails(jid: string): Promise<{ details: ProfileDetails | null; ttlMs: number }> {
    const version = this.avatarState.capture(jid)
    const iq = xml('iq', { type: 'get', to: jid, id: `vcard_${generateUUID()}` },
      xml('vCard', { xmlns: NS_VCARD_TEMP })
    )

    try {
      const result = await this.deps.sendIQ(iq)
      const vcard = result.getChild('vCard', NS_VCARD_TEMP)
      if (!vcard) return { details: null, ttlMs: VCARD_ABSENCE_TTL_MS }

      if (vcard.getChild('PHOTO')?.getChildText('BINVAL')) {
        await this.completeProfileUpdate({ event: 'profile:photo', payload: { jid } }, version)
      }

      const fullName = vcard.getChildText('FN') || undefined
      const org = vcard.getChild('ORG')?.getChildText('ORGNAME') || undefined
      const email = vcard.getChild('EMAIL')?.getChildText('USERID') || undefined
      const adr = vcard.getChild('ADR')
      const country = adr?.getChildText('CTRY') || undefined

      // Return null if no fields were found
      if (!fullName && !org && !email && !country) return { details: null, ttlMs: VCARD_ABSENCE_TTL_MS }

      return { details: { fullName, org, email, country }, ttlMs: PROFILE_REFRESH_MS }
    } catch (error) {
      return { details: null, ttlMs: isDefinitiveVCardError(error) ? VCARD_ABSENCE_TTL_MS : PROFILE_REFRESH_MS }
    }
  }

  /**
   * Record positive avatar evidence for a JID, lifting the negatives it overrides.
   *
   * @param hash - The announced avatar hash. A negative recorded for this same
   *   hash already answers the announcement and is kept.
   */
  async clearVCardNegativeCache(jid: string, realJid?: string, hash?: string, stateJid?: string): Promise<void> {
    const identities = [...new Set([jid, ...(realJid ? [getBareJid(realJid)] : []), ...(stateJid ? [stateJid] : [])])]
    const versions = identities.map(identity => hash === undefined ? this.avatarState.invalidate(identity) : this.avatarState.capture(identity, hash))
    for (const identity of identities) this.invalidateNegativeProfile(identity)
    await Promise.all(versions.map(version => this.clearAvatarNegatives(version, hash)))
  }

  private invalidateNegativeProfile(jid: string): void {
    const entry = this.profileDetailsCache.get(jid)
    if (entry?.negative) this.profileDetailsCache.delete(jid)
    else if (entry && entry.negative === undefined) entry.negativeInvalidated = true
  }

  private async clearAvatarNegatives(version: AvatarVersion, announcedHash?: string): Promise<void> {
    await clearUnansweredLookup(version.jid, announcedHash, version)
    if (!version.current()) return
    const keep = announcedHash && await hasNoAvatarForHash(version.jid, announcedHash)
    if (!keep) await clearNoAvatar(version.jid, version)
  }

  private async completeProfileUpdate(update: ProfileCompletion, version?: AvatarVersion): Promise<boolean> {
    const currentJid = this.deps.getCurrentJid()
    if ('accountJid' in update && update.accountJid !== (currentJid ? getBareJid(currentJid) : null)) return false
    if (update.event === 'connection:own-profile') {
      const jid = update.accountJid
      if (!jid) return false
      if (update.replaceProfile) this.profileDetailsCache.delete(jid)
      const photoVersion = version ?? this.avatarState.capture(jid)
      if (update.hasPhoto && photoVersion.positive()) {
        this.invalidateNegativeProfile(jid)
        await this.clearAvatarNegatives(photoVersion)
      }
      const account = this.deps.getCurrentJid()
      if (jid !== (account ? getBareJid(account) : null)) return false
      this.deps.emitSDK(update.event, update.payload)
      return true
    }
    if (version && !version.current()) return false
    if (update.event === 'avatar:evidence') {
      await this.clearVCardNegativeCache(update.payload.jid, update.payload.realJid, update.payload.hash, update.payload.stateJid)
      return true
    }
    const jid = update.event === 'contacts:avatar' ? getBareJid(update.payload.jid)
      : update.event === 'room:occupant-avatar' ? this.getOccupantAvatarStateKey(update.payload.roomJid, update.payload.nick ?? '', update.realJid, update.payload.occupantId)
      : update.event === 'profile:photo' ? update.payload.jid : update.accountJid
    if (!jid) return false
    version ??= this.avatarState.capture(jid)
    if (update.event === 'contacts:avatar' && update.restore && await getAvatarHash(jid) !== update.payload.avatarHash) return false
    if (!version.current()) return false
    if (update.event === 'contacts:avatar' && update.payload.avatar === null && !update.payload.avatarHash
      || update.event === 'connection:own-avatar' && update.payload.avatar === null && !update.payload.hash) {
      version.apply(() => this.deps.emitSDK(update.event, update.payload))
      await deleteAvatarHash(jid, version)
      return true
    }
    const identities = [jid]
    if (update.event === 'room:occupant-avatar') {
      const { roomJid, nick, occupantId } = update.payload
      await this.deps.waitForRoomOccupants?.(roomJid)
      if (!version.current()) return false
      const occupant = nick ? this.deps.stores?.room.getRoom(roomJid)?.occupants.get(nick) : undefined
      const sameOccupant = !occupantId || !occupant?.occupantId || occupantId === occupant.occupantId
      if (nick && sameOccupant) {
        identities.push(`${roomJid}/${nick}`)
        const realJid = update.realJid ?? occupant?.jid
        if (realJid) identities.push(getBareJid(realJid))
      } else if (update.realJid) identities.push(getBareJid(update.realJid))
    }
    const positive = update.event === 'profile:photo' || (update.event === 'connection:own-avatar'
      ? Boolean(update.payload.avatar || update.payload.hash) : Boolean(update.payload.avatar || update.payload.avatarHash))
    if (positive && !version.positive()) return false
    if (positive) {
      for (const identity of new Set(identities)) {
        if (update.event !== 'profile:photo') this.invalidateNegativeProfile(identity)
        const identityVersion = identity === jid ? version : this.avatarState.capture(identity)
        if (!identityVersion.positive()) return false
        await this.clearAvatarNegatives(identityVersion)
        if (!version.current()) return false
      }
    }
    if (!version.current()) return false
    if (update.event === 'contacts:avatar' && update.payload.avatar && update.payload.avatarHash) {
      await saveAvatarHash(jid, update.payload.avatarHash!, 'contact', version)
    }
    if (update.event === 'connection:own-avatar' && update.payload.avatar && update.payload.hash) {
      await saveAvatarHash(jid, update.payload.hash!, 'contact', version)
    }
    if (update.event === 'room:occupant-avatar' && update.payload.avatarHash && update.payload.occupantId) {
      await saveRoomOccupantAvatarHash(update.payload.roomJid, update.payload.occupantId!, update.payload.avatarHash!, version)
    }
    return update.event === 'profile:photo' ? version.current() : version.apply(() => this.deps.emitSDK(update.event, update.payload))
  }

  invalidateOccupantProfiles(roomJid: string, nick?: string): void {
    if (nick !== undefined) {
      const occupantJid = `${roomJid}/${nick}`
      this.profileDetailsCache.delete(occupantJid)
      const version = this.avatarState.invalidate(occupantJid)
      this.clearAvatarNegatives(version).catch(() => {})
    } else {
      for (const jid of this.profileDetailsCache.keys()) {
        if (jid.startsWith(`${roomJid}/`)) this.profileDetailsCache.delete(jid)
      }
    }
  }

  private getProfileOccupant(jid: string): RoomOccupant | undefined {
    const nick = getResource(jid)
    return nick ? this.getRoomWithOccupants(getBareJid(jid))?.occupants.get(nick) : undefined
  }

  private isProfileOccupantCurrent(jid: string, entry: CachedProfileDetails): boolean {
    const occupant = this.getProfileOccupant(jid)
    return Boolean(occupant) === Boolean(entry.occupant)
      && occupant?.occupantId === entry.occupant?.occupantId
      && occupant?.jid === entry.occupant?.jid
  }

  async fetchVCardAvatar(jid: string): Promise<void> {
    const bareJid = getBareJid(jid)
    const version = this.avatarState.capture(bareJid)
    await this.fetchVCardAvatarForVersion(bareJid, version)
  }

  private async fetchVCardAvatarForVersion(
    bareJid: string,
    version: AvatarVersion,
    fallback?: UnansweredLookup,
    retryKind: 'contact-vcard' | 'contact-metadata' = 'contact-vcard',
  ): Promise<void> {
    const key = `contact:${bareJid}`
    const lookup = fallback ?? await beginUnansweredLookup(bareJid, undefined, version)
    if (!version.current()) return
    if (!fallback && !lookup.allowed()) {
      this.scheduleAvatarRetry(key, { kind: retryKind, jid: bareJid, retryAt: lookupRetryAt(lookup) })
      return
    }
    if (await hasNoAvatar(bareJid) || !version.current()) return
    const iq = xml('iq', { type: 'get', to: bareJid, id: `vcard_${generateUUID()}` }, xml('vCard', { xmlns: NS_VCARD_TEMP }))
    try {
      const result = await lookup.read(() => this.deps.sendIQ(iq, AVATAR_LOOKUP_TIMEOUT_MS), iq.attrs.to)
      await lookup.answered()
      if (!version.current()) return
      this.clearAvatarRetry(key)
      const vcard = result.getChild('vCard', NS_VCARD_TEMP)
      const photo = vcard?.getChild('PHOTO')
      const binval = photo?.getChildText('BINVAL')
      const type = photo?.getChildText('TYPE') || 'image/png'
      if (binval) {
        await this.updateAvatar(bareJid, `data:${type};base64,${binval.replace(/\s/g, '')}`, null, version)
      } else {
        await markNoAvatar(bareJid, 'contact', 'definitive', version)
        if (vcard && version.current()) await this.updateAvatar(bareJid, null, null, version.absence())
      }
    } catch (error) {
      if (error instanceof RequestTimeoutError) {
        if (version.current()) this.scheduleAvatarRetry(key, { kind: retryKind, jid: bareJid, retryAt: lookupRetryAt(lookup) })
        return
      }
      const definitive = isDefinitiveVCardError(error)
      if (definitive) {
        await lookup.answered()
        this.clearAvatarRetry(key)
      } else if (version.current()) {
        this.scheduleAvatarRetry(key, { kind: retryKind, jid: bareJid, retryAt: Date.now() + TRANSIENT_AVATAR_RETRY_MS + AVATAR_RETRY_JITTER_MS })
      }
      await markNoAvatar(bareJid, 'contact', definitive ? 'definitive' : 'transient', version)
    }
  }

  /**
   * Fetch an occupant's avatar from their vCard (XEP-0398).
   *
   * XEP-0398 defines how MUC occupant avatars work:
   * - For non-anonymous rooms: we can use the real JID to fetch via XEP-0084/XEP-0054
   * - For anonymous rooms: we query the vCard via the occupant's room JID (room@conf/nick)
   *
   * @param roomJid - The room's bare JID
   * @param nick - The occupant's nickname
   * @param avatarHash - The avatar hash from XEP-0153 presence
   * @param realJid - The occupant's real JID (if available in non-anonymous rooms)
   * @param occupantId - XEP-0421 identity, stable within roomJid
   */
  async fetchOccupantAvatar(
    roomJid: string,
    nick: string,
    avatarHash: string,
    realJid?: string,
    occupantId?: string,
    acceptedVersion?: AvatarVersion,
  ): Promise<void> {
    // This gate intentionally uses per-presence evidence while restore uses the
    // room's disco result: with the privacy option enabled, fetching/persistence
    // is allowed only when this occupant exposes a real JID; restore is
    // suppressed once disco confirms the room anonymous
    // (`isNonAnonymous === false`).
    if (this.deps.privacyOptions?.disableOccupantAvatarsInAnonymousRooms && !realJid) {
      return
    }

    const occupantJid = `${roomJid}/${nick}`
    // A disclosed real JID is queried through its own PEP and vCard. An anonymous
    // occupant is queried through the room (XEP-0398), which relays vCard only.
    const target = realJid ? getBareJid(realJid) : occupantJid
    const stateJid = this.getOccupantAvatarStateKey(roomJid, nick, realJid, occupantId)
    const version = acceptedVersion ?? captureOccupantAvatar(this.avatarState, roomJid, nick, avatarHash, realJid, occupantId)
    await this.clearVCardNegativeCache(occupantJid, realJid, avatarHash, stateJid)
    if (!version.current()) return
    const key = `occupant:${stateJid}`

    // Check cache first using the hash
    const cachedUrl = await getCachedAvatar(avatarHash)
    if (!version.current()) return
    if (cachedUrl) {
      if (!version.positive()) return
      this.clearAvatarRetry(key)
      await this.updateOccupantAvatar(roomJid, nick, cachedUrl, avatarHash, realJid, occupantId, version)
      return
    }

    const outcome = await this.lookUpAnnouncedAvatar(target, avatarHash, realJid ? 'contact' : 'occupant', version)
    if (outcome.status === 'retry') {
      this.scheduleAvatarRetry(key, { kind: 'occupant', roomJid, nick, hash: avatarHash, realJid, occupantId, retryAt: outcome.retryAt })
      return
    }
    if (outcome.status === 'definitive') this.clearAvatarRetry(key)
    if (outcome.status !== 'ok' || !version.positive()) return
    this.clearAvatarRetry(key)
    const blobUrl = outcome.url
    // Persist JID→hash mapping so we can restore from cache on next session
    if (realJid) {
      await saveAvatarHash(target, avatarHash, 'contact', version)
    }
    await this.updateOccupantAvatar(roomJid, nick, blobUrl, avatarHash, realJid, occupantId, version)
  }

  private async updateOccupantAvatar(
    roomJid: string,
    nick: string,
    avatar: string,
    avatarHash: string,
    realJid: string | undefined,
    occupantId: string | undefined,
    version: AvatarVersion,
  ): Promise<void> {
    await this.completeProfileUpdate({ event: 'room:occupant-avatar', payload: {
      roomJid,
      nick,
      ...(occupantId && { occupantId }),
      avatar,
      avatarHash,
    }, realJid }, version)
  }

  getOccupantAvatarStateKey(roomJid: string, nick: string, realJid?: string, occupantId?: string): string {
    return occupantAvatarKey(roomJid, nick, realJid, occupantId)
  }

  /**
   * Fetch a room's avatar from its vCard (XEP-0054).
   * MUC rooms don't support PEP, so avatars are always via vCard-temp.
   *
   * @param roomJid - The room's bare JID
   * @param knownHash - Optional hash from XEP-0153 presence (used for cache key)
   */
  async fetchRoomAvatar(roomJid: string, knownHash?: string): Promise<void> {
    const bareJid = getBareJid(roomJid)
    const version = this.avatarState.capture(bareJid, knownHash)
    const key = `room:${bareJid}`
    if (knownHash) {
      await this.clearVCardNegativeCache(bareJid, undefined, knownHash)
      if (!version.current()) return
      const cachedUrl = await getCachedAvatar(knownHash)
      if (!version.current()) return
      if (cachedUrl) {
        if (!version.positive()) return
        this.clearAvatarRetry(key)
        version.apply(() => this.deps.emitSDK('room:updated', {
          roomJid: bareJid, updates: { avatar: cachedUrl, avatarHash: knownHash },
        }))
        return
      }
      const outcome = await this.lookUpAnnouncedAvatar(bareJid, knownHash, 'room', version)
      if (outcome.status === 'retry') {
        this.scheduleAvatarRetry(key, { kind: 'room', roomJid: bareJid, hash: knownHash, retryAt: outcome.retryAt })
        return
      }
      if (outcome.status === 'definitive') this.clearAvatarRetry(key)
      if (outcome.status !== 'ok' || !version.positive()) return
      const blobUrl = outcome.url
      this.clearAvatarRetry(key)
      await saveAvatarHash(bareJid, knownHash, 'room', version)
      version.apply(() => this.deps.emitSDK('room:updated', {
        roomJid: bareJid, updates: { avatar: blobUrl, avatarHash: knownHash },
      }))
      return
    }
    const lookup = await beginUnansweredLookup(bareJid, undefined, version)
    if (!version.current()) return
    if (!lookup.allowed()) {
      this.scheduleAvatarRetry(key, { kind: 'room', roomJid: bareJid, retryAt: lookupRetryAt(lookup) })
      return
    }
    if (await hasNoAvatar(bareJid) || !version.current()) return
    const iq = xml('iq', { type: 'get', to: bareJid, id: `vcard_${generateUUID()}` }, xml('vCard', { xmlns: NS_VCARD_TEMP }))
    try {
      const result = await lookup.read(() => this.deps.sendIQ(iq, AVATAR_LOOKUP_TIMEOUT_MS), iq.attrs.to)
      await lookup.answered()
      if (!version.current()) return
      this.clearAvatarRetry(key)
      const photo = result.getChild('vCard', NS_VCARD_TEMP)?.getChild('PHOTO')
      const binval = photo?.getChildText('BINVAL')
      if (binval) {
        const hash = generateUUID()
        const blobUrl = await cacheAvatar(hash, binval.replace(/\s/g, ''), photo?.getChildText('TYPE') || 'image/png')
        if (!version.positive()) return
        await saveAvatarHash(bareJid, hash, 'room', version)
        await this.clearAvatarNegatives(version)
        version.apply(() => this.deps.emitSDK('room:updated', {
          roomJid: bareJid, updates: { avatar: blobUrl, avatarHash: hash },
        }))
      } else {
        await markNoAvatar(bareJid, 'room', 'definitive', version)
      }
    } catch (err) {
      if (!version.current()) return
      if (err instanceof RequestTimeoutError) {
        this.scheduleAvatarRetry(key, { kind: 'room', roomJid: bareJid, retryAt: lookupRetryAt(lookup) })
        return
      }
      if (err instanceof Error && err.message.includes('item-not-found')) {
        await lookup.answered()
        this.clearAvatarRetry(key)
        await markNoAvatar(bareJid, 'room', 'definitive', version)
      } else {
        console.error('Failed to fetch room avatar:', err)
        this.scheduleAvatarRetry(key, { kind: 'room', roomJid: bareJid, retryAt: Date.now() + AVATAR_RETRY_FALLBACK_MS })
      }
    }
  }

  getContactAvatarRemovalVersion(jid: string): number {
    return this.avatarState.capture(getBareJid(jid)).generation
  }

  async removeContactAvatar(jid: string): Promise<void> {
    const bareJid = getBareJid(jid)
    this.clearAvatarRetry(`contact:${bareJid}`)
    if (bareJid === getBareJid(this.deps.getCurrentJid() ?? '')) this.clearAvatarRetry('own')
    const version = this.avatarState.capture(bareJid, null)
    await this.updateAvatar(bareJid, null, null, version)
  }

  private async updateAvatar(jid: string, avatar: string | null, hash: string | null, version: AvatarVersion): Promise<void> {
    const bareJid = getBareJid(jid)
    const currentJid = this.deps.getCurrentJid()

    if (bareJid === getBareJid(currentJid ?? '')) {
      await this.completeProfileUpdate({ event: 'connection:own-avatar', accountJid: bareJid, payload: { avatar, hash } }, version)
    } else {
      await this.completeProfileUpdate({ event: 'contacts:avatar', payload: { jid: bareJid, avatar, avatarHash: hash ?? undefined } }, version)
    }
  }

  /**
   * Fetch a contact's nickname from their PEP (XEP-0172 User Nickname).
   * Returns null if not set or on error.
   *
   * Note: This method only returns the contact's self-published nickname.
   * It does NOT update the roster name, which is set by the local user and
   * should be preserved. The app can display the PEP nickname separately
   * if desired (e.g., in the contact profile view).
   */
  async fetchContactNickname(jid: string): Promise<string | null> {
    const nicks = await this.nickNode.getOr([], { jid: getBareJid(jid), maxItems: 1 })
    return nicks[0] ?? null
  }

  /**
   * Fetch own nickname from PEP (XEP-0172 User Nickname).
   */
  async fetchOwnNickname(): Promise<string | null> {
    if (!this.deps.getCurrentJid()) return null
    const nicks = await this.nickNode.getOr([], { maxItems: 1 })
    const nick = nicks[0]
    if (!nick) return null
    this.deps.emitSDK('connection:own-nickname', { nickname: nick })
    return nick
  }

  /**
   * Publish own nickname to PEP (XEP-0172 User Nickname).
   */
  async publishOwnNickname(nickname: string): Promise<void> {
    if (!this.deps.getCurrentJid()) throw new Error('Not connected')

    const trimmedNickname = nickname.trim()
    if (!trimmedNickname) {
      throw new Error('Nickname cannot be empty')
    }

    await this.nickNode.publish(CURRENT_ITEM_ID, trimmedNickname)
    this.deps.emitSDK('connection:own-nickname', { nickname: trimmedNickname })
  }

  /**
   * Clear/remove own nickname from PEP (XEP-0172).
   */
  async clearOwnNickname(): Promise<void> {
    await this.nickNode.retract(CURRENT_ITEM_ID)
    this.deps.emitSDK('connection:own-nickname', { nickname: null })
  }

  /**
   * Fetch our own profile details.
   *
   * Emits `connection:own-profile` so the store picks them up.
   */
  async fetchOwnProfileDetails(): Promise<ProfileDetails | null> {
    const currentJid = this.deps.getCurrentJid()
    if (!currentJid) return null

    const bareJid = getBareJid(currentJid)
    const details = await this.fetchProfileDetails(bareJid)
    await this.completeProfileUpdate({ event: 'connection:own-profile', accountJid: bareJid, payload: { details } })
    return details
  }

  /**
   * Publish our own profile details.
   *
   * XEP-0054 replaces the whole vcard-temp rather than patching it, so the
   * current one is fetched first and merged into: publishing only the edited
   * fields would drop everything else the user has set, the avatar included.
   */
  async publishOwnProfileDetails(info: ProfileDetails): Promise<void> {
    if (!this.deps.getCurrentJid()) throw new Error('Not connected')

    // Fetch current vCard to preserve PHOTO and other unmanaged fields
    const bareJid = getBareJid(this.deps.getCurrentJid()!)
    const version = this.avatarState.capture(bareJid)
    let existingVCardEl: Element | null = null
    try {
      const getIq = xml('iq', { type: 'get', to: bareJid, id: `vcard_get_${generateUUID()}` },
        xml('vCard', { xmlns: NS_VCARD_TEMP })
      )
      const result = await this.deps.sendIQ(getIq)
      existingVCardEl = result.getChild('vCard', NS_VCARD_TEMP) ?? null
      if (existingVCardEl?.getChild('PHOTO')?.getChildText('BINVAL')) {
        if (version.positive()) {
          this.invalidateNegativeProfile(bareJid)
          await this.clearAvatarNegatives(version)
        }
      }
    } catch {
      // No existing vCard, we'll create a fresh one
    }

    // Build new vCard, preserving children we don't manage
    const managedTags = new Set(['FN', 'ORG', 'EMAIL', 'ADR'])
    const children: ReturnType<typeof xml>[] = []

    // Preserve unmanaged children (e.g. PHOTO)
    if (existingVCardEl) {
      for (const child of existingVCardEl.children) {
        if (typeof child === 'object' && 'name' in child && !managedTags.has(child.name)) {
          children.push(child as ReturnType<typeof xml>)
        }
      }
    }

    // Add managed fields
    if (info.fullName) {
      children.push(xml('FN', {}, info.fullName))
    }
    if (info.org) {
      children.push(xml('ORG', {}, xml('ORGNAME', {}, info.org)))
    }
    if (info.email) {
      children.push(xml('EMAIL', {}, xml('USERID', {}, info.email)))
    }
    if (info.country) {
      children.push(xml('ADR', {}, xml('CTRY', {}, info.country)))
    }

    const setIq = xml('iq', { type: 'set', id: `vcard_set_${generateUUID()}` },
      xml('vCard', { xmlns: NS_VCARD_TEMP }, ...children)
    )
    await this.deps.sendIQ(setIq)
    await this.completeProfileUpdate({ event: 'connection:own-profile', accountJid: bareJid, payload: { details: info }, replaceProfile: true,
      hasPhoto: Boolean(existingVCardEl?.getChild('PHOTO')?.getChildText('BINVAL')),
    }, version)
  }

  /**
   * Fetch appearance settings from private PEP storage (XEP-0223).
   * Returns mode (required) plus optional themeId, fontSize, and accentPreset.
   */
  async fetchAppearance(): Promise<AppearanceSettings | null> {
    const settings = await this.appearanceNode.getOr([], { itemId: CURRENT_ITEM_ID, maxItems: 1 })
    return settings[0] ?? null
  }

  /**
   * Save appearance settings to private PEP storage (XEP-0223).
   */
  async setAppearance(settings: AppearanceSettings): Promise<void> {
    await this.appearanceNode.publish(CURRENT_ITEM_ID, settings)
  }

  /**
   * Fetch own profile data (avatar and nickname) from PEP.
   */
  async fetchOwnProfile(): Promise<void> {
    const currentJid = this.deps.getCurrentJid()
    if (!currentJid) return

    await Promise.allSettled([
      this.fetchOwnAvatar(),
      this.fetchOwnNickname(),
      this.fetchOwnProfileDetails(),
    ])
  }

  /**
   * Fetch own avatar from PEP (XEP-0084).
   * First queries metadata to get the hash, then fetches data.
   */
  async fetchOwnAvatar(): Promise<void> {
    const currentJid = this.deps.getCurrentJid()
    if (!currentJid) return

    const bareJid = getBareJid(currentJid)

    let version = this.avatarState.capture(bareJid)
    const metaResult = await this.avatarMetadataNode.get({ maxItems: 1 })
    if (!version.current()) return
    if (metaResult.status === 'unavailable') {
      this.scheduleOwnAvatarRetry()
      return
    }
    const meta = metaResult.status === 'ok' ? metaResult.items[0] : undefined
    if (!meta) {
      this.clearAvatarRetry('own')
      if (meta === null) await this.removeContactAvatar(bareJid)
      return
    }
    version = this.avatarState.capture(bareJid, meta.hash)
    await this.completeProfileUpdate({ event: 'avatar:evidence', payload: { jid: bareJid, hash: meta.hash } }, version)

    const cachedUrl = await getCachedAvatar(meta.hash)
    if (!version.current()) return
    if (cachedUrl) {
      this.clearAvatarRetry('own')
      await this.completeProfileUpdate({ event: 'connection:own-avatar', accountJid: bareJid, payload: { avatar: cachedUrl, hash: meta.hash } }, version)
      return
    }

    const dataResult = await this.avatarDataNode.get({ itemId: meta.hash })
    if (!version.current()) return
    if (dataResult.status === 'unavailable') {
      this.scheduleOwnAvatarRetry()
      return
    }
    const base64 = dataResult.status === 'ok' ? dataResult.items[0] : undefined
    if (!base64) {
      this.clearAvatarRetry('own')
      return
    }

    // Prefer the sniffed type over the advertised <info type>, which the
    // publishing client may have mislabeled; fall back to it when unknown.
    const sniffedType = sniffImageMimeType(base64) ?? meta.mimeType ?? 'image/png'
    const blobUrl = await cacheAvatar(meta.hash, base64, sniffedType)
    this.clearAvatarRetry('own')
    await this.completeProfileUpdate({ event: 'connection:own-avatar', accountJid: bareJid, payload: { avatar: blobUrl, hash: meta.hash } }, version)
  }

  private scheduleOwnAvatarRetry(): void {
    const attempts = this.avatarRetryAttempts('own')
    this.scheduleAvatarRetry('own', { kind: 'own', retryAt: Date.now() + OWN_AVATAR_RETRY_BASE_MS * 2 ** attempts })
  }

  async publishOwnAvatar(imageData: string, mimeType: string, _width: number, _height: number): Promise<void> {
    this.clearAvatarRetry('own')
    const currentJid = this.deps.getCurrentJid()
    const accountJid = currentJid ? getBareJid(currentJid) : null
    const base64Data = (imageData.split(',')[1] || imageData).replace(/\s+/g, '')
    const { hash, bytes } = await computeAvatarSha1AndBytes(base64Data)
    const version = this.avatarState.capture(accountJid ?? '', hash)

    // Data first: a peer reading the metadata immediately must find the image
    // the hash names.
    await this.avatarDataNode.publish(hash, base64Data)
    await this.avatarMetadataNode.publish(hash, {
      hash,
      mimeType,
      bytes,
    })

    await this.completeProfileUpdate({ event: 'connection:own-avatar', accountJid, payload: { avatar: imageData, hash } }, version)
  }

  async clearOwnAvatar(): Promise<void> {
    this.clearAvatarRetry('own')
    const currentJid = this.deps.getCurrentJid()
    const accountJid = currentJid ? getBareJid(currentJid) : null
    const version = this.avatarState.capture(accountJid ?? '', null)
    // XEP-0084 §4.2 disables an avatar by publishing a `<metadata/>` with no
    // `<info/>`, not by publishing a bare `<item/>`: peers drop the avatar they
    // hold on reading the empty element, and an item with no payload carries
    // nothing for them to read.
    await this.avatarMetadataNode.publish(CURRENT_ITEM_ID, null)
    await this.completeProfileUpdate({ event: 'connection:own-avatar', accountJid, payload: { avatar: null, hash: null } }, version)
  }

  async setRoomAvatar(roomJid: string, imageData: string, _mimeType: string): Promise<void> {
    this.clearAvatarRetry(`room:${getBareJid(roomJid)}`)
    const version = this.avatarState.capture(getBareJid(roomJid), generateUUID())
    // Legacy VCard-based room avatar update
    const base64Data = imageData.split(',')[1] || imageData
    const iq = xml('iq', { type: 'set', to: roomJid, id: `room_avatar_${generateUUID()}` },
      xml('vCard', { xmlns: NS_VCARD_TEMP },
        xml('PHOTO', {},
          xml('BINVAL', {}, base64Data)
        )
      )
    )
    await this.deps.sendIQ(iq)
    if (!version.positive()) return
    version.apply(() => this.deps.emitSDK('room:updated', { roomJid, updates: { avatar: imageData } }))
    await deleteAvatarHash(getBareJid(roomJid), version)
  }

  async clearRoomAvatar(roomJid: string): Promise<void> {
    this.clearAvatarRetry(`room:${getBareJid(roomJid)}`)
    const version = this.avatarState.capture(getBareJid(roomJid), null)
    const iq = xml('iq', { type: 'set', to: roomJid, id: `room_avatar_clear_${generateUUID()}` },
      xml('vCard', { xmlns: NS_VCARD_TEMP },
        xml('PHOTO', {})
      )
    )
    await this.deps.sendIQ(iq)
    version.apply(() => this.deps.emitSDK('room:updated', { roomJid, updates: { avatar: undefined } }))
    await deleteAvatarHash(getBareJid(roomJid), version)
  }

  // --- Avatar Cache Restore Methods ---

  async restoreContactAvatarFromCache(jid: string, avatarHash: string): Promise<boolean> {
    const version = this.avatarState.snapshot()(getBareJid(jid), avatarHash)
    try {
      const cachedUrl = await getCachedAvatar(avatarHash)
      if (cachedUrl) {
        return this.completeProfileUpdate({ event: 'contacts:avatar', payload: { jid, avatar: cachedUrl, avatarHash } }, version)
      }
    } catch (error) {
      console.error('Failed to restore contact avatar from cache:', jid, error)
    }
    return false
  }

  // @scope.begin sdk.avatar.restore_own kind=method
  // @hash sha256:715fc8dda722bce0
  // @implements spec.avatar sha256:fd553c19dd13d6db
  // @ref default sdk.avatar.entity_state sha256:fd82181f5c418205
  // @ref default sdk.core.jid sha256:c00739073e04c890
  // @ref default sdk.utils.avatar_cache sha256:5cb3af3ed1bcba78
  // Rebuild the signed-in account's blob URL from durable cache only while its snapshot remains current.
  async restoreOwnAvatarFromCache(avatarHash?: string): Promise<boolean> {
    const currentJid = this.deps.getCurrentJid()
    if (!currentJid) return false
    const accountJid = getBareJid(currentJid)
    const snapshot = this.avatarState.snapshot([accountJid])
    try {
      const hash = avatarHash ?? await getAvatarHash(accountJid)
      if (!hash) return false
      const version = snapshot(accountJid, hash)
      if (!version.current()) return false
      const cachedUrl = await getCachedAvatar(hash)
      if (cachedUrl) {
        return this.completeProfileUpdate({ event: 'connection:own-avatar', accountJid, payload: { avatar: cachedUrl, hash } }, version)
      }
    } catch (error) {
      console.error('Failed to restore own avatar from cache:', error)
    }
    return false
  }
  // @scope.end sdk.avatar.restore_own

  async restoreRoomAvatarFromCache(roomJid: string, avatarHash: string): Promise<boolean> {
    const version = this.avatarState.snapshot()(getBareJid(roomJid), avatarHash)
    try {
      const cachedUrl = await getCachedAvatar(avatarHash)
      if (cachedUrl) {
        return version.positive() && version.apply(() => this.deps.emitSDK('room:updated', { roomJid, updates: { avatar: cachedUrl, avatarHash } }))
      }
    } catch (error) {
      console.error('Failed to restore room avatar from cache:', roomJid, error)
    }
    return false
  }

  async tryRestoreRoomAvatar(roomJid: string): Promise<boolean> {
    const snapshot = this.avatarState.snapshot()
    try {
      const hash = await getAvatarHash(roomJid)
      if (hash && snapshot(getBareJid(roomJid), hash).current()) {
        return this.restoreRoomAvatarFromCache(roomJid, hash)
      }
    } catch (error) {
      console.error('Failed to lookup room avatar hash:', roomJid, error)
    }
    return false
  }

  /**
   * Restore avatar hashes and blob URLs for all contacts from IndexedDB cache.
   * This is called after roster load to populate avatars for offline contacts.
   */
  async restoreAllContactAvatarHashes(): Promise<void> {
    const snapshot = this.avatarState.snapshot()
    // Load PEP-forbidden domains before avatar fetches begin
    await loadPepForbiddenDomains().catch(() => {})

    try {
      const mappings = await getAllAvatarHashes('contact')
      for (const mapping of mappings) {
        const contact = this.deps.stores?.roster.getContact(mapping.jid)
        if (contact && !contact.avatarHash) {
          const cachedUrl = await getCachedAvatar(mapping.hash)
          if (cachedUrl) {
            await this.completeProfileUpdate({ event: 'contacts:avatar', restore: true, payload: { jid: mapping.jid, avatar: cachedUrl, avatarHash: mapping.hash } }, snapshot(mapping.jid, mapping.hash))
          } else {
            // At least set the hash so we can try fetching later
            await this.completeProfileUpdate({ event: 'contacts:avatar', restore: true, payload: { jid: mapping.jid, avatar: null, avatarHash: mapping.hash } }, snapshot(mapping.jid, mapping.hash))
            // The image bytes are gone locally; fetch them once the stream is up.
            this.scheduleAvatarRetry(`contact:${mapping.jid}`, { kind: 'contact', jid: mapping.jid, hash: mapping.hash, retryAt: Date.now() + RESTORE_MISSING_BLOB_DELAY_MS }, false)
          }
        }
      }
    } catch (error) {
      // Silently fail - avatar cache is optional
      console.warn('Failed to restore contact avatar hashes:', error)
    }
  }

  /**
   * Restore avatar hashes for all rooms from IndexedDB cache.
   * This is called after bookmarks load to populate avatarHash for bookmarked
   * rooms that aren't currently joined, enabling their cached avatars to display.
   */
  async restoreAllRoomAvatarHashes(): Promise<void> {
    const snapshot = this.avatarState.snapshot()
    try {
      const mappings = await getAllAvatarHashes('room')
      for (const mapping of mappings) {
        // Only restore if the room exists in store
        const room = this.deps.stores?.room.getRoom(mapping.jid)
        if (room && !room.avatarHash) {
          // Try to restore the full avatar from cache
          const cachedUrl = await getCachedAvatar(mapping.hash)
          if (cachedUrl) {
            const version = snapshot(mapping.jid, mapping.hash)
            if (!version.positive()) continue
            version.apply(() => this.deps.emitSDK('room:updated', {
              roomJid: mapping.jid,
              updates: { avatar: cachedUrl, avatarHash: mapping.hash },
            }))
          } else {
            // At least set the hash so we can try fetching later
            snapshot(mapping.jid, mapping.hash).apply(() => this.deps.emitSDK('room:updated', {
              roomJid: mapping.jid,
              updates: { avatarHash: mapping.hash },
            }))
          }
        }
      }
    } catch (error) {
      // Silently fail - avatar cache is optional
      console.warn('Failed to restore room avatar hashes:', error)
    }
  }

  // @scope.begin sdk.avatar.refresh kind=method
  // @hash sha256:911ef890aed68170
  // @implements spec.avatar sha256:fd553c19dd13d6db
  // @ref default sdk.avatar.repair_blob_urls sha256:779500d9c8092754
  // @ref default sdk.avatar.entity_state sha256:fd82181f5c418205
  // @ref default sdk.core.jid sha256:c00739073e04c890
  // @ref default sdk.core.modules.profile sha256:df7b5006c222ee0b
  // @ref default sdk.utils.avatar_cache sha256:5cb3af3ed1bcba78
  // Repair avatar blob URLs lost during sleep and repoint this client's avatar stores while preserving readable URLs in the shared pool for peer accounts.
  async refreshAllAvatarBlobUrls(): Promise<void> {
    const snapshot = this.avatarState.snapshot()
    try {
      const freshUrls = await refreshAllBlobUrls()

      const currentJid = this.deps.getCurrentJid()
      const ownBareJid = currentJid ? getBareJid(currentJid) : null

      const hashMappings = await tryGetAllAvatarHashes()
      const occupantMappingsByRoom =
        await seedRoomOccupantAvatarHashes(hashMappings)
      for (const mapping of hashMappings ?? []) {
        const url = freshUrls.get(mapping.hash)
        if (!url) {
          // The own avatar's bytes are gone; read it from PEP again.
          if (mapping.type === 'contact' && ownBareJid && mapping.jid === ownBareJid) {
            this.fetchOwnAvatar().catch(() => {})
          }
          continue
        }

        if (mapping.type === 'contact') {
          // The current user's own avatar is stored as a 'contact' under their
          // own bare JID, but the user isn't in their own roster (so getContact
          // misses) and it needs the connection:own-avatar event, not
          // roster:avatar. Without this the own avatar's blob URL — revoked by
          // refreshAllBlobUrls — is never re-pointed and renders as a fallback.
          if (ownBareJid && mapping.jid === ownBareJid) {
            await this.completeProfileUpdate({ event: 'connection:own-avatar', accountJid: ownBareJid, payload: { avatar: url, hash: mapping.hash } }, snapshot(mapping.jid, mapping.hash))
            continue
          }
          const contact = this.deps.stores?.roster.getContact(mapping.jid)
          if (contact) {
            await this.completeProfileUpdate({ event: 'contacts:avatar', restore: true, payload: { jid: mapping.jid, avatar: url, avatarHash: mapping.hash } }, snapshot(mapping.jid, mapping.hash))
          }
        } else if (mapping.type === 'room') {
          const room = this.deps.stores?.room.getRoom(mapping.jid)
          if (room) {
            const version = snapshot(mapping.jid, mapping.hash)
            if (!version.positive()) continue
            version.apply(() => this.deps.emitSDK('room:updated', {
              roomJid: mapping.jid,
              updates: { avatar: url, avatarHash: mapping.hash },
            }))
          }
        }
      }

      this.repointRoomAvatars(freshUrls, snapshot)

      // Hash mappings or image bytes can be evicted while the roster retains a
      // blob URL. Recover those contacts only through the owner's snapshot:
      // a displayed hash must not supersede a newer pending announcement.
      const contacts = this.deps.stores?.roster?.sortedContacts?.() ?? []
      for (const contact of contacts) {
        if (!contact.avatarHash || this.deps.stores?.roster.getContact(contact.jid)?.avatarHash !== contact.avatarHash) continue
        const url = freshUrls.get(contact.avatarHash)
        if (url) {
          if (contact.avatar !== url) {
            await this.updateAvatar(contact.jid, url, contact.avatarHash, snapshot(contact.jid, contact.avatarHash))
          }
        } else if (!contact.avatar || contact.avatar.startsWith('blob:')) {
          // Only refetch contacts whose current pointer is empty or a revoked
          // blob: URL — leave data: URIs and other live pointers untouched.
          this.fetchAvatarData(contact.jid, contact.avatarHash, snapshot(contact.jid, contact.avatarHash)).catch(() => {})
        }
      }

      // MUC occupant avatars live in each room's occupant map (keyed by nick),
      // not in the contact/room hash store, so the loop above never touches
      // them. After blob invalidation (WebKit reclaiming memory on sleep, or
      // revokeAllBlobUrls on disconnect) their URLs are dead and were never
      // re-pointed — the cause of broken occupant avatars ("img blob:" load
      // failures) when reading public groups. Re-point each occupant whose
      // cached avatar hash has a fresh URL.
      this.deps.flushRoomOccupants?.()
      const joinedRooms = this.deps.stores?.room?.joinedRooms?.() ?? []
      for (const room of joinedRooms) {
        for (const occupant of room.occupants.values()) {
          if (!occupant.avatarHash) continue
          const url = freshUrls.get(occupant.avatarHash)
          if (!url) {
            // No local bytes for this hash: drop nothing, but ask the network
            // again unless a live (non-blob) picture is already shown.
            if (!occupant.avatar || occupant.avatar.startsWith('blob:')) {
              const occupantVersion = snapshotOccupantAvatar(snapshot, room.jid, occupant.nick, occupant.avatarHash, occupant.jid, occupant.occupantId)
              if (occupantVersion.current()) {
                this.fetchOccupantAvatar(room.jid, occupant.nick, occupant.avatarHash, occupant.jid, occupant.occupantId, occupantVersion).catch(() => {})
              }
            }
            continue
          }
          await this.completeProfileUpdate({ event: 'room:occupant-avatar', payload: {
            roomJid: room.jid,
            nick: occupant.nick,
            ...(occupant.occupantId && { occupantId: occupant.occupantId }),
            avatar: url,
            avatarHash: occupant.avatarHash,
          } }, snapshotOccupantAvatar(snapshot, room.jid, occupant.nick, occupant.avatarHash, occupant.jid, occupant.occupantId))
        }

        // Re-point offline XEP-0421 identities too. They are absent from the
        // live occupant map, but their room-scoped hash bindings are durable.
        if (
          this.deps.privacyOptions?.disableOccupantAvatarsInAnonymousRooms
          && room.isNonAnonymous === false
        ) {
          continue
        }
        const stableMappings = occupantMappingsByRoom.get(getBareJid(room.jid))
        if (!stableMappings) continue
        for (const [occupantId, hash] of stableMappings) {
          const url = freshUrls.get(hash)
          if (!url) continue
          const nick = room.occupantIdToNick?.get(occupantId)
          await this.completeProfileUpdate({ event: 'room:occupant-avatar', payload: {
            roomJid: room.jid,
            ...(nick && { nick }),
            occupantId,
            avatar: url,
            avatarHash: hash,
          } }, snapshotOccupantAvatar(snapshot, room.jid, nick ?? '', hash, undefined, occupantId))
        }
      }
      this.resumeAvatarRetries()
    } catch (error) {
      console.warn('Failed to refresh avatar blob URLs:', error)
    }
  }
  // @scope.end sdk.avatar.refresh

  /**
   * Fix every room (joined or only bookmarked) still showing a withdrawn blob:
   * address. Rooms saved under a generated key have no hash mapping, so the
   * loop over stored mappings cannot reach them. A room whose hash has a fresh
   * copy is re-pointed to it; one without is cleared and refetched.
   */
  private repointRoomAvatars(freshUrls: Map<string, string>, snapshot: ReturnType<AvatarStateOwner['snapshot']>): void {
    const roomStore = this.deps.stores?.room
    const live = new Set(freshUrls.values())
    for (const { jid } of roomStore?.allRooms() ?? []) {
      const room = roomStore?.getRoom(jid)
      if (!room) continue
      if (!room.avatar && room.avatarHash) {
        // The hash is known but no picture is shown (bytes were missing when it
        // was restored, or an earlier lookup never finished).
        const restored = freshUrls.get(room.avatarHash)
        const version = snapshot(jid, room.avatarHash)
        if (restored) {
          if (version.positive()) version.apply(() => this.deps.emitSDK('room:updated', { roomJid: jid, updates: { avatar: restored, avatarHash: room.avatarHash } }))
        } else if (room.joined && version.current()) {
          this.fetchRoomAvatar(jid, room.avatarHash).catch(() => {})
        }
        continue
      }
      if (!room.avatar?.startsWith('blob:') || live.has(room.avatar)) continue
      const fresh = room.avatarHash ? freshUrls.get(room.avatarHash) : undefined
      // Snapshot guards: a refresh that began before a newer session or
      // announcement must not overwrite what that one put in the store.
      if (fresh) {
        const version = snapshot(jid, room.avatarHash)
        if (!version.positive()) continue
        version.apply(() => this.deps.emitSDK('room:updated', { roomJid: jid, updates: { avatar: fresh, avatarHash: room.avatarHash } }))
        continue
      }
      const expected = room.avatarHash
      const cleared = snapshot(jid, expected)
        .apply(() => this.deps.emitSDK('room:updated', { roomJid: jid, updates: { avatar: undefined } }))
      if (cleared) this.fetchRoomAvatar(jid, expected).catch(() => {})
    }
  }

  /**
   * Restore cached avatars for MUC occupants whose presence didn't include
   * a vcard-temp:x:update hash. Looks up each occupant's real JID in the
   * IndexedDB avatar-hashes store and restores the blob URL if available.
   * Called after room join to fill in avatars from previous sessions.
   */
  async restoreOccupantAvatarsFromCache(roomJid: string): Promise<void> {
    const snapshot = this.avatarState.snapshot()
    try {
      const room = this.getRoomWithOccupants(roomJid)
      if (!room) return

      for (const [nick, occupant] of room.occupants) {
        // Skip occupants that already have an avatar or don't have a real JID
        if (occupant.avatar || !occupant.jid) continue

        const bareJid = getBareJid(occupant.jid)
        const hash = await getAvatarHash(bareJid)
        if (!hash) continue

        const cachedUrl = await getCachedAvatar(hash)
        if (cachedUrl) {
          await this.completeProfileUpdate({ event: 'room:occupant-avatar', payload: {
            roomJid,
            nick,
            ...(occupant.occupantId && { occupantId: occupant.occupantId }),
            avatar: cachedUrl,
            avatarHash: hash,
          } }, snapshotOccupantAvatar(snapshot, roomJid, nick, hash, bareJid, occupant.occupantId))
        }
      }

      // XEP-0421 is the durable path for anonymous rooms: hydrate every known
      // room-scoped identity, including occupants who are already offline.
      const anonymousRestoreDisabled =
        this.deps.privacyOptions?.disableOccupantAvatarsInAnonymousRooms
        && room.isNonAnonymous === false
      if (!anonymousRestoreDisabled) {
        const stableMappings = await getRoomOccupantAvatarHashes(roomJid)
        for (const { occupantId, hash } of stableMappings) {
          const cachedUrl = await getCachedAvatar(hash)
          if (!cachedUrl) continue
          const nick = room.occupantIdToNick?.get(occupantId)
          await this.completeProfileUpdate({ event: 'room:occupant-avatar', payload: {
            roomJid,
            ...(nick && { nick }),
            occupantId,
            avatar: cachedUrl,
            avatarHash: hash,
          } }, snapshotOccupantAvatar(snapshot, roomJid, nick ?? '', hash, undefined, occupantId))
        }
      }
    } catch {
      // Silently fail - avatar cache is optional
    }
  }

  /**
   * Change the user's password (XEP-0077 In-Band Registration).
   *
   * Once the server accepts it, the rest of the session authenticates with the
   * new password: every reconnect uses it. A refused change keeps the current one.
   * Copies the caller keeps elsewhere, such as a saved session, are the caller's to update.
   * @param newPassword - The new password to set
   */
  async changePassword(newPassword: string): Promise<void> {
    const currentJid = this.deps.getCurrentJid()
    if (!currentJid) throw new Error('Not connected')

    const username = getLocalPart(currentJid)
    const domain = getDomain(currentJid)

    const iq = xml(
      'iq',
      { type: 'set', to: domain, id: `passwd_${generateUUID()}` },
      xml('query', { xmlns: NS_REGISTER },
        xml('username', {}, username),
        xml('password', {}, newPassword)
      )
    )

    await this.deps.sendIQ(iq)
    this.deps.adoptChangedPassword?.(currentJid, newPassword)
  }
}
