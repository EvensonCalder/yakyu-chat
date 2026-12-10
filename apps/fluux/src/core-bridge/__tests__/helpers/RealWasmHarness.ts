// @scope.file fluux.core_bridge.tests.real_wasm_harness
// @hash sha256:pending
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.types sha256:pending
// Real compiled `yakyu-core-wasm` Node/jsdom test harness providing `DirectWasmCoreBridge` and an in-process RFC 7395 `MockXmppWebSocketServer` for zero-mock full-chain frontend integration tests.

import { createHmac, timingSafeEqual } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  CoreBridgeError,
  parseCoreBridgeError,
  type CoreBridge,
  type CoreCommand,
  type CoreEvent,
  type UiSnapshot,
} from '../../types'

interface YakyuCoreWasmInstance {
  free(): void
  add_account(config_json: string, use_indexeddb: boolean): Promise<unknown>
  connect_account(account_jid: string): Promise<unknown>
  dispatch(command_json: string): Promise<unknown>
  snapshot(account_jid?: string | null): Promise<unknown>
  set_event_callback(cb: (eventJson: string) => void): void
  clear_event_callback(): void
}

interface RealWasmModuleExports {
  default: (arg: { module_or_path: BufferSource }) => Promise<unknown>
  YakyuCoreWasm: {
    new (): YakyuCoreWasmInstance
    version(): string
  }
}

let cachedWasmModulePromise: Promise<RealWasmModuleExports> | null = null

/**
 * Load and instantiate the real compiled `yakyu-core-wasm` bundle directly from disk
 * (`apps/fluux/src/core-bridge/pkg/yakyu_core_wasm.js` + `yakyu_core_wasm_bg.wasm`).
 */
export async function loadRealWasmModule(): Promise<RealWasmModuleExports> {
  if (cachedWasmModulePromise) return cachedWasmModulePromise

  cachedWasmModulePromise = (async () => {
    const here = dirname(fileURLToPath(import.meta.url))
    const pkgDir = resolve(here, '../../pkg')
    const jsPath = resolve(pkgDir, 'yakyu_core_wasm.js')
    const wasmPath = resolve(pkgDir, 'yakyu_core_wasm_bg.wasm')

    if (!existsSync(jsPath) || !existsSync(wasmPath)) {
      throw new Error(
        `Real yakyu-core-wasm bundle not found at ${pkgDir}. ` +
          `Build it first with scripts/build-yakyu-core-wasm.sh before running RealWasmFullChain tests.`,
      )
    }

    const wasmBytes = readFileSync(wasmPath)
    const mod = (await import('../../pkg/yakyu_core_wasm.js')) as unknown as RealWasmModuleExports
    await mod.default({ module_or_path: wasmBytes })
    return mod
  })()

  return cachedWasmModulePromise
}

export interface MockMucOccupantConfig {
  nick: string
  jid?: string
  affiliation?: 'owner' | 'admin' | 'member' | 'outcast' | 'none'
  role?: 'moderator' | 'participant' | 'visitor' | 'none'
  occupantId?: string
  show?: string
  status?: string
}

export interface MockMucRoomConfig {
  name?: string
  occupants: MockMucOccupantConfig[]
  /** Optional MUC join history stanzas (e.g. `<delay/>` OX messages) delivered after self-presence. */
  joinHistory?: string[]
}

export interface StoredPepItem {
  id: string
  payloadXml: string
}

export interface MockMucRoomErrorConfig {
  condition: string
  type?: 'auth' | 'cancel' | 'modify' | 'wait'
  text?: string
  /** When set, joins carrying this exact `<password>` succeed instead of failing. */
  requiredPassword?: string
}

export interface MockSasl2FastOptions {
  enabled: boolean
  expectedToken?: string
  expectedUserAgentId?: string
  issueToken?: string
  issueExpiry?: string
  rejectInvalidToken?: boolean
}

export interface RecordedSasl2Auth {
  mechanism: string
  userAgentId: string | null
  usedFast: boolean
  requestedToken: boolean
  rawXml: string
}

export interface MockXmppServerOptions {
  domain?: string
  boundJid?: string
  smId?: string
  allowSmResume?: boolean
  /** When true, CSI without advertised `<csi/>` also triggers `<stream:error><unsupported-stanza-type/></stream:error>`. */
  strictMode?: boolean
  /** When true, post-auth `<stream:features>` advertises `<csi xmlns="urn:xmpp:csi:0"/>`. */
  advertiseCsi?: boolean
  domainFeatures?: string[]
  sasl2Fast?: MockSasl2FastOptions
  roster?: Array<{ jid: string; name?: string; subscription?: string }>
  bookmarks?: Array<{ jid: string; name?: string; nick?: string; autojoin?: boolean }>
  mucRooms?: Record<string, MockMucRoomConfig>
  mucRoomErrors?: Record<string, MockMucRoomErrorConfig>
  /** Optional MUC join history stanzas keyed by lowercase room bare JID. */
  mucJoinHistory?: Record<string, string[]>
  /** Optional account-wide MAM archive entries served when a MAM query omits `with`. */
  accountMamArchive?: string[]
  /** Optional per-conversation / per-room MAM archives keyed by bare JID. */
  mamArchivesByWith?: Map<string, string[]> | Record<string, string[]>
  /** Optional PEP items keyed by `node` (owned by own bare JID) or `${ownerBareJid}::${node}`. */
  pepItems?: Map<string, StoredPepItem> | Record<string, StoredPepItem>
  /** When true, persists PEP `<publish>` items and serves `<items>` / `<item-not-found/>` from the built-in store. */
  enablePepStore?: boolean
  uploadServiceJid?: string
  uploadPutUrl?: string
  uploadGetUrl?: string
  onIq?: (
    iqXml: string,
    id: string,
    reply: (xml: string) => void,
  ) => boolean | Promise<boolean>
  onMessage?: (msgXml: string, reply: (xml: string) => void) => void
}

function getAttr(xml: string, attr: string): string | null {
  const re = new RegExp(`\\b${attr}=(?:"([^"]*)"|'([^']*)')`)
  const match = xml.match(re)
  if (!match) return null
  return match[1] ?? match[2] ?? null
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;')
}

interface MockSocketInstance {
  readonly url: string
  readonly protocol: string
  readyState: number
  onopen: ((ev: Event) => void) | null
  onmessage: ((ev: MessageEvent) => void) | null
  onerror: ((ev: Event) => void) | null
  onclose: ((ev: CloseEvent) => void) | null
  send(data: string): void
  close(code?: number, reason?: string): void
  deliver(xml: string): void
  forceClose(code?: number, reason?: string): void
  blackhole(): void
}

/**
 * In-process RFC 7395 XMPP-over-WebSocket server replacing `globalThis.WebSocket`
 * so `yakyu-core-wasm`'s real `WasmWebSocketTransport` negotiates a live XMPP stream.
 */
export class MockXmppWebSocketServer {
  readonly sentStanzas: string[] = []
  readonly sasl2Auths: RecordedSasl2Auth[] = []
  /** Strict Prosody-grade XEP protocol violations recorded on outgoing client frames. */
  public readonly protocolViolations: string[] = []
  readonly mamArchivesByWith: Map<string, string[]>
  readonly accountMamArchive: string[]
  lastSasl2Auth: RecordedSasl2Auth | null = null
  connectionCount = 0
  smResumeCount = 0
  allowSmResume: boolean
  sasl2Fast: MockSasl2FastOptions | null

  private readonly domain: string
  private readonly boundJid: string
  private readonly smId: string
  private readonly strictMode: boolean
  private readonly advertiseCsi: boolean
  private readonly domainFeatures: string[]
  private readonly roster: Array<{ jid: string; name?: string; subscription?: string }>
  private readonly bookmarks: Array<{ jid: string; name?: string; nick?: string; autojoin?: boolean }>
  private readonly mucRooms: Record<string, MockMucRoomConfig>
  readonly mucRoomErrors: Record<string, MockMucRoomErrorConfig>
  private readonly mucJoinHistory: Record<string, string[]>
  private readonly pepStore = new Map<string, StoredPepItem>()
  private readonly enablePepStore: boolean
  private readonly uploadServiceJid: string
  private readonly uploadPutUrl: string
  private readonly uploadGetUrl: string
  private readonly onIq?: MockXmppServerOptions['onIq']
  private readonly onMessage?: MockXmppServerOptions['onMessage']

  private originalWebSocket: typeof globalThis.WebSocket | undefined
  private activeSocket: MockSocketInstance | null = null
  private inboundCount = 0

  constructor(options: MockXmppServerOptions = {}) {
    this.domain = options.domain ?? 'example.com'
    this.boundJid = options.boundJid ?? `alice@${this.domain}/web`
    this.smId = options.smId ?? 'sm-mock-1'
    this.allowSmResume = options.allowSmResume ?? true
    this.strictMode = options.strictMode ?? false
    this.advertiseCsi = options.advertiseCsi ?? false
    this.domainFeatures = options.domainFeatures ? [...options.domainFeatures] : []
    this.sasl2Fast = options.sasl2Fast ? { ...options.sasl2Fast } : null
    this.roster = options.roster ?? []
    this.bookmarks = options.bookmarks ?? []
    this.mucRooms = options.mucRooms ?? {}
    this.mucRoomErrors = { ...(options.mucRoomErrors ?? {}) }
    this.mucJoinHistory = {}
    if (options.mucJoinHistory) {
      for (const [k, v] of Object.entries(options.mucJoinHistory)) {
        this.mucJoinHistory[k.toLowerCase()] = [...v]
      }
    }
    this.accountMamArchive = options.accountMamArchive ? [...options.accountMamArchive] : []
    this.mamArchivesByWith = new Map<string, string[]>()
    if (options.mamArchivesByWith instanceof Map) {
      for (const [k, v] of options.mamArchivesByWith.entries()) {
        this.mamArchivesByWith.set(k.toLowerCase(), [...v])
      }
    } else if (options.mamArchivesByWith) {
      for (const [k, v] of Object.entries(options.mamArchivesByWith)) {
        this.mamArchivesByWith.set(k.toLowerCase(), [...v])
      }
    }
    this.enablePepStore = options.enablePepStore ?? Boolean(options.pepItems)
    const ownBare = this.ownBareJid()
    if (options.pepItems instanceof Map) {
      for (const [k, v] of options.pepItems.entries()) {
        this.pepStore.set(this.normalizePepKey(k, ownBare), { ...v })
      }
    } else if (options.pepItems) {
      for (const [k, v] of Object.entries(options.pepItems)) {
        this.pepStore.set(this.normalizePepKey(k, ownBare), { ...v })
      }
    }
    this.uploadServiceJid = options.uploadServiceJid ?? `upload.${this.domain}`
    this.uploadPutUrl = options.uploadPutUrl ?? `https://${this.uploadServiceJid}/file_share/slot/abc.bin`
    this.uploadGetUrl = options.uploadGetUrl ?? `https://${this.uploadServiceJid}/file_share/slot/abc.bin`
    this.onIq = options.onIq
    this.onMessage = options.onMessage
  }

  private ownBareJid(): string {
    return (this.boundJid.split('/')[0] ?? this.boundJid).trim().toLowerCase()
  }

  private normalizePepKey(nodeOrKey: string, defaultOwner: string): string {
    const idx = nodeOrKey.indexOf('::')
    if (idx >= 0) {
      const owner = nodeOrKey.slice(0, idx).trim().toLowerCase()
      const node = nodeOrKey.slice(idx + 2)
      return `${owner}::${node}`
    }
    return `${defaultOwner.toLowerCase()}::${nodeOrKey}`
  }

  /** Seed or update a PEP item served by the built-in strict XEP-0060 PEP store. */
  setPepItem(node: string, id: string, payloadXml: string, ownerBareJid?: string): void {
    const owner = (ownerBareJid ?? this.ownBareJid()).trim().toLowerCase()
    this.pepStore.set(`${owner}::${node}`, { id, payloadXml })
  }

  /** Inspect a PEP item currently stored in the built-in PEP store. */
  getPepItem(node: string, ownerBareJid?: string): StoredPepItem | undefined {
    const owner = (ownerBareJid ?? this.ownBareJid()).trim().toLowerCase()
    return this.pepStore.get(`${owner}::${node}`)
  }

  /** Clear recorded protocol violations (e.g. between setup phase and test phase). */
  clearProtocolViolations(): void {
    this.protocolViolations.length = 0
  }

  install(): void {
    if (this.originalWebSocket !== undefined) return
    this.originalWebSocket = globalThis.WebSocket
    const server = this

    class FakeXmppWebSocket implements MockSocketInstance {
      static readonly CONNECTING = 0
      static readonly OPEN = 1
      static readonly CLOSING = 2
      static readonly CLOSED = 3

      readonly url: string
      readonly protocol: string
      readyState = 0
      onopen: ((ev: Event) => void) | null = null
      onmessage: ((ev: MessageEvent) => void) | null = null
      onerror: ((ev: Event) => void) | null = null
      onclose: ((ev: CloseEvent) => void) | null = null

      private authenticated = false
      private closed = false
      private blackholed = false

      constructor(url: string, protocols?: string | string[]) {
        this.url = url
        this.protocol = Array.isArray(protocols) ? (protocols[0] ?? 'xmpp') : (protocols ?? 'xmpp')
        server.connectionCount += 1
        server.activeSocket = this

        queueMicrotask(() => {
          if (this.closed) return
          this.readyState = 1
          this.onopen?.(new Event('open'))
        })
      }

      send(data: string): void {
        if (this.closed) return
        const text = String(data)
        server.sentStanzas.push(text)
        if (this.blackholed) return
        queueMicrotask(() => {
          if (this.closed || this.blackholed) return
          void server.handleClientFrame(this, text, () => this.authenticated, () => {
            this.authenticated = true
          })
        })
      }

      blackhole(): void {
        this.blackholed = true
      }

      close(code = 1000, reason = ''): void {
        if (this.closed) return
        this.closed = true
        this.readyState = 3
        if (server.activeSocket === this) {
          server.activeSocket = null
        }
        queueMicrotask(() => {
          this.onclose?.(makeCloseEvent(code, reason))
        })
      }

      deliver(xml: string): void {
        if (this.closed) return
        queueMicrotask(() => {
          if (this.closed) return
          this.onmessage?.(new MessageEvent('message', { data: xml }))
        })
      }

      forceClose(code = 1006, reason = 'network drop'): void {
        if (this.closed) return
        this.closed = true
        this.readyState = 3
        if (server.activeSocket === this) {
          server.activeSocket = null
        }
        this.onclose?.(makeCloseEvent(code, reason))
      }
    }

    ;(globalThis as { WebSocket: unknown }).WebSocket = FakeXmppWebSocket
  }

  uninstall(): void {
    if (this.activeSocket) {
      this.activeSocket.forceClose(1000, 'teardown')
      this.activeSocket = null
    }
    if (this.originalWebSocket !== undefined) {
      globalThis.WebSocket = this.originalWebSocket
      this.originalWebSocket = undefined
    }
  }

  /** Push an inbound XMPP XML stanza from the mock server to the active WASM WebSocket. */
  injectStanza(xml: string): void {
    if (!this.activeSocket) {
      throw new Error('MockXmppWebSocketServer has no active WebSocket connection')
    }
    this.activeSocket.deliver(xml)
  }

  /** Abruptly close the active WebSocket to trigger disconnect / XEP-0198 resumption flows. */
  dropSocket(code = 1006, reason = 'simulated drop'): void {
    this.activeSocket?.forceClose(code, reason)
  }

  /**
   * Silently drop all further client frames on the active WebSocket without emitting `onclose`,
   * simulating a half-open network socket after mobile/PWA background suspension.
   */
  blackholeActiveSocket(): void {
    this.activeSocket?.blackhole()
  }

  /** Push a stream-level `<stream:error>` and close the active WebSocket. */
  sendStreamError(condition: string, text?: string): void {
    if (!this.activeSocket) return
    const textEl = text
      ? `<text xmlns="urn:ietf:params:xml:ns:xmpp-streams">${escapeXml(text)}</text>`
      : ''
    this.activeSocket.deliver(
      `<stream:error xmlns:stream="http://etherx.jabber.org/streams">` +
        `<${escapeXml(condition)} xmlns="urn:ietf:params:xml:ns:xmpp-streams"/>` +
        `${textEl}` +
        `</stream:error>`,
    )
    this.activeSocket.forceClose(1011, condition)
  }

  private async handleClientFrame(
    socket: MockSocketInstance,
    xml: string,
    isAuthenticated: () => boolean,
    markAuthenticated: () => void,
  ): Promise<void> {
    const trimmed = xml.trim()
    if (!trimmed) return

    // 1. RFC 7395 <open/>
    if (/^<open\b/.test(trimmed)) {
      socket.deliver(
        `<open xmlns="urn:ietf:params:xml:ns:xmpp-framing" from="${escapeXml(this.domain)}" id="srv-${this.connectionCount}" version="1.0"/>`,
      )
      if (!isAuthenticated()) {
        const sasl2El = this.sasl2Fast?.enabled
          ? `<authentication xmlns="urn:xmpp:sasl:2">` +
              `<mechanism>PLAIN</mechanism>` +
              `<inline>` +
              `<fast xmlns="urn:xmpp:fast:0"><mechanism>HT-SHA-256-NONE</mechanism></fast>` +
              `<bind xmlns="urn:xmpp:bind:0"/>` +
              `<sm xmlns="urn:xmpp:sm:3"/>` +
              `</inline>` +
              `</authentication>`
          : ''
        socket.deliver(
          `<stream:features xmlns:stream="http://etherx.jabber.org/streams">` +
            `${sasl2El}` +
            `<mechanisms xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><mechanism>PLAIN</mechanism></mechanisms>` +
            `</stream:features>`,
        )
      } else {
        const csiFeature = this.advertiseCsi ? `<csi xmlns="urn:xmpp:csi:0"/>` : ''
        socket.deliver(
          `<stream:features xmlns:stream="http://etherx.jabber.org/streams">` +
            `<bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"/>` +
            `<sm xmlns="urn:xmpp:sm:3"/>` +
            `${csiFeature}` +
            `</stream:features>`,
        )
      }
      return
    }

    // 2. RFC 7395 <close/>
    if (/^<close\b/.test(trimmed)) {
      socket.deliver(`<close xmlns="urn:ietf:params:xml:ns:xmpp-framing"/>`)
      socket.close(1000, 'stream closed')
      return
    }

    // 3. SASL PLAIN <auth/>
    if (/^<auth\b/.test(trimmed)) {
      markAuthenticated()
      socket.deliver(`<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl"/>`)
      return
    }

    // 3b. XEP-0388 SASL2 / XEP-0484 FAST <authenticate/>
    if (/^<authenticate\b/.test(trimmed) && trimmed.includes('urn:xmpp:sasl:2')) {
      const mechanism = getAttr(trimmed, 'mechanism') ?? ''
      const uaMatch = trimmed.match(/<user-agent\b[^>]*\bid=(?:"([^"]*)"|'([^']*)')/)
      const userAgentId = uaMatch ? (uaMatch[1] ?? uaMatch[2] ?? null) : null
      const usedFast = /<fast\b/.test(trimmed)
      const requestedToken = /<request-token\b/.test(trimmed)
      const record: RecordedSasl2Auth = {
        mechanism,
        userAgentId,
        usedFast,
        requestedToken,
        rawXml: trimmed,
      }
      this.lastSasl2Auth = record
      this.sasl2Auths.push(record)

      const cfg = this.sasl2Fast
      if (mechanism === 'HT-SHA-256-NONE') {
        let valid = true
        if (cfg?.expectedUserAgentId !== undefined && userAgentId !== cfg.expectedUserAgentId) {
          valid = false
        }
        if (valid && cfg?.expectedToken !== undefined) {
          const initMatch = trimmed.match(/<initial-response\b[^>]*>([^<]*)<\/initial-response>/)
          const initB64 = initMatch ? initMatch[1].trim() : ''
          const decoded = Buffer.from(initB64, 'base64')
          const nulIdx = decoded.indexOf(0)
          if (nulIdx <= 0) {
            valid = false
          } else {
            const authcid = decoded.subarray(0, nulIdx).toString('utf8')
            const providedTag = decoded.subarray(nulIdx + 1)
            const expectedUsername = this.boundJid.split('@')[0] ?? ''
            const expectedTag = createHmac('sha256', cfg.expectedToken)
              .update('Initiator')
              .digest()
            if (
              authcid !== expectedUsername ||
              providedTag.length !== expectedTag.length ||
              !timingSafeEqual(providedTag, expectedTag)
            ) {
              valid = false
            }
          }
        }
        if (!valid && cfg?.rejectInvalidToken !== false) {
          socket.deliver(
            `<failure xmlns="urn:xmpp:sasl:2">` +
              `<not-authorized xmlns="urn:ietf:params:xml:ns:xmpp-sasl"/>` +
              `</failure>`,
          )
          return
        }
      }

      markAuthenticated()
      const additionalDataEl =
        mechanism === 'HT-SHA-256-NONE' && cfg?.expectedToken
          ? `<additional-data xmlns="urn:xmpp:sasl:2">${createHmac('sha256', cfg.expectedToken)
              .update('Responder')
              .digest('base64')}</additional-data>`
          : ''
      const expiryAttr = cfg?.issueExpiry ? ` expiry="${escapeXml(cfg.issueExpiry)}"` : ''
      const tokenEl =
        requestedToken && cfg?.issueToken
          ? `<token xmlns="urn:xmpp:fast:0" token="${escapeXml(cfg.issueToken)}"${expiryAttr}/>`
          : ''
      const hasInlineResume = /<resume\b[^>]*urn:xmpp:sm:3/.test(trimmed)
      let inlineResultEl = ''
      if (hasInlineResume && this.allowSmResume) {
        const resumeMatch = trimmed.match(/<resume\b[^>]*\bprevid=(?:"([^"]*)"|'([^']*)')/)
        const previd = (resumeMatch ? (resumeMatch[1] ?? resumeMatch[2]) : null) ?? this.smId
        this.smResumeCount += 1
        inlineResultEl = `<resumed xmlns="urn:xmpp:sm:3" h="${this.inboundCount}" previd="${escapeXml(previd)}"/>`
      } else if (/<bind\b/.test(trimmed)) {
        inlineResultEl = `<bound xmlns="urn:xmpp:bind:0"/>`
      }
      socket.deliver(
        `<success xmlns="urn:xmpp:sasl:2">` +
          `<authorization-identifier>${escapeXml(this.boundJid)}</authorization-identifier>` +
          `${additionalDataEl}${tokenEl}${inlineResultEl}` +
          `</success>`,
      )
      return
    }

    // 4. XEP-0198 Stream Management <enable/>, <resume/>, <r/>, <a/>
    if (/^<enable\b/.test(trimmed) && trimmed.includes('urn:xmpp:sm:3')) {
      this.inboundCount = 0
      socket.deliver(
        `<enabled xmlns="urn:xmpp:sm:3" id="${escapeXml(this.smId)}" resume="true" max="300"/>`,
      )
      return
    }
    if (/^<resume\b/.test(trimmed) && trimmed.includes('urn:xmpp:sm:3')) {
      const previd = getAttr(trimmed, 'previd') ?? this.smId
      if (this.allowSmResume) {
        this.smResumeCount += 1
        socket.deliver(
          `<resumed xmlns="urn:xmpp:sm:3" h="${this.inboundCount}" previd="${escapeXml(previd)}"/>`,
        )
      } else {
        socket.deliver(
          `<failed xmlns="urn:xmpp:sm:3"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></failed>`,
        )
      }
      return
    }
    if (/^<r\b/.test(trimmed) && trimmed.includes('urn:xmpp:sm:3')) {
      socket.deliver(`<a xmlns="urn:xmpp:sm:3" h="${this.inboundCount}"/>`)
      return
    }
    if (/^<a\b/.test(trimmed) && trimmed.includes('urn:xmpp:sm:3')) {
      return
    }

    // 4b. XEP-0352 §4.1 CSI (<active/> / <inactive/>)
    if (/^<(?:active|inactive)\b/.test(trimmed) && trimmed.includes('urn:xmpp:csi:0')) {
      if (!this.advertiseCsi) {
        const tag = /^<active\b/.test(trimmed) ? '<active/>' : '<inactive/>'
        this.protocolViolations.push(
          `XEP-0352 §4.1: client sent CSI ${tag} without server advertising <csi xmlns="urn:xmpp:csi:0"/>`,
        )
        if (this.strictMode) {
          this.sendStreamError('unsupported-stanza-type', 'CSI was not advertised in stream features')
        }
      }
      return
    }

    // Count XMPP stanzas (<iq>, <message>, <presence>) for SM `h`
    if (/^<(?:iq|message|presence)\b/.test(trimmed)) {
      this.inboundCount += 1
    }

    // 5. <iq>
    if (/^<iq\b/.test(trimmed)) {
      await this.handleIq(socket, trimmed)
      return
    }

    // 6. <presence>
    if (/^<presence\b/.test(trimmed)) {
      this.handlePresence(socket, trimmed)
      return
    }

    // 7. <message>
    if (/^<message\b/.test(trimmed)) {
      this.onMessage?.(trimmed, replyXml => socket.deliver(replyXml))
      return
    }
  }

  private async handleIq(socket: MockSocketInstance, xml: string): Promise<void> {
    const id = getAttr(xml, 'id') ?? 'iq-0'
    const type = getAttr(xml, 'type') ?? 'get'
    const to = getAttr(xml, 'to') ?? ''

    if (type === 'result' || type === 'error') {
      return
    }

    // Strict Prosody-grade XEP-0060 §6.5.8.2 validation:
    // `<items>` MUST NOT specify both `max_items` AND `<item id="..."/>`.
    if (type === 'get' && xml.includes('http://jabber.org/protocol/pubsub')) {
      const itemsMatch = xml.match(/<items\b([^>]*)>([\s\S]*?)<\/items>/)
      if (itemsMatch) {
        const itemsAttrs = itemsMatch[1] ?? ''
        const itemsInner = itemsMatch[2] ?? ''
        const hasMaxItems = /\bmax_items\s*=\s*(?:"[^"]*"|'[^']*')/.test(itemsAttrs)
        const hasItemId = /<item\b[^>]*\bid\s*=\s*(?:"[^"]*"|'[^']*')/.test(itemsInner)
        if (hasMaxItems && hasItemId) {
          this.protocolViolations.push(
            `XEP-0060 §6.5.8.2: <items> specified both max_items and <item id="..."/> (iq id=${id})`,
          )
          socket.deliver(
            `<iq type="error" id="${escapeXml(id)}" from="${escapeXml(to || this.ownBareJid())}">` +
              `<error type="modify"><bad-request xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>` +
              `</iq>`,
          )
          return
        }
      }
    }

    // Strict XEP-0059 RSM validation:
    // MAM `<set xmlns="http://jabber.org/protocol/rsm">` MUST NOT contain both `<before` and `<after`.
    if (xml.includes('urn:xmpp:mam:2') && xml.includes('http://jabber.org/protocol/rsm')) {
      const rsmMatch = xml.match(/<set\b[^>]*>([\s\S]*?)<\/set>/)
      if (rsmMatch) {
        const setInner = rsmMatch[1] ?? ''
        if (/<before\b/.test(setInner) && /<after\b/.test(setInner)) {
          this.protocolViolations.push(
            `XEP-0059 RSM: MAM <set> specified both <before> and <after> (iq id=${id})`,
          )
          socket.deliver(
            `<iq type="error" id="${escapeXml(id)}"${to ? ` from="${escapeXml(to)}"` : ''}>` +
              `<error type="modify"><bad-request xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>` +
              `</iq>`,
          )
          return
        }
      }
    }

    // Strict XEP-0363 §4 HTTP File Upload validation:
    // `<request>` MUST NOT specify `size="0"` or empty `content-type=""`.
    if (xml.includes('urn:xmpp:http:upload:0') && /<request\b/.test(xml)) {
      const reqMatch = xml.match(/<request\b([^>]*)>/)
      const reqAttrs = reqMatch?.[1] ?? ''
      const sizeAttr = getAttr(reqAttrs, 'size')
      const contentTypeAttr = getAttr(reqAttrs, 'content-type')
      if (sizeAttr === '0' || contentTypeAttr === '') {
        this.protocolViolations.push(
          `XEP-0363 §4: invalid upload <request> (size="${sizeAttr ?? ''}", content-type="${contentTypeAttr ?? ''}") (iq id=${id})`,
        )
        socket.deliver(
          `<iq type="error" id="${escapeXml(id)}" from="${escapeXml(to || this.uploadServiceJid)}">` +
            `<error type="modify"><bad-request xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>` +
            `</iq>`,
        )
        return
      }
    }

    if (this.onIq) {
      const handled = await this.onIq(xml, id, replyXml => socket.deliver(replyXml))
      if (handled) return
    }

    // Resource bind
    if (xml.includes('urn:ietf:params:xml:ns:xmpp-bind')) {
      socket.deliver(
        `<iq type="result" id="${escapeXml(id)}">` +
          `<bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"><jid>${escapeXml(this.boundJid)}</jid></bind>` +
          `</iq>`,
      )
      return
    }

    // Carbons enable
    if (xml.includes('urn:xmpp:carbons:2')) {
      socket.deliver(`<iq type="result" id="${escapeXml(id)}"/>`)
      return
    }

    // Roster get
    if (xml.includes('jabber:iq:roster') && type === 'get') {
      const itemsXml = this.roster
        .map(
          item =>
            `<item jid="${escapeXml(item.jid)}"${item.name ? ` name="${escapeXml(item.name)}"` : ''} subscription="${escapeXml(item.subscription ?? 'both')}"/>`,
        )
        .join('')
      socket.deliver(
        `<iq type="result" id="${escapeXml(id)}"><query xmlns="jabber:iq:roster">${itemsXml}</query></iq>`,
      )
      return
    }

    // Bookmarks 2 (XEP-0402)
    if (xml.includes('urn:xmpp:bookmarks:1') && type === 'get') {
      const itemsXml = this.bookmarks
        .map(bm => {
          const nameAttr = bm.name ? ` name="${escapeXml(bm.name)}"` : ''
          const autojoinAttr = ` autojoin="${bm.autojoin ? 'true' : 'false'}"`
          const nickEl = bm.nick ? `<nick>${escapeXml(bm.nick)}</nick>` : ''
          return `<item id="${escapeXml(bm.jid)}"><conference xmlns="urn:xmpp:bookmarks:1"${nameAttr}${autojoinAttr}>${nickEl}</conference></item>`
        })
        .join('')
      socket.deliver(
        `<iq type="result" id="${escapeXml(id)}">` +
          `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
          `<items node="urn:xmpp:bookmarks:1">${itemsXml}</items>` +
          `</pubsub></iq>`,
      )
      return
    }

    // Blocking (XEP-0191)
    if (xml.includes('urn:xmpp:blocking') && type === 'get') {
      socket.deliver(
        `<iq type="result" id="${escapeXml(id)}"><blocklist xmlns="urn:xmpp:blocking"/></iq>`,
      )
      return
    }

    // HTTP File Upload slot (XEP-0363)
    if (xml.includes('urn:xmpp:http:upload:0') && xml.includes('<request')) {
      socket.deliver(
        `<iq type="result" from="${escapeXml(this.uploadServiceJid)}" id="${escapeXml(id)}">` +
          `<slot xmlns="urn:xmpp:http:upload:0">` +
          `<put url="${escapeXml(this.uploadPutUrl)}"/>` +
          `<get url="${escapeXml(this.uploadGetUrl)}"/>` +
          `</slot></iq>`,
      )
      return
    }

    // MAM query (XEP-0313)
    if (xml.includes('urn:xmpp:mam:2') && xml.includes('<query')) {
      this.handleMamQuery(socket, xml, id, to)
      return
    }

    // Built-in strict PEP store (served ONLY after passing XEP-0060 §6.5.8.2 above)
    if (
      (this.enablePepStore || this.pepStore.size > 0) &&
      xml.includes('http://jabber.org/protocol/pubsub') &&
      !xml.includes('urn:xmpp:bookmarks:1')
    ) {
      const owner = (to || this.ownBareJid()).trim().toLowerCase()
      if (type === 'set') {
        const pubMatch = xml.match(/<publish\b([^>]*)>([\s\S]*?)<\/publish>/)
        if (pubMatch) {
          const node = getAttr(pubMatch[1] ?? '', 'node') ?? ''
          if (node) {
            const itemMatch = (pubMatch[2] ?? '').match(/<item\b([^>]*)>([\s\S]*?)<\/item>/)
            const itemId = (itemMatch ? getAttr(itemMatch[1] ?? '', 'id') : null) ?? 'current'
            const payloadXml = itemMatch?.[2]?.trim() ?? ''
            if (payloadXml) {
              this.pepStore.set(`${owner}::${node}`, { id: itemId, payloadXml })
            }
            socket.deliver(
              `<iq type="result" id="${escapeXml(id)}">` +
                `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
                `<publish node="${escapeXml(node)}"><item id="${escapeXml(itemId)}"/></publish>` +
                `</pubsub></iq>`,
            )
            return
          }
        }
      } else if (type === 'get') {
        const itemsOpen = xml.match(/<items\b([^>]*?)(?:\/>|>)/)
        const node = itemsOpen ? (getAttr(itemsOpen[1] ?? '', 'node') ?? '') : ''
        if (node) {
          const entry = this.pepStore.get(`${owner}::${node}`)
          if (entry) {
            socket.deliver(
              `<iq type="result"${to ? ` from="${escapeXml(to)}"` : ''} id="${escapeXml(id)}">` +
                `<pubsub xmlns="http://jabber.org/protocol/pubsub">` +
                `<items node="${escapeXml(node)}">` +
                `<item id="${escapeXml(entry.id)}">${entry.payloadXml}</item>` +
                `</items></pubsub></iq>`,
            )
            return
          }
          if (this.enablePepStore) {
            socket.deliver(
              `<iq type="error"${to ? ` from="${escapeXml(to)}"` : ''} id="${escapeXml(id)}">` +
                `<error type="cancel"><item-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error>` +
                `</iq>`,
            )
            return
          }
        }
      }
    }

    // Disco#items on domain
    if (xml.includes('http://jabber.org/protocol/disco#items') && (!to || to === this.domain)) {
      if (xml.includes('http://jabber.org/protocol/commands')) {
        socket.deliver(
          `<iq type="result" from="${escapeXml(this.domain)}" id="${escapeXml(id)}">` +
            `<query xmlns="http://jabber.org/protocol/disco#items" node="http://jabber.org/protocol/commands"/>` +
            `</iq>`,
        )
        return
      }
      socket.deliver(
        `<iq type="result" from="${escapeXml(this.domain)}" id="${escapeXml(id)}">` +
          `<query xmlns="http://jabber.org/protocol/disco#items">` +
          `<item jid="conference.${escapeXml(this.domain)}"/>` +
          `<item jid="${escapeXml(this.uploadServiceJid)}"/>` +
          `</query></iq>`,
      )
      return
    }

    // Disco#info
    if (xml.includes('http://jabber.org/protocol/disco#info')) {
      if (to === this.uploadServiceJid) {
        socket.deliver(
          `<iq type="result" from="${escapeXml(this.uploadServiceJid)}" id="${escapeXml(id)}">` +
            `<query xmlns="http://jabber.org/protocol/disco#info">` +
            `<identity category="store" type="file" name="HTTP File Upload"/>` +
            `<feature var="urn:xmpp:http:upload:0"/>` +
            `<x xmlns="jabber:x:data" type="result">` +
            `<field var="FORM_TYPE" type="hidden"><value>urn:xmpp:http:upload:0</value></field>` +
            `<field var="max-file-size"><value>10485760</value></field>` +
            `</x></query></iq>`,
        )
        return
      }
      if (to === `conference.${this.domain}`) {
        socket.deliver(
          `<iq type="result" from="${escapeXml(to)}" id="${escapeXml(id)}">` +
            `<query xmlns="http://jabber.org/protocol/disco#info">` +
            `<identity category="conference" type="text" name="Rooms"/>` +
            `<feature var="http://jabber.org/protocol/muc"/>` +
            `</query></iq>`,
        )
        return
      }
      if (to && this.mucRooms[to.toLowerCase()]) {
        const cfg = this.mucRooms[to.toLowerCase()]
        socket.deliver(
          `<iq type="result" from="${escapeXml(to)}" id="${escapeXml(id)}">` +
            `<query xmlns="http://jabber.org/protocol/disco#info">` +
            `<identity category="conference" type="text" name="${escapeXml(cfg.name ?? to)}"/>` +
            `<feature var="http://jabber.org/protocol/muc"/>` +
            `<feature var="urn:xmpp:mam:2"/>` +
            `<feature var="urn:xmpp:occupant-id:0"/>` +
            `<feature var="muc_nonanonymous"/>` +
            `</query></iq>`,
        )
        return
      }
      const baseDomainFeatures = [
        'urn:xmpp:mam:2',
        'urn:xmpp:carbons:2',
        'urn:xmpp:blocking',
        'http://jabber.org/protocol/pubsub',
        'urn:xmpp:bookmarks:1#compat',
      ]
      const extraFeatures = !to || to === this.domain ? this.domainFeatures : []
      const domainFeaturesXml = [...new Set([...baseDomainFeatures, ...extraFeatures])]
        .map(f => `<feature var="${escapeXml(f)}"/>`)
        .join('')
      socket.deliver(
        `<iq type="result" from="${escapeXml(to || this.domain)}" id="${escapeXml(id)}">` +
          `<query xmlns="http://jabber.org/protocol/disco#info">` +
          `<identity category="server" type="im" name="${escapeXml(this.domain)}"/>` +
          `${domainFeaturesXml}` +
          `</query></iq>`,
      )
      return
    }

    // Default IQ result so no round-trip hangs
    socket.deliver(
      `<iq type="result"${to ? ` from="${escapeXml(to)}"` : ''} id="${escapeXml(id)}"/>`,
    )
  }

  private handleMamQuery(socket: MockSocketInstance, xml: string, id: string, to: string): void {
    const queryOpen = xml.match(/<query\b([^>]*)>/)
    const queryId = queryOpen ? (getAttr(queryOpen[1] ?? '', 'queryid') ?? '') : ''
    const withMatch = xml.match(
      /<field\b[^>]*\bvar=(?:"with"|'with')[^>]*>[\s\S]*?<value[^>]*>([^<]*)<\/value>/,
    )
    const withJid = withMatch?.[1]?.trim().toLowerCase() ?? ''
    const ownBare = this.ownBareJid()

    let entries: string[]
    if (withJid) {
      entries = this.mamArchivesByWith.get(withJid) ?? []
    } else if (
      to &&
      to.toLowerCase() !== this.domain.toLowerCase() &&
      to.toLowerCase() !== ownBare
    ) {
      entries = this.mamArchivesByWith.get(to.toLowerCase()) ?? []
    } else {
      entries = this.accountMamArchive
    }

    const maxMatch = xml.match(/<max[^>]*>(\d+)<\/max>/)
    const maxCount = maxMatch ? Math.max(0, parseInt(maxMatch[1], 10)) : 50
    const beforeEmpty = /<before\b[^>]*\/>|<before\b[^>]*><\/before>/.test(xml)
    const beforeMatch = xml.match(/<before\b[^>]*>([^<]+)<\/before>/)
    const afterMatch = xml.match(/<after\b[^>]*>([^<]+)<\/after>/)
    const beforeId = beforeMatch?.[1]?.trim() ?? null
    const afterId = afterMatch?.[1]?.trim() ?? null

    const indexed = entries.map((raw, idx) => {
      const resIdMatch = raw.match(/<result\b[^>]*\bid=(?:"([^"]*)"|'([^']*)')/)
      const stanzaIdMatch = raw.match(/<stanza-id\b[^>]*\bid=(?:"([^"]*)"|'([^']*)')/)
      const msgIdMatch = raw.match(/<message\b[^>]*\bid=(?:"([^"]*)"|'([^']*)')/)
      const archiveId =
        resIdMatch?.[1] ??
        resIdMatch?.[2] ??
        stanzaIdMatch?.[1] ??
        stanzaIdMatch?.[2] ??
        msgIdMatch?.[1] ??
        msgIdMatch?.[2] ??
        `mam-${idx + 1}`
      return { raw, archiveId }
    })

    let slice = indexed
    let complete = true
    if (beforeId) {
      const pos = indexed.findIndex(e => e.archiveId === beforeId)
      const older = pos >= 0 ? indexed.slice(0, pos) : indexed
      if (older.length > maxCount) {
        slice = older.slice(older.length - maxCount)
        complete = false
      } else {
        slice = older
        complete = true
      }
    } else if (afterId) {
      const pos = indexed.findIndex(e => e.archiveId === afterId)
      const newer = pos >= 0 ? indexed.slice(pos + 1) : indexed
      if (newer.length > maxCount) {
        slice = newer.slice(0, maxCount)
        complete = false
      } else {
        slice = newer
        complete = true
      }
    } else if (beforeEmpty) {
      if (indexed.length > maxCount) {
        slice = indexed.slice(indexed.length - maxCount)
        complete = false
      } else {
        slice = indexed
        complete = true
      }
    } else if (indexed.length > maxCount) {
      slice = indexed.slice(0, maxCount)
      complete = false
    }

    const archiveFrom = to || ownBare
    for (const item of slice) {
      const trimmed = item.raw.trim()
      if (trimmed.includes('<result') && trimmed.includes('urn:xmpp:mam:2')) {
        const outXml =
          queryId && !/\bqueryid=/.test(trimmed)
            ? trimmed.replace(/<result\b/, `<result queryid="${escapeXml(queryId)}"`)
            : queryId
              ? trimmed.replace(/\bqueryid=(?:"[^"]*"|'[^']*')/, `queryid="${escapeXml(queryId)}"`)
              : trimmed
        socket.deliver(outXml)
      } else {
        const delayMatch = trimmed.match(/<delay\b[^>]*\bstamp=(?:"([^"]*)"|'([^']*)')/)
        const stamp = delayMatch?.[1] ?? delayMatch?.[2] ?? '2026-01-15T12:00:00Z'
        const queryAttr = queryId ? ` queryid="${escapeXml(queryId)}"` : ''
        const innerMsg = /^<message\b(?![^>]*\bxmlns=)/.test(trimmed)
          ? trimmed.replace(/^<message\b/, '<message xmlns="jabber:client"')
          : trimmed
        socket.deliver(
          `<message from="${escapeXml(archiveFrom)}" to="${escapeXml(this.boundJid)}">` +
            `<result xmlns="urn:xmpp:mam:2"${queryAttr} id="${escapeXml(item.archiveId)}">` +
            `<forwarded xmlns="urn:xmpp:forward:0">` +
            `<delay xmlns="urn:xmpp:delay" stamp="${escapeXml(stamp)}"/>` +
            `${innerMsg}` +
            `</forwarded></result></message>`,
        )
      }
    }

    const firstEl = slice.length > 0 ? `<first>${escapeXml(slice[0].archiveId)}</first>` : ''
    const lastEl =
      slice.length > 0 ? `<last>${escapeXml(slice[slice.length - 1].archiveId)}</last>` : ''
    socket.deliver(
      `<iq type="result"${to ? ` from="${escapeXml(to)}"` : ''} id="${escapeXml(id)}">` +
        `<fin xmlns="urn:xmpp:mam:2" complete="${complete ? 'true' : 'false'}">` +
        `<set xmlns="http://jabber.org/protocol/rsm">${firstEl}${lastEl}<count>${indexed.length}</count></set>` +
        `</fin></iq>`,
    )
  }

  private handlePresence(socket: MockSocketInstance, xml: string): void {
    const to = getAttr(xml, 'to')
    const type = getAttr(xml, 'type')

    // Strict RFC 6121 §4.3.1: clients MUST NOT send c2s `<presence type="probe"/>`.
    if (type === 'probe') {
      this.protocolViolations.push(`RFC 6121 §4.3.1: outgoing c2s <presence type="probe"/>`)
      return
    }

    if (!to || !to.includes('/')) return

    const slash = to.indexOf('/')
    const roomJid = to.slice(0, slash).toLowerCase()
    const nick = to.slice(slash + 1)

    if (type === 'unavailable') {
      socket.deliver(
        `<presence from="${escapeXml(`${roomJid}/${nick}`)}" to="${escapeXml(this.boundJid)}" type="unavailable">` +
          `<x xmlns="http://jabber.org/protocol/muc#user">` +
          `<item affiliation="none" role="none"/>` +
          `<status code="110"/>` +
          `</x></presence>`,
      )
      return
    }

    if (xml.includes('http://jabber.org/protocol/muc')) {
      const errCfg = this.mucRoomErrors[roomJid]
      if (errCfg) {
        const pwMatch = xml.match(/<password[^>]*>([^<]*)<\/password>/)
        const sentPassword = pwMatch ? pwMatch[1] : undefined
        if (!errCfg.requiredPassword || sentPassword !== errCfg.requiredPassword) {
          const errType = errCfg.type ?? 'auth'
          const textEl = errCfg.text
            ? `<text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas">${escapeXml(errCfg.text)}</text>`
            : ''
          socket.deliver(
            `<presence from="${escapeXml(`${roomJid}/${nick}`)}" to="${escapeXml(this.boundJid)}" type="error">` +
              `<x xmlns="http://jabber.org/protocol/muc"/>` +
              `<error type="${escapeXml(errType)}">` +
              `<${escapeXml(errCfg.condition)} xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/>` +
              `${textEl}` +
              `</error></presence>`,
          )
          return
        }
      }
      const cfg = this.mucRooms[roomJid]
      const others = (cfg?.occupants ?? []).filter(o => o.nick !== nick)
      for (const occ of others) {
        const jidAttr = occ.jid ? ` jid="${escapeXml(occ.jid)}"` : ''
        const showEl = occ.show ? `<show>${escapeXml(occ.show)}</show>` : ''
        const statusEl = occ.status ? `<status>${escapeXml(occ.status)}</status>` : ''
        const occIdEl = occ.occupantId
          ? `<occupant-id xmlns="urn:xmpp:occupant-id:0" id="${escapeXml(occ.occupantId)}"/>`
          : ''
        socket.deliver(
          `<presence from="${escapeXml(`${roomJid}/${occ.nick}`)}" to="${escapeXml(this.boundJid)}">` +
            `${showEl}${statusEl}${occIdEl}` +
            `<x xmlns="http://jabber.org/protocol/muc#user">` +
            `<item affiliation="${escapeXml(occ.affiliation ?? 'member')}" role="${escapeXml(occ.role ?? 'participant')}"${jidAttr}/>` +
            `</x></presence>`,
        )
      }
      const selfCfg = (cfg?.occupants ?? []).find(o => o.nick === nick)
      const selfOccIdEl = selfCfg?.occupantId
        ? `<occupant-id xmlns="urn:xmpp:occupant-id:0" id="${escapeXml(selfCfg.occupantId)}"/>`
        : ''
      socket.deliver(
        `<presence from="${escapeXml(`${roomJid}/${nick}`)}" to="${escapeXml(this.boundJid)}">` +
          `${selfOccIdEl}` +
          `<x xmlns="http://jabber.org/protocol/muc#user">` +
          `<item affiliation="${escapeXml(selfCfg?.affiliation ?? 'owner')}" role="${escapeXml(selfCfg?.role ?? 'moderator')}" jid="${escapeXml(this.boundJid)}"/>` +
          `<status code="110"/>` +
          `</x></presence>`,
      )

      // Deliver optional XEP-0045 MUC join history stanzas (e.g. `<delay stamp="..."/>` OX messages).
      const historyStanzas = [
        ...(cfg?.joinHistory ?? []),
        ...(this.mucJoinHistory[roomJid] ?? []),
      ]
      for (const histXml of historyStanzas) {
        socket.deliver(histXml)
      }
    }
  }
}

function makeCloseEvent(code: number, reason: string): CloseEvent {
  if (typeof CloseEvent !== 'undefined') {
    return new CloseEvent('close', { code, reason })
  }
  return { code, reason, type: 'close' } as unknown as CloseEvent
}

function parseJsonValue<T>(raw: unknown): T {
  if (typeof raw === 'string') {
    if (raw.length === 0) return undefined as T
    return JSON.parse(raw) as T
  }
  return raw as T
}

export interface DirectWasmCoreBridgeOptions {
  /** Optional observer invoked before every command is forwarded to `YakyuCoreWasm`. */
  onCommand?: (command: CoreCommand) => void
}

/**
 * Direct in-process `CoreBridge` implementation backed by a REAL compiled `YakyuCoreWasm`
 * instance (`InMemoryAccountStore`, zero mocked Rust core logic).
 */
export class DirectWasmCoreBridge implements CoreBridge {
  readonly kind = 'wasm-worker' as const
  readonly dispatchedCommands: CoreCommand[] = []

  private readonly onCommand?: (command: CoreCommand) => void
  private handle: YakyuCoreWasmInstance | null = null
  private readonly listeners = new Set<(event: CoreEvent) => void>()
  private disposed = false

  constructor(options: DirectWasmCoreBridgeOptions = {}) {
    this.onCommand = options.onCommand
  }

  async init(): Promise<void> {
    if (this.disposed) {
      throw new CoreBridgeError('disposed', 'DirectWasmCoreBridge has been disposed')
    }
    if (this.handle) return
    const mod = await loadRealWasmModule()
    const instance = new mod.YakyuCoreWasm()
    instance.set_event_callback((eventJson: string) => {
      if (this.disposed) return
      try {
        const parsed = JSON.parse(eventJson) as CoreEvent
        this.emit(parsed)
      } catch (err) {
        this.emit({
          type: 'error',
          code: 'parse_error',
          message: `Failed to parse CoreEvent from real WASM core: ${String(err)}`,
        })
      }
    })
    this.handle = instance
  }

  async dispatch<T = unknown>(command: CoreCommand): Promise<T> {
    if (this.disposed) {
      throw new CoreBridgeError('disposed', 'DirectWasmCoreBridge has been disposed')
    }
    await this.init()
    const handle = this.handle!
    this.dispatchedCommands.push(command)
    this.onCommand?.(command)

    try {
      if (command.type === 'addAccount') {
        const raw = await handle.add_account(JSON.stringify(command.config), false)
        return parseJsonValue<T>(raw)
      }
      if (command.type === 'connect') {
        const raw = await handle.connect_account(command.account_jid)
        return parseJsonValue<T>(raw)
      }
      const raw = await handle.dispatch(JSON.stringify(command))
      return parseJsonValue<T>(raw)
    } catch (err) {
      throw parseCoreBridgeError(err, 'wasm_dispatch_failed')
    }
  }

  async getSnapshot(accountJid?: string): Promise<UiSnapshot> {
    if (this.disposed) {
      throw new CoreBridgeError('disposed', 'DirectWasmCoreBridge has been disposed')
    }
    await this.init()
    try {
      const raw = await this.handle!.snapshot(accountJid ?? null)
      return parseJsonValue<UiSnapshot>(raw)
    } catch (err) {
      throw parseCoreBridgeError(err, 'wasm_snapshot_failed')
    }
  }

  subscribe(listener: (event: CoreEvent) => void): () => void {
    this.listeners.add(listener)
    return () => {
      this.listeners.delete(listener)
    }
  }

  dispose(): void {
    if (this.disposed) return
    this.disposed = true
    this.listeners.clear()
    if (this.handle) {
      try {
        this.handle.clear_event_callback()
        this.handle.free()
      } catch {
        // Ignore teardown races.
      }
      this.handle = null
    }
  }

  private emit(event: CoreEvent): void {
    for (const listener of [...this.listeners]) {
      try {
        listener(event)
      } catch {
        // Isolate subscriber exceptions.
      }
    }
  }
}
