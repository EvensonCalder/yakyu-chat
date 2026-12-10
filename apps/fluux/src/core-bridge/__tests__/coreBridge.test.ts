// @scope.file fluux.core_bridge.tests
// @hash sha256:pending
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default fluux.core_bridge.index sha256:pending
// @ref default fluux.core_bridge.hydrate sha256:pending
// @ref default fluux.core_bridge.wasm_worker_bridge sha256:pending
// @ref default fluux.core_bridge.tauri_bridge sha256:pending
// @ref default fluux.core_bridge.worker sha256:pending
// Vitest unit test suite covering `hydrateSnapshot`, `applyCoreEvent` (messaging, edits, retractions, reactions, unread counts, OpenPGP PQC & outer-signature security metadata, connection transitions, multi-account snapshot merges), `WasmWorkerCoreBridge` correlated RPC over a mock Worker, `TauriCoreBridge` lifecycle handshake, and absence of plaintext history export.

import { describe, expect, it, vi } from 'vitest'
import {
  CoreBridgeError,
  OUTER_SIGNATURE_NOTE,
  TAURI_CORE_EVENT_NAME,
  TauriCoreBridge,
  WasmWorkerCoreBridge,
  applyCoreEvent,
  createCoreBridge,
  createCoreBridgeStore,
  createEmptyCoreViewState,
  hasOuterSignatureWarning,
  hydrateSnapshot,
  isPostQuantumMessage,
  type AccountSnapshot,
  type ConversationSummary,
  type CoreEvent,
  type MessageRecord,
  type UiSnapshot,
  type WorkerLike,
  type WorkerMessageToMain,
  type WorkerRpcRequest,
} from '../index'
import { createWorkerMessageHandler, type YakyuCoreWasmHandle } from '../worker'

function makeConversation(
  accountJid: string,
  jid: string,
  overrides: Partial<ConversationSummary> = {},
): ConversationSummary {
  return {
    account_jid: accountJid,
    jid,
    kind: 'chat',
    name: jid.split('@')[0],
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
    occupantCount: 0,
    ...overrides,
  }
}

function makeMessage(
  accountJid: string,
  conversationJid: string,
  id: string,
  overrides: Partial<MessageRecord> = {},
): MessageRecord {
  return {
    id,
    account_jid: accountJid,
    conversation_jid: conversationJid,
    stanza_id: `stanza-${id}`,
    origin_id: `origin-${id}`,
    sender_jid: conversationJid,
    sender_nick: null,
    occupant_id: null,
    outgoing: false,
    body: 'Hello world',
    timestamp_ms: 1_700_000_000_000,
    edited_at_ms: null,
    retracted: false,
    reply_to_id: null,
    reply_to_sender: null,
    attachments: [],
    reactions: [],
    security: null,
    delivery_state: 'sent',
    raw_xml: null,
    ...overrides,
  }
}

function makeAccountSnapshot(
  accountJid: string,
  overrides: Partial<AccountSnapshot> = {},
): AccountSnapshot {
  return {
    accountJid,
    status: { state: 'connected' },
    conversations: [],
    recentMessages: {},
    roster: [],
    bookmarks: [],
    blockedJids: [],
    openpgp: {
      hasKey: true,
      primaryKey: {
        fingerprint: 'A'.repeat(64),
        publicArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----',
        keychainBacked: true,
        createdAt: '2026-01-01T00:00:00Z',
        componentFingerprints: ['A'.repeat(64)],
        version: 6,
        primaryAlgorithm: 'ML-DSA-65+Ed25519',
        encryptionAlgorithms: ['ML-KEM-768+X25519'],
        isPostQuantum: true,
        hasEncryptionSubkey: true,
      },
      secondaryKeys: [],
      trustVerdict: { status: 'sealed' },
      publishedOnServer: true,
      pqcPinnedPeers: ['bob@example.com'],
    },
    peerKeys: {},
    unreadTotal: 0,
    ...overrides,
  }
}

class MockWorker implements WorkerLike {
  readonly posted: WorkerRpcRequest[] = []
  terminated = false
  private readonly listeners = new Map<string, Set<(event: unknown) => void>>()

  postMessage(message: unknown): void {
    this.posted.push(message as WorkerRpcRequest)
  }

  terminate(): void {
    this.terminated = true
  }

  addEventListener(type: string, listener: (event: unknown) => void): void {
    const set = this.listeners.get(type) ?? new Set()
    set.add(listener)
    this.listeners.set(type, set)
  }

  removeEventListener(type: string, listener: (event: unknown) => void): void {
    this.listeners.get(type)?.delete(listener)
  }

  emitMessage(data: WorkerMessageToMain): void {
    for (const listener of this.listeners.get('message') ?? []) {
      listener({ data })
    }
  }

  emitError(message: string): void {
    for (const listener of this.listeners.get('error') ?? []) {
      listener({ message })
    }
  }
}

describe('CoreBridge state hydration and event reducer', () => {
  it('hydrates multi-account snapshots, orders pinned/recent conversations, and merges single-account updates', () => {
    const alice = 'alice@example.com'
    const work = 'alice@work.example.org'

    const initialSnap: UiSnapshot = {
      generatedAtMs: 1_700_000_010_000,
      unreadTotal: 5,
      accounts: [
        makeAccountSnapshot(alice, {
          boundJid: `${alice}/desktop`,
          unreadTotal: 3,
          conversations: [
            makeConversation(alice, 'carol@example.com', {
              last_message_at: 2000,
              unread_count: 1,
            }),
            makeConversation(alice, 'bob@example.com', {
              last_message_at: 1000,
              unread_count: 2,
              pinned: true,
              isPqcPinned: true,
              peerHasPqc: true,
            }),
          ],
          recentMessages: {
            'bob@example.com': [
              makeMessage(alice, 'bob@example.com', 'm2', { timestamp_ms: 1000, body: 'Second' }),
              makeMessage(alice, 'bob@example.com', 'm1', { timestamp_ms: 500, body: 'First' }),
            ],
          },
        }),
        makeAccountSnapshot(work, {
          unreadTotal: 2,
          conversations: [
            makeConversation(work, 'ops@conference.work.example.org', {
              kind: 'groupchat',
              unread_count: 2,
              last_message_at: 3000,
            }),
          ],
        }),
      ],
    }

    const hydrated = hydrateSnapshot(initialSnap)
    expect(hydrated.accountOrder).toEqual([alice, work])
    expect(hydrated.unreadTotal).toBe(5)
    expect(hydrated.accounts[alice].conversationOrder).toEqual([
      'bob@example.com',
      'carol@example.com',
    ])
    expect(hydrated.accounts[alice].messagesByConversation['bob@example.com'].map(m => m.id)).toEqual([
      'm1',
      'm2',
    ])

    // Single-account snapshot merge keeps the second account intact and recomputes unread total.
    const partialSnap: UiSnapshot = {
      generatedAtMs: 1_700_000_020_000,
      unreadTotal: 0,
      accounts: [
        makeAccountSnapshot(alice, {
          unreadTotal: 0,
          conversations: [
            makeConversation(alice, 'bob@example.com', {
              pinned: true,
              unread_count: 0,
              last_message_at: 1000,
            }),
          ],
        }),
      ],
    }

    const merged = applyCoreEvent(hydrated, { type: 'snapshotReady', snapshot: partialSnap })
    expect(merged.accountOrder).toEqual([alice, work])
    expect(merged.accounts[alice].unreadTotal).toBe(0)
    expect(merged.accounts[work].unreadTotal).toBe(2)
    expect(merged.unreadTotal).toBe(2)
  })

  it('handles incoming message, edit, retraction, reactions, receipt, read marker, and PQC/outer-signature security metadata', () => {
    const account = 'alice@example.com'
    const peer = 'bob@example.com'
    let state = createEmptyCoreViewState()

    // Incoming PQC-encrypted message with verified inner signature.
    const pqcMsg = makeMessage(account, peer, 'msg-1', {
      body: 'Quantum-safe hello',
      timestamp_ms: 10_000,
      security: {
        protocol_id: 'openpgp',
        trust: 'verified',
        fingerprint: 'B'.repeat(64),
        notes: [],
        decrypted_with_pqc: true,
      },
    })
    state = applyCoreEvent(state, { type: 'messageReceived', account_jid: account, message: pqcMsg })
    expect(state.unreadTotal).toBe(1)
    expect(state.accounts[account].conversationsByJid[peer].unread_count).toBe(1)
    expect(state.accounts[account].conversationsByJid[peer].peerHasPqc).toBe(true)
    expect(isPostQuantumMessage(state.accounts[account].messagesByConversation[peer][0])).toBe(true)
    expect(hasOuterSignatureWarning(state.accounts[account].messagesByConversation[peer][0])).toBe(
      false,
    )

    // Incoming message carrying an outer-layer signature must preserve the warning note & never look verified.
    const outerSigMsg = makeMessage(account, peer, 'msg-outer', {
      body: 'Suspicious outer sig',
      timestamp_ms: 11_000,
      security: {
        protocol_id: 'openpgp',
        trust: 'untrusted',
        fingerprint: null,
        notes: [OUTER_SIGNATURE_NOTE],
        decrypted_with_pqc: false,
      },
    })
    state = applyCoreEvent(state, {
      type: 'messageReceived',
      account_jid: account,
      message: outerSigMsg,
    })
    expect(state.unreadTotal).toBe(2)
    const storedOuter = state.accounts[account].messagesByConversation[peer].find(
      m => m.id === 'msg-outer',
    )!
    expect(hasOuterSignatureWarning(storedOuter)).toBe(true)
    expect(storedOuter.security?.trust).toBe('untrusted')

    // XEP-0308 edit + XEP-0444 reaction on msg-1.
    const editedMsg: MessageRecord = {
      ...pqcMsg,
      body: 'Quantum-safe hello (edited)',
      edited_at_ms: 12_000,
      reactions: [{ sender: peer, emoji: '🚀', timestamp: 12_500 }],
    }
    state = applyCoreEvent(state, {
      type: 'messageUpdated',
      account_jid: account,
      conversation_jid: peer,
      message: editedMsg,
    })
    const updatedMsg1 = state.accounts[account].messagesByConversation[peer].find(
      m => m.id === 'msg-1',
    )!
    expect(updatedMsg1.body).toBe('Quantum-safe hello (edited)')
    expect(updatedMsg1.edited_at_ms).toBe(12_000)
    expect(updatedMsg1.reactions).toEqual([{ sender: peer, emoji: '🚀', timestamp: 12_500 }])

    // XEP-0424 retraction on latest message clears preview.
    state = applyCoreEvent(state, {
      type: 'messageUpdated',
      account_jid: account,
      conversation_jid: peer,
      message: { ...outerSigMsg, retracted: true, body: '' },
    })
    expect(state.accounts[account].conversationsByJid[peer].last_message_preview).toBeNull()
    expect(
      state.accounts[account].messagesByConversation[peer].find(m => m.id === 'msg-outer')
        ?.retracted,
    ).toBe(true)

    // Outgoing message + XEP-0184 delivery receipt.
    const sentMsg = makeMessage(account, peer, 'msg-out', {
      sender_jid: account,
      outgoing: true,
      body: 'Ack',
      timestamp_ms: 13_000,
      delivery_state: 'sent',
    })
    state = applyCoreEvent(state, { type: 'messageSent', account_jid: account, message: sentMsg })
    expect(state.unreadTotal).toBe(2) // outgoing never increments unread
    state = applyCoreEvent(state, {
      type: 'receiptReceived',
      account_jid: account,
      conversation_jid: peer,
      message_id: 'msg-out',
    })
    expect(
      state.accounts[account].messagesByConversation[peer].find(m => m.id === 'msg-out')
        ?.delivery_state,
    ).toBe('delivered')

    // XEP-0333/0490 read marker clears unread counts.
    state = applyCoreEvent(state, {
      type: 'readMarkerUpdated',
      account_jid: account,
      marker: {
        account_jid: account,
        conversation_jid: peer,
        last_read_stanza_id: 'stanza-msg-out',
        last_read_at_ms: 14_000,
      },
    })
    expect(state.accounts[account].conversationsByJid[peer].unread_count).toBe(0)
    expect(state.unreadTotal).toBe(0)
  })

  it('tracks connection transitions cleanly across accounts', () => {
    const account = 'alice@example.com'
    let state = createEmptyCoreViewState()

    state = applyCoreEvent(state, {
      type: 'connectionChanged',
      account_jid: account,
      status: { state: 'connecting' },
    })
    expect(state.accounts[account].status).toEqual({ state: 'connecting' })

    state = applyCoreEvent(state, {
      type: 'connectionChanged',
      account_jid: account,
      status: { state: 'connected' },
      bound_jid: `${account}/res-42`,
    })
    expect(state.accounts[account].status).toEqual({ state: 'connected' })
    expect(state.accounts[account].boundJid).toBe(`${account}/res-42`)

    state = applyCoreEvent(state, {
      type: 'connectionChanged',
      account_jid: account,
      status: { state: 'error', detail: 'TLS handshake failed' },
    })
    expect(state.accounts[account].status).toEqual({
      state: 'error',
      detail: 'TLS handshake failed',
    })

    state = applyCoreEvent(state, {
      type: 'connectionChanged',
      account_jid: account,
      status: { state: 'disconnected' },
    })
    expect(state.accounts[account].boundJid).toBeUndefined()
  })

  it('integrates with the Zustand store wrapper', () => {
    const store = createCoreBridgeStore()
    const snap: UiSnapshot = {
      generatedAtMs: 1234,
      unreadTotal: 1,
      accounts: [
        makeAccountSnapshot('alice@example.com', {
          unreadTotal: 1,
          conversations: [
            makeConversation('alice@example.com', 'bob@example.com', { unread_count: 1 }),
          ],
        }),
      ],
    }

    store.getState().hydrate(snap)
    expect(store.getState().unreadTotal).toBe(1)

    store.getState().applyEvent({
      type: 'notification',
      accountJid: 'alice@example.com',
      conversationJid: 'bob@example.com',
      messageId: 'm-99',
      title: 'Bob',
      body: 'Decrypted preview',
      sender: 'bob@example.com',
      isEncrypted: true,
      isPqc: true,
      unreadTotal: 2,
      timestampMs: 2000,
    })
    expect(store.getState().unreadTotal).toBe(2)
    expect(store.getState().lastNotification?.isPqc).toBe(true)

    store.getState().reset()
    expect(store.getState().accountOrder).toEqual([])
  })

  it('guards hydrateSnapshot so an older snapshot never wipes newer in-memory messagesByConversation', () => {
    const alice = 'alice@example.com'
    const bob = 'bob@example.com'
    let state = hydrateSnapshot({
      generatedAtMs: 1_000,
      unreadTotal: 0,
      accounts: [
        makeAccountSnapshot(alice, {
          conversations: [makeConversation(alice, bob, { last_message_at: 1_000, last_message_id: 'm1' })],
          recentMessages: {
            [bob]: [makeMessage(alice, bob, 'm1', { body: 'Old msg', timestamp_ms: 1_000 })],
          },
        }),
      ],
    })

    // Live message arrives AFTER snapshot generation (ts = 2_000)
    state = applyCoreEvent(state, {
      type: 'messageReceived',
      account_jid: alice,
      message: makeMessage(alice, bob, 'm2', { body: 'Brand new live msg', timestamp_ms: 2_000 }),
    })

    // Stale snapshot (generatedAtMs = 1_500 < 2_000) arrives late
    state = hydrateSnapshot(
      {
        generatedAtMs: 1_500,
        unreadTotal: 0,
        accounts: [
          makeAccountSnapshot(alice, {
            conversations: [makeConversation(alice, bob, { last_message_at: 1_000, last_message_id: 'm1' })],
            recentMessages: {
              [bob]: [makeMessage(alice, bob, 'm1', { body: 'Old msg', timestamp_ms: 1_000 })],
            },
          }),
        ],
      },
      state,
    )

    expect(state.accounts[alice].messagesByConversation[bob].map(m => m.id)).toEqual(['m1', 'm2'])
    expect(state.accounts[alice].conversationsByJid[bob].last_message_id).toBe('m2')
    expect(state.accounts[alice].conversationsByJid[bob].last_message_preview).toBe('Brand new live msg')
  })
})

describe('WasmWorkerCoreBridge RPC correlation and lifecycle', () => {
  it('correlates out-of-order RPC responses, fans out CoreEvents, and supports readLegacyKeySlot', async () => {
    const mockWorker = new MockWorker()
    const bridge = new WasmWorkerCoreBridge({
      workerFactory: () => mockWorker,
      requestTimeoutMs: 5_000,
    })

    const receivedEvents: CoreEvent[] = []
    const unsubscribe = bridge.subscribe(ev => receivedEvents.push(ev))

    // Start init and answer from mock worker.
    const initPromise = bridge.init()
    expect(mockWorker.posted).toHaveLength(1)
    const initReq = mockWorker.posted[0]
    expect(initReq.op).toBe('init')
    mockWorker.emitMessage({
      kind: 'response',
      id: initReq.id,
      ok: true,
      result: { version: '0.1.0', capabilities: ['openpgp-pqc', 'indexeddb'] },
    })
    await initPromise
    expect(bridge.version?.capabilities).toContain('openpgp-pqc')
    expect(bridge.version?.capabilities.some(c => c.includes('export'))).toBe(false)

    // Fire two overlapping RPC calls and resolve them OUT OF ORDER.
    const snapPromise = bridge.getSnapshot()
    const legacySlotPromise = bridge.readLegacyKeySlot(
      'fluux-e2ee-alice@example.com',
      'kv',
      'private-key',
    )

    expect(mockWorker.posted).toHaveLength(3)
    const snapReq = mockWorker.posted[1]
    const slotReq = mockWorker.posted[2]

    const legacyBytes = new Uint8Array([1, 2, 3, 4])
    mockWorker.emitMessage({
      kind: 'response',
      id: slotReq.id,
      ok: true,
      result: legacyBytes,
    })
    const expectedSnap: UiSnapshot = {
      generatedAtMs: 555,
      unreadTotal: 0,
      accounts: [makeAccountSnapshot('alice@example.com')],
    }
    mockWorker.emitMessage({
      kind: 'response',
      id: snapReq.id,
      ok: true,
      result: expectedSnap,
    })

    const [slotResult, snapResult] = await Promise.all([legacySlotPromise, snapPromise])
    expect(slotResult).toEqual(legacyBytes)
    expect(snapResult).toEqual(expectedSnap)

    // Push event fan-out + unsubscribe.
    mockWorker.emitMessage({
      kind: 'event',
      eventJson: JSON.stringify({
        type: 'connectionChanged',
        account_jid: 'alice@example.com',
        status: { state: 'connected' },
      }),
    })
    expect(receivedEvents).toHaveLength(1)
    expect(receivedEvents[0].type).toBe('connectionChanged')

    unsubscribe()
    mockWorker.emitMessage({
      kind: 'event',
      eventJson: JSON.stringify({
        type: 'connectionChanged',
        account_jid: 'alice@example.com',
        status: { state: 'disconnected' },
      }),
    })
    expect(receivedEvents).toHaveLength(1)

    // Pending requests are rejected, graceful `{ op: 'dispose' }` is sent, and worker terminates once acknowledged.
    const pendingDispatch = bridge.dispatch({ type: 'listAccounts' })
    bridge.dispose()
    await expect(pendingDispatch).rejects.toMatchObject({ code: 'disposed' })
    const disposeReq = mockWorker.posted.find(r => r.op === 'dispose')
    expect(disposeReq).toBeDefined()
    mockWorker.emitMessage({
      kind: 'response',
      id: disposeReq!.id,
      ok: true,
      result: { disposed: true },
    })
    expect(mockWorker.terminated).toBe(true)
  })

  it('recovers cleanly from a crashed worker by terminating it and spawning a fresh worker on next init()/dispatch()', async () => {
    const createdWorkers: MockWorker[] = []
    const bridge = new WasmWorkerCoreBridge({
      workerFactory: () => {
        const w = new MockWorker()
        createdWorkers.push(w)
        return w
      },
      requestTimeoutMs: 5_000,
    })

    // 1. Initial boot on worker #1
    const init1 = bridge.init()
    expect(createdWorkers).toHaveLength(1)
    createdWorkers[0].emitMessage({
      kind: 'response',
      id: createdWorkers[0].posted[0].id,
      ok: true,
      result: { version: '0.1.0', capabilities: [] },
    })
    await init1

    // 2. Crash worker #1 while an RPC is pending
    const inflight = bridge.dispatch({ type: 'listAccounts' })
    const receivedErrors: CoreEvent[] = []
    bridge.subscribe(ev => receivedErrors.push(ev))
    createdWorkers[0].emitError('OOM crash')

    await expect(inflight).rejects.toMatchObject({ code: 'worker_crashed' })
    expect(createdWorkers[0].terminated).toBe(true)
    expect(receivedErrors).toContainEqual(
      expect.objectContaining({ type: 'error', code: 'worker_crashed' }),
    )

    // 3. Next dispatch() transparently spawns worker #2, re-inits, and succeeds!
    const recoveredCall = bridge.dispatch<string[]>({ type: 'listAccounts' })
    expect(createdWorkers).toHaveLength(2)
    // Reply to automatic init on worker #2
    createdWorkers[1].emitMessage({
      kind: 'response',
      id: createdWorkers[1].posted[0].id,
      ok: true,
      result: { version: '0.1.0', capabilities: [] },
    })
    for (let i = 0; i < 5 && !createdWorkers[1].posted.some(r => r.op === 'dispatch'); i++) {
      await Promise.resolve()
    }
    // Reply to listAccounts on worker #2
    const listReq = createdWorkers[1].posted.find(r => r.op === 'dispatch')!
    expect(listReq).toBeDefined()
    createdWorkers[1].emitMessage({
      kind: 'response',
      id: listReq.id,
      ok: true,
      result: ['alice@example.com'],
    })

    await expect(recoveredCall).resolves.toEqual(['alice@example.com'])
    expect(receivedErrors).toContainEqual({ type: 'workerRestarted' })
    bridge.dispose()
  })

  it('deduplicates concurrent init requests in worker.ts and cleans up worker on performInit failure (P0-4)', async () => {
    const outgoing: WorkerMessageToMain[] = []
    let loaderCalls = 0
    let resolveLoader!: () => void
    const loaderGate = new Promise<void>(resolve => {
      resolveLoader = resolve
    })

    class ConcurrentInitHandle implements YakyuCoreWasmHandle {
      set_event_callback(): void {}
      clear_event_callback(): void {}
      async add_account(): Promise<string> { return '{}' }
      async connect_account(): Promise<string> { return '{}' }
      async dispatch(): Promise<string> { return '{}' }
      async snapshot(): Promise<string> { return '{"generatedAtMs":1,"accounts":[],"unreadTotal":0}' }
      async read_legacy_key_slot(): Promise<Uint8Array | null> { return null }
    }
    const FakeClass = Object.assign(ConcurrentInitHandle, {
      version: () => JSON.stringify({ version: '0.1.0', capabilities: [] }),
    })

    const handler = createWorkerMessageHandler(
      msg => outgoing.push(msg),
      async () => {
        loaderCalls += 1
        await loaderGate
        return { YakyuCoreWasm: FakeClass }
      },
    )

    const p1 = handler({ kind: 'request', id: 'init-1', op: 'init' })
    const p2 = handler({ kind: 'request', id: 'init-2', op: 'init' })
    resolveLoader()
    await Promise.all([p1, p2])

    expect(loaderCalls).toBe(1)
    expect(outgoing.filter(m => m.kind === 'response' && m.ok)).toHaveLength(2)

    // performInit failure terminates and nulls the worker so a subsequent init spawns a fresh one
    const workers: MockWorker[] = []
    const bridge = new WasmWorkerCoreBridge({
      workerFactory: () => {
        const w = new MockWorker()
        workers.push(w)
        return w
      },
    })
    const failedInit = bridge.init()
    expect(workers).toHaveLength(1)
    workers[0].emitMessage({
      kind: 'response',
      id: workers[0].posted[0].id,
      ok: false,
      code: 'wasm_not_built',
      message: 'Failed to load',
    })
    await expect(failedInit).rejects.toMatchObject({ code: 'wasm_not_built' })
    expect(workers[0].terminated).toBe(true)

    const retryInit = bridge.init()
    expect(workers).toHaveLength(2)
    workers[1].emitMessage({
      kind: 'response',
      id: workers[1].posted[0].id,
      ok: true,
      result: { version: '0.1.0', capabilities: [] },
    })
    await retryInit
    bridge.dispose()
  })

  it('TauriCoreBridge cleans up unlisten when init throws and suppresses snapshotReady after dispose (P0-4)', async () => {
    const unlistenSpy = vi.fn()
    const failingBridge = new TauriCoreBridge({
      listen: async () => unlistenSpy,
      invoke: async () => {
        throw new Error('host not ready')
      },
    })
    await expect(failingBridge.init()).rejects.toThrow('host not ready')
    expect(unlistenSpy).toHaveBeenCalledTimes(1)

    let resolveSnapshot!: (raw: string) => void
    const snapshotPromise = new Promise<string>(resolve => {
      resolveSnapshot = resolve
    })
    const seen: CoreEvent[] = []
    const disposedBridge = new TauriCoreBridge({
      listen: async () => () => {},
      invoke: async (cmd: string) => {
        if (cmd === 'yakyu_core_webview_ready') {
          return { idleTimeoutSecs: 30, webviewAlive: true, residentAccounts: 1, unreadTotal: 0 } as never
        }
        return (await snapshotPromise) as never
      },
    })
    disposedBridge.subscribe(ev => seen.push(ev))
    const initP = disposedBridge.init()
    for (let i = 0; i < 5; i++) await Promise.resolve()
    disposedBridge.dispose()
    resolveSnapshot(JSON.stringify({ generatedAtMs: 10, accounts: [], unreadTotal: 0 }))
    await initP
    expect(seen).toHaveLength(0)
  })

  it('rejects timed-out RPC calls with CoreBridgeError("timeout") and blocks plaintext export', async () => {
    vi.useFakeTimers()
    try {
      const mockWorker = new MockWorker()
      const bridge = new WasmWorkerCoreBridge({
        workerFactory: () => mockWorker,
        requestTimeoutMs: 50,
      })

      const initPromise = bridge.init()
      mockWorker.emitMessage({
        kind: 'response',
        id: mockWorker.posted[0].id,
        ok: true,
        result: { version: '0.1.0', capabilities: ['openpgp-pqc'] },
      })
      await initPromise

      // Plaintext history export must NEVER exist on CoreBridge or WasmWorkerCoreBridge.
      expect('export' in bridge).toBe(false)
      expect('exportHistory' in bridge).toBe(false)
      await expect(
        bridge.dispatch({
          type: 'exportHistory',
        } as unknown as Parameters<typeof bridge.dispatch>[0]),
      ).rejects.toBeInstanceOf(CoreBridgeError)

      const slowCall = bridge.dispatch({ type: 'listAccounts' })
      const rejection = expect(slowCall).rejects.toMatchObject({ code: 'timeout' })
      await vi.advanceTimersByTimeAsync(60)
      await rejection
      bridge.dispose()
    } finally {
      vi.useRealTimers()
    }
  })

  it('routes worker RPC requests cleanly via createWorkerMessageHandler', async () => {
    const outgoing: WorkerMessageToMain[] = []
    let registeredCallback: ((eventJson: string) => void) | null = null

    class FakeWasmHandle implements YakyuCoreWasmHandle {
      set_event_callback(cb: (eventJson: string) => void): void {
        registeredCallback = cb
      }
      clear_event_callback(): void {
        registeredCallback = null
      }
      async add_account(_configJson: string, _useIndexedDb: boolean): Promise<string> {
        return JSON.stringify({
          accountJid: 'alice@example.com',
          storage: 'indexeddb',
          hasLegacyKeySlot: true,
        })
      }
      async connect_account(accountJid: string): Promise<string> {
        return JSON.stringify({ accountJid, status: { state: 'connected' } })
      }
      async dispatch(commandJson: string): Promise<string> {
        const parsed = JSON.parse(commandJson) as { type: string }
        return JSON.stringify({ echoed: parsed.type })
      }
      async snapshot(): Promise<string> {
        return JSON.stringify({ generatedAtMs: 1, accounts: [], unreadTotal: 0 })
      }
      async read_legacy_key_slot(): Promise<Uint8Array | null> {
        return new Uint8Array([9, 8, 7])
      }
    }

    const FakeClass = Object.assign(FakeWasmHandle, {
      version: () => JSON.stringify({ version: '0.1.0', capabilities: ['openpgp-pqc'] }),
    })

    const handler = createWorkerMessageHandler(
      msg => outgoing.push(msg),
      async () => ({ YakyuCoreWasm: FakeClass }),
    )

    await handler({ kind: 'request', id: '1', op: 'init' })
    await handler({
      kind: 'request',
      id: '2',
      op: 'addAccount',
      config: { jid: 'alice@example.com', wsUrl: 'wss://example.com/ws' },
      useIndexedDb: true,
    })
    await handler({
      kind: 'request',
      id: '3',
      op: 'readLegacyKeySlot',
      dbName: 'fluux-e2ee-alice@example.com',
      storeName: 'kv',
      key: 'private-key',
    })

    ;(registeredCallback as ((eventJson: string) => void) | null)?.(
      JSON.stringify({ type: 'blockingUpdated', account_jid: 'alice@example.com', blocked_jids: [] }),
    )

    expect(outgoing[0]).toMatchObject({ kind: 'response', id: '1', ok: true })
    expect(outgoing[1]).toMatchObject({
      kind: 'response',
      id: '2',
      ok: true,
      result: { accountJid: 'alice@example.com', hasLegacyKeySlot: true },
    })
    expect(outgoing[2]).toMatchObject({ kind: 'response', id: '3', ok: true })
    expect(outgoing[3]).toMatchObject({ kind: 'event' })
  })

  it('executes HTTP PUT upload in worker.ts when dispatch returns pendingPutUrl + pendingPayloadBase64 (P1-2)', async () => {
    const outgoing: WorkerMessageToMain[] = []
    const fetchMock = vi.fn<typeof fetch>()
    const originalFetch = globalThis.fetch
    globalThis.fetch = fetchMock

    try {
      let shouldFailUpload = false
      class UploadWasmHandle implements YakyuCoreWasmHandle {
        set_event_callback(): void {}
        clear_event_callback(): void {}
        async add_account(): Promise<string> { return '{}' }
        async connect_account(): Promise<string> { return '{}' }
        async dispatch(): Promise<string> {
          return JSON.stringify({
            url: 'https://upload.example.com/get/pic.bin',
            aesgcmUrl: 'aesgcm://upload.example.com/get/pic.bin#1122',
            filename: 'pic.bin',
            mediaType: 'application/octet-stream',
            size: 4,
            encrypted: true,
            pendingPutUrl: shouldFailUpload
              ? 'https://upload.example.com/put/fail'
              : 'https://upload.example.com/put/pic.bin',
            pendingPutHeaders: { 'Content-Type': 'application/octet-stream', Authorization: 'Bearer xyz' },
            pendingPayloadBase64: btoa('test'),
          })
        }
        async snapshot(): Promise<string> { return '{"generatedAtMs":1,"accounts":[],"unreadTotal":0}' }
        async read_legacy_key_slot(): Promise<Uint8Array | null> { return null }
      }

      const FakeClass = Object.assign(UploadWasmHandle, {
        version: () => JSON.stringify({ version: '0.1.0', capabilities: [] }),
      })
      const handler = createWorkerMessageHandler(
        msg => outgoing.push(msg),
        async () => ({ YakyuCoreWasm: FakeClass }),
      )

      await handler({ kind: 'request', id: 'init', op: 'init' })

      // 1. Successful 201 PUT strips pending* fields
      fetchMock.mockResolvedValueOnce(new Response(null, { status: 201, statusText: 'Created' }))
      await handler({
        kind: 'request',
        id: 'up-1',
        op: 'dispatch',
        command: {
          type: 'uploadFile',
          account_jid: 'alice@example.com',
          filename: 'pic.bin',
          content_type: 'application/octet-stream',
          data_base64: btoa('test'),
          encrypt_aesgcm: true,
        },
      })

      expect(fetchMock).toHaveBeenCalledTimes(1)
      expect(fetchMock.mock.calls[0][0]).toBe('https://upload.example.com/put/pic.bin')
      expect(fetchMock.mock.calls[0][1]).toMatchObject({
        method: 'PUT',
        headers: { 'content-type': 'application/octet-stream', authorization: 'Bearer xyz' },
      })
      const okResp = outgoing.find(m => m.kind === 'response' && m.id === 'up-1')
      expect(okResp).toMatchObject({
        kind: 'response',
        id: 'up-1',
        ok: true,
        result: {
          url: 'https://upload.example.com/get/pic.bin',
          filename: 'pic.bin',
          encrypted: true,
        },
      })
      if (okResp && okResp.kind === 'response' && okResp.ok) {
        expect(okResp.result).not.toHaveProperty('pendingPutUrl')
        expect(okResp.result).not.toHaveProperty('pendingPutHeaders')
        expect(okResp.result).not.toHaveProperty('pendingPayloadBase64')
      }

      // 2. Non-2xx PUT surfaces structured upload_put_failed error
      shouldFailUpload = true
      fetchMock.mockResolvedValueOnce(new Response('Forbidden', { status: 403, statusText: 'Forbidden' }))
      await handler({
        kind: 'request',
        id: 'up-2',
        op: 'dispatch',
        command: {
          type: 'uploadFile',
          account_jid: 'alice@example.com',
          filename: 'pic.bin',
          content_type: 'application/octet-stream',
          data_base64: btoa('test'),
        },
      })
      const errResp = outgoing.find(m => m.kind === 'response' && m.id === 'up-2')
      expect(errResp).toMatchObject({
        kind: 'response',
        id: 'up-2',
        ok: false,
        code: 'upload_put_failed',
      })
    } finally {
      globalThis.fetch = originalFetch
    }
  })

  it('enforces HTTPS, header allowlist, default Content-Type, and redirect: error on worker PUT (P1-4)', async () => {
    const outgoing: WorkerMessageToMain[] = []
    let nextDispatchPayload: Record<string, unknown> = {}
    class P14WasmHandle implements YakyuCoreWasmHandle {
      set_event_callback(): void {}
      clear_event_callback(): void {}
      async add_account(): Promise<string> { return '{}' }
      async connect_account(): Promise<string> { return '{}' }
      async dispatch(): Promise<string> {
        return JSON.stringify(nextDispatchPayload)
      }
      async snapshot(): Promise<string> { return '{"generatedAtMs":1,"accounts":[],"unreadTotal":0}' }
      async read_legacy_key_slot(): Promise<Uint8Array | null> { return null }
    }
    const FakeClass = Object.assign(P14WasmHandle, {
      version: () => JSON.stringify({ version: '0.1.0', capabilities: [] }),
    })

    const originalFetch = globalThis.fetch
    const fetchMock = vi.fn()
    globalThis.fetch = fetchMock as unknown as typeof fetch

    try {
      const handler = createWorkerMessageHandler(
        msg => outgoing.push(msg),
        async () => ({ YakyuCoreWasm: FakeClass }),
      )
      await handler({ kind: 'request', id: 'init-p14', op: 'init' })

      // 1. Auto Content-Type + allowlist filtering + lowercase normalization + redirect: 'error'
      nextDispatchPayload = {
        url: 'https://upload.example.com/get/photo.png',
        mediaType: 'image/png',
        encrypted: false,
        pendingPutUrl: 'https://upload.example.com/put/photo.png',
        pendingPutHeaders: {
          Authorization: 'Bearer first',
          authorization: 'Bearer ok',
          'X-Forbidden-Header': 'drop-me',
        },
        pendingPayloadBase64: btoa('png-bytes'),
      }
      fetchMock.mockResolvedValueOnce(new Response(null, { status: 201 }))
      await handler({
        kind: 'request',
        id: 'p14-1',
        op: 'dispatch',
        command: {
          type: 'uploadFile',
          account_jid: 'alice@example.com',
          filename: 'photo.png',
          content_type: 'image/png',
          data_base64: btoa('png-bytes'),
        },
      })
      expect(fetchMock).toHaveBeenCalledTimes(1)
      expect(fetchMock.mock.calls[0][1]).toMatchObject({
        method: 'PUT',
        redirect: 'error',
        headers: {
          authorization: 'Bearer ok',
          'content-type': 'image/png',
        },
      })
      expect(
        Object.keys((fetchMock.mock.calls[0][1] as { headers: Record<string, string> }).headers),
      ).toEqual(['authorization', 'content-type'])

      // 2. Encrypted upload forces application/octet-stream when Content-Type omitted
      nextDispatchPayload = {
        url: 'https://upload.example.com/get/secret.bin',
        mediaType: 'image/png',
        encrypted: true,
        pendingPutUrl: 'https://upload.example.com/put/secret.bin',
        pendingPutHeaders: {},
        pendingPayloadBase64: btoa('cipher'),
      }
      fetchMock.mockResolvedValueOnce(new Response(null, { status: 201 }))
      await handler({
        kind: 'request',
        id: 'p14-2',
        op: 'dispatch',
        command: {
          type: 'uploadFile',
          account_jid: 'alice@example.com',
          filename: 'secret.bin',
          content_type: 'image/png',
          data_base64: btoa('cipher'),
          encrypt_aesgcm: true,
        },
      })
      expect(fetchMock.mock.calls[1][1]).toMatchObject({
        headers: { 'content-type': 'application/octet-stream' },
        redirect: 'error',
      })

      // 3. Rejects non-HTTPS non-loopback PUT URL
      nextDispatchPayload = {
        url: 'http://evil.example.com/get/x',
        pendingPutUrl: 'http://evil.example.com/put/x',
        pendingPutHeaders: {},
        pendingPayloadBase64: btoa('nope'),
      }
      await handler({
        kind: 'request',
        id: 'p14-3',
        op: 'dispatch',
        command: {
          type: 'uploadFile',
          account_jid: 'alice@example.com',
          filename: 'x',
          content_type: 'application/octet-stream',
          data_base64: btoa('nope'),
        },
      })
      expect(outgoing.find(m => m.kind === 'response' && m.id === 'p14-3')).toMatchObject({
        ok: false,
        code: 'upload_put_failed',
      })
      expect(fetchMock).toHaveBeenCalledTimes(2)
    } finally {
      globalThis.fetch = originalFetch
    }
  })
})

describe('TauriCoreBridge IPC handshake and factory detection', () => {
  it('calls yakyu_core_webview_ready + yakyu_core_snapshot on init and forwards yakyu-core://event', async () => {
    const calls: Array<{ cmd: string; args?: Record<string, unknown> }> = []
    let eventHandler: ((ev: { payload: string }) => void) | null = null
    const unlistenSpy = vi.fn()

    const mockSnapshot: UiSnapshot = {
      generatedAtMs: 9_999,
      unreadTotal: 1,
      accounts: [makeAccountSnapshot('alice@example.com', { unreadTotal: 1 })],
    }

    const bridge = new TauriCoreBridge({
      invoke: async <T>(cmd: string, args?: Record<string, unknown>): Promise<T> => {
        calls.push({ cmd, args })
        if (cmd === 'yakyu_core_webview_ready') {
          return {
            idleTimeoutSecs: 30,
            webviewAlive: true,
            residentAccounts: 1,
            unreadTotal: 1,
          } as T
        }
        if (cmd === 'yakyu_core_snapshot') {
          return JSON.stringify(mockSnapshot) as T
        }
        if (cmd === 'yakyu_core_dispatch') {
          return JSON.stringify({ ok: true }) as T
        }
        throw new Error(`unexpected command: ${cmd}`)
      },
      listen: async <T>(event: string, handler: (ev: { payload: T }) => void) => {
        expect(event).toBe(TAURI_CORE_EVENT_NAME)
        eventHandler = handler as unknown as (ev: { payload: string }) => void
        return unlistenSpy
      },
    })

    const seen: CoreEvent[] = []
    bridge.subscribe(ev => seen.push(ev))

    await bridge.init()
    expect(calls.map(c => c.cmd)).toEqual(['yakyu_core_webview_ready', 'yakyu_core_snapshot'])
    expect(bridge.lastReadyStatus?.idleTimeoutSecs).toBe(30)
    expect(seen[0]).toEqual({ type: 'snapshotReady', snapshot: mockSnapshot })

    const res = await bridge.dispatch<{ ok: boolean }>({ type: 'listAccounts' })
    expect(res).toEqual({ ok: true })

    ;(eventHandler as ((ev: { payload: string }) => void) | null)?.({
      payload: JSON.stringify({
        type: 'connectionChanged',
        account_jid: 'alice@example.com',
        status: { state: 'reconnecting' },
      }),
    })
    expect(seen[1]).toMatchObject({
      type: 'connectionChanged',
      status: { state: 'reconnecting' },
    })

    bridge.dispose()
    expect(unlistenSpy).toHaveBeenCalledTimes(1)
  })

  it('factory selects WasmWorkerCoreBridge in browser and TauriCoreBridge when forced', () => {
    const wasmBridge = createCoreBridge({ forceKind: 'wasm-worker' })
    expect(wasmBridge.kind).toBe('wasm-worker')
    const tauriBridge = createCoreBridge({ forceKind: 'tauri' })
    expect(tauriBridge.kind).toBe('tauri')
  })
})
