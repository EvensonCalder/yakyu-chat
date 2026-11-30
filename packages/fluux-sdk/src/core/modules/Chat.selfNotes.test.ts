import 'fake-indexeddb/auto'
import { IDBFactory } from 'fake-indexeddb'
import { xml, type Element } from '@xmpp/client'
import { beforeEach, describe, expect, it } from 'vitest'
import { Chat } from './Chat'
import { MAM } from './MAM'
import type { ModuleDependencies } from './BaseModule'
import { createPresenceReader } from '../presenceReader'
import { NS_CARBONS, NS_DELAY, NS_FORWARD, NS_MAM, NS_RSM, NS_STANZA_ID } from '../namespaces'
import type { Message, SDKEvents } from '../types'
import { chatTimelineConfig } from '../../stores/chatStore'
import { appendLive, latestSlice, mergeArchive } from '../../stores/shared/messageTimeline'
import { findChatMessageIndex, findMessageRowIndex } from '../../utils/messageIdentity'
import { _resetDBForTesting, getMessages, getMessagesByForwardedId, saveMessages } from '../../utils/messageCache'
import { setStorageScopeJid } from '../../utils/storageScope'

const account = 'myself@example.test'
const desktop = `${account}/desktop`
const mobile = `${account}/mobile`
const note = 'hello'

function makeChat(jid = desktop) {
  const wire: Element[] = []
  const arrivals: Message[] = []
  const responses: Element[] = []
  let collect: ((stanza: Element) => void) | undefined
  const deps: ModuleDependencies = {
    stores: null,
    presence: createPresenceReader(),
    sendStanza: async stanza => { wire.push(stanza) },
    sendIQ: async iq => {
      const queryid = iq.getChild('query', NS_MAM)?.attrs.queryid
      if (!queryid) throw new Error('Expected a MAM query')
      for (const response of responses) {
        const id = response.getChild('stanza-id', NS_STANZA_ID)?.attrs.id
        if (!id) throw new Error('Expected an archive ID')
        collect?.(xml('message', { from: account, to: jid },
          xml('result', { xmlns: NS_MAM, id, queryid }, xml('forwarded', { xmlns: NS_FORWARD },
            xml('delay', { xmlns: NS_DELAY, stamp: '2026-11-30T18:00:00Z' }), response))))
      }
      return xml('iq', { type: 'result' }, xml('fin', { xmlns: NS_MAM, complete: 'true' },
        xml('set', { xmlns: NS_RSM }, xml('first', {}, 'sent-archive'), xml('last', {}, 'recv-archive'))))
    },
    registerMAMCollector: (_id, handler) => {
      collect = handler
      return () => { collect = undefined }
    },
    getCurrentJid: () => jid,
    emit: () => {},
    emitSDK: (event, payload) => {
      if (event === 'chat:message') arrivals.push((payload as SDKEvents['chat:message']).message)
    },
    getXmpp: () => null,
  }
  const mam = new MAM(deps)
  return { chat: new Chat(deps, mam), wire, arrivals, responses }
}

function echo(source: Element, options: { origin?: string; archive: string; to?: string }) {
  return xml('message', { from: desktop, to: options.to ?? desktop, type: 'chat', id: source.attrs.id },
    xml('body', {}, note),
    ...(options.origin ? [xml('origin-id', { xmlns: NS_STANZA_ID, id: options.origin })] : []),
    xml('stanza-id', { xmlns: NS_STANZA_ID, id: options.archive, by: account }))
}

function carbon(kind: 'sent' | 'received', message: Element) {
  return xml('message', { from: account, to: mobile },
    xml(kind, { xmlns: NS_CARBONS }, xml('forwarded', { xmlns: NS_FORWARD }, message)))
}

function live(arrivals: Message[]) {
  const config = chatTimelineConfig()
  return arrivals.reduce<Message[]>((rows, message) => {
    const result = appendLive(rows, message, true, config)
    return 'messages' in result ? result.messages : rows
  }, [])
}

async function cached(rows: Message[]) {
  expect(await saveMessages('chat', rows)).toBe(true)
  return getMessages('chat', account, {})
}

beforeEach(() => {
  _resetDBForTesting()
  globalThis.indexedDB = new IDBFactory()
  setStorageScopeJid(account)
})

describe('self chat duplicate delivery', () => {
  it.each([true, false])('reconciles the local send and direct echo (with origin-id: %s)', async hasOrigin => {
    const { chat, wire, arrivals } = makeChat()
    const id = await chat.sendMessage(desktop, note)
    expect(wire[0].attrs.to).toBe(account)
    chat.handle(echo(wire[0], { origin: hasOrigin ? id : undefined, archive: 'echo-archive' }))
    expect(arrivals).toHaveLength(2)
    expect(live(arrivals)).toMatchObject([{ id, stanzaId: 'echo-archive', from: account, conversationId: account, isOutgoing: true }])
    expect(live([...arrivals].reverse())).toHaveLength(1)
    expect(await cached(arrivals)).toHaveLength(1)
  })

  it('coalesces both device copies and resolves either archive ID in memory and in the cache', async () => {
    const sender = makeChat()
    const receiver = makeChat(mobile)
    const id = await sender.chat.sendMessage(account, note)
    receiver.chat.handle(carbon('sent', echo(sender.wire[0], { origin: id, archive: 'sent-archive', to: account })))
    receiver.chat.handle(carbon('received', echo(sender.wire[0], { origin: id, archive: 'recv-archive' })))
    const visible = live(receiver.arrivals)
    expect(visible).toMatchObject([{ id, stanzaId: 'sent-archive', stanzaIdAliases: ['recv-archive'], isOutgoing: true }])
    expect(findChatMessageIndex(visible, { id, stanzaId: 'recv-archive', originId: id })).toBe(0)
    expect(findMessageRowIndex(visible, { id, stanzaId: 'recv-archive' })).toBe(0)
    expect(latestSlice([], receiver.arrivals, chatTimelineConfig()).merged).toEqual(visible)
    expect(await cached(receiver.arrivals)).toHaveLength(1)
    for (const archiveId of ['sent-archive', 'recv-archive']) {
      expect(await getMessagesByForwardedId(account, { kind: 'own-archive', id: archiveId, by: account }))
        .toMatchObject([{ id, originId: id }])
    }
  })

  it('merges copies in one MAM page and against a live row without changing RSM cursors', async () => {
    const { chat, wire, arrivals, responses } = makeChat()
    const id = await chat.sendMessage(account, note)
    const received = echo(wire[0], { origin: id, archive: 'recv-archive' })
    chat.handle(echo(wire[0], { origin: id, archive: 'recv-archive' }))
    responses.push(echo(wire[0], { origin: id, archive: 'sent-archive', to: account }), received)
    const history = await chat.queryMAM({ with: account })
    expect(history.page).toMatchObject({ first: 'sent-archive', last: 'recv-archive' })
    expect(history.messages).toMatchObject([{ id, stanzaId: 'sent-archive', stanzaIdAliases: ['recv-archive'] }])
    expect(mergeArchive(live(arrivals), history.messages, 'forward', chatTimelineConfig()).resident)
      .toMatchObject([{ id, stanzaId: 'recv-archive', stanzaIdAliases: ['sent-archive'] }])
    expect(await cached([...arrivals, ...history.messages])).toHaveLength(1)
  })

  it('keeps deliberate repeat sends and does not relax archive conflicts for other chats', async () => {
    const { chat, wire, arrivals } = makeChat()
    const first = await chat.sendMessage(account, note)
    const second = await chat.sendMessage(account, note)
    expect(first).not.toBe(second)
    chat.handle(echo(wire[0], { origin: first, archive: 'first-archive' }))
    chat.handle(echo(wire[1], { origin: second, archive: 'second-archive' }))
    expect(live(arrivals)).toHaveLength(2)
    expect(await cached(arrivals)).toHaveLength(2)
    const ordinaryChat = arrivals.filter(message => message.stanzaId).map(message =>
      ({ ...message, conversationId: 'peer@example.test', originId: first }))
    expect(live(ordinaryChat)).toHaveLength(2)
    await saveMessages('chat', ordinaryChat)
    expect(await getMessages('chat', 'peer@example.test', {})).toHaveLength(2)
  })
})
