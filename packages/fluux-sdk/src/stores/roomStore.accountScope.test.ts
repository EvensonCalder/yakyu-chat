import 'fake-indexeddb/auto'
import { IDBFactory } from 'fake-indexeddb'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createStorageScope, getStorageScopeJid, setStorageScopeJid } from '../utils/storageScope'
import * as messageCache from '../utils/messageCache'
import * as searchIndex from '../utils/searchIndex'
import { createConnectionStore } from './connectionStore'
import { createIgnoreStore } from './ignoreStore'
import { createSavedStore } from './savedStore'
import { createAccountRoomStore } from './roomStore'
import { createMessage, createRoom } from './roomStore.testHelpers'
import { getMessageIngressVersion, recordMessageIngress } from './shared/messageIngress'
import { serializeGaps } from './shared/mamGap'
import { serializeCoverage } from './shared/mamCoverage'
import { TYPING_TIMEOUT_MS } from './typingTimeout'

const FIRST = 'first@example.test'
const SECOND = 'second@example.test'
const DEFAULT = 'default@example.test'
const ROOM = 'shared@conference.example.test'
const DRAFTS_KEY = 'fluux-room-drafts'

const disposers: (() => void)[] = []

function account(jid: string | null) {
  const storage = createStorageScope()
  storage.setJid(jid)
  const connection = createConnectionStore()
  connection.getState().setJid(jid)
  const ignore = createIgnoreStore(storage.getJid)
  const saved = createSavedStore(storage.getJid)
  const room = createAccountRoomStore({ storage, connection, ignore, saved })
  disposers.push(room.dispose)
  return { ...room, storage, connection, ignore }
}

const row = (body: string, timestamp = 1000, id = 'shared-message') => ({
  ...createMessage(id, ROOM, 'sender', body, false, new Date(timestamp)), stanzaId: `archive-${id}`,
})

beforeEach(() => {
  localStorage.clear()
  messageCache._resetDBForTesting()
  searchIndex._resetDBForTesting()
  globalThis.indexedDB = new IDBFactory()
  setStorageScopeJid(DEFAULT)
})

afterEach(() => {
  for (const dispose of disposers.splice(0)) dispose()
  vi.useRealTimers()
  messageCache._resetDBForTesting()
  searchIndex._resetDBForTesting()
  setStorageScopeJid(null)
  localStorage.clear()
})

describe('account room store', () => {
  it('hydrates, writes, and clears only its own room state', () => {
    vi.useFakeTimers()
    localStorage.setItem(`${DRAFTS_KEY}:${FIRST}`, JSON.stringify([[ROOM, 'first draft', 'public']]))
    localStorage.setItem(`${DRAFTS_KEY}:${DEFAULT}`, JSON.stringify([[ROOM, 'default draft']]))
    localStorage.setItem(`fluux-room-gaps:${FIRST}`, serializeGaps(new Map([[ROOM, [{ start: 100, startId: 'first-gap' }]]])))
    localStorage.setItem(`fluux-room-coverage:${SECOND}`, serializeCoverage(new Map([[ROOM, { bottomId: 'second-floor' }]])))
    const first = account(FIRST)
    const second = account(SECOND)
    expect(first.store.getState().drafts.get(ROOM)).toBe('first draft')
    expect(first.store.getState().ordinaryDrafts.has(ROOM)).toBe(true)
    expect(first.store.getState().roomGaps.get(ROOM)?.[0].startId).toBe('first-gap')
    expect(second.store.getState().drafts.has(ROOM)).toBe(false)
    expect(second.store.getState().roomGaps.has(ROOM)).toBe(false)
    expect(second.store.getState().roomCoverage.get(ROOM)?.bottomId).toBe('second-floor')
    expect(first.store.getState().roomCoverage.has(ROOM)).toBe(false)

    first.store.getState().recordPollVote(ROOM, 'first-vote')
    first.store.getState().dismissPoll(ROOM, 'first-dismissal')
    first.store.getState().acknowledgeNonAnonymousRoom(ROOM)
    second.store.getState().setDraft(ROOM, 'second draft')
    second.store.getState().setDraft(ROOM, 'second pending draft')
    first.store.getState().switchAccount(DEFAULT)
    expect(first.store.getState().drafts.get(ROOM)).toBe('first draft')
    expect(first.store.getState().votedPollIds.get(ROOM)?.has('first-vote')).toBe(true)
    expect(first.store.getState().dismissedPollIds.get(ROOM)?.has('first-dismissal')).toBe(true)
    expect(first.store.getState().acknowledgedNonAnonymousRooms.has(ROOM)).toBe(true)
    expect(localStorage.getItem(`${DRAFTS_KEY}:${SECOND}`)).not.toContain('second pending draft')

    first.store.getState().reset()
    vi.advanceTimersByTime(1000)
    expect(localStorage.getItem(`${DRAFTS_KEY}:${FIRST}`)).toBeNull()
    expect(localStorage.getItem(`fluux-room-gaps:${FIRST}`)).toBeNull()
    expect(localStorage.getItem(`fluux-room-voted-polls:${FIRST}`)).toBeNull()
    expect(localStorage.getItem(`${DRAFTS_KEY}:${SECOND}`)).toContain('second pending draft')
    expect(localStorage.getItem(`${DRAFTS_KEY}:${DEFAULT}`)).toContain('default draft')
    expect(getStorageScopeJid()).toBe(DEFAULT)
  })

  it('does not hydrate or write legacy storage while unbound', async () => {
    const legacy = row('legacy body')
    setStorageScopeJid(null)
    localStorage.setItem(DRAFTS_KEY, JSON.stringify([[ROOM, 'legacy draft']]))
    await messageCache.saveMessages('room', [legacy])
    const unbound = account(null)
    const state = unbound.store.getState()
    state.addRoom(createRoom(ROOM))
    expect(state.drafts.has(ROOM)).toBe(false)
    expect(await state.loadMessagesFromCache(ROOM)).toEqual([])
    expect(await state.getMessageByArchiveId(ROOM, legacy.stanzaId)).toBeNull()
    state.setDraft(ROOM, 'memory only')
    await state.addMessage(ROOM, row('memory only', 2000, 'unbound-message'))
    expect(state.getMessage(ROOM, 'unbound-message')?.body).toBe('memory only')
    state.reset()
    expect(localStorage.getItem(DRAFTS_KEY)).toContain('legacy draft')
    expect((await messageCache.getMessages('room', ROOM)).map(message => message.body)).toEqual(['legacy body'])
  })

  it('keeps ingress, typing timeouts, and ignore lookups private to each instance', () => {
    vi.useFakeTimers()
    const first = account(FIRST)
    const second = account(SECOND)
    const firstState = first.store.getState()
    const secondState = second.store.getState()
    first.ignore.getState().addIgnored(ROOM, { identifier: 'sender', displayName: 'Sender' })
    for (const state of [firstState, secondState]) state.addRoom(createRoom(ROOM), [row('preview')])
    expect(first.store.getState().roomMeta.get(ROOM)?.lastMessage).toBeUndefined()
    expect(second.store.getState().roomMeta.get(ROOM)?.lastMessage?.body).toBe('preview')
    expect(first.readTracker.scopeKey(ROOM).accountScope).toBe(FIRST)
    expect(second.readTracker.scopeKey(ROOM).accountScope).toBe(SECOND)

    recordMessageIngress('room', ROOM)
    const defaultVersion = getMessageIngressVersion('room', ROOM)
    firstState.recordMessageIngress(ROOM)
    expect(firstState.getMessageIngressVersion(ROOM)).toBe(1)
    expect(secondState.getMessageIngressVersion(ROOM)).toBe(0)
    firstState.setTyping(ROOM, 'sender', true)
    vi.advanceTimersByTime(1000)
    secondState.setTyping(ROOM, 'sender', true)
    vi.advanceTimersByTime(TYPING_TIMEOUT_MS - 1000)
    expect(firstState.getRoom(ROOM)?.typingUsers.has('sender')).toBe(false)
    expect(secondState.getRoom(ROOM)?.typingUsers.has('sender')).toBe(true)

    firstState.setTyping(ROOM, 'sender', true)
    expect(vi.getTimerCount()).toBe(2)
    first.dispose()
    expect(vi.getTimerCount()).toBe(1)
    expect(firstState.getMessageIngressVersion(ROOM)).toBe(0)
    expect(getMessageIngressVersion('room', ROOM)).toBe(defaultVersion)
    vi.advanceTimersByTime(1000)
    expect(secondState.getRoom(ROOM)?.typingUsers.has('sender')).toBe(false)
  })

  it('takes read positions only from its own connection and archive', async () => {
    const first = account(FIRST)
    const firstState = first.store.getState()
    const own = row('account archive')
    await messageCache.saveMessagesForScope('room', FIRST, [own])
    await messageCache.saveMessagesForScope('room', DEFAULT, [row('default archive')])
    firstState.addRoom(createRoom(ROOM))
    expect((await firstState.loadMessagesFromCache(ROOM)).map(message => message.body)).toEqual(['account archive'])
    first.connection.getState().setWindowVisible(false)
    firstState.advanceReadPointer(ROOM, own)
    expect(firstState.getRoom(ROOM)?.readPointer).toBeUndefined()
    first.connection.getState().setWindowVisible(true)
    firstState.advanceReadPointer(ROOM, own)
    expect(firstState.getRoom(ROOM)?.readPointer?.identity).toMatchObject({
      archiveScope: { roomJid: ROOM, accountJid: FIRST },
    })
    first.dispose()
    const restored = account(FIRST).store.getState()
    restored.addRoom(createRoom(ROOM))
    expect(restored.getRoom(ROOM)?.readPointer?.identity).toMatchObject({
      archiveScope: { roomJid: ROOM, accountJid: FIRST },
    })
    expect(localStorage.getItem(`fluux-room-read-state:${DEFAULT}`)).toBeNull()
  })

  it('isolates live, MAM, and detached archive pages and purges only the owning cache', async () => {
    const first = account(FIRST).store.getState()
    const second = account(SECOND).store.getState()
    first.addRoom(createRoom(ROOM))
    second.addRoom(createRoom(ROOM))
    const live = row('first live')
    const mam = row('first history', 500, 'history')
    const date = row('first date', 1500, 'date')
    const link = row('first link', 2000, 'link')
    await messageCache.saveMessagesForScope('room', DEFAULT, [row('default body')])
    await Promise.all([first.addMessage(ROOM, live), second.addMessage(ROOM, row('second body'))])
    first.mergeRoomMAMMessages(ROOM, [mam], {}, true, 'backward')
    await vi.waitFor(async () => expect((await first.getMessageByArchiveId(ROOM, mam.stanzaId))?.body).toBe(mam.body))
    expect(await first.saveDateLookupPage(ROOM, [date], false)).toBe(true)
    expect(await first.saveMessageLinkContext(ROOM, [link])).toBe(true)
    expect((await first.loadMessagesFromCache(ROOM, { peek: true })).map(message => message.body)).toEqual([
      mam.body, live.body, date.body, link.body,
    ])
    expect((await second.loadMessagesFromCache(ROOM, { peek: true })).map(message => message.body)).toEqual(['second body'])
    expect((await messageCache.getMessages('room', ROOM)).map(message => message.body)).toEqual(['default body'])
    await vi.waitFor(async () => {
      expect((await searchIndex.search('link', undefined, FIRST)).map(result => result.body)).toEqual([link.body])
      expect(await searchIndex.search('link')).toEqual([])
    })

    first.removeRoom(ROOM)
    await vi.waitFor(async () => {
      expect(await messageCache.getMessages('room', ROOM, {}, FIRST)).toEqual([])
      expect(await searchIndex.search('link', undefined, FIRST)).toEqual([])
    })
    expect((await second.getMessageByArchiveId(ROOM, live.stanzaId))?.body).toBe('second body')
    expect((await messageCache.getMessages('room', ROOM)).map(message => message.body)).toEqual(['default body'])
  })

  it('tombstones an unresident moderated row only in the owning account', async () => {
    const first = account(FIRST).store.getState()
    const other = row('other archive')
    const target = row('moderated archive')
    first.addRoom(createRoom(ROOM))
    await messageCache.saveMessagesForScope('room', FIRST, [target])
    await messageCache.saveMessagesForScope('room', DEFAULT, [other])
    await searchIndex.indexMessage(target, FIRST)
    await searchIndex.indexMessage(other, DEFAULT)

    first.recordPendingRetraction(ROOM, target.stanzaId, ROOM, undefined, { isModerated: true })
    await vi.waitFor(async () => {
      expect(await messageCache.getMessageByStanzaId('room', ROOM, target.stanzaId, FIRST))
        .toMatchObject({ isRetracted: true, isModerated: true, body: '' })
      expect(first.getMessage(ROOM, target.id)).toBeUndefined()
      expect(await searchIndex.search('moderated', undefined, FIRST)).toEqual([])
      expect(localStorage.getItem(`fluux-room-pending-retractions:${FIRST}`)).toBe('[]')
    })
    expect((await messageCache.getMessageByStanzaId('room', ROOM, target.stanzaId))?.body).toBe(other.body)
    expect((await searchIndex.search('other')).map(result => result.body)).toEqual([other.body])
    expect(localStorage.getItem(`fluux-room-pending-retractions:${DEFAULT}`)).toBeNull()
  })
})
