import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { createIgnoreStore, ignoreStore } from './ignoreStore'
import { setStorageScopeJid } from '../utils/storageScope'

const ROOM_JID = 'room@conference.example.com'
const alice = { identifier: 'occ-id-alice', displayName: 'Alice' }
const bob = { identifier: 'occ-id-bob', displayName: 'Bob' }

describe('ignoreStore account scoping', () => {
  beforeEach(() => {
    localStorage.clear()
    setStorageScopeJid('a@example.com')
    ignoreStore.getState().rehydrate()
  })

  afterEach(() => {
    setStorageScopeJid(null)
    localStorage.clear()
  })

  it('does not carry one account’s ignore list into an account with nothing stored', () => {
    ignoreStore.getState().addIgnored(ROOM_JID, alice)

    setStorageScopeJid('b@example.com')
    ignoreStore.getState().rehydrate()

    expect(ignoreStore.getState().getIgnoredForRoom(ROOM_JID)).toEqual([])
    expect(localStorage.getItem('fluux-ignored-users:b@example.com')).toBeNull()
  })

  it('restores the account’s own list when switching back', () => {
    ignoreStore.getState().addIgnored(ROOM_JID, alice)

    setStorageScopeJid('b@example.com')
    ignoreStore.getState().rehydrate()
    setStorageScopeJid('a@example.com')
    ignoreStore.getState().rehydrate()

    expect(ignoreStore.getState().getIgnoredForRoom(ROOM_JID)).toEqual([alice])
  })

  it('leaves legacy data for the singleton to migrate', () => {
    setStorageScopeJid(null)
    ignoreStore.getState().addIgnored(ROOM_JID, alice)
    const legacy = localStorage.getItem('fluux-ignored-users')
    expect(legacy).not.toBeNull()

    const isolated = createIgnoreStore('b@example.com')
    expect(isolated.getState().getIgnoredForRoom(ROOM_JID)).toEqual([])
    expect(localStorage.getItem('fluux-ignored-users:b@example.com')).toBeNull()
    expect(localStorage.getItem('fluux-ignored-users')).toBe(legacy)

    setStorageScopeJid('a@example.com')
    ignoreStore.getState().rehydrate()

    expect(ignoreStore.getState().getIgnoredForRoom(ROOM_JID)).toEqual([alice])
    expect(localStorage.getItem('fluux-ignored-users:a@example.com')).toBe(legacy)
    expect(localStorage.getItem('fluux-ignored-users')).toBeNull()
  })
})

describe('createIgnoreStore', () => {
  beforeEach(() => {
    localStorage.clear()
    setStorageScopeJid('default@example.com')
    ignoreStore.getState().rehydrate()
  })

  afterEach(() => {
    setStorageScopeJid(null)
    localStorage.clear()
  })

  it('isolates reads, writes and resets for the same room across accounts', () => {
    const first = createIgnoreStore('a@example.com/device')
    const second = createIgnoreStore('b@example.com')

    first.getState().addIgnored(ROOM_JID, alice)
    expect(second.getState().getIgnoredForRoom(ROOM_JID)).toEqual([])
    setStorageScopeJid('other@example.com')
    second.getState().addIgnored(ROOM_JID, bob)

    expect(createIgnoreStore('a@example.com').getState().getIgnoredForRoom(ROOM_JID)).toEqual([alice])
    expect(createIgnoreStore('b@example.com').getState().getIgnoredForRoom(ROOM_JID)).toEqual([bob])
    expect(localStorage.getItem('fluux-ignored-users:default@example.com')).toBeNull()
    expect(localStorage.getItem('fluux-ignored-users:other@example.com')).toBeNull()

    first.getState().reset()

    expect(first.getState().getIgnoredForRoom(ROOM_JID)).toEqual([])
    expect(localStorage.getItem('fluux-ignored-users:a@example.com')).toBeNull()
    expect(second.getState().getIgnoredForRoom(ROOM_JID)).toEqual([bob])
    expect(createIgnoreStore('b@example.com').getState().getIgnoredForRoom(ROOM_JID)).toEqual([bob])
  })

  it('rehydrates only the instance whose persisted list changed', () => {
    const first = createIgnoreStore('a@example.com')
    const second = createIgnoreStore('b@example.com')
    first.getState().addIgnored(ROOM_JID, alice)
    second.getState().addIgnored(ROOM_JID, bob)

    const updated = createIgnoreStore('a@example.com')
    updated.getState().setIgnoredForRoom(ROOM_JID, [bob])
    first.getState().rehydrate()
    expect(first.getState().getIgnoredForRoom(ROOM_JID)).toEqual([bob])

    updated.getState().reset()
    first.getState().rehydrate()
    expect(first.getState().getIgnoredForRoom(ROOM_JID)).toEqual([])
    expect(second.getState().getIgnoredForRoom(ROOM_JID)).toEqual([bob])
    expect(ignoreStore.getState().getIgnoredForRoom(ROOM_JID)).toEqual([])
  })

  it('rejects a blank explicit scope rather than using the legacy key', () => {
    expect(() => createIgnoreStore(' ')).toThrow('Ignore store account scope must not be empty')
  })
})
