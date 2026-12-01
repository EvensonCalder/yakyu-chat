import { afterEach, describe, expect, it, vi } from 'vitest'
import { createAdminStore } from './adminStore'
import { createConnectionStore } from './connectionStore'
import { createRosterStore } from './rosterStore'
import { createStorageScope } from '../utils/storageScope'

afterEach(() => vi.useRealTimers())

describe('account identity store instances', () => {
  it('invalidates only captures from the account scope that changed', () => {
    const first = createStorageScope()
    const second = createStorageScope()
    first.setJid('first@example.test/desktop')
    second.setJid('second@example.test')
    const firstCapture = first.capture()
    const secondCapture = second.capture()
    expect(firstCapture.jid).toBe('first@example.test')
    first.setJid('first@example.test/laptop')
    expect(firstCapture.isCurrent()).toBe(true)
    second.setJid(null)
    expect(firstCapture.isCurrent()).toBe(true)
    expect(() => secondCapture.assertCurrent()).toThrow(/Storage account changed/)
  })

  it('keeps permission and in-flight request invalidation tied to the owning connection', () => {
    const firstConnection = createConnectionStore()
    const secondConnection = createConnectionStore()
    const firstAdmin = createAdminStore(firstConnection)
    const secondAdmin = createAdminStore(secondConnection)
    try {
      firstConnection.getState().setJid('admin@example.test')
      secondConnection.getState().setJid('member@example.test')
      firstConnection.getState().setStatus('online')
      secondConnection.getState().setStatus('online')
      firstAdmin.store.getState().setIsAdmin(true)
      const stillFirst = firstAdmin.captureRequest()
      const stillSecond = secondAdmin.captureRequest()
      expect(secondAdmin.store.getState().isAdmin).toBe(false)

      firstConnection.getState().reset()
      expect(stillFirst()).toBe(false)
      expect(firstAdmin.store.getState().isAdmin).toBe(false)
      expect(stillSecond()).toBe(true)
      expect(secondConnection.getState().jid).toBe('member@example.test')
      expect(secondConnection.getState().status).toBe('online')
    } finally {
      firstAdmin.dispose()
      secondAdmin.dispose()
    }
  })

  it('does not cancel the other account’s connection update timers on reset', () => {
    vi.useFakeTimers()
    const first = createConnectionStore()
    const second = createConnectionStore()
    const endFirst = first.getState().beginUpdate(['messages'])
    const endSecond = second.getState().beginUpdate(['messages'])
    first.getState().reset()
    vi.advanceTimersByTime(2000)
    expect(first.getState().updates).toEqual({})
    expect(second.getState().updates.messages?.phase).toBe('brief')
    endFirst()
    endSecond()
    expect(second.getState().isCatchingUp).toBe(false)
  })

  it('retains each account’s roster and selector caches for the same peer', () => {
    const first = createRosterStore()
    const second = createRosterStore()
    const peer = { jid: 'shared@example.test', presence: 'online', subscription: 'both' } as const
    first.getState().setContacts([{ ...peer, name: 'First contact' }], 'first@example.test')
    second.getState().setContacts([{ ...peer, name: 'Second contact' }], 'second@example.test')
    const cachedFirst = first.getState().sortedContacts()
    const cachedFirstOnline = first.getState().onlineContacts()
    expect(second.getState().getContact(peer.jid)?.name).toBe('Second contact')
    expect(second.getState().sortedContacts()[0].name).toBe('Second contact')
    expect(second.getState().onlineContacts()[0].name).toBe('Second contact')
    expect(first.getState().sortedContacts()).toBe(cachedFirst)
    expect(first.getState().onlineContacts()).toBe(cachedFirstOnline)
    second.getState().reset()
    expect(first.getState().getContact(peer.jid)?.name).toBe('First contact')
  })
})
