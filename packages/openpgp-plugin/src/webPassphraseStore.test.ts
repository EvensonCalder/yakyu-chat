import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  clearSessionPassphrase,
  getSessionPassphrase,
  isKeyLocked,
  setSessionPassphrase,
  subscribeKeyLockState,
  WEB_UNLOCK_DURATION_MS,
  webPassphraseSession,
} from './webPassphraseStore'

describe('webPassphraseStore', () => {
  afterEach(() => clearSessionPassphrase())

  it('starts locked with no passphrase', () => {
    expect(getSessionPassphrase()).toBeNull()
    expect(isKeyLocked()).toBe(true)
  })

  it('unlocks when a passphrase is set and locks again when cleared', () => {
    setSessionPassphrase('correct horse')
    expect(getSessionPassphrase()).toBe('correct horse')
    expect(isKeyLocked()).toBe(false)

    clearSessionPassphrase()
    expect(getSessionPassphrase()).toBeNull()
    expect(isKeyLocked()).toBe(true)
  })

  it('notifies subscribers synchronously on set and on clear', () => {
    const listener = vi.fn()
    subscribeKeyLockState(listener)
    setSessionPassphrase('a')
    expect(listener).toHaveBeenCalledTimes(1)
    clearSessionPassphrase()
    expect(listener).toHaveBeenCalledTimes(2)
  })

  it('stops notifying once unsubscribed', () => {
    const listener = vi.fn()
    const unsubscribe = subscribeKeyLockState(listener)
    unsubscribe()
    setSessionPassphrase('a')
    expect(listener).not.toHaveBeenCalled()
  })

  it('does not write the passphrase to any browser storage', () => {
    setSessionPassphrase('never-on-disk')
    for (const storage of [localStorage, sessionStorage]) {
      for (let i = 0; i < storage.length; i++) {
        const key = storage.key(i)!
        expect(storage.getItem(key)).not.toContain('never-on-disk')
      }
    }
  })

  it('expires only the finite account lease at the absolute deadline', () => {
    vi.useFakeTimers()
    const finite = webPassphraseSession('finite@example.com')
    const trusted = webPassphraseSession('trusted@example.com')
    const onExpiration = vi.fn()
    const unsubscribe = finite.subscribe(onExpiration)
    try {
      finite.set('finite-pass')
      trusted.set('trusted-pass', null)
      vi.advanceTimersByTime(WEB_UNLOCK_DURATION_MS - 1)
      expect(finite.get()?.passphrase).toBe('finite-pass')
      vi.advanceTimersByTime(1)
      expect(finite.get()).toBeNull()
      expect(trusted.get()?.passphrase).toBe('trusted-pass')
      expect(onExpiration).toHaveBeenCalledTimes(2)
    } finally {
      unsubscribe()
      finite.clear()
      trusted.clear()
      vi.useRealTimers()
    }
  })

  it('rejects non-finite and expired deadlines in updatePolicy without altering the active lease', () => {
    const session = webPassphraseSession('policy-guard@example.com')
    const listener = vi.fn()
    const unsubscribe = session.subscribe(listener)
    try {
      const initialDeadline = Date.now() + WEB_UNLOCK_DURATION_MS
      const lease = session.set('passphrase', initialDeadline)!
      expect(lease).not.toBeNull()
      listener.mockClear()

      for (const badDeadline of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, Date.now() - 1000]) {
        expect(session.updatePolicy(lease, badDeadline, true)).toBe(false)
        expect(session.get()).toBe(lease)
        expect(lease.expiresAt).toBe(initialDeadline)
        expect(lease.remembered).toBe(false)
      }
      expect(listener).not.toHaveBeenCalled()

      const nextDeadline = Date.now() + 2 * WEB_UNLOCK_DURATION_MS
      expect(session.updatePolicy(lease, nextDeadline, true)).toBe(true)
      expect(lease.expiresAt).toBe(nextDeadline)
      expect(lease.remembered).toBe(true)
      expect(listener).toHaveBeenCalledTimes(1)

      expect(session.updatePolicy(lease, null, true)).toBe(true)
      expect(lease.expiresAt).toBeNull()
      expect(listener).toHaveBeenCalledTimes(2)
    } finally {
      unsubscribe()
      session.clear()
    }
  })
})
