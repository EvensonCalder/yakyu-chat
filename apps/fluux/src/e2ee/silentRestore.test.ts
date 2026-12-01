import { describe, it, expect, vi, beforeEach } from 'vitest'
import { E2EEPluginError } from '@fluux/sdk'

// The cache module touches IndexedDB + WebCrypto; mock it so we test the
// branching logic of the silent-restore helper, not the storage layer.
const loadCachedUnlock = vi.fn()
const clearCachedPassphrase = vi.fn()
vi.mock('@fluux/openpgp-plugin', async importOriginal => ({
  ...(await importOriginal<typeof import('@fluux/openpgp-plugin')>()),
  loadCachedUnlock: (...args: unknown[]) => loadCachedUnlock(...args),
  clearCachedPassphrase: (...args: unknown[]) => clearCachedPassphrase(...args),
}))

import { attemptCachedUnlockOrPrompt, tryCachedUnlock } from './silentRestore'

const JID = 'alice@example.com'

beforeEach(() => {
  loadCachedUnlock.mockReset()
  clearCachedPassphrase.mockReset()
})

describe('attemptCachedUnlockOrPrompt', () => {
  it('unlocks silently on a cache hit and does not open the dialog', async () => {
    const expiresAt = Date.now() + 10_000
    loadCachedUnlock.mockResolvedValue({ passphrase: 'cached-pass', expiresAt })
    const unlock = vi.fn().mockResolvedValue({ recovered: false })
    const openDialog = vi.fn()

    await attemptCachedUnlockOrPrompt({
      accountJid: JID,
      getUnlockPlugin: () => ({ unlock }),
      openDialog,
    })

    expect(unlock).toHaveBeenCalledWith('cached-pass', expiresAt, true)
    expect(openDialog).not.toHaveBeenCalled()
    expect(clearCachedPassphrase).not.toHaveBeenCalled()
  })

  it.each([
    new E2EEPluginError('permanent', 'wrong-passphrase', 'Wrong passphrase'),
    new E2EEPluginError('transient', 'key-locked', 'Local key is missing'),
  ])('clears the stale cache entry on $code and opens the dialog', async (error) => {
    loadCachedUnlock.mockResolvedValue({ passphrase: 'stale-pass', expiresAt: null })
    const unlock = vi.fn().mockRejectedValue(error)
    const openDialog = vi.fn()

    await attemptCachedUnlockOrPrompt({
      accountJid: JID,
      getUnlockPlugin: () => ({ unlock }),
      openDialog,
    })

    expect(clearCachedPassphrase).toHaveBeenCalledWith(JID)
    expect(openDialog).toHaveBeenCalledTimes(1)
  })

  it.each([
    { policy: 'trusted browser', expiresAt: null, code: 'timeout' },
    { policy: '24 hours', expiresAt: Date.now() + 60_000, code: 'server-unreachable' },
    { policy: 'trusted browser', expiresAt: null, code: 'server-error' },
  ])('preserves a $policy unlock on $code and retries with the same expiry', async ({ expiresAt, code }) => {
    const passphrase = 'test-only-passphrase'
    loadCachedUnlock.mockResolvedValue({ passphrase, expiresAt })
    const unlock = vi.fn()
      .mockRejectedValueOnce(new E2EEPluginError('transient', code, 'PEP discovery failed'))
      .mockResolvedValueOnce({ recovered: false })
    const openDialog = vi.fn()
    const options = { accountJid: JID, getUnlockPlugin: () => ({ unlock }), openDialog }

    await attemptCachedUnlockOrPrompt(options)
    expect(openDialog).toHaveBeenCalledTimes(1)
    expect(clearCachedPassphrase).not.toHaveBeenCalled()

    await attemptCachedUnlockOrPrompt(options)
    expect(unlock.mock.calls).toEqual([[passphrase, expiresAt, true], [passphrase, expiresAt, true]])
    expect(openDialog).toHaveBeenCalledTimes(1)
  })

  it('opens the dialog on a cache miss without attempting unlock', async () => {
    loadCachedUnlock.mockResolvedValue(null)
    const unlock = vi.fn()
    const openDialog = vi.fn()

    await attemptCachedUnlockOrPrompt({
      accountJid: JID,
      getUnlockPlugin: () => ({ unlock }),
      openDialog,
    })

    expect(unlock).not.toHaveBeenCalled()
    expect(openDialog).toHaveBeenCalledTimes(1)
    expect(clearCachedPassphrase).not.toHaveBeenCalled()
  })

  it('opens the dialog when the plugin is absent (never strands the user)', async () => {
    loadCachedUnlock.mockResolvedValue({ passphrase: 'cached-pass', expiresAt: null })
    const openDialog = vi.fn()

    await attemptCachedUnlockOrPrompt({
      accountJid: JID,
      getUnlockPlugin: () => null,
      openDialog,
    })

    expect(openDialog).toHaveBeenCalledTimes(1)
    expect(clearCachedPassphrase).not.toHaveBeenCalled()
  })

  it('skips the cache lookup and opens the dialog when accountJid is null', async () => {
    const openDialog = vi.fn()

    await attemptCachedUnlockOrPrompt({
      accountJid: null,
      getUnlockPlugin: () => ({ unlock: vi.fn() }),
      openDialog,
    })

    expect(loadCachedUnlock).not.toHaveBeenCalled()
    expect(openDialog).toHaveBeenCalledTimes(1)
  })
})

describe('account-owned background unlock', () => {
  it('looks up only the requested accounts and retains their distinct unlock deadlines', async () => {
    const other = 'bob@example.com'
    const expiresAt = Date.now() + 60_000
    loadCachedUnlock.mockImplementation(async (jid) => jid === JID
      ? { passphrase: 'alice-lease', expiresAt }
      : { passphrase: 'bob-lease', expiresAt: null })
    const aliceUnlock = vi.fn().mockResolvedValue({ recovered: false })
    const bobUnlock = vi.fn().mockResolvedValue({ recovered: false })
    await expect(Promise.all([
      tryCachedUnlock(JID, () => ({ unlock: aliceUnlock })),
      tryCachedUnlock(other, () => ({ unlock: bobUnlock })),
    ])).resolves.toEqual([true, true])
    expect(aliceUnlock).toHaveBeenCalledExactlyOnceWith('alice-lease', expiresAt, true)
    expect(bobUnlock).toHaveBeenCalledExactlyOnceWith('bob-lease', null, true)
  })

  it('does not forget a stored lease on a late failure from a removed manager', async () => {
    loadCachedUnlock.mockResolvedValue({ passphrase: 'original-lease', expiresAt: null })
    let current = true
    const unlock = vi.fn(async () => {
      current = false
      throw new Error('manager disposed')
    })
    await expect(tryCachedUnlock(JID, () => current ? { unlock } : null)).resolves.toBe(false)
    expect(clearCachedPassphrase).not.toHaveBeenCalled()
  })
})
