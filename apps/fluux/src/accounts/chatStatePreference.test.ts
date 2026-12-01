import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  ChatStateStorageError,
  clearChatStatePreferences,
  sendsChatStates,
  setSendsChatStates,
} from './chatStatePreference'

const ALICE = 'alice@example.test'
const BOB = 'bob@example.test'

describe('chatStatePreference', () => {
  beforeEach(() => {
    localStorage.clear()
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('throws ChatStateStorageError when localStorage write fails', () => {
    const cause = new DOMException('Quota exceeded', 'QuotaExceededError')
    vi.stubGlobal('localStorage', {
      length: 0,
      getItem: () => null,
      setItem: () => { throw cause },
      removeItem: () => { throw cause },
      key: () => null,
      clear: () => {},
    })

    let caught: unknown
    try {
      setSendsChatStates(ALICE, false)
    } catch (err) {
      caught = err
    }
    expect(caught).toBeInstanceOf(ChatStateStorageError)
    expect((caught as Error).cause).toBe(cause)
  })

  it('clears only the requested account or all accounts on full wipe', async () => {
    setSendsChatStates(ALICE, false)
    setSendsChatStates(BOB, false)

    await clearChatStatePreferences(BOB)
    expect(sendsChatStates(BOB)).toBe(true)
    expect(sendsChatStates(ALICE)).toBe(false)

    await clearChatStatePreferences()
    expect(sendsChatStates(ALICE)).toBe(true)
  })

  it('does not throw during cleanup when localStorage is restricted', async () => {
    const removeSpy = vi.fn(() => { throw new DOMException('Access denied', 'SecurityError') })
    const keySpy = vi.fn(() => { throw new DOMException('Access denied', 'SecurityError') })
    vi.stubGlobal('localStorage', {
      length: 1,
      getItem: () => { throw new DOMException('Access denied', 'SecurityError') },
      setItem: () => { throw new DOMException('Access denied', 'SecurityError') },
      removeItem: removeSpy,
      key: keySpy,
      clear: () => {},
    })

    await expect(clearChatStatePreferences(ALICE)).resolves.toBeUndefined()
    await expect(clearChatStatePreferences()).resolves.toBeUndefined()
    expect(removeSpy).toHaveBeenCalled()
    expect(keySpy).toHaveBeenCalled()
  })
})
