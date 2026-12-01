import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  clearRoomOpenPgpPreferences,
  roomRequiresOpenPgp,
  RoomOpenPgpStorageError,
  setRoomRequiresOpenPgp,
} from './roomOpenPgpPreference'

const ALICE = 'alice@example.test'
const BOB = 'bob@example.test'
const ROOM = 'team@conference.example.test'

describe('roomOpenPgpPreference', () => {
  beforeEach(() => {
    localStorage.clear()
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('throws RoomOpenPgpStorageError without firing change event when localStorage writes fail', () => {
    const cause = new DOMException('Quota exceeded', 'QuotaExceededError')
    vi.stubGlobal('localStorage', {
      length: 0,
      getItem: () => null,
      setItem: () => { throw cause },
      removeItem: () => { throw cause },
      key: () => null,
      clear: () => {},
    })
    const onChanged = vi.fn()
    window.addEventListener('fluux:room-openpgp-changed', onChanged)
    try {
      let caught: unknown
      try {
        setRoomRequiresOpenPgp(ALICE, ROOM, true)
      } catch (err) {
        caught = err
      }
      expect(caught).toBeInstanceOf(RoomOpenPgpStorageError)
      expect((caught as Error).cause).toBe(cause)
      expect(onChanged).not.toHaveBeenCalled()
    } finally {
      window.removeEventListener('fluux:room-openpgp-changed', onChanged)
    }
  })

  it('clears only the requested account or all accounts on full wipe', async () => {
    setRoomRequiresOpenPgp(ALICE, ROOM, true)
    setRoomRequiresOpenPgp(BOB, ROOM, true)

    await clearRoomOpenPgpPreferences(BOB)
    expect(roomRequiresOpenPgp(BOB, ROOM)).toBe(false)
    expect(roomRequiresOpenPgp(ALICE, ROOM)).toBe(true)

    await clearRoomOpenPgpPreferences()
    expect(roomRequiresOpenPgp(ALICE, ROOM)).toBe(false)
  })

  it('does not throw during cleanup when localStorage is restricted', async () => {
    const keySpy = vi.fn(() => { throw new DOMException('Access denied', 'SecurityError') })
    vi.stubGlobal('localStorage', {
      length: 1,
      getItem: () => { throw new DOMException('Access denied', 'SecurityError') },
      setItem: () => { throw new DOMException('Access denied', 'SecurityError') },
      removeItem: () => { throw new DOMException('Access denied', 'SecurityError') },
      key: keySpy,
      clear: () => {},
    })

    await expect(clearRoomOpenPgpPreferences(ALICE)).resolves.toBeUndefined()
    await expect(clearRoomOpenPgpPreferences()).resolves.toBeUndefined()
    expect(keySpy).toHaveBeenCalled()
  })
})
