import { describe, it, expect, vi, beforeEach } from 'vitest'
import { act, renderHook, waitFor } from '@testing-library/react'
import type { FileEncryption } from '@fluux/sdk'
import { connectionStore } from '@fluux/sdk/stores'
import { setStorageScopeJid } from '../../../../packages/fluux-sdk/src/utils/storageScope'

vi.unmock('@fluux/sdk/react')
vi.unmock('@fluux/sdk/stores')

const { peekMediaCacheSpy, peekWebMediaCacheSpy, peekEncryptedSpy, peekWebEncryptedSpy } = vi.hoisted(() => ({
  peekMediaCacheSpy: vi.fn(),
  peekWebMediaCacheSpy: vi.fn(),
  peekEncryptedSpy: vi.fn(),
  peekWebEncryptedSpy: vi.fn(),
}))

import { setPlatformForTesting } from '@/platform'

// One seam for the platform, shared with the hook under test.
let restorePlatform: (() => void) | undefined
function usePlatform(shell: 'desktop' | 'web', os: 'macos' | 'windows' | 'linux' = 'macos') {
  restorePlatform?.()
  restorePlatform = setPlatformForTesting({ shell, os })
}

vi.mock('@/utils/mediaCache', () => ({
  peekMediaCache: (u: string) => peekMediaCacheSpy(u),
  peekWebMediaCache: (u: string) => peekWebMediaCacheSpy(u),
  peekEncryptedMediaCache: peekEncryptedSpy,
  peekWebEncryptedMediaCache: peekWebEncryptedSpy,
}))

import { useCachedMediaUrl } from './useCachedMediaUrl'

describe('useCachedMediaUrl', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    setStorageScopeJid(null)
    connectionStore.getState().setJid(null)
    usePlatform('web')
    peekWebMediaCacheSpy.mockResolvedValue(null)
    peekMediaCacheSpy.mockResolvedValue(null)
    peekEncryptedSpy.mockResolvedValue(null)
    peekWebEncryptedSpy.mockResolvedValue(null)
  })

  it('returns the cached URL on a web plaintext hit', async () => {
    peekWebMediaCacheSpy.mockResolvedValue('blob:hit')
    const { result } = renderHook(() => useCachedMediaUrl('https://x/a.png', undefined, true))
    await waitFor(() => expect(result.current.isPeeking).toBe(false))
    expect(result.current.cachedUrl).toBe('blob:hit')
    expect(peekWebMediaCacheSpy).toHaveBeenCalledWith('https://x/a.png')
  })

  it('returns null on a miss', async () => {
    const { result } = renderHook(() => useCachedMediaUrl('https://x/a.png', undefined, true))
    await waitFor(() => expect(result.current.isPeeking).toBe(false))
    expect(result.current.cachedUrl).toBeNull()
  })

  it('does nothing when disabled', async () => {
    const { result } = renderHook(() => useCachedMediaUrl('https://x/a.png', undefined, false))
    expect(result.current).toEqual({ cachedUrl: null, isPeeking: false })
    expect(peekWebMediaCacheSpy).not.toHaveBeenCalled()
  })

  it('uses the encrypted peek when encryption is present', async () => {
    peekWebEncryptedSpy.mockResolvedValue('blob:dec')
    const enc: FileEncryption = { cipher: 'aes-256-gcm', key: new Uint8Array(32), iv: new Uint8Array(12) }
    const { result } = renderHook(() => useCachedMediaUrl('https://x/enc.bin', enc, true))
    await waitFor(() => expect(result.current.isPeeking).toBe(false))
    expect(result.current.cachedUrl).toBe('blob:dec')
    expect(peekWebEncryptedSpy).toHaveBeenCalledWith('https://x/enc.bin', enc, null)
    expect(peekWebMediaCacheSpy).not.toHaveBeenCalled()
  })

  it('drops the previous account result and keeps the lookup stable across resource changes', async () => {
    const enc: FileEncryption = { cipher: 'aes-256-gcm', key: new Uint8Array(32), iv: new Uint8Array(12) }
    setStorageScopeJid('alice@example.com')
    connectionStore.getState().setJid('alice@example.com/one')
    peekWebEncryptedSpy.mockResolvedValueOnce('blob:alice')
    const { result } = renderHook(() => useCachedMediaUrl('https://x/enc.bin', enc))
    await waitFor(() => expect(result.current.cachedUrl).toBe('blob:alice'))

    act(() => connectionStore.getState().setJid('alice@example.com/two'))
    expect(peekWebEncryptedSpy).toHaveBeenCalledTimes(1)
    expect(result.current.cachedUrl).toBe('blob:alice')

    act(() => {
      setStorageScopeJid('bob@example.com')
      connectionStore.getState().setJid('bob@example.com/one')
    })
    expect(result.current.cachedUrl).toBeNull()
    await waitFor(() => expect(result.current.isPeeking).toBe(false))
    expect(peekWebEncryptedSpy).toHaveBeenLastCalledWith('https://x/enc.bin', enc, 'bob@example.com')
  })

  it('uses the native peek where the media cache is native', async () => {
    usePlatform('desktop')
    usePlatform('desktop')
    peekMediaCacheSpy.mockResolvedValue('https://asset.localhost/x')
    const { result } = renderHook(() => useCachedMediaUrl('https://x/a.png', undefined, true))
    await waitFor(() => expect(result.current.isPeeking).toBe(false))
    expect(result.current.cachedUrl).toBe('https://asset.localhost/x')
    expect(peekMediaCacheSpy).toHaveBeenCalledWith('https://x/a.png')
  })
})
