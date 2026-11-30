import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  _resetAvatarBlobRecoveryForTesting,
  registerAvatarBlobRecovery,
  reportBrokenAvatarBlobUrl,
  scanBrokenAvatarBlobs,
} from './avatarRecovery'

describe('avatarRecovery', () => {
  let recover: ReturnType<typeof vi.fn<() => Promise<void>>>

  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-09-09T12:00:00Z'))
    _resetAvatarBlobRecoveryForTesting()
    recover = vi.fn<() => Promise<void>>().mockResolvedValue(undefined)
    registerAvatarBlobRecovery(recover)
  })

  afterEach(() => {
    _resetAvatarBlobRecoveryForTesting()
    document.body.innerHTML = ''
    vi.useRealTimers()
  })

  it('coalesces many broken avatars into one refresh', async () => {
    for (let i = 0; i < 50; i++) reportBrokenAvatarBlobUrl(`blob:avatar-${i}`)
    await vi.advanceTimersByTimeAsync(300)
    expect(recover).toHaveBeenCalledTimes(1)
  })

  it('ignores URLs that are not blob: URLs', async () => {
    reportBrokenAvatarBlobUrl('https://example.com/a.png')
    reportBrokenAvatarBlobUrl('data:image/png;base64,AAAA')
    await vi.advanceTimersByTimeAsync(1_000)
    expect(recover).not.toHaveBeenCalled()
  })

  it('does nothing without a registered handler', async () => {
    _resetAvatarBlobRecoveryForTesting()
    reportBrokenAvatarBlobUrl('blob:orphan')
    await vi.advanceTimersByTimeAsync(1_000)
    expect(recover).not.toHaveBeenCalled()
  })

  it('does not loop on a URL that stays broken after a refresh', async () => {
    reportBrokenAvatarBlobUrl('blob:stuck')
    await vi.advanceTimersByTimeAsync(300)
    expect(recover).toHaveBeenCalledTimes(1)
    for (let i = 0; i < 20; i++) {
      reportBrokenAvatarBlobUrl('blob:stuck')
      await vi.advanceTimersByTimeAsync(1_000)
    }
    expect(recover).toHaveBeenCalledTimes(1)
  })

  it('spaces refreshes for different broken URLs by the global cooldown', async () => {
    reportBrokenAvatarBlobUrl('blob:a')
    await vi.advanceTimersByTimeAsync(300)
    expect(recover).toHaveBeenCalledTimes(1)
    reportBrokenAvatarBlobUrl('blob:b')
    await vi.advanceTimersByTimeAsync(1_000)
    expect(recover).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(5_000)
    expect(recover).toHaveBeenCalledTimes(2)
  })

  it('reports a URL again once its cooldown has passed', async () => {
    reportBrokenAvatarBlobUrl('blob:again')
    await vi.advanceTimersByTimeAsync(300)
    await vi.advanceTimersByTimeAsync(31_000)
    reportBrokenAvatarBlobUrl('blob:again')
    await vi.advanceTimersByTimeAsync(300)
    expect(recover).toHaveBeenCalledTimes(2)
  })

  describe('scanBrokenAvatarBlobs', () => {
    const addImage = (src: string, complete: boolean, naturalWidth: number, avatar = true) => {
      const img = document.createElement('img')
      img.setAttribute('src', src)
      if (avatar) img.setAttribute('data-avatar-image', '')
      Object.defineProperty(img, 'complete', { value: complete })
      Object.defineProperty(img, 'naturalWidth', { value: naturalWidth })
      document.body.appendChild(img)
    }

    it('reports blob images that finished with no pixels', async () => {
      addImage('blob:dead-1', true, 0)
      addImage('blob:dead-2', true, 0)
      scanBrokenAvatarBlobs()
      await vi.advanceTimersByTimeAsync(300)
      expect(recover).toHaveBeenCalledTimes(1)
    })

    it('ignores healthy, still-loading and non-blob images', async () => {
      addImage('blob:healthy', true, 48)
      addImage('blob:loading', false, 0)
      addImage('blob:attachment', true, 0, false)
      addImage('https://example.com/a.png', true, 0)
      scanBrokenAvatarBlobs()
      await vi.advanceTimersByTimeAsync(1_000)
      expect(recover).not.toHaveBeenCalled()
    })
  })
})
