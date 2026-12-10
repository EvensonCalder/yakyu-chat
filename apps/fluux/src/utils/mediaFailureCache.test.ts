import { describe, it, expect, beforeEach } from 'vitest'
import {
  MEDIA_FAILURE_CACHE_CAP,
  hasFailedImageUrl,
  markFailedImageUrl,
  getMediaLoadFailure,
  setMediaLoadFailure,
  clearMediaFailureCache,
} from './mediaFailureCache'

describe('mediaFailureCache', () => {
  beforeEach(() => {
    clearMediaFailureCache()
  })

  it('records and clears failed image URLs and media load failures', () => {
    markFailedImageUrl('https://cdn.example.com/broken.png')
    setMediaLoadFailure('https://cdn.example.com/broken.mp4', 'unsupported')
    setMediaLoadFailure('https://cdn.example.com/missing.ogg', 'unavailable')

    expect(hasFailedImageUrl('https://cdn.example.com/broken.png')).toBe(true)
    expect(hasFailedImageUrl('https://cdn.example.com/ok.png')).toBe(false)
    expect(getMediaLoadFailure('https://cdn.example.com/broken.mp4')).toBe('unsupported')
    expect(getMediaLoadFailure('https://cdn.example.com/missing.ogg')).toBe('unavailable')
    expect(getMediaLoadFailure('https://cdn.example.com/ok.mp4')).toBeUndefined()

    clearMediaFailureCache()

    expect(hasFailedImageUrl('https://cdn.example.com/broken.png')).toBe(false)
    expect(getMediaLoadFailure('https://cdn.example.com/broken.mp4')).toBeUndefined()
    expect(getMediaLoadFailure('https://cdn.example.com/missing.ogg')).toBeUndefined()
  })

  it('bounds failed image URLs to MEDIA_FAILURE_CACHE_CAP (500) using LRU eviction', () => {
    expect(MEDIA_FAILURE_CACHE_CAP).toBe(500)
    for (let i = 0; i < MEDIA_FAILURE_CACHE_CAP; i++) {
      markFailedImageUrl(`https://cdn.example.com/img-${i}.png`)
    }
    // Touch img-0 so it becomes most-recently-used; img-1 is now the oldest.
    expect(hasFailedImageUrl('https://cdn.example.com/img-0.png')).toBe(true)

    markFailedImageUrl('https://cdn.example.com/img-overflow.png')

    expect(hasFailedImageUrl('https://cdn.example.com/img-0.png')).toBe(true)
    expect(hasFailedImageUrl('https://cdn.example.com/img-1.png')).toBe(false)
    expect(hasFailedImageUrl('https://cdn.example.com/img-overflow.png')).toBe(true)
  })

  it('bounds media load failures to MEDIA_FAILURE_CACHE_CAP (500) using LRU eviction', () => {
    for (let i = 0; i < MEDIA_FAILURE_CACHE_CAP; i++) {
      setMediaLoadFailure(`https://cdn.example.com/vid-${i}.mp4`, 'unavailable')
    }
    // Touch vid-0 on read so vid-1 is evicted first on overflow.
    expect(getMediaLoadFailure('https://cdn.example.com/vid-0.mp4')).toBe('unavailable')

    setMediaLoadFailure('https://cdn.example.com/vid-overflow.mp4', 'unsupported')

    expect(getMediaLoadFailure('https://cdn.example.com/vid-0.mp4')).toBe('unavailable')
    expect(getMediaLoadFailure('https://cdn.example.com/vid-1.mp4')).toBeUndefined()
    expect(getMediaLoadFailure('https://cdn.example.com/vid-overflow.mp4')).toBe('unsupported')
  })
})
