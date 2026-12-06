import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import {
  clearVideoFirstFrameCacheForTests,
  extractVideoFirstFrame,
  isBlankBlackPosterUrl,
  isCanvasMostlyBlack,
  isLocalMediaUrl,
} from './videoFirstFrame'

describe('videoFirstFrame', () => {
  beforeEach(() => {
    clearVideoFirstFrameCacheForTests()
  })

  afterEach(() => {
    vi.restoreAllMocks()
    clearVideoFirstFrameCacheForTests()
  })

  describe('isLocalMediaUrl', () => {
    it('recognizes locally cached and inline media schemes', () => {
      expect(isLocalMediaUrl('blob:https://chat.yakyu.me/123')).toBe(true)
      expect(isLocalMediaUrl('data:image/jpeg;base64,/9j/4AAQ')).toBe(true)
      expect(isLocalMediaUrl('asset://localhost/cache/video.mp4')).toBe(true)
      expect(isLocalMediaUrl('https://asset.localhost/cache/video.mp4')).toBe(true)
      expect(isLocalMediaUrl('http://asset.localhost/cache/video.mp4')).toBe(true)
      expect(isLocalMediaUrl('tauri://localhost/video.mp4')).toBe(true)
    })

    it('treats remote http(s) URLs and nullish inputs as non-local', () => {
      expect(isLocalMediaUrl('https://upload.example.com/video.mp4')).toBe(false)
      expect(isLocalMediaUrl('http://example.com/video.mp4')).toBe(false)
      expect(isLocalMediaUrl(null)).toBe(false)
      expect(isLocalMediaUrl(undefined)).toBe(false)
    })
  })

  describe('isCanvasMostlyBlack', () => {
    function fakeCtx(rgba: [number, number, number, number]): CanvasRenderingContext2D {
      return {
        getImageData: (_x: number, _y: number, w: number, h: number) => {
          const data = new Uint8ClampedArray(w * h * 4)
          for (let i = 0; i < data.length; i += 4) {
            data[i] = rgba[0]
            data[i + 1] = rgba[1]
            data[i + 2] = rgba[2]
            data[i + 3] = rgba[3]
          }
          return { data }
        },
      } as unknown as CanvasRenderingContext2D
    }

    it('returns true for solid black frames', () => {
      expect(isCanvasMostlyBlack(fakeCtx([0, 0, 0, 255]), 16, 16)).toBe(true)
      expect(isCanvasMostlyBlack(fakeCtx([5, 8, 10, 255]), 16, 16)).toBe(true)
    })

    it('returns false when visible color is present', () => {
      expect(isCanvasMostlyBlack(fakeCtx([80, 120, 200, 255]), 16, 16)).toBe(false)
    })
  })

  describe('extractVideoFirstFrame', () => {
    it('retries past an initial black frame and caches the resulting JPEG poster', async () => {
      let drawAttempt = 0
      const createdVideos: HTMLVideoElement[] = []
      const realCreateElement = document.createElement.bind(document)

      vi.spyOn(document, 'createElement').mockImplementation(((tag: string) => {
        if (tag === 'canvas') {
          const canvas = realCreateElement('canvas')
          vi.spyOn(canvas, 'getContext').mockReturnValue({
            imageSmoothingEnabled: true,
            imageSmoothingQuality: 'high',
            drawImage: () => {
              drawAttempt++
            },
            getImageData: (_x: number, _y: number, w: number, h: number) => {
              const data = new Uint8ClampedArray(w * h * 4)
              // First seek yields solid black; retry seek yields visible frame.
              const luma = drawAttempt <= 1 ? 0 : 140
              for (let i = 0; i < data.length; i += 4) {
                data[i] = luma
                data[i + 1] = luma
                data[i + 2] = luma
                data[i + 3] = 255
              }
              return { data }
            },
          } as unknown as CanvasRenderingContext2D)
          vi.spyOn(canvas, 'toDataURL').mockReturnValue('data:image/jpeg;base64,REALFRAME')
          return canvas
        }
        if (tag === 'video') {
          const video = realCreateElement('video')
          createdVideos.push(video)
          Object.defineProperty(video, 'videoWidth', { configurable: true, value: 720 })
          Object.defineProperty(video, 'videoHeight', { configurable: true, value: 1280 })
          Object.defineProperty(video, 'duration', { configurable: true, value: 10 })
          Object.defineProperty(video, 'readyState', { configurable: true, value: 4 })
          let currentTime = 0
          Object.defineProperty(video, 'currentTime', {
            configurable: true,
            get: () => currentTime,
            set: (val: number) => {
              currentTime = val
              queueMicrotask(() => {
                video.onseeked?.(new Event('seeked'))
              })
            },
          })
          vi.spyOn(video, 'load').mockImplementation(() => {
            if (!video.getAttribute('src')) return
            queueMicrotask(() => {
              video.onloadedmetadata?.(new Event('loadedmetadata'))
            })
          })
          vi.spyOn(video, 'pause').mockImplementation(() => {})
          return video
        }
        return realCreateElement(tag)
      }) as typeof document.createElement)

      vi.stubGlobal('requestAnimationFrame', (cb: FrameRequestCallback) => {
        queueMicrotask(() => cb(0))
        return 1
      })

      const frame = await extractVideoFirstFrame('asset://localhost/cache/clip.mp4#t=0.001')
      expect(frame).toBe('data:image/jpeg;base64,REALFRAME')
      expect(createdVideos).toHaveLength(1)
      expect(createdVideos[0].preload).toBe('auto')
      expect(createdVideos[0].crossOrigin).toBe('anonymous')
      expect(drawAttempt).toBe(2)

      // Subsequent call hits in-memory LRU cache without spawning another <video>.
      const cached = await extractVideoFirstFrame('asset://localhost/cache/clip.mp4')
      expect(cached).toBe('data:image/jpeg;base64,REALFRAME')
      expect(createdVideos).toHaveLength(1)
    })
  })

  describe('isBlankBlackPosterUrl', () => {
    it('never inspects remote URLs', async () => {
      await expect(isBlankBlackPosterUrl('https://example.com/poster.jpg')).resolves.toBe(false)
    })
  })
})
