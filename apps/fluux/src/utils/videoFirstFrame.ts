// @scope.file ui.video_first_frame
// @hash sha256:2671930bbda2c040
// @implements spec.media_attachments sha256:9f279dacaf3b5697
// Client-side video first-frame poster extractor and blank-black poster detector with bounded LRU caching and in-flight deduplication.
// Solves WKWebView/Safari painting black frames on preload="metadata" local/blob videos and self-heals previously uploaded solid-black thumbnails.

import { useEffect, useState } from 'react'

const VIDEO_FRAME_CACHE_CAP = 128
const BLANK_POSTER_CACHE_CAP = 256
const MAX_POSTER_EDGE_PX = 640
const EXTRACT_TIMEOUT_MS = 8000
const BLANK_CHECK_TIMEOUT_MS = 3000
const BLACK_PIXEL_THRESHOLD = 14

const videoFrameCache = new Map<string, string | null>()
const inFlightVideoFrames = new Map<string, Promise<string | null>>()

const blankPosterCache = new Map<string, boolean>()
const inFlightBlankChecks = new Map<string, Promise<boolean>>()

function cacheVideoFrame(key: string, dataUrl: string | null): void {
  if (videoFrameCache.size >= VIDEO_FRAME_CACHE_CAP) {
    const oldest = videoFrameCache.keys().next().value
    if (oldest !== undefined) videoFrameCache.delete(oldest)
  }
  videoFrameCache.set(key, dataUrl)
}

function cacheBlankPoster(key: string, isBlank: boolean): void {
  if (blankPosterCache.size >= BLANK_POSTER_CACHE_CAP) {
    const oldest = blankPosterCache.keys().next().value
    if (oldest !== undefined) blankPosterCache.delete(oldest)
  }
  blankPosterCache.set(key, isBlank)
}

function stripFragment(url: string): string {
  const hashIdx = url.indexOf('#')
  return hashIdx >= 0 ? url.slice(0, hashIdx) : url
}

/**
 * True when `url` already points to locally cached or in-memory bytes
 * (Tauri `asset://`/`asset.localhost`, `blob:`, `data:`, `tauri:`), so
 * decoding a preview frame incurs zero additional network traffic.
 */
export function isLocalMediaUrl(url: string | null | undefined): boolean {
  if (!url) return false
  return (
    url.startsWith('blob:') ||
    url.startsWith('data:') ||
    url.startsWith('asset:') ||
    url.startsWith('tauri:') ||
    url.startsWith('http://asset.localhost/') ||
    url.startsWith('https://asset.localhost/')
  )
}

/**
 * Inspect an 8x8 pixel grid on `ctx` and report whether every sampled opaque
 * pixel is near-black (RGB < 14). Returns false if the canvas is unreadable
 * (e.g. tainted cross-origin) or has any visible non-black content.
 */
export function isCanvasMostlyBlack(
  ctx: CanvasRenderingContext2D,
  width: number,
  height: number,
): boolean {
  if (width <= 0 || height <= 0) return true
  try {
    const data = ctx.getImageData(0, 0, width, height).data
    const cols = Math.min(8, width)
    const rows = Math.min(8, height)
    let sampledOpaque = 0
    for (let r = 0; r < rows; r++) {
      const y = Math.floor(((r + 0.5) * height) / rows)
      for (let c = 0; c < cols; c++) {
        const x = Math.floor(((c + 0.5) * width) / cols)
        const idx = (y * width + x) * 4
        const a = data[idx + 3] ?? 0
        if (a === 0) continue
        sampledOpaque++
        if (
          (data[idx] ?? 0) >= BLACK_PIXEL_THRESHOLD ||
          (data[idx + 1] ?? 0) >= BLACK_PIXEL_THRESHOLD ||
          (data[idx + 2] ?? 0) >= BLACK_PIXEL_THRESHOLD
        ) {
          return false
        }
      }
    }
    return true
  } catch {
    return false
  }
}

function waitForNextFrame(video: HTMLVideoElement): Promise<void> {
  return new Promise((resolve) => {
    const withRvfc = video as HTMLVideoElement & {
      requestVideoFrameCallback?: (cb: () => void) => number
    }
    if (typeof withRvfc.requestVideoFrameCallback === 'function') {
      let settled = false
      const done = () => {
        if (settled) return
        settled = true
        resolve()
      }
      const fallbackTimer = setTimeout(done, 120)
      withRvfc.requestVideoFrameCallback(() => {
        clearTimeout(fallbackTimer)
        done()
      })
      return
    }
    if (typeof requestAnimationFrame === 'function') {
      requestAnimationFrame(() => resolve())
      return
    }
    resolve()
  })
}

function drawVideoFrameToCanvas(
  video: HTMLVideoElement,
  maxEdge: number,
): { canvas: HTMLCanvasElement; ctx: CanvasRenderingContext2D; width: number; height: number; isBlack: boolean } | null {
  let width = video.videoWidth
  let height = video.videoHeight
  if (!width || !height) return null

  if (width > height) {
    if (width > maxEdge) {
      height = Math.max(1, Math.round((height * maxEdge) / width))
      width = maxEdge
    }
  } else if (height > maxEdge) {
    width = Math.max(1, Math.round((width * maxEdge) / height))
    height = maxEdge
  }

  const canvas = document.createElement('canvas')
  canvas.width = width
  canvas.height = height
  const ctx = canvas.getContext('2d')
  if (!ctx) return null

  ctx.imageSmoothingEnabled = true
  ctx.imageSmoothingQuality = 'high'
  try {
    ctx.drawImage(video, 0, 0, width, height)
  } catch {
    return null
  }
  const isBlack = isCanvasMostlyBlack(ctx, width, height)
  return { canvas, ctx, width, height, isBlack }
}

/**
 * Decode a real non-black preview frame from `videoUrl` into a bounded canvas
 * using an offscreen `<video preload="auto">`.
 *
 * Handles WKWebView/Safari quirks where `preload="metadata"` or a first seek
 * fires `seeked` before the video texture is composited (drawing solid black):
 * retries at a later timestamp and, if still black, runs a brief muted play/pause
 * nudge to force AVFoundation to decode a visible frame.
 */
export async function captureVideoFrameCanvas(
  videoUrl: string,
  maxEdge: number = MAX_POSTER_EDGE_PX,
): Promise<{ canvas: HTMLCanvasElement; width: number; height: number } | null> {
  if (typeof document === 'undefined') return null
  const testCanvas = document.createElement('canvas')
  if (!testCanvas.getContext('2d')) return null

  const cleanUrl = stripFragment(videoUrl)

  return new Promise((resolve) => {
    const video = document.createElement('video')
    video.muted = true
    video.defaultMuted = true
    video.playsInline = true
    video.preload = 'auto'
    if (!cleanUrl.startsWith('blob:') && !cleanUrl.startsWith('data:')) {
      video.crossOrigin = 'anonymous'
    }

    let settled = false
    let stage: 'initial' | 'retry-seek' | 'retry-play' = 'initial'
    let lastDrawn: { canvas: HTMLCanvasElement; width: number; height: number } | null = null

    const finish = (result: { canvas: HTMLCanvasElement; width: number; height: number } | null) => {
      if (settled) return
      settled = true
      clearTimeout(timeoutId)
      video.onloadedmetadata = null
      video.onloadeddata = null
      video.onseeked = null
      video.onerror = null
      try {
        video.pause()
        video.removeAttribute('src')
        video.load()
      } catch {
        // Ignore teardown errors on synthetic DOM elements.
      }
      resolve(result)
    }

    const timeoutId = setTimeout(() => finish(lastDrawn), EXTRACT_TIMEOUT_MS)

    const waitForData = (): Promise<void> => {
      if (
        typeof video.readyState !== 'number' ||
        video.readyState >= 2 ||
        typeof video.addEventListener !== 'function'
      ) {
        return Promise.resolve()
      }
      return new Promise((res) => {
        let done = false
        const complete = () => {
          if (done) return
          done = true
          video.removeEventListener('loadeddata', complete)
          video.removeEventListener('canplay', complete)
          res()
        }
        video.addEventListener('loadeddata', complete, { once: true })
        video.addEventListener('canplay', complete, { once: true })
        setTimeout(complete, 1000)
      })
    }

    const seekTo = (targetTime: number) => {
      try {
        video.currentTime = targetTime
      } catch {
        void tryCapture()
      }
    }

    const tryCapture = async () => {
      if (settled) return
      await waitForData()
      if (settled) return
      await waitForNextFrame(video)
      if (settled) return

      const drawn = drawVideoFrameToCanvas(video, maxEdge)
      if (!drawn) {
        finish(lastDrawn)
        return
      }
      lastDrawn = { canvas: drawn.canvas, width: drawn.width, height: drawn.height }

      if (!drawn.isBlack) {
        finish(lastDrawn)
        return
      }

      const duration = Number.isFinite(video.duration) && video.duration > 0 ? video.duration : 0
      if (stage === 'initial' && duration > 0.25) {
        stage = 'retry-seek'
        const retryTime = Math.min(1, Math.max(0.25, duration * 0.2))
        if (Math.abs(retryTime - video.currentTime) > 0.05) {
          seekTo(retryTime)
          return
        }
      }

      if (stage !== 'retry-play') {
        stage = 'retry-play'
        try {
          const playPromise = video.play()
          if (playPromise && typeof playPromise.then === 'function') {
            await playPromise.catch(() => {})
          }
          await waitForNextFrame(video)
          video.pause()
          const afterPlay = drawVideoFrameToCanvas(video, maxEdge)
          if (afterPlay && !afterPlay.isBlack) {
            finish({ canvas: afterPlay.canvas, width: afterPlay.width, height: afterPlay.height })
            return
          }
        } catch {
          // Autoplay blocked or unavailable — fall back to lastDrawn.
        }
      }

      finish(lastDrawn)
    }

    video.onloadedmetadata = () => {
      if (settled) return
      const duration = Number.isFinite(video.duration) && video.duration > 0 ? video.duration : 0
      const initialSeek = duration > 0 ? Math.min(0.1, duration * 0.1) : 0
      if (initialSeek > 0) {
        seekTo(initialSeek)
      } else {
        void tryCapture()
      }
    }

    video.onseeked = () => {
      void tryCapture()
    }

    video.onerror = () => {
      finish(null)
    }

    video.src = cleanUrl
    try {
      video.load()
    } catch {
      // Some environments auto-load on src assignment.
    }
  })
}

/**
 * Extract a static JPEG data URL for a video's first visible frame, backed by
 * a bounded LRU cache and in-flight deduplication.
 */
export function extractVideoFirstFrame(videoUrl: string): Promise<string | null> {
  const key = stripFragment(videoUrl)
  if (videoFrameCache.has(key)) return Promise.resolve(videoFrameCache.get(key) ?? null)
  const pending = inFlightVideoFrames.get(key)
  if (pending) return pending

  const extraction = captureVideoFrameCanvas(key, MAX_POSTER_EDGE_PX)
    .then((captured) => {
      if (!captured) return null
      try {
        const dataUrl = captured.canvas.toDataURL('image/jpeg', 0.82)
        cacheVideoFrame(key, dataUrl)
        return dataUrl
      } catch {
        // Tainted cross-origin canvas: do not cache a permanent null so a later
        // local-cached URL can still succeed.
        return null
      }
    })
    .catch(() => null)
    .finally(() => {
      inFlightVideoFrames.delete(key)
    })

  inFlightVideoFrames.set(key, extraction)
  return extraction
}

/**
 * Detect whether a locally cached/inline poster image is broken or a solid-black
 * placeholder (e.g. a legacy WKWebView thumbnail captured before frame decode).
 * Never fetches remote URLs and fails open (`false`) if canvas readback is unavailable.
 */
export function isBlankBlackPosterUrl(posterUrl: string): Promise<boolean> {
  if (!isLocalMediaUrl(posterUrl)) return Promise.resolve(false)
  if (blankPosterCache.has(posterUrl)) return Promise.resolve(blankPosterCache.get(posterUrl) ?? false)
  const pending = inFlightBlankChecks.get(posterUrl)
  if (pending) return pending

  if (typeof document === 'undefined' || typeof Image === 'undefined') {
    return Promise.resolve(false)
  }
  const probeCanvas = document.createElement('canvas')
  if (!probeCanvas.getContext('2d')) {
    return Promise.resolve(false)
  }

  const check = new Promise<boolean>((resolve) => {
    const img = new Image()
    if (!posterUrl.startsWith('blob:') && !posterUrl.startsWith('data:')) {
      img.crossOrigin = 'anonymous'
    }
    let settled = false
    const finish = (result: boolean) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      img.onload = null
      img.onerror = null
      cacheBlankPoster(posterUrl, result)
      resolve(result)
    }
    const timer = setTimeout(() => finish(false), BLANK_CHECK_TIMEOUT_MS)

    img.onload = () => {
      const canvas = document.createElement('canvas')
      canvas.width = 16
      canvas.height = 16
      const ctx = canvas.getContext('2d')
      if (!ctx) {
        finish(false)
        return
      }
      try {
        ctx.drawImage(img, 0, 0, 16, 16)
        finish(isCanvasMostlyBlack(ctx, 16, 16))
      } catch {
        finish(false)
      }
    }
    img.onerror = () => finish(true)
    img.src = posterUrl
  }).finally(() => {
    inFlightBlankChecks.delete(posterUrl)
  })

  inFlightBlankChecks.set(posterUrl, check)
  return check
}

/**
 * React hook returning a cached or asynchronously extracted first-frame JPEG
 * data URL for `videoUrl` when `enabled` is true.
 */
export function useVideoFirstFrame(
  videoUrl: string | null | undefined,
  enabled: boolean,
): string | null {
  const key = videoUrl ? stripFragment(videoUrl) : null
  const [frame, setFrame] = useState<string | null>(() => {
    if (!enabled || !key) return null
    return videoFrameCache.get(key) ?? null
  })

  useEffect(() => {
    if (!enabled || !key) {
      setFrame(null)
      return
    }
    if (videoFrameCache.has(key)) {
      setFrame(videoFrameCache.get(key) ?? null)
      return
    }
    let cancelled = false
    void extractVideoFirstFrame(key).then((dataUrl) => {
      if (!cancelled) setFrame(dataUrl)
    })
    return () => {
      cancelled = true
    }
  }, [key, enabled])

  return frame
}

/**
 * React hook detecting whether a local/inline video poster URL is a broken or
 * solid-black image so `VideoAttachment` can transparently extract a real frame.
 */
export function useIsBlankPoster(posterUrl: string | null | undefined): boolean {
  const [isBlank, setIsBlank] = useState<boolean>(() => {
    if (!posterUrl || !isLocalMediaUrl(posterUrl)) return false
    return blankPosterCache.get(posterUrl) ?? false
  })

  useEffect(() => {
    if (!posterUrl || !isLocalMediaUrl(posterUrl)) {
      setIsBlank(false)
      return
    }
    if (blankPosterCache.has(posterUrl)) {
      setIsBlank(blankPosterCache.get(posterUrl) ?? false)
      return
    }
    let cancelled = false
    void isBlankBlackPosterUrl(posterUrl).then((blank) => {
      if (!cancelled) setIsBlank(blank)
    })
    return () => {
      cancelled = true
    }
  }, [posterUrl])

  return isBlank
}

/** Drop cached video first-frame data URLs, blank-poster flags, and in-flight entries. */
export function clearVideoFrameCache(): void {
  videoFrameCache.clear()
  inFlightVideoFrames.clear()
  blankPosterCache.clear()
  inFlightBlankChecks.clear()
}

/** Test-only helper to reset module-level caches between isolated unit tests. */
export function clearVideoFirstFrameCacheForTests(): void {
  clearVideoFrameCache()
}
