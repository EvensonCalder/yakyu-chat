// @scope.file ui.static_image_frame
// @hash sha256:702ab599a55d08df
// @implements spec.media_attachments sha256:9f279dacaf3b5697
// Byte-sniffed animated-image first-frame extractor (GIF / APNG / animated WebP) with a
// bounded LRU cache and unmount-resilient in-flight deduplication shared by Avatar and GIF attachments.

import { useEffect, useState } from 'react'

/**
 * Module-level cache of frozen first frames for animated images, plus negative
 * (`null`) entries for URLs confirmed to be static images. Outlives any single
 * mount so static avatars and frozen GIFs resolve synchronously in O(1) when
 * switching conversations or scrolling virtualized rows back into view.
 * Bounded so churning blob: URLs can't grow it without limit.
 */
const STATIC_FRAME_CACHE_CAP = 256
const staticFrameCache = new Map<string, string | null>()

function cacheStaticFrame(url: string, dataUrl: string | null): void {
  if (staticFrameCache.size >= STATIC_FRAME_CACHE_CAP) {
    const oldest = staticFrameCache.keys().next().value
    if (oldest !== undefined) staticFrameCache.delete(oldest)
  }
  staticFrameCache.set(url, dataUrl)
}

/**
 * In-flight first-frame extractions, keyed by image URL. Dedupes concurrent
 * decodes of the same image and lets an extraction outlive the component that
 * started it so the cache fills even when virtualized rows scroll past.
 */
const inFlightFrames = new Map<string, Promise<string | null>>()

// Control-chunk markers that only appear in animated files: 'acTL' (APNG) and
// 'ANIM' (animated WebP).
const APNG_ACTL = [0x61, 0x63, 0x54, 0x4c]
const WEBP_ANIM = [0x41, 0x4e, 0x49, 0x4d]

function containsMarker(bytes: Uint8Array, marker: number[], limit: number): boolean {
  const end = Math.min(bytes.length - marker.length, limit)
  for (let i = 0; i <= end; i++) {
    let hit = true
    for (let j = 0; j < marker.length; j++) {
      if (bytes[i + j] !== marker[j]) { hit = false; break }
    }
    if (hit) return true
  }
  return false
}

/**
 * Detect an animated raster image from its bytes, independent of the declared
 * MIME type. Covers GIF87a/GIF89a, APNG (`acTL`), and animated WebP (`ANIM`).
 */
export function isAnimatedImage(buffer: ArrayBuffer): boolean {
  const b = new Uint8Array(buffer)
  if (b.length < 12) return false
  // GIF87a / GIF89a — a single-frame GIF frozen is identical, so freeze all GIFs.
  if (b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46) return true
  // APNG: PNG signature followed by an 'acTL' chunk (absent in static PNGs).
  if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) {
    return containsMarker(b, APNG_ACTL, 4096)
  }
  // Animated WebP: RIFF....WEBP container with an 'ANIM' chunk.
  if (b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 &&
      b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50) {
    return containsMarker(b, WEBP_ANIM, 4096)
  }
  return false
}

/**
 * Extract an animated image's first frame as a static PNG data URL and populate
 * the module-level cache on success. Resolves to null for static images or on
 * any decode/CORS failure.
 */
export function extractFirstFrame(url: string): Promise<string | null> {
  if (staticFrameCache.has(url)) return Promise.resolve(staticFrameCache.get(url) ?? null)
  const pending = inFlightFrames.get(url)
  if (pending) return pending

  const extraction = fetch(url)
    .then(r => r.arrayBuffer())
    .then(buffer => {
      if (!isAnimatedImage(buffer)) {
        cacheStaticFrame(url, null)
        return null
      }
      return new Promise<string | null>((resolve) => {
        const img = new Image()
        img.onload = () => {
          const c = document.createElement('canvas')
          c.width = img.naturalWidth
          c.height = img.naturalHeight
          const ctx = c.getContext('2d')
          if (!ctx) { resolve(null); return }
          try {
            ctx.drawImage(img, 0, 0)
            const dataUrl = c.toDataURL('image/png')
            cacheStaticFrame(url, dataUrl)
            resolve(dataUrl)
          } catch {
            // Tainted cross-origin canvas fallback — caller handles null cleanly.
            resolve(null)
          }
        }
        img.onerror = () => resolve(null)
        img.src = url
      })
    })
    .catch(() => null)
    .finally(() => { inFlightFrames.delete(url) })

  inFlightFrames.set(url, extraction)
  return extraction
}

export interface StaticFrameState {
  frame: string | null
  pending: boolean
}

/**
 * React hook returning both the extracted static first frame and whether
 * extraction is still pending. When `enabled` is false, does no work and
 * returns `{ frame: null, pending: false }`.
 */
export function useStaticFrameState(
  url: string | null | undefined,
  enabled = true,
): StaticFrameState {
  const [state, setState] = useState<StaticFrameState>(() => {
    if (!enabled || !url) return { frame: null, pending: false }
    if (staticFrameCache.has(url)) {
      return { frame: staticFrameCache.get(url) ?? null, pending: false }
    }
    return { frame: null, pending: true }
  })

  useEffect(() => {
    if (!enabled || !url) {
      setState({ frame: null, pending: false })
      return
    }
    if (staticFrameCache.has(url)) {
      setState({ frame: staticFrameCache.get(url) ?? null, pending: false })
      return
    }
    setState({ frame: null, pending: true })
    let cancelled = false
    void extractFirstFrame(url).then((dataUrl) => {
      if (!cancelled) {
        setState({ frame: dataUrl, pending: false })
      }
    })
    return () => { cancelled = true }
  }, [url, enabled])

  return state
}

/**
 * Convenience hook for animated avatars: returns the frozen PNG data URL once
 * ready, or null for static images / while loading.
 */
export function useStaticFrame(url: string | undefined): string | null {
  return useStaticFrameState(url, Boolean(url)).frame
}

/** Drop cached animated-image first frames and in-flight entries. */
export function clearStaticFrameCache(): void {
  staticFrameCache.clear()
  inFlightFrames.clear()
}

/** Test-only helper to reset caches between isolated unit tests. */
export function clearStaticFrameCacheForTests(): void {
  clearStaticFrameCache()
}
