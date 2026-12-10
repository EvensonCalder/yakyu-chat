// @scope.file app.utils.media_failure_cache
// @hash sha256:f8f6835f3bc2a987
// Bounded LRU caches (500-entry cap each) tracking failed image URLs and classified audio/video load failures across virtualized remounts, cleared on logout and local-data wipes.

/** Maximum number of entries retained in each media failure cache. */
export const MEDIA_FAILURE_CACHE_CAP = 500

export type MediaLoadFailure = 'unsupported' | 'unavailable'

/**
 * Bounded LRU cache of image URLs that failed to load. Prevents repeated retry
 * attempts when virtualized message rows unmount/remount during scrolling
 * without growing unboundedly over long sessions.
 */
const failedUrlCache = new Set<string>()

/**
 * Bounded LRU cache of audio/video URLs mapped to their classified failure kind.
 */
const mediaFailureCache = new Map<string, MediaLoadFailure>()

export function hasFailedImageUrl(url: string): boolean {
  if (!failedUrlCache.has(url)) return false
  // Refresh LRU recency on hit.
  failedUrlCache.delete(url)
  failedUrlCache.add(url)
  return true
}

export function markFailedImageUrl(url: string): void {
  if (failedUrlCache.has(url)) {
    failedUrlCache.delete(url)
  } else if (failedUrlCache.size >= MEDIA_FAILURE_CACHE_CAP) {
    const oldest = failedUrlCache.values().next().value
    if (oldest !== undefined) failedUrlCache.delete(oldest)
  }
  failedUrlCache.add(url)
}

export function getMediaLoadFailure(url: string): MediaLoadFailure | undefined {
  const failure = mediaFailureCache.get(url)
  if (failure === undefined) return undefined
  // Refresh LRU recency on hit.
  mediaFailureCache.delete(url)
  mediaFailureCache.set(url, failure)
  return failure
}

export function setMediaLoadFailure(url: string, failure: MediaLoadFailure): void {
  if (mediaFailureCache.has(url)) {
    mediaFailureCache.delete(url)
  } else if (mediaFailureCache.size >= MEDIA_FAILURE_CACHE_CAP) {
    const oldest = mediaFailureCache.keys().next().value
    if (oldest !== undefined) mediaFailureCache.delete(oldest)
  }
  mediaFailureCache.set(url, failure)
}

/** Clear all cached image and audio/video failure entries (used on logout and data wipes). */
export function clearMediaFailureCache(): void {
  failedUrlCache.clear()
  mediaFailureCache.clear()
}
