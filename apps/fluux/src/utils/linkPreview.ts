// @scope.file app.utils.link_preview
// @hash sha256:c2efdf9255a1ce56
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// URL extraction, image-URL filtering, and CORS-bypassing Open Graph metadata fetching via Tauri's native `fetch_url_metadata` command when native HTTP fetch is available.
/**
 * Link preview utilities for fetching URL metadata
 * Uses Tauri command to bypass CORS and fetch Open Graph metadata
 */

// Note: invoke is imported dynamically inside functions to avoid loading Tauri APIs in web mode
import { platform } from '@/platform'

export interface UrlMetadata {
  url: string
  title: string | null
  description: string | null
  image: string | null
  site_name: string | null
}

/**
 * Fetch metadata from a URL using the Tauri backend
 * Returns null if not running in Tauri or if fetch fails
 */
export async function fetchUrlMetadata(url: string): Promise<UrlMetadata | null> {
  if (!platform().nativeHttpFetch) {
    console.warn('Link preview needs the native app')
    return null
  }

  try {
    const { invoke } = await import('@tauri-apps/api/core')
    const result = await invoke<UrlMetadata>('fetch_url_metadata', { url })
    return result
  } catch (error) {
    console.error('Failed to fetch URL metadata:', error)
    return null
  }
}

/**
 * Extract the first URL from a message body
 * Returns null if no URL is found
 */
export function extractFirstUrl(text: string): string | null {
  // Match http:// or https:// URLs
  const urlPattern = /https?:\/\/[^\s<>"{}|\\^`[\]]+/gi
  const match = text.match(urlPattern)
  return match ? match[0] : null
}

/**
 * Check if a URL is likely to be an image (skip link preview for these)
 */
export function isImageUrl(url: string): boolean {
  const imageExtensions = ['.jpg', '.jpeg', '.png', '.gif', '.webp', '.bmp', '.svg']
  const urlLower = url.toLowerCase()
  return imageExtensions.some(ext => urlLower.includes(ext))
}
