// @scope.file app.utils.media_cache
// @hash sha256:1219a595d6ba0bf7
// @ref default app.media.encrypted_request sha256:3a49a0f4a7f6e5ff
// @ref default app.media.opfs_stream sha256:0c05b9c92e553a46
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default app.utils.tauri_download sha256:1e316b5bd376b8e6
// Platform-specific media cache (Tauri filesystem asset URLs and Web Cache API/OPFS blob URLs) with in-flight deduplication, encrypted-media decryption caching, size accounting, and teardown revocation.
/**
 * Media cache with platform-specific backends:
 *
 * - **Tauri (desktop):** Filesystem-based cache at {appCacheDir}/media/{sha256(url)}.{ext},
 *   served as https://asset.localhost/... URLs via convertFileSrc().
 * - **Web:** Cache API-based persistent cache ('fluux-media'), served as blob: URLs.
 *   Previously-viewed media survives page reloads without re-fetching from the server.
 */

import { decryptFile, type FileEncryption } from '@fluux/sdk'
import { platform } from '@/platform'
import { createEncryptedMediaRequest, type EncryptedMediaRequest } from './encryptedMediaRequest'
import {
  clearOpfsMediaCache,
  decryptResponseToOpfsFile,
  getOpfsMediaCacheSize,
  isOpfsSupported,
  peekOpfsDecryptedFile,
  STREAMING_MEDIA_THRESHOLD_BYTES,
} from './opfsMediaStream'

export class MediaRetrievalError extends Error {
  constructor(message: string, readonly status?: number) {
    super(message)
    this.name = 'MediaRetrievalError'
  }
}

export function isMediaRetrievalError(error: unknown): error is MediaRetrievalError {
  return error instanceof MediaRetrievalError
}

function classifyNativeDownloadError(error: unknown): MediaRetrievalError | null {
  const message = error instanceof Error ? error.message : String(error)
  const statusMatch = /^Download failed: (\d{3})$/.exec(message)
  if (statusMatch) {
    return new MediaRetrievalError(message, Number(statusMatch[1]))
  }
  if (
    message.startsWith('download_file: GET request failed:')
    || message.startsWith('download_file: reading response body failed:')
    || message.startsWith('download_file_to_path: GET request failed:')
  ) {
    return new MediaRetrievalError(message)
  }
  return null
}

/** In-memory index: original URL → local URL (asset.localhost or blob:) */
const urlCache = new Map<string, string>()

/**
 * Synchronous in-memory cache lookup for a plaintext media URL.
 * Allows hooks to resolve already-cached URLs on the initial render without
 * flashing a loading spinner or scheduling an async effect round-trip.
 */
export function peekMediaUrlSync(originalUrl: string): string | null {
  return urlCache.get(originalUrl) ?? null
}

/** Native cache only: asset URL handed out → the file it serves */
const filePathByAssetUrl = new Map<string, string>()

/** Index a native cache file under `cacheKey` and return the asset URL that serves it. */
function indexCachedFile(cacheKey: string, filePath: string, convertFileSrc: (path: string) => string): string {
  const assetUrl = convertFileSrc(filePath)
  urlCache.set(cacheKey, assetUrl)
  filePathByAssetUrl.set(assetUrl, filePath)
  return assetUrl
}

/** The cached file behind an asset URL this cache handed out, or null for any other URL. */
export function cachedMediaFilePath(assetUrl: string): string | null {
  return filePathByAssetUrl.get(assetUrl) ?? null
}

/** In-flight fetch deduplication: URL → pending promise */
const inflight = new Map<string, Promise<string>>()

/** Cached base path for the media cache directory */
let mediaDirPath: string | null = null

const MEDIA_SUBDIR = 'media'

/**
 * MIME type to file extension mapping.
 */
const MIME_TO_EXT: Record<string, string> = {
  'image/png': 'png',
  'image/jpeg': 'jpg',
  'image/gif': 'gif',
  'image/webp': 'webp',
  'image/svg+xml': 'svg',
  'image/bmp': 'bmp',
  'image/tiff': 'tiff',
  'video/mp4': 'mp4',
  'video/webm': 'webm',
  'audio/mpeg': 'mp3',
  'audio/ogg': 'ogg',
}

/**
 * Get the media cache directory path, creating it if needed.
 */
async function getMediaDir(): Promise<string> {
  if (mediaDirPath) return mediaDirPath

  const { appCacheDir, join } = await import('@tauri-apps/api/path')
  const { mkdir, exists } = await import('@tauri-apps/plugin-fs')

  const cacheDir = await appCacheDir()
  const mediaDir = await join(cacheDir, MEDIA_SUBDIR)

  if (!await exists(mediaDir)) {
    await mkdir(mediaDir, { recursive: true })
  }

  mediaDirPath = mediaDir
  return mediaDir
}

function extractUrlExtension(url: string): string | undefined {
  try {
    const urlPath = new URL(url).pathname
    const match = urlPath.match(/\.([a-zA-Z0-9]+)$/)
    return match ? match[1].toLowerCase() : undefined
  } catch {
    return undefined
  }
}

/**
 * Generate a deterministic cache filename from a URL.
 * Uses SHA-256 hash of the URL + extension from MIME type.
 */
async function getCacheFileName(url: string, mimeType?: string): Promise<string> {
  const hashBuffer = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(url))
  const hex = Array.from(new Uint8Array(hashBuffer))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('')

  // Determine extension from MIME type, or extract from URL, fallback to 'bin'
  const ext = (mimeType ? MIME_TO_EXT[mimeType] : undefined) ?? extractUrlExtension(url) ?? 'bin'

  return `${hex}.${ext}`
}

/**
 * Get the full file path for a cached media URL.
 */
async function getCacheFilePath(url: string, mimeType?: string): Promise<string> {
  const { join } = await import('@tauri-apps/api/path')
  const mediaDir = await getMediaDir()
  const fileName = await getCacheFileName(url, mimeType)
  return join(mediaDir, fileName)
}

/**
 * Resolve a media URL to a local asset URL, using cache if available.
 *
 * 1. Check in-memory map (instant)
 * 2. Check filesystem (fast)
 * 3. Fetch via the native download_file command → write to cache → return asset URL
 *
 * @returns asset.localhost URL for use in <img>/<video>/<audio> tags
 * @throws MediaRetrievalError for confirmed HTTP/native retrieval failures;
 *   other cache or write failures may still be retried through the direct URL.
 */
export async function resolveMediaUrl(originalUrl: string): Promise<string> {
  // 1. Check in-memory cache
  const cached = urlCache.get(originalUrl)
  if (cached) return cached

  // Deduplicate concurrent requests for the same URL
  const existing = inflight.get(originalUrl)
  if (existing) return existing

  const promise = doResolve(originalUrl)
  inflight.set(originalUrl, promise)

  try {
    return await promise
  } finally {
    inflight.delete(originalUrl)
  }
}

/**
 * Network-free cache read for plaintext media on Tauri.
 * Checks the in-memory index then the filesystem. Never fetches.
 */
export async function peekMediaCache(originalUrl: string): Promise<string | null> {
  const cached = urlCache.get(originalUrl)
  if (cached) return cached

  const { convertFileSrc } = await import('@tauri-apps/api/core')
  const { exists } = await import('@tauri-apps/plugin-fs')

  const filePath = await getCacheFilePath(originalUrl)
  if (await exists(filePath)) {
    return indexCachedFile(originalUrl, filePath, convertFileSrc)
  }
  return null
}

async function doResolve(originalUrl: string): Promise<string> {
  // 1-2. In-memory + filesystem cache (network-free)
  const peeked = await peekMediaCache(originalUrl)
  if (peeked) return peeked

  // 3. Fetch and cache. When the URL already carries a file extension, stream
  // straight to the deterministic disk path in Rust via `download_file_to_path`
  // so zero file bytes cross WebView IPC or trigger `@tauri-apps/plugin-fs`
  // `writeFile` main-thread stalls on large videos/GIFs, and future sessions'
  // `peekMediaCache(originalUrl)` hits the exact same extension.
  const { convertFileSrc } = await import('@tauri-apps/api/core')
  if (extractUrlExtension(originalUrl)) {
    const { downloadFileToPathTauri } = await import('./tauriDownload')
    const finalPath = await getCacheFilePath(originalUrl)
    try {
      await downloadFileToPathTauri({ url: originalUrl, destPath: finalPath })
    } catch (error) {
      throw classifyNativeDownloadError(error) ?? error
    }
    return indexCachedFile(originalUrl, finalPath, convertFileSrc)
  }

  // Extensionless URL fallback: read response Content-Type to pick an extension.
  const { downloadFileTauri } = await import('./tauriDownload')
  let bytes: Uint8Array
  let contentType: string | null
  try {
    ({ bytes, contentType } = await downloadFileTauri({ url: originalUrl }))
  } catch (error) {
    throw classifyNativeDownloadError(error) ?? error
  }

  const finalPath = await getCacheFilePath(originalUrl, contentType ?? undefined)

  const { writeFile } = await import('@tauri-apps/plugin-fs')
  await writeFile(finalPath, bytes)

  return indexCachedFile(originalUrl, finalPath, convertFileSrc)
}

// ---------------------------------------------------------------------------
// Encrypted media cache (Tauri + web)
// ---------------------------------------------------------------------------

async function getDecryptedCacheFilePath(cacheId: string): Promise<string> {
  const { join } = await import('@tauri-apps/api/path')
  return join(await getMediaDir(), `${cacheId}.dec`)
}

async function resolveEncrypted(
  request: EncryptedMediaRequest,
  resolve: (request: EncryptedMediaRequest) => Promise<string>,
): Promise<string> {
  if (request.encryption.cipher !== 'aes-256-gcm') throw new Error('Unsupported media cipher')
  const { cacheId } = request

  const cached = urlCache.get(cacheId)
  if (cached) return cached

  const existing = inflight.get(cacheId)
  if (existing) return existing

  const promise = resolve(request)
  inflight.set(cacheId, promise)

  try {
    return await promise
  } finally {
    inflight.delete(cacheId)
  }
}

/** Resolve a native attachment to an asset URL backed by authenticated plaintext. */
export async function resolveEncryptedMediaUrl(
  url: string, encryption: FileEncryption, accountScope?: string | null,
): Promise<string> {
  return resolveEncrypted(await createEncryptedMediaRequest(url, encryption, accountScope), doResolveEncrypted)
}

/** Look up matching authenticated plaintext on Tauri without fetching. */
export async function peekEncryptedMediaCache(
  url: string, encryption: FileEncryption, accountScope?: string | null,
): Promise<string | null> {
  const { cacheId } = await createEncryptedMediaRequest(url, encryption, accountScope)
  return peekNativeDecrypted(cacheId)
}

async function peekNativeDecrypted(cacheId: string): Promise<string | null> {
  const cached = urlCache.get(cacheId)
  if (cached) return cached

  const { convertFileSrc } = await import('@tauri-apps/api/core')
  const { exists } = await import('@tauri-apps/plugin-fs')

  const filePath = await getDecryptedCacheFilePath(cacheId)
  if (await exists(filePath)) {
    return indexCachedFile(cacheId, filePath, convertFileSrc)
  }
  return null
}

async function doResolveEncrypted({ url, encryption, cacheId }: EncryptedMediaRequest): Promise<string> {
  const peeked = await peekNativeDecrypted(cacheId)
  if (peeked) return peeked

  const { convertFileSrc } = await import('@tauri-apps/api/core')
  const filePath = await getDecryptedCacheFilePath(cacheId)

  // Native streaming `download_file_to_path` command: Rust streams HTTP GET in
  // 64 KiB chunks through streaming AES-256-GCM directly into a temp file and
  // atomically renames to `filePath` ONLY after the 16-byte GCM tag verifies.
  // Zero file bytes ever enter WebView memory (prevents OOM on 200 MiB+ videos).
  const { downloadFileToPathTauri } = await import('./tauriDownload')
  await downloadFileToPathTauri({
    url,
    destPath: filePath,
    decrypt: { key: encryption.key, iv: encryption.iv },
  })

  return indexCachedFile(cacheId, filePath, convertFileSrc)
}

// ---------------------------------------------------------------------------
// Web Cache API backend
// ---------------------------------------------------------------------------

const WEB_CACHE_NAME = 'fluux-media'

/** Blob URLs created from web cache — tracked for revocation on cleanup */
const webBlobUrls = new Map<string, string>()

/**
 * Network-free cache read for plaintext media on web. Checks the in-memory
 * index then the Cache API. Returns null if no Cache API or no entry.
 */
export async function peekWebMediaCache(originalUrl: string): Promise<string | null> {
  const cached = urlCache.get(originalUrl)
  if (cached) return cached

  if (typeof caches === 'undefined') return null
  const cache = await caches.open(WEB_CACHE_NAME)
  const cachedResponse = await cache.match(originalUrl)
  if (cachedResponse) {
    const blob = await cachedResponse.blob()
    const blobUrl = URL.createObjectURL(blob)
    urlCache.set(originalUrl, blobUrl)
    webBlobUrls.set(originalUrl, blobUrl)
    return blobUrl
  }
  return null
}

/**
 * Resolve a media URL through the browser Cache API (web mode only).
 *
 * 1. Check in-memory map (instant)
 * 2. Check Cache API for a stored response → create blob URL
 * 3. Fetch, store in Cache API, return blob URL
 *
 * @returns blob: URL for use in <img>/<video>/<audio> tags
 * @throws MediaRetrievalError for HTTP failures; otherwise propagates fetch/cache errors.
 */
export async function resolveWebMediaUrl(originalUrl: string): Promise<string> {
  // 1. In-memory hit
  const cached = urlCache.get(originalUrl)
  if (cached) return cached

  // Deduplicate concurrent requests
  const existing = inflight.get(originalUrl)
  if (existing) return existing

  const promise = doResolveWeb(originalUrl)
  inflight.set(originalUrl, promise)

  try {
    return await promise
  } finally {
    inflight.delete(originalUrl)
  }
}

async function doResolveWeb(originalUrl: string): Promise<string> {
  const peeked = await peekWebMediaCache(originalUrl)
  if (peeked) return peeked

  const cache = await caches.open(WEB_CACHE_NAME)

  // Fetch and cache
  const response = await fetch(originalUrl)
  if (!response.ok) {
    throw new MediaRetrievalError(
      `Fetch failed: ${response.status} ${response.statusText}`,
      response.status,
    )
  }

  const responseClone = response.clone()
  await cache.put(originalUrl, responseClone)

  const blob = await response.blob()
  const blobUrl = URL.createObjectURL(blob)
  urlCache.set(originalUrl, blobUrl)
  webBlobUrls.set(originalUrl, blobUrl)
  return blobUrl
}

const LEGACY_WEB_DECRYPTED_CACHE_NAME = 'fluux-media-decrypted'
const WEB_DECRYPTED_CACHE_NAME = 'fluux-media-decrypted-v2'

function webDecryptedCacheUrl(cacheId: string): string {
  return `https://media-cache.invalid/${cacheId}`
}

function indexDecryptedBlob(cacheId: string, blob: Blob): string {
  const existing = urlCache.get(cacheId)
  if (existing) return existing
  const blobUrl = URL.createObjectURL(blob)
  urlCache.set(cacheId, blobUrl)
  webBlobUrls.set(cacheId, blobUrl)
  return blobUrl
}

/** Look up matching authenticated plaintext on web without fetching. */
export async function peekWebEncryptedMediaCache(
  url: string, encryption: FileEncryption, accountScope?: string | null,
): Promise<string | null> {
  const { cacheId } = await createEncryptedMediaRequest(url, encryption, accountScope)
  return peekWebDecrypted(cacheId)
}

async function peekWebDecrypted(cacheId: string): Promise<string | null> {
  const cached = urlCache.get(cacheId)
  if (cached) return cached

  // Large streaming-decrypted files live in OPFS as disk-backed Files.
  const opfsFile = await peekOpfsDecryptedFile(cacheId)
  if (opfsFile) return indexDecryptedBlob(cacheId, opfsFile)

  if (typeof caches === 'undefined') return null
  const cache = await caches.open(WEB_DECRYPTED_CACHE_NAME)
  const cachedResponse = await cache.match(webDecryptedCacheUrl(cacheId))
  return cachedResponse ? indexDecryptedBlob(cacheId, await cachedResponse.blob()) : null
}

/**
 * Resolve an encrypted attachment URL for web browser.
 *
 * Downloads ciphertext from `httpsUrl`, AES-GCM decrypts it, stores the
 * plaintext in the browser Cache API under a dedicated cache, and returns
 * a blob URL. Subsequent calls return a fresh blob URL from the cached
 * plaintext without re-downloading or re-decrypting.
 */
export async function resolveWebEncryptedMediaUrl(
  url: string, encryption: FileEncryption, accountScope?: string | null,
): Promise<string> {
  return resolveEncrypted(await createEncryptedMediaRequest(url, encryption, accountScope), doResolveWebEncrypted)
}

// @scope app.media.fetch_encrypted_web
// @hash sha256:3ea6d6ac2cc97d01
// @implements spec.encrypted_media sha256:b42e1b21e2aa922c
// @ref default app.media.encrypted_request sha256:3a49a0f4a7f6e5ff
// @ref app.media.opfs_stream sha256:0c05b9c92e553a46 : Hand large ciphertext streams to the authenticated disk pipeline.
// @ref default sdk.core.modules.media_encryption sha256:5b6607d393d385be
// Retry CORS-failing cached responses with cache reload while authenticating ciphertext via OPFS streaming or in-memory AES-GCM.
async function doResolveWebEncrypted(request: EncryptedMediaRequest): Promise<string> {
  const { url, encryption, cacheId } = request
  const peeked = await peekWebDecrypted(cacheId)
  if (peeked) return peeked

  const response = await fetch(url).catch((error: unknown) => {
    if (!(error instanceof TypeError)) throw error
    return fetch(url, { cache: 'reload' })
  })
  if (!response.ok) {
    throw new Error(`Fetch failed: ${response.status} ${response.statusText}`)
  }

  const lengthHeader = response.headers.get('content-length')
  const contentLength = lengthHeader && /^\d+$/.test(lengthHeader) ? Number(lengthHeader) : NaN
  const small = contentLength > 0
    && contentLength < STREAMING_MEDIA_THRESHOLD_BYTES
  if (!small && isOpfsSupported()) {
    const opfsFile = await decryptResponseToOpfsFile(request, response)
    if (opfsFile) return indexDecryptedBlob(cacheId, opfsFile)
  }

  const ciphertext = new Uint8Array(await response.arrayBuffer())
  const plaintext = await decryptFile(ciphertext, encryption.key, encryption.iv)
  const blob = new Blob([plaintext as Uint8Array<ArrayBuffer>])
  if (typeof caches !== 'undefined') {
    const cache = await caches.open(WEB_DECRYPTED_CACHE_NAME)
    await cache.put(webDecryptedCacheUrl(cacheId), new Response(blob))
  }
  return indexDecryptedBlob(cacheId, blob)
}

// ---------------------------------------------------------------------------
// Shared cleanup
// ---------------------------------------------------------------------------

/**
 * Clear the entire media cache (files and in-memory index).
 */
export async function clearMediaCache(): Promise<void> {
  urlCache.clear()

  // Revoke web blob URLs
  for (const blobUrl of webBlobUrls.values()) {
    URL.revokeObjectURL(blobUrl)
  }
  webBlobUrls.clear()

  // Clear web Cache API (both plaintext and decrypted caches) and OPFS cache
  if (typeof caches !== 'undefined') {
    try {
      await caches.delete(WEB_CACHE_NAME)
      await caches.delete(WEB_DECRYPTED_CACHE_NAME)
      await caches.delete(LEGACY_WEB_DECRYPTED_CACHE_NAME)
    } catch (error) {
      console.warn('[MediaCache] Failed to clear web cache:', error)
    }
  }
  await clearOpfsMediaCache()

  if (!platform().nativeMediaCache) return

  try {
    const { remove, mkdir } = await import('@tauri-apps/plugin-fs')
    const mediaDir = await getMediaDir()

    // Remove and recreate the directory
    await remove(mediaDir, { recursive: true })
    await mkdir(mediaDir, { recursive: true })
  } catch (error) {
    console.warn('[MediaCache] Failed to clear Tauri cache:', error)
  }
}

/**
 * Get the total size of the media cache in bytes.
 */
export async function getMediaCacheSize(): Promise<number> {
  let totalSize = 0

  // Web Cache API size estimation
  if (!platform().nativeMediaCache && typeof caches !== 'undefined') {
    try {
      const cache = await caches.open(WEB_CACHE_NAME)
      const keys = await cache.keys()
      for (const request of keys) {
        const response = await cache.match(request)
        if (response) {
          const blob = await response.clone().blob()
          totalSize += blob.size
        }
      }
    } catch (error) {
      console.warn('[MediaCache] Failed to get web cache size:', error)
    }
    totalSize += await getOpfsMediaCacheSize()
    return totalSize
  }

  if (!platform().nativeMediaCache) return 0

  try {
    const { readDir, stat } = await import('@tauri-apps/plugin-fs')
    const { join } = await import('@tauri-apps/api/path')
    const mediaDir = await getMediaDir()

    const entries = await readDir(mediaDir)

    for (const entry of entries) {
      if (entry.isFile) {
        const filePath = await join(mediaDir, entry.name)
        const info = await stat(filePath)
        totalSize += info.size
      }
    }

    return totalSize
  } catch (error) {
    console.warn('[MediaCache] Failed to get cache size:', error)
    return 0
  }
}

/**
 * Reset the in-memory URL cache.
 * Call on disconnect/logout to ensure stale entries don't persist.
 */
export function resetMediaUrlCache(): void {
  urlCache.clear()
  filePathByAssetUrl.clear()
  // Revoke web blob URLs
  for (const blobUrl of webBlobUrls.values()) {
    URL.revokeObjectURL(blobUrl)
  }
  webBlobUrls.clear()
  mediaDirPath = null
}
