// @scope.file app.hooks.use_text_preview
// @hash sha256:373abcbb54cd3228
// @ref default app.platform.index sha256:449319cfdb324843
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Fetches bounded (~1KB / 15 lines) text attachment previews using HTTP Range requests via Tauri's CORS-bypassing HTTP plugin or browser fetch. For encrypted files, decrypts the full ciphertext first (required for GCM authentication) before streaming and truncating the plaintext prefix.

import { useState, useEffect, useMemo } from 'react'
import { platform } from '@/platform'
import { resolveEncryptedMediaUrl, resolveWebEncryptedMediaUrl } from '@/utils/mediaCache'
import { useSDKStores, type FileEncryption } from '@fluux/sdk'
import { useConnectionStore } from '@fluux/sdk/react'
import i18n from 'i18next'

/** Maximum bytes to fetch for text preview */
const MAX_PREVIEW_BYTES = 1024

/** Maximum lines to display in preview */
const MAX_PREVIEW_LINES = 15

interface TextPreviewState {
  content: string | null
  isLoading: boolean
  error: string | null
  isTruncated: boolean
}

/**
 * Fetch text content via Tauri's HTTP plugin (bypasses CORS).
 */
async function fetchViaTauri(url: string): Promise<{ text: string; isTruncated: boolean }> {
  const { fetch } = await import('@tauri-apps/plugin-http')

  // Tauri's fetch supports Range headers
  const response = await fetch(url, {
    method: 'GET',
    headers: {
      'Range': `bytes=0-${MAX_PREVIEW_BYTES - 1}`,
    },
  })

  if (!response.ok && response.status !== 206) {
    throw new Error(`Failed to fetch: ${response.status}`)
  }

  const text = await response.text()

  // Check if content was truncated
  const contentRange = response.headers.get('Content-Range')
  const wasRangeTruncated = response.status === 206 && contentRange !== null

  return { text, isTruncated: wasRangeTruncated }
}

/**
 * Fetch text content via browser fetch.
 */
async function fetchViaBrowser(url: string): Promise<{ text: string; isTruncated: boolean }> {
  const response = await fetch(url, {
    headers: {
      'Range': `bytes=0-${MAX_PREVIEW_BYTES - 1}`,
    },
  })

  if (!response.ok && response.status !== 206) {
    throw new Error(`Failed to fetch: ${response.status}`)
  }

  const text = await response.text()

  // Check if content was truncated
  const contentRange = response.headers.get('Content-Range')
  const wasRangeTruncated = response.status === 206 && contentRange !== null

  return { text, isTruncated: wasRangeTruncated }
}

/**
 * Fetch an encrypted text file: decrypt the whole file first (a ciphertext
 * prefix has no GCM tag and cannot be decrypted), then cut the preview from
 * the plaintext.
 */
async function fetchDecrypted(
  url: string,
  encryption: FileEncryption,
  accountScope: string | null,
): Promise<{ text: string; isTruncated: boolean }> {
  const resolve = platform().nativeMediaCache ? resolveEncryptedMediaUrl : resolveWebEncryptedMediaUrl
  const response = await fetch(await resolve(url, encryption, accountScope), {
    headers: { Range: `bytes=0-${MAX_PREVIEW_BYTES}` },
  })
  if (!response.ok) {
    throw new Error(`Failed to fetch: ${response.status}`)
  }

  const reader = response.body?.getReader()
  if (!reader) return { text: '', isTruncated: false }

  const preview = new Uint8Array(MAX_PREVIEW_BYTES)
  let size = 0
  let isTruncated = false
  try {
    while (!isTruncated) {
      const { done, value } = await reader.read()
      if (done) break
      const count = Math.min(value.length, preview.length - size)
      preview.set(value.subarray(0, count), size)
      size += count
      isTruncated = value.length > count
    }
    return { text: new TextDecoder().decode(preview.subarray(0, size)), isTruncated }
  } finally {
    void reader.cancel().catch(() => {})
    reader.releaseLock()
  }
}

/**
 * Hook to fetch and display a text file preview.
 * Uses HTTP Range request to fetch only the first ~1KB.
 * In Tauri, uses the HTTP plugin to bypass CORS.
 */
export function useTextPreview(url: string | undefined,
  enabled: boolean = true,
  encryption?: FileEncryption,
): TextPreviewState {
  const { captureAccountScope } = useSDKStores()
  const accountScope = useConnectionStore(() => enabled && encryption ? captureAccountScope().jid : null)
  const request = useMemo(() => url && enabled ? { url, encryption, accountScope } : null,
    [url, enabled, encryption, accountScope])
  const [result, setResult] = useState<{ request: NonNullable<typeof request>; state: TextPreviewState } | null>(null)

  useEffect(() => {
    if (!request) return
    const { url, encryption, accountScope } = request
    let cancelled = false

    const fetchPreview = async () => {
      try {
        // Use Tauri HTTP plugin in desktop, browser fetch in web
        const { text, isTruncated: wasRangeTruncated } = encryption
          ? await fetchDecrypted(url, encryption, accountScope)
          : platform().nativeHttpFetch
            ? await fetchViaTauri(url)
            : await fetchViaBrowser(url)

        if (cancelled) return

        // Split into lines and limit
        const lines = text.split('\n')
        const displayLines = lines.slice(0, MAX_PREVIEW_LINES)
        const wasLineTruncated = lines.length > MAX_PREVIEW_LINES

        setResult({
          request,
          state: {
            content: displayLines.join('\n'),
            isLoading: false,
            error: null,
            isTruncated: wasRangeTruncated || wasLineTruncated,
          },
        })
      } catch (err) {
        if (cancelled) return
        setResult({
          request,
          state: {
            content: null,
            isLoading: false,
            error: err instanceof Error ? err.message : i18n.t('preview.loadFailed'),
            isTruncated: false,
          },
        })
      }
    }

    void fetchPreview()

    return () => {
      cancelled = true
    }
  }, [request])

  return result?.request === request
    ? result.state
    : { content: null, isLoading: request !== null, error: null, isTruncated: false }
}
