// @scope.file app.hooks.use_decrypted_media_url
// @hash sha256:10587f79d4bb7150
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Fetches, AES-GCM decrypts, and caches encrypted attachment media into a playable native asset or blob URL scoped to the active account.
// Rejects on AEAD authentication failure and discards stale resolutions if the request or account changes before completion.
import { useState, useEffect, useMemo } from 'react'
import { useSDKStores, type FileEncryption } from '@fluux/sdk'
import { useConnectionStore } from '@fluux/sdk/react'
import { platform } from '@/platform'
import { resolveEncryptedMediaUrl, resolveWebEncryptedMediaUrl } from '@/utils/mediaCache'

interface DecryptedUrlState {
  /** Asset or blob URL for the decrypted bytes, or null while loading/on error. */
  url: string | null
  /** True while fetching + decrypting (first access only; cache hits are instant). */
  isLoading: boolean
  /** Populated when fetch or AES-GCM auth-tag verification failed. */
  error: string | null
}

/**
 * Resolves an encrypted attachment to a playable URL.
 *
 * On first access: downloads ciphertext, AES-GCM decrypts, and writes the
 * plaintext to the platform cache (filesystem on Tauri, Cache API on web).
 * Subsequent accesses with matching encryption parameters can use cached plaintext.
 *
 * Rejects on any AEAD failure so tampered bytes never reach the renderer.
 */
export function useDecryptedMediaUrl(
  url: string | undefined,
  encryption: FileEncryption | undefined,
  enabled: boolean = true,
): DecryptedUrlState {
  const { captureAccountScope } = useSDKStores()
  const accountScope = useConnectionStore(() => enabled && encryption ? captureAccountScope().jid : null)
  const request = useMemo(() => url && enabled && encryption ? { url, encryption, accountScope } : null,
    [url, enabled, encryption, accountScope])
  const [result, setResult] = useState<{ request: NonNullable<typeof request>; state: DecryptedUrlState } | null>(null)

  useEffect(() => {
    if (!request) return
    const { url, encryption, accountScope } = request
    let cancelled = false

    const resolve = platform().nativeMediaCache ? resolveEncryptedMediaUrl : resolveWebEncryptedMediaUrl

    void resolve(url, encryption, accountScope).then(
      resolvedUrl => {
        if (!cancelled) setResult({ request, state: { url: resolvedUrl, isLoading: false, error: null } })
      },
      err => {
        if (!cancelled) setResult({
          request,
          state: { url: null, isLoading: false, error: err instanceof Error ? err.message : 'decrypt failed' },
        })
      },
    )

    return () => { cancelled = true }
  }, [request])

  return result?.request === request ? result.state : { url: null, isLoading: request !== null, error: null }
}
