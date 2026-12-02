// @scope.file app.hooks.use_cached_media_url
// @hash sha256:57710eca6d89eeae
// @ref default app.platform.index sha256:449319cfdb324843
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Performs a strictly network-free cache peek for plain or encrypted attachments so deferred media already present locally can display without leaking requests.
// Guards async resolutions against stale requests and account scope changes.
import { useState, useEffect, useMemo } from 'react'
import { useSDKStores, type FileEncryption } from '@fluux/sdk'
import { useConnectionStore } from '@fluux/sdk/react'
import { platform } from '@/platform'
import {
  peekMediaCache,
  peekWebMediaCache,
  peekEncryptedMediaCache,
  peekWebEncryptedMediaCache,
} from '@/utils/mediaCache'

interface CachedUrlState {
  /** Local URL (asset/blob) if the bytes are already cached, else null. */
  cachedUrl: string | null
  /** True while the network-free cache peek is in flight. */
  isPeeking: boolean
}

/**
 * Read-only sibling of useAttachmentUrl: returns the already-cached local URL
 * for a (possibly encrypted) attachment WITHOUT ever fetching from the network.
 *
 * Used to display media that the autoload policy would defer but whose bytes
 * are already present locally — a cache hit leaks nothing, so the deferral has
 * no privacy purpose for it.
 */
export function useCachedMediaUrl(
  url: string | undefined,
  encryption: FileEncryption | undefined,
  enabled: boolean = true,
): CachedUrlState {
  const { captureAccountScope } = useSDKStores()
  const accountScope = useConnectionStore(() => enabled && encryption ? captureAccountScope().jid : null)
  const request = useMemo(() => url && enabled ? { url, encryption, accountScope } : null,
    [url, enabled, encryption, accountScope])
  const [result, setResult] = useState<{ request: NonNullable<typeof request>; cachedUrl: string | null } | null>(null)

  useEffect(() => {
    if (!request) return
    const { url, encryption, accountScope } = request
    let cancelled = false

    const native = platform().nativeMediaCache
    const lookup = encryption
      ? (native ? peekEncryptedMediaCache : peekWebEncryptedMediaCache)(url, encryption, accountScope)
      : (native ? peekMediaCache : peekWebMediaCache)(url)

    lookup.then(
      cachedUrl => { if (!cancelled) setResult({ request, cachedUrl }) },
      () => { if (!cancelled) setResult({ request, cachedUrl: null }) },
    )

    return () => { cancelled = true }
  }, [request])

  return result?.request === request
    ? { cachedUrl: result.cachedUrl, isPeeking: false }
    : { cachedUrl: null, isPeeking: request !== null }
}
