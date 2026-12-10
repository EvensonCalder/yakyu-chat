// @scope.file app.hooks.use_deferred_media
// @hash sha256:0260da26e67b8f02
// @ref default app.utils.media_autoload sha256:254bbefd46b34346
// Gates a single remote media fetch behind the active conversation's media-autoload policy and per-session user approval.
// Own-authored messages always bypass deferral since they carry no third-party IP-leak or safety risk.
import { useState } from 'react'
import { useMediaAutoload } from '@/contexts'
import { approveMediaUrl, isMediaUrlApproved } from '@/utils/mediaAutoload'

/**
 * Gates a single remote-media fetch behind the conversation's media-autoload
 * policy. Returns whether the media should load now (the policy auto-loads, the
 * user already tapped this URL this session, or the message is the local user's
 * own) plus an `approve` callback to call when the user taps to load.
 *
 * `isOwnMessage` short-circuits the deferral: content the local user authored
 * carries no IP-leak or safety cost, so it always loads regardless of policy.
 */
export function useDeferredMedia(
  sourceUrl: string,
  isOwnMessage = false,
): { shouldLoad: boolean; approve: () => void } {
  const autoLoad = useMediaAutoload()
  const [approved, setApproved] = useState(() => isMediaUrlApproved(sourceUrl))
  const shouldLoad = autoLoad || approved || isOwnMessage
  const approve = () => {
    approveMediaUrl(sourceUrl)
    setApproved(true)
  }
  return { shouldLoad, approve }
}
