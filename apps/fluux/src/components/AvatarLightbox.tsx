// @scope.file app.components.avatar_lightbox
// @hash sha256:a32f2ef57f3f8dc5
// Portal a full-screen focus-trapped lightbox for viewing contact or room avatars at large scale with Escape/backdrop dismissal and on-open avatar refresh.

/**
 * Full-screen lightbox overlay for viewing avatars at a larger size.
 * Triggered by clicking on a message avatar in chat/room views.
 */
import { useEffect, useRef } from 'react'
import { createPortal } from 'react-dom'
import { X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Avatar } from './Avatar'
import { useCloseOnEscape } from '@/hooks/useCloseOnEscape'
import { useFocusTrap } from '@/hooks/useFocusTrap'

interface AvatarLightboxProps {
  /** Avatar image URL (if available) */
  avatarUrl?: string
  /** Identifier for consistent color fallback */
  identifier: string
  /** Display name */
  name?: string
  /** Custom fallback color for letter avatar */
  fallbackColor?: string
  /** Optional callback triggered when the lightbox opens to fetch the latest avatar from the server. */
  onRefresh?: () => void
  /** Close handler */
  onClose: () => void
}

// @scope app.avatar.lightbox_refresh
// @hash sha256:d581700c8297e7ff
// @implements spec.avatar sha256:fd553c19dd13d6db
// @ref default app.hooks.use_close_on_escape sha256:a3beedd8fd1e0843
// @ref default app.hooks.use_focus_trap sha256:20cf13a2449dc084
// Trigger an on-demand avatar refresh whenever the enlarged avatar lightbox opens for an entity so stale or negatively-cached avatars recover without re-login.
export function AvatarLightbox({ avatarUrl, identifier, name, fallbackColor, onRefresh, onClose }: AvatarLightboxProps) {
  const { t } = useTranslation()

  const overlayRef = useRef<HTMLDivElement>(null)
  const onRefreshRef = useRef(onRefresh)
  onRefreshRef.current = onRefresh
  useEffect(() => {
    onRefreshRef.current?.()
  }, [identifier])
  useFocusTrap(overlayRef)
  useCloseOnEscape(onClose, true, overlayRef)

  return createPortal(
    <div
      ref={overlayRef}
      data-modal="true"
      className="fixed-below-titlebar bg-black/70 flex flex-col items-center justify-center z-50"
    >
      {/* Click-outside-to-close backdrop (Escape also closes; see effect above) */}
      <button
        type="button"
        aria-hidden="true"
        tabIndex={-1}
        onClick={onClose}
        className="absolute inset-0 cursor-default"
      />
      {/* Close button */}
      <button
        type="button"
        onClick={onClose}
        aria-label={t('common.close')}
        className="absolute top-4 end-4 z-10 p-2 text-white/70 hover:text-white rounded-full hover:bg-white/10 transition-colors"
      >
        <X className="size-6" />
      </button>

      {/* Avatar */}
      {avatarUrl ? (
        <img
          src={avatarUrl}
          alt={name || identifier}
          className="relative z-10 size-48 rounded-full object-cover shadow-2xl"
          draggable={false}
        />
      ) : (
        <div className="relative z-10">
          <Avatar
            identifier={identifier}
            name={name}
            size="xl"
            fallbackColor={fallbackColor}
          />
        </div>
      )}

      {/* Name label */}
      {name && (
        <div className="relative z-10 mt-3 text-white text-lg font-medium">
          {name}
        </div>
      )}
    </div>,
    document.body
  )
}
