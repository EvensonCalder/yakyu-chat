// @scope.file ui.avatar
// @hash sha256:b14db9e53632207b
// @implements spec.media_attachments sha256:9f279dacaf3b5697
// @ref default ui.static_image_frame sha256:702ab599a55d08df
// @ref default app.utils.avatar_recovery sha256:5bfdb2a2af2804fd
// @ref default app.utils.contrast_color sha256:b5a48c948b45bb0a
// @ref default sdk.core.consistent_color sha256:fd3e9a6a5fad08e5
// Consistent XEP-0392 avatar component delegating animated-image first-frame freezing to the shared `staticImageFrame` utility.
import { useState, useEffect, useRef, type ReactNode } from 'react'
import { generateConsistentColorHexSync, type PresenceStatus, type PresenceShow } from '@fluux/sdk'
import { APP_OFFLINE_PRESENCE_COLOR, PRESENCE_COLORS } from '@/constants/ui'
import { ensureContrastWithWhite } from '@/utils/contrastColor'
import { reportBrokenAvatarBlobUrl } from '@/utils/avatarRecovery'
import { useStaticFrame } from '@/utils/staticImageFrame'

/**
 * Avatar sizes and their corresponding Tailwind classes
 */
const SIZES = {
  xs: { container: 'size-6', text: 'text-xs', presence: 'size-2 -bottom-0 -end-0' },
  sm: { container: 'size-8', text: 'text-sm', presence: 'size-3 -bottom-0.5 -end-0.5' },
  header: { container: 'size-9', text: 'text-base', presence: 'size-3 -bottom-0.5 -end-0.5' },
  md: { container: 'size-10', text: 'text-base', presence: 'size-3.5 -bottom-0.5 -end-0.5' },
  lg: { container: 'size-12', text: 'text-lg', presence: 'size-4 -bottom-0.5 -end-0.5' },
  xl: { container: 'size-24', text: 'text-3xl', presence: 'size-5 bottom-0 end-0' },
} as const

export type AvatarSize = keyof typeof SIZES

/**
 * Corner radius for square (room/group) avatars. A PERCENTAGE radius is relative
 * to the element's own size, so a single value stays visually identical at every
 * avatar size — unlike a fixed px radius, where the corner/size ratio drifts (12px
 * is a full circle at 24px but barely rounded at 96px). 28% reads as a consistent
 * rounded-square; 50% would be a circle.
 */
const SQUARE_RADIUS = 'rounded-[28%]'

export interface AvatarProps {
  /**
   * Unique identifier used for consistent color generation (JID, nickname, etc.)
   * The same identifier always produces the same color.
   */
  identifier: string

  /**
   * Display name used for the fallback letter. Defaults to identifier.
   */
  name?: string

  /**
   * URL to the avatar image. If provided and valid, shows the image instead of the letter.
   */
  avatarUrl?: string

  /**
   * Avatar size preset.
   * @default 'sm'
   */
  size?: AvatarSize

  /**
   * Presence status to show as an indicator dot.
   * If not provided, no presence indicator is shown.
   */
  presence?: PresenceStatus

  /**
   * Presence show value (away, dnd, xa, chat) for more detailed status.
   * Used to determine the presence color when presence is 'online'.
   */
  presenceShow?: PresenceShow


  /**
   * Additional CSS classes to apply to the container.
   */
  className?: string

  /**
   * Click handler for the avatar.
   */
  onClick?: () => void

  /**
   * Whether the avatar is clickable (shows pointer cursor and hover effect).
   * Automatically true if onClick is provided.
   */
  clickable?: boolean

  /**
   * Border color class for the presence indicator.
   * @default 'border-fluux-sidebar'
   */
  presenceBorderColor?: string

  /**
   * Custom overlay content (e.g., typing indicator).
   * Replaces the presence indicator when provided.
   */
  overlay?: ReactNode

  /**
   * Custom fallback background color when no avatar image is present.
   * If provided, overrides the auto-generated color from identifier.
   * Useful for matching avatar color to nick text color in chat rooms.
   */
  fallbackColor?: string

  /** Colour for the fallback letter. Defaults to white. Set to a best-contrast
   *  value (see bestTextColor) when fallbackColor is a light fill. */
  fallbackTextColor?: string

  /** Adds a soft colored glow behind the presence dot (Aurora members panel). */
  presenceHalo?: boolean

  /**
   * Glyph rendered on the colored background when no avatar image is present,
   * in place of the first letter. Used for non-person entities such as rooms
   * (e.g. a Hash icon). Ignored when an avatar image is shown.
   */
  fallbackIcon?: ReactNode

  /**
   * When true, forces the presence indicator to show the offline color
   * regardless of actual presence. Parent components should pass this
   * based on connection status to avoid per-Avatar store subscriptions.
   */
  forceOffline?: boolean

  /**
   * Avatar shape. People are circular; rooms/groups are rounded squares.
   * @default 'circle'
   */
  shape?: 'circle' | 'square'
}

/**
 * Convert PresenceShow to PresenceStatus for color mapping
 */
function getPresenceStatusFromShow(show: PresenceShow | undefined): PresenceStatus {
  if (!show) return 'online'
  switch (show) {
    case 'chat': return 'online'
    case 'away': return 'away'
    case 'xa': return 'away'
    case 'dnd': return 'dnd'
    default: return 'online'
  }
}

/**
 * Reusable Avatar component with XEP-0392 consistent color generation.
 *
 * Features:
 * - Generates consistent colors from identifiers (same ID = same color)
 * - Falls back to first letter when no avatar image is available
 * - Supports presence indicators
 * - Multiple size presets
 * - Accessible with proper alt text
 * - Animated avatars (GIF, APNG, animated WebP) are frozen by default, play on hover
 */
export function Avatar({
  identifier,
  name,
  avatarUrl,
  size = 'sm',
  presence,
  presenceShow,
  className = '',
  onClick,
  clickable,
  presenceBorderColor = 'border-fluux-sidebar',
  overlay,
  fallbackColor,
  fallbackIcon,
  fallbackTextColor,
  presenceHalo = false,
  forceOffline = false,
  shape = 'circle',
}: AvatarProps) {
  // Generate consistent background color from identifier, or use custom fallbackColor
  const backgroundColor = fallbackColor
    || ensureContrastWithWhite(generateConsistentColorHexSync(identifier, { saturation: 60, lightness: 45 }))

  // Get the display name and first letter
  const displayName = name || identifier
  const letter = displayName[0]?.toUpperCase() || '?'

  // Get size classes
  const sizeClasses = SIZES[size]

  const radiusClass = shape === 'square' ? SQUARE_RADIUS : 'rounded-full'

  // Determine presence color
  // Uses CSS custom properties for smooth color transitions between states
  const isOffline = forceOffline
  const resolvedPresence = presenceShow ? getPresenceStatusFromShow(presenceShow) : presence
  const presenceColor = resolvedPresence
    ? (isOffline ? APP_OFFLINE_PRESENCE_COLOR : PRESENCE_COLORS[resolvedPresence])
    : undefined

  // Map presence to CSS variable for smooth transition
  const PRESENCE_CSS_VARS: Record<PresenceStatus, string> = {
    online: 'var(--fluux-presence-online)',
    away: 'var(--fluux-presence-away)',
    dnd: 'var(--fluux-presence-dnd)',
    offline: 'var(--fluux-presence-offline)',
  }
  const presenceBgStyle = resolvedPresence && !isOffline
    ? { backgroundColor: resolvedPresence === 'dnd' ? 'transparent' : PRESENCE_CSS_VARS[resolvedPresence] }
    : undefined

  // Track image load errors to fall back to letter display.
  const [imgError, setImgError] = useState(false)
  const imgRef = useRef<HTMLImageElement>(null)
  // WebKit (Tauri webview) does not reliably fire `<img>` onError for a revoked
  // `blob:` URL whose backing store it reclaimed across an OS sleep — the image
  // silently fails to decode and the row shows a broken-image glyph instead of
  // the letter fallback. Don't depend on the error event: after the load
  // settles, a failed image is `complete` with `naturalWidth === 0`. Reset on
  // URL change, check immediately if already settled, and re-check shortly after
  // for the no-event case.
  useEffect(() => {
    setImgError(false)
    if (!avatarUrl) return
    const markBroken = () => {
      setImgError(true)
      reportBrokenAvatarBlobUrl(avatarUrl)
    }
    const checkBroken = () => {
      const img = imgRef.current
      if (img && img.complete && img.naturalWidth === 0) markBroken()
    }
    checkBroken()
    const timer = setTimeout(checkBroken, 1500)
    return () => clearTimeout(timer)
  }, [avatarUrl])

  // Animated GIF: show static first frame by default, animate on hover
  const staticFrame = useStaticFrame(avatarUrl)
  const [hovered, setHovered] = useState(false)

  // Determine if clickable
  const isClickable = clickable ?? !!onClick

  // Container classes
  const containerClasses = [
    sizeClasses.container,
    `${radiusClass} relative flex-shrink-0`,
    isClickable ? 'cursor-pointer' : 'cursor-default',
    className,
  ].filter(Boolean).join(' ')

  return (
    <div
      className={containerClasses}
      {...(isClickable
        ? {
            role: 'button' as const,
            tabIndex: 0,
            onClick,
            onKeyDown: (e: import('react').KeyboardEvent) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault()
                onClick?.()
              }
            },
          }
        : {})}
      onMouseEnter={staticFrame ? () => setHovered(true) : undefined}
      onMouseLeave={staticFrame ? () => setHovered(false) : undefined}
    >
      {avatarUrl && !imgError ? (
        <img
          ref={imgRef}
          data-avatar-image=""
          src={staticFrame && !hovered ? staticFrame : avatarUrl}
          alt={displayName}
          className={`w-full h-full ${radiusClass} object-cover`}
          draggable={false}
          onError={() => { setImgError(true); if (avatarUrl) reportBrokenAvatarBlobUrl(avatarUrl) }}
          onLoad={(e) => {
            if (e.currentTarget.naturalWidth === 0) { setImgError(true); if (avatarUrl) reportBrokenAvatarBlobUrl(avatarUrl) }
          }}
        />
      ) : (
        // Icon or letter fallback with consistent color
        <div
          className={`w-full h-full ${radiusClass} flex items-center justify-center`}
          style={{ backgroundColor }}
        >
          {fallbackIcon ? (
            <span className="text-white flex items-center justify-center">{fallbackIcon}</span>
          ) : (
            <span
              className={`${sizeClasses.text} font-semibold select-none`}
              style={{ color: fallbackTextColor ?? '#ffffff' }}
            >
              {letter}
            </span>
          )}
        </div>
      )}

      {/* Custom overlay or presence indicator */}
      {overlay ? (
        overlay
      ) : presenceColor && (
        <div
          className={`absolute ${sizeClasses.presence} rounded-full border-2 ${presenceBorderColor} ${presenceColor} transition-colors duration-500 ease-in-out`}
          style={{
            ...presenceBgStyle,
            ...(presenceHalo && presenceBgStyle
              ? { boxShadow: `0 0 5px ${PRESENCE_CSS_VARS[resolvedPresence!]}` }
              : {}),
          }}
        />
      )}
    </div>
  )
}

/**
 * Typing indicator overlay component for use with Avatar
 */
export function TypingIndicator() {
  return (
    <div className="absolute -bottom-0.5 -end-0.5 w-5 h-3.5 bg-fluux-bg rounded-full border-2 border-fluux-sidebar flex items-center justify-center gap-0.5">
      {/* Aurora-shimmer dots, matching the room sidebar typing indicator (delays + colors in CSS). */}
      <span className="size-1 rounded-full typing-dot" />
      <span className="size-1 rounded-full typing-dot" />
      <span className="size-1 rounded-full typing-dot" />
    </div>
  )
}

/**
 * Generate consistent text color for a nickname (for use in room messages)
 * Returns a CSS color string suitable for the `style.color` property.
 */
export function getConsistentTextColor(identifier: string, isDarkMode = true): string {
  return generateConsistentColorHexSync(identifier, {
    saturation: 70,
    lightness: isDarkMode ? 65 : 30,
  })
}
