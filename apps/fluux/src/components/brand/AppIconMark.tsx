// @scope.file app.components.brand.app_icon_mark
// @hash sha256:ae8709a80edc0dbc
// Render the inline SVG Yakyu Chat app icon (matte slate tile with interlocking warm-sand and paper-white dialogue bubbles, zero gradients) mirroring the plain desktop/mobile icon source for login and welcome views.

/**
 * Yakyu Chat app icon, inlined as a component for the login screen and welcome view.
 * Mirrors `src-tauri/icons/icon-variants/plain/icon-source.svg`: matte slate tile
 * with warm-sand and paper-white interlocking dialogue bubbles (zero gradients).
 */

interface AppIconMarkProps {
  /** Rendered square size in px (viewBox is 1024×1024). */
  size?: number
  className?: string
}

export function AppIconMark({ size = 72, className }: AppIconMarkProps) {
  return (
    <svg
      className={`app-icon-mark ${className ?? ''}`}
      width={size}
      height={size}
      viewBox="0 0 1024 1024"
      aria-hidden="true"
    >
      <rect x="61" y="61" width="902" height="902" rx="225" fill="#1D2726" />
      <rect x="63" y="63" width="898" height="898" rx="223" fill="none" stroke="#FFFFFF" strokeOpacity="0.10" strokeWidth="4" />
      <path
        fill="#C9B896"
        d="M276 268 H598 A50 50 0 0 1 648 318 V456 A50 50 0 0 1 598 506 H342 L226 588 V318 A50 50 0 0 1 276 268 Z"
      />
      <path
        fill="#1D2726"
        d="M420 416 H748 A68 68 0 0 1 816 484 V774 L692 686 H420 A68 68 0 0 1 352 618 V484 A68 68 0 0 1 420 416 Z"
      />
      <path
        fill="#F2F2EE"
        d="M428 440 H740 A50 50 0 0 1 790 490 V734 L684 660 H428 A50 50 0 0 1 378 610 V490 A50 50 0 0 1 428 440 Z"
      />
    </svg>
  )
}
