// @scope.file app.components.brand.hollow_icon_mark
// @hash sha256:c593870c36e724f5
// Expose the unified brand mark alias delegating to AppIconMark so callers referencing the non-plain icon variant render the same installed desktop/mobile/PWA icon geometry.
import { AppIconMark } from './AppIconMark'

interface HollowIconMarkProps {
  /** Rendered square size in px (viewBox is 1024×1024). */
  size?: number
  className?: string
}

/**
 * Unified Yakyu Chat brand mark (matches the installed desktop/mobile/PWA icon).
 */
export function HollowIconMark({ size = 72, className }: HollowIconMarkProps) {
  return <AppIconMark size={size} className={className} />
}
