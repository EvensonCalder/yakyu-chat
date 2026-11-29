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
