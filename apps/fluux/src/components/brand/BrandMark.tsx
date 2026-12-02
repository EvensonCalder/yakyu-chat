// @scope.file app.components.brand.brand_mark
// @hash sha256:4976363451bdaf52
// Render the drop-shadowed app brand mark for login and first-run welcome screens, selecting between AppIconMark and HollowIconMark based on VITE_FLUUX_ICON_STYLE so the in-app mark matches the installed icon variant.
import { AppIconMark } from './AppIconMark'
import { HollowIconMark } from './HollowIconMark'

interface BrandMarkProps {
  /** Icon edge in CSS pixels. */
  size?: number
  className?: string
}

/**
 * The app icon itself (aurora tile + white bubble), so the mark matches the installed app icon on
 * the dock or home screen, with a soft aurora halo behind it for a little lift. It opens the login
 * screen and the first-run welcome.
 */
export function BrandMark({ size = 72, className = '' }: BrandMarkProps) {
  const iconClass = 'relative [filter:drop-shadow(0_4px_12px_rgba(0,0,0,0.22))]'
  return (
    <div className={`relative mx-auto ${className}`} style={{ width: size }}>
      {import.meta.env.VITE_FLUUX_ICON_STYLE === 'plain'
        ? <AppIconMark size={size} className={iconClass} />
        : <HollowIconMark size={size} className={iconClass} />}
    </div>
  )
}
