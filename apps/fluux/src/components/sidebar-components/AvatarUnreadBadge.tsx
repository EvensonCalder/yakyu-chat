// @scope.file app.components.sidebar_components.avatar_unread_badge
// @hash sha256:979090e1d0c55c05
// @ref default app.utils.format_unread_count sha256:9035c2d44f9f24da
// Render the corner unread-count pill overlaid on sidebar avatars in accent or neutral tone, omitting output when count is zero and formatting capped counts via formatUnreadCount.
import { formatUnreadCount } from '@/utils/formatUnreadCount'

interface AvatarUnreadBadgeProps {
  count: number
  tone?: 'accent' | 'neutral'
  label?: string
}

export function AvatarUnreadBadge({ count, tone = 'accent', label }: AvatarUnreadBadgeProps) {
  if (count <= 0) return null

  return (
    <span
      role={label ? 'img' : undefined}
      aria-label={label}
      className={`absolute -top-1 -end-1 z-10 min-w-4 h-4 px-1 text-white text-[10px] font-bold rounded-full flex items-center justify-center ${tone === 'accent' ? 'bg-fluux-badge-strong' : 'bg-fluux-gray'}`}
    >
      {formatUnreadCount(count)}
    </span>
  )
}
