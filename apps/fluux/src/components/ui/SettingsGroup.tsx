// @scope.file app.components.ui.settings_group
// @hash sha256:ee06ddccad76036a
// Wrap related SettingsRow items inside a single divided fluux-card surface container.
import type { ReactNode } from 'react'

export function SettingsGroup({ children, className = '' }: { children: ReactNode; className?: string }) {
  return (
    <div className={`fluux-card divide-y divide-[color:var(--fluux-surface-divider)] overflow-hidden ${className}`}>
      {children}
    </div>
  )
}
