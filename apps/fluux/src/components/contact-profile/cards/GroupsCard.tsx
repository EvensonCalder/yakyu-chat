// @scope.file app.components.contact_profile.cards.groups_card
// @hash sha256:3947200294ba9585
// Render roster group badges for a contact on their profile grid. Self-nulls for non-roster contacts or contacts without any assigned groups.
import { useTranslation } from 'react-i18next'

interface GroupsCardProps {
  groups: string[] | undefined
  isInRoster: boolean
}

export function GroupsCard({ groups, isInRoster }: GroupsCardProps) {
  const { t } = useTranslation()
  if (!isInRoster || !groups || groups.length === 0) return null

  return (
    <section className="fluux-card p-4">
      <h3 className="text-xs font-semibold text-fluux-muted uppercase tracking-wide mb-2 px-1">
        {t('contacts.groups')}
      </h3>
      <div className="flex flex-wrap gap-2">
        {groups.map((group) => (
          <span
            key={group}
            className="px-2 py-0.5 text-xs rounded-full bg-fluux-bg text-fluux-text border border-fluux-hover"
          >
            {group}
          </span>
        ))}
      </div>
    </section>
  )
}
