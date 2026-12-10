// @scope.file app.components.contact_profile.contact_profile_hero
// @hash sha256:aa5afd8757c9035d
// @ref default app.utils.ime sha256:f8b1486f2497ca11
// @ref default app.utils.presence sha256:1118c128667d40b4
// Display a contact's identity header with enlargable avatar lightbox, presence indicator, inline roster-name editing, and primary start-conversation CTA. Inline rename commits on Enter or blur, cancels on Escape, and is restricted to contacts already in the roster.
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { MessageCircle, Pencil } from 'lucide-react'
import { type Contact } from '@fluux/sdk'
import { Avatar } from '../Avatar'
import { AvatarLightbox } from '../AvatarLightbox'
import { Tooltip } from '../Tooltip'
import { TextInput } from '../ui/TextInput'
import { getObservableContactPresence } from '@/utils/presence'
import { isImeComposingKey } from '@/utils/ime'

interface ContactProfileHeroProps {
  contact: Contact
  isInRoster: boolean
  forceOffline: boolean
  presenceColor: string
  statusText: string
  pepNickname: string | null
  isEditing: boolean
  editName: string
  saving: boolean
  error: string | null
  onEditNameChange: (name: string) => void
  onStartEdit: () => void
  onSaveEdit: () => void | Promise<void>
  onCancelEdit: () => void
  onStartConversation: () => void
  onRefreshAvatar?: () => void
  actionsSlot?: React.ReactNode
}

export function ContactProfileHero({
  contact,
  isInRoster,
  forceOffline,
  presenceColor,
  statusText,
  pepNickname,
  isEditing,
  editName,
  saving,
  error,
  onEditNameChange,
  onStartEdit,
  onSaveEdit,
  onCancelEdit,
  onStartConversation,
  onRefreshAvatar,
  actionsSlot,
}: ContactProfileHeroProps) {
  const { t } = useTranslation()
  const inputRef = useRef<HTMLInputElement>(null)
  const [showAvatarLightbox, setShowAvatarLightbox] = useState(false)

  useEffect(() => {
    if (isEditing) {
      inputRef.current?.focus()
      inputRef.current?.select()
    }
  }, [isEditing])

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (isImeComposingKey(e)) return
    if (e.key === 'Enter') {
      e.preventDefault()
      void onSaveEdit()
    } else if (e.key === 'Escape') {
      onCancelEdit()
    }
  }

  return (
    <div className="px-4 py-5 md:px-6 md:py-6 border-b border-fluux-bg">
      <div className="flex flex-col sm:flex-row items-center sm:items-start gap-4 sm:gap-5">
        {/* Avatar — click to enlarge and proactively refresh latest avatar */}
        <div className="flex-shrink-0">
          <button
            type="button"
            onClick={() => setShowAvatarLightbox(true)}
            className="rounded-full focus-visible:outline focus-visible:outline-2 focus-visible:outline-fluux-brand cursor-pointer"
            aria-label={contact.name || contact.jid}
          >
            <Avatar
              identifier={contact.jid}
              name={contact.name}
              avatarUrl={contact.avatar}
              size="lg"
              presence={isInRoster ? getObservableContactPresence(contact, forceOffline) : undefined}
              presenceBorderColor="border-fluux-chat"
              forceOffline={forceOffline}
            />
          </button>
          {showAvatarLightbox && (
            <AvatarLightbox
              avatarUrl={contact.avatar}
              identifier={contact.jid}
              name={contact.name}
              onRefresh={onRefreshAvatar}
              onClose={() => setShowAvatarLightbox(false)}
            />
          )}
        </div>

        {/* Identity column */}
        <div className="flex-1 min-w-0 flex flex-col items-center sm:items-start text-center sm:text-start w-full">
          {isInRoster && isEditing ? (
            <div className="flex flex-col items-center sm:items-start gap-1 w-full max-w-sm">
              <TextInput
                ref={inputRef}
                type="text"
                value={editName}
                onChange={(e) => onEditNameChange(e.target.value)}
                onKeyDown={handleKeyDown}
                onBlur={() => { void onSaveEdit() }}
                disabled={saving}
                className="text-xl font-bold text-fluux-text bg-fluux-bg rounded px-3 py-1 w-full border border-fluux-brand disabled:opacity-50"
              />
              {error && <p className="text-xs text-fluux-error">{error}</p>}
              {saving && <p className="text-xs text-fluux-muted">{t('common.saving')}</p>}
            </div>
          ) : (
            <div className="group relative flex items-center justify-center sm:justify-start gap-1">
              <h1 className="text-xl font-bold text-fluux-text break-all">{contact.name}</h1>
              {isInRoster && (
                <Tooltip content={t('contacts.rename')} position="top">
                  <button
                    type="button"
                    onClick={onStartEdit}
                    aria-label={t('contacts.rename')}
                    className="p-1 ms-1 text-fluux-muted hover:text-fluux-text rounded opacity-0 group-hover:opacity-100 focus:opacity-100 touch:opacity-100 transition-opacity tap-target"
                  >
                    <Pencil className="size-4" />
                  </button>
                </Tooltip>
              )}
            </div>
          )}

          <p className="text-fluux-muted text-sm mt-1 break-all">{contact.jid}</p>

          {pepNickname && (
            <p className="text-fluux-muted text-xs mt-1 italic">"{pepNickname}"</p>
          )}

          <div className="flex items-center gap-2 mt-2">
            <span className={`size-2 rounded-full ${presenceColor}`} />
            <span className="text-fluux-text text-sm">{statusText}</span>
          </div>

          {contact.statusMessage && (
            <p className="text-fluux-muted text-sm mt-1 italic break-words">"{contact.statusMessage}"</p>
          )}
        </div>

        {/* Primary CTA + actions menu — right on desktop, full-width below on mobile */}
        <div className="w-full sm:w-auto sm:self-center flex items-center gap-2">
          <button
            type="button"
            onClick={onStartConversation}
            className="flex-1 sm:flex-none flex items-center justify-center gap-2 px-4 py-2.5 bg-fluux-brand hover:bg-fluux-brand-hover text-fluux-text-on-accent rounded-lg transition-colors min-h-[44px]"
          >
            <MessageCircle className="size-5" />
            {t('contacts.startConversation')}
          </button>
          {actionsSlot}
        </div>
      </div>
    </div>
  )
}
