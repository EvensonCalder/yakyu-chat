// @scope.file app.components.new_message_modal
// @hash sha256:3185671f4f9b1a6d
// @ref default sdk.core.jid sha256:c00739073e04c890
// Recipient-picker modal exposing a self-chat shortcut, single-pick ContactSelector, and links to add or manage contacts. Selecting a recipient or managing contacts closes the modal immediately, while adding a contact delegates transition handling to the caller.
import { useTranslation } from 'react-i18next'
import { NotebookPen, UserPlus, Users } from 'lucide-react'
import { getBareJid } from '@fluux/sdk'
import { ModalShell } from './ModalShell'
import { ContactSelector } from './ContactSelector'

interface NewMessageModalProps {
  ownJid?: string | null
  onClose: () => void
  onPick: (jid: string) => void
  onAddContact: () => void
  onManageContacts: () => void
}

export function NewMessageModal({ ownJid, onClose, onPick, onAddContact, onManageContacts }: NewMessageModalProps) {
  const { t } = useTranslation()
  const selfJid = ownJid ? getBareJid(ownJid) : undefined
  const pick = (jid: string) => { onPick(jid); onClose() }

  return (
    <ModalShell title={t('newMessage.title')} onClose={onClose} width="max-w-md" panelClassName="max-h-[90vh] flex flex-col">
      <div className="p-4 space-y-3 overflow-y-auto flex-1">
        {selfJid && (
          <button
            type="button"
            onClick={() => pick(selfJid)}
            className="w-full px-3 py-2 text-start text-sm rounded hover:bg-fluux-hover flex items-center gap-2"
          >
            <NotebookPen className="size-4 text-fluux-muted" />
            <span>{t('newMessage.messageYourself')}</span>
          </button>
        )}
        <ContactSelector
          selectedContacts={[]}
          onSelectionChange={() => {}}
          onPick={pick}
          placeholder={t('newMessage.searchPlaceholder')}
        />

        <div className="border-t border-fluux-hover pt-2 space-y-1">
          <button
            type="button"
            onClick={() => { onAddContact() }}
            className="w-full px-3 py-2 text-start text-sm rounded hover:bg-fluux-hover flex items-center gap-2"
          >
            <UserPlus className="size-4 text-fluux-muted" />
            <span>{t('contacts.addContact')}</span>
          </button>
          <button
            type="button"
            onClick={() => { onManageContacts(); onClose() }}
            className="w-full px-3 py-2 text-start text-sm rounded hover:bg-fluux-hover flex items-center gap-2"
          >
            <Users className="size-4 text-fluux-muted" />
            <span>{t('newMessage.manageContacts')}</span>
          </button>
        </div>
      </div>
    </ModalShell>
  )
}
