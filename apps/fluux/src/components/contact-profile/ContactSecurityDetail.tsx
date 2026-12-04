// @scope.file app.components.contact_profile.contact_security_detail
// @hash sha256:a9627554d9cf61b9
// Present a contact's encryption and key-trust management view (`SecurityTab`) inside a responsive modal overlay that fills the viewport on mobile. Keeps security detail navigation self-contained with a pane back button and delegates all trust and toggle callbacks to the caller.
import { useTranslation } from 'react-i18next'
import { ArrowLeft } from 'lucide-react'
import type { ConversationEncryptionState } from '@/hooks/useConversationEncryptionState'
import { ModalOverlay } from '../ModalOverlay'
import { SecurityTab, type SecurityTabProps } from './tabs/SecurityTab'

interface ContactSecurityDetailProps {
  state: ConversationEncryptionState
  subtitle?: string
  onDecide: SecurityTabProps['onDecide']
  onDisableEncryption: () => void
  onEnableEncryption: () => void
  onClose: () => void
}

export function ContactSecurityDetail({
  state,
  subtitle,
  onDecide,
  onDisableEncryption,
  onEnableEncryption,
  onClose,
}: ContactSecurityDetailProps) {
  const { t } = useTranslation()

  return (
    <ModalOverlay
      onClose={onClose}
      width="max-w-md"
      panelClassName="flex flex-col overflow-hidden md:max-h-[calc(100vh-2rem)] max-md:mx-0 max-md:max-w-none max-md:h-[100dvh] max-md:rounded-none"
    >
      <div className="fluux-pane-header px-4 flex items-center gap-2 flex-shrink-0">
        <button
          type="button"
          onClick={onClose}
          className="p-1 -ms-1 rounded hover:bg-fluux-hover tap-target"
          aria-label={t('common.back')}
        >
          <ArrowLeft className="size-5 text-fluux-muted rtl-mirror" />
        </button>
        <div className="min-w-0">
          <h2 className="type-view-title text-fluux-text truncate">{t('contacts.securityDetailsTitle')}</h2>
          {subtitle && <p className="text-xs text-fluux-muted truncate">{subtitle}</p>}
        </div>
      </div>
      <div className="flex-1 overflow-y-auto min-h-0">
        <SecurityTab
          state={state}
          onDecide={onDecide}
          onDisableEncryption={onDisableEncryption}
          onEnableEncryption={onEnableEncryption}
        />
      </div>
    </ModalOverlay>
  )
}
