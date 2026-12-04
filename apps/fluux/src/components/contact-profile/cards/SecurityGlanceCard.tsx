// @scope.file app.components.contact_profile.cards.security_glance_card
// @hash sha256:471d3b0188f593ac
// @ref default app.encryption.conversation_state sha256:780a73fdc8358506
// Summarize a conversation's encryption and trust state as a single clickable profile card (`SecurityGlanceCard`) backed by the pure `getGlance` mapper. Never labels conversations waiting on trust decisions or pending trust data as "not encrypted", and self-nulls when encryption is disabled.
import { useTranslation } from 'react-i18next'
import {
  ChevronRight, Loader2, Lock, LockOpen, ShieldAlert, ShieldCheck, ShieldX,
} from 'lucide-react'
import { waitsOnlyForTrustData, type ConversationEncryptionState } from '@/hooks/useConversationEncryptionState'

interface SecurityGlanceCardProps {
  state: ConversationEncryptionState
  onOpen: () => void
}

interface Glance {
  icon: typeof ShieldCheck
  label: string
  tone: 'success' | 'neutral' | 'warning' | 'danger'
}

export function getGlance(
  state: ConversationEncryptionState,
  t: (key: string) => string,
): Glance | null {
  switch (state.kind) {
    case 'encrypted':
      return state.trust === 'verified'
        ? { icon: ShieldCheck, label: t('contacts.encryption.glanceVerified'), tone: 'success' }
        : { icon: Lock, label: t('contacts.encryption.glanceEncrypted'), tone: 'neutral' }
    case 'keyLocked':
      return { icon: Lock, label: t('contacts.encryption.glanceLocked'), tone: 'neutral' }
    case 'plaintextForced':
      return { icon: LockOpen, label: t('contacts.encryption.glanceDisabled'), tone: 'neutral' }
    case 'unsupported':
      // Keys that wait for a decision, or for trust data of an earlier version
      // or of the account's other devices: nothing is sent, so never say
      // "not encrypted".
      if (!state.needsDecision) return { icon: LockOpen, label: t('contacts.encryption.glanceNotEncrypted'), tone: 'neutral' }
      return waitsOnlyForTrustData(state)
        ? { icon: ShieldAlert, label: t('contacts.encryption.trustPendingTitle'), tone: 'warning' }
        : { icon: ShieldAlert, label: t('contacts.encryption.needsDecisionTitle'), tone: 'warning' }
    case 'rejected':
      return { icon: ShieldX, label: t(state.distrusted ? 'contacts.encryption.distrustedTitle' : 'contacts.encryption.rejectedTitle'), tone: 'danger' }
    case 'blocked':
      return { icon: ShieldAlert, label: t('chat.encryption.blocked'), tone: 'warning' }
    case 'checking':
      return { icon: Loader2, label: t('chat.encryption.checking'), tone: 'neutral' }
    default:
      return null
  }
}

const TONE_CLASS: Record<Glance['tone'], string> = {
  success: 'text-fluux-encryption',
  danger: 'text-fluux-error',
  warning: 'text-fluux-yellow',
  neutral: 'text-fluux-muted',
}

export function SecurityGlanceCard({ state, onOpen }: SecurityGlanceCardProps) {
  const { t } = useTranslation()
  const glance = getGlance(state, t)
  if (!glance) return null
  const Icon = glance.icon
  const spin = state.kind === 'checking'

  const keyTypePill =
    state.kind === 'encrypted'
      ? state.protocolId === 'openpgp' && state.isPostQuantum !== undefined
        ? {
            text: `OpenPGP · ${
              state.isPostQuantum
                ? t('settings.encryption.pqc.badgePostQuantum')
                : t('settings.encryption.pqc.badgeClassical')
            }`,
            pqc: state.isPostQuantum,
          }
        : { text: state.displayName, pqc: null }
      : null

  return (
    <button
      type="button"
      onClick={onOpen}
      aria-label={glance.label}
      className="w-full flex items-center gap-2 fluux-card fluux-card-row-hover p-4 text-start transition-colors min-h-[44px]"
    >
      <Icon className={`size-5 flex-shrink-0 ${TONE_CLASS[glance.tone]} ${spin ? 'animate-spin' : ''}`} aria-hidden />
      <div className="flex-1 min-w-0 flex items-center gap-2 flex-wrap">
        <span className="text-sm text-fluux-text">{glance.label}</span>
        {keyTypePill && (
          <span
            className={`text-[11px] font-medium px-1.5 py-0.5 rounded-full ${
              keyTypePill.pqc === true
                ? 'bg-fluux-green/15 text-fluux-green'
                : keyTypePill.pqc === false
                  ? 'bg-fluux-yellow/15 text-fluux-yellow'
                  : 'bg-fluux-hover text-fluux-muted'
            }`}
          >
            {keyTypePill.text}
          </span>
        )}
      </div>
      <ChevronRight className="size-4 text-fluux-muted flex-shrink-0 rtl-mirror" aria-hidden />
    </button>
  )
}
