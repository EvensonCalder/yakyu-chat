import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowLeft, ShieldCheck, ShieldAlert, ShieldOff } from 'lucide-react'
import {
  getBareJid,
  useConnectionStatus,
  useXMPPContext,
  type IdentityTrustDecision,
  type PeerIdentity,
} from '@fluux/sdk'
import { useConversationEncryptionState } from '@/hooks/useConversationEncryptionState'
import { useConversationPlaintextOverrideStore } from '@/stores/conversationPlaintextOverrideStore'
import { useToastStore } from '@/stores/toastStore'
import { ModalOverlay } from '../ModalOverlay'
import { ConfirmDialog } from '../ConfirmDialog'
import { VerifyPeerDialog } from '../VerifyPeerDialog'
import { ContactSecurityDetail } from './ContactSecurityDetail'
import { formatFingerprint } from './tabs/SecurityTab'

interface PeerSecurityModalProps {
  bareJid: string
  displayName: string
  isSelf?: boolean
  onClose: () => void
}

/**
 * Self-contained modal for inspecting any peer's (or own) E2EE status, key type
 * (Post-Quantum / non-post-quantum / OMEMO), algorithm summary, fingerprints,
 * and trust actions. Reusable from group chat member lists (`OccupantPanel`),
 * the contacts sidebar (`ContactList`), and anywhere else a member/contact
 * shield is clicked.
 */
export function PeerSecurityModal({
  bareJid,
  displayName,
  isSelf = false,
  onClose,
}: PeerSecurityModalProps) {
  const { t } = useTranslation()
  const { client } = useXMPPContext()
  const { status: connectionStatus, jid: ownJid } = useConnectionStatus()
  const encryptionState = useConversationEncryptionState(isSelf ? null : bareJid, 'chat')
  const setForcedPlaintext = useConversationPlaintextOverrideStore((s) => s.setForcedPlaintext)
  const addToast = useToastStore((s) => s.addToast)

  const [showVerifyDialog, setShowVerifyDialog] = useState(false)
  const [confirmRevoke, setConfirmRevoke] = useState(false)
  const [trustTarget, setTrustTarget] = useState<{
    protocolId: string
    identityId: string
    fingerprint: string
  } | null>(null)
  const [ownFingerprint, setOwnFingerprint] = useState<string | null>(null)

  useEffect(() => {
    if (isSelf || connectionStatus !== 'online' || !bareJid) return
    client.e2ee?.refreshPeerKeys?.(bareJid, { force: true })
  }, [isSelf, connectionStatus, bareJid, client])

  if (isSelf) {
    const pgpPlugin = client.e2ee?.getPlugin('openpgp') as
      | {
          getOwnKeyInfo?: () => {
            fingerprint: string
            primaryAlgorithm?: string
            encryptionAlgorithms?: string[]
            isPostQuantum?: boolean
          } | null
          getOwnFingerprint?: () => string | null
        }
      | null
      | undefined
    const ownInfo = pgpPlugin?.getOwnKeyInfo?.() ?? null
    const fp = ownInfo?.fingerprint ?? pgpPlugin?.getOwnFingerprint?.() ?? null
    const isPqc = ownInfo?.isPostQuantum === true
    const algo = ownInfo
      ? [ownInfo.primaryAlgorithm, ...(ownInfo.encryptionAlgorithms ?? [])]
          .filter(Boolean)
          .join(' · ')
      : null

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
            <h2 className="type-view-title text-fluux-text truncate">
              {t('contacts.securityDetailsTitle')}
            </h2>
            <p className="text-xs text-fluux-muted truncate">{displayName}</p>
          </div>
        </div>
        <div className="flex-1 overflow-y-auto min-h-0 px-4 py-4 md:px-6 md:py-5">
          {fp ? (
            <div className="rounded-lg bg-fluux-bg/40 p-3 space-y-2">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-2">
                  {isPqc ? (
                    <ShieldCheck className="size-4 text-fluux-green flex-shrink-0" />
                  ) : (
                    <ShieldAlert className="size-4 text-fluux-yellow flex-shrink-0" />
                  )}
                  <span className="text-sm font-medium text-fluux-text">
                    {t('settings.encryption.primaryKeyTitle')}
                  </span>
                </div>
                <span
                  className={`text-xs font-medium px-2 py-0.5 rounded-full ${
                    isPqc
                      ? 'bg-fluux-green/15 text-fluux-green'
                      : 'bg-fluux-yellow/15 text-fluux-yellow'
                  }`}
                >
                  OpenPGP ·{' '}
                  {isPqc
                    ? t('settings.encryption.pqc.badgePostQuantum')
                    : t('settings.encryption.pqc.badgeClassical')}
                </span>
              </div>
              {algo && <p className="text-xs font-mono text-fluux-muted">{algo}</p>}
              <code className="block text-xs font-mono text-fluux-text break-all leading-relaxed">
                {formatFingerprint(fp)}
              </code>
            </div>
          ) : (
            <div className="flex items-start gap-3 px-3 py-3 rounded-lg bg-fluux-bg/40">
              <ShieldOff className="size-5 text-fluux-muted flex-shrink-0 mt-0.5" />
              <div className="text-sm text-fluux-muted">
                {t('rooms.memberOpenPgpMissing', 'No OpenPGP key (cannot read encrypted messages)')}
              </div>
            </div>
          )}
        </div>
      </ModalOverlay>
    )
  }

  const openVerify = async (target: {
    protocolId: string
    identityId: string
    fingerprint: string
  }) => {
    setTrustTarget(target)
    setOwnFingerprint((await client.e2ee?.getOwnFingerprint(target.protocolId)) ?? null)
    setShowVerifyDialog(true)
  }

  const decideTrust = async (
    decision: IdentityTrustDecision,
    target: { protocolId: string; identityId: string } | null = trustTarget,
  ) => {
    if (!target) return
    try {
      await client.e2ee?.setIdentityTrust(target.protocolId, bareJid, target.identityId, decision)
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : String(err))
    }
  }

  const handleDecide = (
    protocolId: string,
    identity: PeerIdentity,
    decision: IdentityTrustDecision,
  ) => {
    const target = { protocolId, identityId: identity.id, fingerprint: identity.fingerprint }
    if (decision === 'verified') {
      void openVerify(target)
    } else if (decision === 'tofu' && identity.trust === 'verified') {
      setTrustTarget(target)
      setConfirmRevoke(true)
    } else {
      void decideTrust(decision, target)
    }
  }

  const handleDisableEncryption = () => {
    setForcedPlaintext(bareJid, true)
    client.e2ee?.setForcedPlaintext({ kind: 'direct', peer: bareJid }, true)
  }

  const handleEnableEncryption = () => {
    setForcedPlaintext(bareJid, false)
    client.e2ee?.setForcedPlaintext({ kind: 'direct', peer: bareJid }, false)
    if (!client.e2ee?.refreshPeerKeys?.(bareJid, { force: true })) {
      client.e2ee?.invalidateCapability(bareJid)
    }
  }

  return (
    <>
      <ContactSecurityDetail
        state={encryptionState}
        subtitle={displayName !== bareJid ? `${displayName} · ${bareJid}` : bareJid}
        onDecide={handleDecide}
        onDisableEncryption={handleDisableEncryption}
        onEnableEncryption={handleEnableEncryption}
        onClose={onClose}
      />

      {confirmRevoke && (
        <ConfirmDialog
          title={t('contacts.encryption.removeVerification')}
          message={t('contacts.encryption.removeVerificationConfirm', { name: displayName })}
          confirmLabel={t('contacts.encryption.removeVerification')}
          variant="danger"
          onConfirm={() => {
            void decideTrust('tofu').then(() => setConfirmRevoke(false))
          }}
          onCancel={() => setConfirmRevoke(false)}
        />
      )}

      {showVerifyDialog && trustTarget?.fingerprint && ownJid && (
        <VerifyPeerDialog
          peerName={displayName}
          peerJid={bareJid}
          peerFingerprint={trustTarget.fingerprint}
          ownJid={getBareJid(ownJid)}
          ownFingerprint={ownFingerprint}
          onConfirm={() => {
            void decideTrust('verified').then(() => setShowVerifyDialog(false))
          }}
          onCancel={() => setShowVerifyDialog(false)}
        />
      )}
    </>
  )
}
