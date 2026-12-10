// @scope.file app.components.contact_profile_view
// @hash sha256:c61f4ec11043821a
// @ref default app.components.self_chat_presence sha256:ac511834bfbc33a9
// @ref default app.encryption.conversation_state sha256:2a84b325a76f8c64
// @ref default app.utils.status_text sha256:3b2fc0783063177f
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.modules.profile sha256:df7b5006c222ee0b
// @ref default sdk.e2ee.manager sha256:15de94aa550e19ae
// @ref default sdk.hooks.use_blocking sha256:3dadfb7d84e6354a
// @ref default sdk.hooks.use_last_activity sha256:7b5b3a78fdca73b3
// @ref default sdk.provider.xmppprovider sha256:f2a95463cbf09024
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Render the contact profile and security management screen for renaming, blocking, roster membership, presence privacy, and per-key E2EE trust verification decisions.

import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowLeft, Shield, ShieldCheck, ShieldAlert, ShieldOff } from 'lucide-react'
import { getBareJid, type Contact, type IdentityTrustDecision, type PeerIdentity, type ProfileDetails, useBlocking, useXMPPContext } from '@fluux/sdk'
import { useBlockingStore, useConnectionStore, useLastActivity } from '@fluux/sdk/react'
import { APP_OFFLINE_PRESENCE_COLOR, PRESENCE_COLORS } from '@/constants/ui'
import { getTranslatedStatusText } from '@/utils/statusText'
import { useWindowDrag } from '@/hooks'
import { useConversationEncryptionState } from '@/hooks/useConversationEncryptionState'
import { useToastStore } from '@/stores/toastStore'
import { useContactSecurityRequestStore } from '@/stores/contactSecurityRequestStore'
import { useConversationPlaintextOverrideStore } from '@/stores/conversationPlaintextOverrideStore'
import { ConfirmDialog } from './ConfirmDialog'
import { VerifyPeerDialog } from './VerifyPeerDialog'
import { useSelfContact } from './SelfChatPresence'
import { ContactActionsMenu } from './contact-profile/ContactActionsMenu'
import { ContactProfileHero } from './contact-profile/ContactProfileHero'
import { ContactProfileGrid } from './contact-profile/ContactProfileGrid'
import { ContactSecurityDetail } from './contact-profile/ContactSecurityDetail'

interface ContactProfileViewProps {
  contact: Contact
  onStartConversation: () => void
  onRemoveContact: () => void
  onRenameContact: (name: string) => Promise<void>
  onFetchNickname: (jid: string) => Promise<string | null>
  onFetchProfileDetails?: (jid: string) => Promise<ProfileDetails | null>
  onAddContact?: () => void
  onBack?: () => void
  /** Whether the contact is in the user's roster (enables rename/remove actions) */
  isInRoster?: boolean
}

type PendingConfirm = 'remove' | 'block' | 'revokeVerify' | null

export function ContactProfileView(props: ContactProfileViewProps) {
  const ownJid = useConnectionStore((s) => s.jid)
  const isSelf = !!ownJid && getBareJid(ownJid) === props.contact.jid
  if (isSelf) {
    return <SelfContactProfileView {...props} />
  }
  return <ContactProfileViewInner {...props} isSelf={false} />
}

function SelfContactProfileView(props: ContactProfileViewProps) {
  const selfContact = useSelfContact(props.contact)
  const ownProfileDetails = useConnectionStore((s) => s.ownProfileDetails)
  return (
    <ContactProfileViewInner
      {...props}
      contact={selfContact ?? props.contact}
      isInRoster={false}
      isSelf={true}
      initialDetails={ownProfileDetails}
    />
  )
}

interface ContactProfileViewInnerProps extends ContactProfileViewProps {
  isSelf: boolean
  initialDetails?: ProfileDetails | null
}

function ContactProfileViewInner({
  contact,
  onStartConversation,
  onRemoveContact,
  onRenameContact,
  onAddContact,
  onFetchNickname,
  onFetchProfileDetails,
  onBack,
  isInRoster = true,
  isSelf,
  initialDetails = null,
}: ContactProfileViewInnerProps) {
  const { t } = useTranslation()
  const connectionStatus = useConnectionStore((s) => s.status)
  const ownJid = useConnectionStore((s) => s.jid)
  const forceOffline = connectionStatus !== 'online'
  const { dragRegionProps } = useWindowDrag()

  const [securityOpen, setSecurityOpen] = useState(false)
  const [isEditing, setIsEditing] = useState(false)
  const [editName, setEditName] = useState(contact.name)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [pendingConfirm, setPendingConfirm] = useState<PendingConfirm>(null)
  const [showVerifyDialog, setShowVerifyDialog] = useState(false)
  // The key a dialog opened for, with snapshotted peer identity so an async
  // getOwnFingerprint or contact switch can never bind verification to a different contact.
  const [trustTarget, setTrustTarget] = useState<{
    protocolId: string
    identityId: string
    fingerprint: string
    peerJid: string
    peerName: string
  } | null>(null)
  const [pepNickname, setPepNickname] = useState<string | null>(null)
  const [details, setDetails] = useState<ProfileDetails | null>(initialDetails)

  const contactJidRef = useRef(contact.jid)
  contactJidRef.current = contact.jid

  const { blockJid, unblockJid } = useBlocking()
  const isBlocked = useBlockingStore((s) => s.blockedJids.has(contact.jid))
  const showPresencePrivacy = !isSelf && isInRoster && !isBlocked && !!ownJid && getBareJid(ownJid) !== contact.jid
  const { client } = useXMPPContext()
  const encryptionState = useConversationEncryptionState(contact.jid, 'chat')
  const setForcedPlaintext = useConversationPlaintextOverrideStore((s) => s.setForcedPlaintext)
  const addToast = useToastStore((s) => s.addToast)
  const [ownFingerprint, setOwnFingerprint] = useState<string | null>(null)

  /** Read the own fingerprint when Verify opens, so a replaced or recovered key never shows a stale code. */
  const openVerify = async (target: { protocolId: string; identityId: string; fingerprint: string }) => {
    const targetJid = contact.jid
    const targetName = contact.name
    const fingerprint = (await client.e2ee?.getOwnFingerprint(target.protocolId)) ?? null
    if (contactJidRef.current !== targetJid) return
    setTrustTarget({ ...target, peerJid: targetJid, peerName: targetName })
    setOwnFingerprint(fingerprint)
    setShowVerifyDialog(true)
  }

  /**
   * Record a trust decision for one key; the SDK says whether the protocol accepts it.
   * A failure is shown to the person, including a decision for a key the contact no longer has.
   */
  const decideTrust = async (
    decision: IdentityTrustDecision,
    target: { protocolId: string; identityId: string; peerJid?: string } | null = trustTarget,
  ) => {
    if (!target) return
    try {
      await client.e2ee?.setIdentityTrust(target.protocolId, target.peerJid ?? contact.jid, target.identityId, decision)
    } catch (err) {
      addToast('error', err instanceof Error ? err.message : String(err))
    }
  }

  /** A button on a key's row in the Security tab. Verifying and removing a verification ask first. */
  const handleDecide = (protocolId: string, identity: PeerIdentity, decision: IdentityTrustDecision) => {
    const target = { protocolId, identityId: identity.id, fingerprint: identity.fingerprint }
    if (decision === 'verified') {
      void openVerify(target)
    } else if (decision === 'tofu' && identity.trust === 'verified') {
      setTrustTarget({ ...target, peerJid: contact.jid, peerName: contact.name })
      setPendingConfirm('revokeVerify')
    } else {
      void decideTrust(decision, { ...target, peerJid: contact.jid })
    }
  }

  // Lazily query last activity for offline roster contacts (never for self)
  useLastActivity(
    !isSelf && isInRoster && !forceOffline && contact.presence === 'offline' ? contact.jid : null
  )

  const presenceColor = forceOffline ? APP_OFFLINE_PRESENCE_COLOR : PRESENCE_COLORS[contact.presence]
  const statusText = forceOffline ? t('presence.offline') : getTranslatedStatusText(contact, t)

  // Reset modal/tab/editing transient state ONLY when the displayed contact JID changes.
  useEffect(() => {
    setSecurityOpen(false)
    setIsEditing(false)
    setError(null)
    setPendingConfirm(null)
    setShowVerifyDialog(false)
    setTrustTarget(null)
    setPepNickname(null)
  }, [contact.jid])

  // Sync draft edit name when switching contacts or when contact.name updates while not editing.
  useEffect(() => {
    if (!isEditing) {
      setEditName(contact.name)
    }
  }, [contact.jid, contact.name, isEditing])

  // Sync profile details from initialDetails (e.g. ownProfileDetails updates) without resetting modals.
  useEffect(() => {
    setDetails(initialDetails)
  }, [contact.jid, initialDetails])

  // Proactively refresh this contact's OpenPGP public keys and avatar whenever
  // the user opens their profile while online instead of trusting stale cache.
  useEffect(() => {
    if (connectionStatus !== 'online' || !contact.jid) return
    client.e2ee?.refreshPeerKeys?.(contact.jid, { force: true })
    void client.profile?.refreshContactAvatar?.(contact.jid).catch(() => {})
  }, [contact.jid, connectionStatus, client])

  // A held-keys notice or the Forward dialog asked to review this contact's keys.
  const securityRequested = useContactSecurityRequestStore((s) => s.jid === contact.jid)
  const clearSecurityRequest = useContactSecurityRequestStore((s) => s.clearContactSecurityRequest)
  useEffect(() => {
    if (!securityRequested) return
    setSecurityOpen(true)
    clearSecurityRequest()
  }, [securityRequested, clearSecurityRequest])

  // PEP nickname fetch
  useEffect(() => {
    let cancelled = false
    void onFetchNickname(contact.jid)
      .then((nick) => {
        if (!cancelled && nick && nick !== contact.name) {
          setPepNickname(nick)
        }
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [contact.jid, contact.name, onFetchNickname])

  // Profile details fetch
  useEffect(() => {
    if (!onFetchProfileDetails) return
    let cancelled = false
    void onFetchProfileDetails(contact.jid)
      .then((result) => {
        if (!cancelled && result) setDetails(result)
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [contact.jid, onFetchProfileDetails])

  const handleSaveEdit = async () => {
    const trimmedName = editName.trim()
    if (!trimmedName) {
      setError(t('contacts.nameCannotBeEmpty'))
      return
    }
    if (trimmedName === contact.name) {
      setIsEditing(false)
      return
    }
    setSaving(true)
    setError(null)
    try {
      await onRenameContact(trimmedName)
      setIsEditing(false)
    } catch (err) {
      setError(err instanceof Error ? err.message : t('contacts.failedToRename'))
    } finally {
      setSaving(false)
    }
  }

  const handleStartEdit = () => {
    setEditName(contact.name)
    setError(null)
    setIsEditing(true)
  }

  const handleCancelEdit = () => {
    setEditName(contact.name)
    setError(null)
    setIsEditing(false)
  }

  const handleDisableEncryption = () => {
    setForcedPlaintext(contact.jid, true)
    client.e2ee?.setForcedPlaintext({ kind: 'direct', peer: contact.jid }, true)
  }

  const handleEnableEncryption = () => {
    setForcedPlaintext(contact.jid, false)
    client.e2ee?.setForcedPlaintext({ kind: 'direct', peer: contact.jid }, false)
    if (!client.e2ee?.refreshPeerKeys?.(contact.jid, { force: true })) {
      client.e2ee?.invalidateCapability(contact.jid)
    }
  }

  const handleConfirm = async () => {
    if (pendingConfirm === 'remove') {
      onRemoveContact()
    } else if (pendingConfirm === 'block') {
      void blockJid(contact.jid)
    } else if (pendingConfirm === 'revokeVerify') {
      await decideTrust('tofu')
    }
    setPendingConfirm(null)
  }

  const confirmConfig = pendingConfirm === 'remove'
    ? {
        title: t('contacts.removeFromRoster'),
        message: t('contacts.removeConfirm', { name: contact.name }),
        confirmLabel: t('contacts.remove'),
      }
    : pendingConfirm === 'block'
      ? {
          title: t('contacts.blockUser'),
          message: t('contacts.blockConfirm', { name: contact.name }),
          confirmLabel: t('contacts.block'),
        }
      : pendingConfirm === 'revokeVerify'
        ? {
            title: t('contacts.encryption.removeVerification'),
            message: t('contacts.encryption.removeVerificationConfirm', { name: contact.name }),
            confirmLabel: t('contacts.encryption.removeVerification'),
          }
        : null

  return (
    <>
      <div className="h-full flex flex-col bg-fluux-chat">
        {/* Header */}
        <div
          className="fluux-pane-header px-4 flex items-center gap-2"
          {...dragRegionProps}
        >
          {onBack && (
            <button
              type="button"
              onClick={onBack}
              className="p-1 -ms-1 rounded hover:bg-fluux-hover md:hidden tap-target"
              aria-label={t('common.back')}
            >
              <ArrowLeft className="size-5 text-fluux-muted rtl-mirror" />
            </button>
          )}
          <h2 className="type-view-title text-fluux-text flex-1 min-w-0 truncate">{t('contacts.contact')}</h2>
          {encryptionState.kind !== 'disabled' && (
            <button
              type="button"
              onClick={() => {
                if (connectionStatus === 'online') {
                  client.e2ee?.refreshPeerKeys?.(contact.jid, { force: true })
                }
                setSecurityOpen(true)
              }}
              className={`p-1.5 rounded hover:bg-fluux-hover transition-colors tap-target ${
                encryptionState.kind === 'encrypted' && encryptionState.trust === 'verified'
                  ? 'text-fluux-encryption'
                  : encryptionState.kind === 'encrypted'
                    ? 'text-fluux-encryption/80 hover:text-fluux-encryption'
                    : encryptionState.kind === 'rejected' || encryptionState.kind === 'blocked'
                      ? 'text-fluux-yellow'
                      : 'text-fluux-muted hover:text-fluux-text'
              }`}
              title={t('contacts.securityDetailsTitle')}
              aria-label={t('contacts.securityDetailsTitle')}
            >
              {encryptionState.kind === 'encrypted' && encryptionState.trust === 'verified' ? (
                <ShieldCheck className="size-4" />
              ) : encryptionState.kind === 'encrypted' ? (
                <Shield className="size-4" />
              ) : encryptionState.kind === 'rejected' || encryptionState.kind === 'blocked' || (encryptionState.kind === 'unsupported' && encryptionState.needsDecision) ? (
                <ShieldAlert className="size-4" />
              ) : (
                <ShieldOff className="size-4" />
              )}
            </button>
          )}
        </div>

        <div className="flex-1 overflow-y-auto">
          <div className="max-w-2xl mx-auto">
            <ContactProfileHero
              contact={contact}
              isInRoster={isInRoster}
              forceOffline={forceOffline}
              presenceColor={presenceColor}
              statusText={statusText}
              pepNickname={pepNickname}
              isEditing={isEditing}
              editName={editName}
              saving={saving}
              error={error}
              onEditNameChange={setEditName}
              onStartEdit={handleStartEdit}
              onSaveEdit={handleSaveEdit}
              onCancelEdit={handleCancelEdit}
              onStartConversation={onStartConversation}
              onRefreshAvatar={() => {
                if (connectionStatus === 'online') {
                  void client.profile?.refreshContactAvatar?.(contact.jid, { force: true }).catch(() => {})
                }
              }}
              actionsSlot={
                isSelf ? undefined : (
                  <ContactActionsMenu
                    isInRoster={isInRoster}
                    isBlocked={isBlocked}
                    canAdd={!isInRoster && !!onAddContact}
                    onRename={handleStartEdit}
                    onRemove={() => setPendingConfirm('remove')}
                    onBlock={() => setPendingConfirm('block')}
                    onUnblock={() => unblockJid(contact.jid)}
                    onAdd={() => onAddContact?.()}
                  />
                )
              }
            />

            <ContactProfileGrid
              contact={contact}
              details={details}
              isInRoster={isInRoster}
              forceOffline={forceOffline}
              encryptionState={encryptionState}
              onOpenSecurity={() => {
                if (connectionStatus === 'online') {
                  client.e2ee?.refreshPeerKeys?.(contact.jid, { force: true })
                }
                setSecurityOpen(true)
              }}
              showPresencePrivacy={showPresencePrivacy}
            />
          </div>
        </div>

        {securityOpen && (
          <ContactSecurityDetail
            state={encryptionState}
            onDecide={handleDecide}
            onDisableEncryption={handleDisableEncryption}
            onEnableEncryption={handleEnableEncryption}
            onClose={() => setSecurityOpen(false)}
          />
        )}
      </div>

      {confirmConfig && (
        <ConfirmDialog
          title={confirmConfig.title}
          message={confirmConfig.message}
          confirmLabel={confirmConfig.confirmLabel}
          onConfirm={() => void handleConfirm()}
          onCancel={() => setPendingConfirm(null)}
          variant="danger"
        />
      )}

      {showVerifyDialog && trustTarget?.fingerprint && ownJid && (
        <VerifyPeerDialog
          peerName={trustTarget.peerName}
          peerJid={trustTarget.peerJid}
          peerFingerprint={trustTarget.fingerprint}
          ownJid={ownJid}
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
