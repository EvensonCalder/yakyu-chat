// @scope.file app.components.header.encryption_shield
// @hash sha256:dffc44f678724575
// @ref default app.e2ee.trust_visual sha256:ff46fbc5a9db4fe7
// @ref default app.hooks.use_close_on_escape sha256:fdccc287c583b14f
// Provides header encryption status indicators (`EncryptionShield`, `KeyLockedIcon`, and `shouldShowEncryptionShield`), mapping `ConversationEncryptionState` across DM and MUC modes to tooltips, trust visuals, and actionable popovers.

import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Loader2, Lock, Settings, Shield, ShieldAlert, ShieldCheck, ShieldOff, ShieldX } from 'lucide-react'
import { useAnchoredMenu } from '@/hooks'
import { useCloseOnEscape } from '@/hooks/useCloseOnEscape'
import { waitsOnlyForTrustData, type ConversationEncryptionState, type EncryptionProblem } from '@/hooks/useConversationEncryptionState'
import { useWebUnlockDialogStore } from '@/stores/webUnlockDialogStore'
import { trustVisual } from '@/e2ee/trustVisual'
import { encryptionLabel } from '@/e2ee/encryptionLabel'
import { suspendHoverTooltips } from '@/utils/tooltipBus'
import { Tooltip } from '../Tooltip'

export interface EncryptionShieldProps {
  state: ConversationEncryptionState
  peerName: string
  /** 'chat' for 1:1 DMs (default), 'groupchat' for MUC rooms. */
  conversationType?: 'chat' | 'groupchat'
  onVerifyClick?: () => void
  onDisableClick?: () => void | Promise<void>
  onEnableClick?: () => void | Promise<void>
  /** Open Security details for the contact (DM) or a specific blocking member (MUC). */
  onReviewKeysClick?: (peerJid?: string) => void
  /** Jump to account Encryption settings when OpenPGP is turned off. */
  onOpenEncryptionSettings?: () => void
  /** Jump to Room settings (admins/owners) when the room does not meet OpenPGP requirements. */
  onOpenRoomSettings?: () => void
  /** Triggered whenever the user opens the shield popover so live room/key state is re-checked on demand. */
  onPopoverOpen?: () => void
  /** Inline error from an async room encryption toggle (e.g. room ineligible or storage failure). */
  toggleError?: string | null
  /** True while an async room encryption toggle is checking room eligibility/members. */
  toggling?: boolean
}

/** Whether the header should render the encryption shield for `state`. */
export function shouldShowEncryptionShield(state?: ConversationEncryptionState): state is ConversationEncryptionState {
  return !!state && state.kind !== 'disabled' && (state.kind !== 'unsupported' || state.needsDecision === true)
}

function formatFingerprint(fp: string): string {
  return fp.match(/.{1,4}/g)?.join(' ') ?? fp
}

function problemText(t: ReturnType<typeof useTranslation>['t'], r: EncryptionProblem): string {
  switch (r.code) {
    case 'plugin-disabled':
      return t('chat.encryption.sendBlockedPluginDisabled', 'Enable OpenPGP in Settings to send messages in this encrypted room.')
    case 'room-ineligible':
      return t('chat.encryption.sendBlockedRoomIneligible', 'This room must be members-only and disclose real addresses for OpenPGP.')
    case 'peer-key-missing':
      return t('chat.encryption.sendBlockedKeyMissing', 'No encryption key is available for a recipient.')
    case 'peer-keyset-incomplete':
      return t('chat.encryption.sendBlockedKeysetIncomplete', 'Could not verify all encryption keys right now. Try again.')
    case 'distrusted':
      return t('contacts.encryption.distrustedTitle')
    default:
      return t(`chat.encryption.rejectionCode.${r.code}`)
  }
}

export function KeyLockedIcon({ fingerprint }: { fingerprint?: string }) {
  const { t } = useTranslation()
  const openWebUnlockDialog = useWebUnlockDialogStore((s) => s.openWebUnlockDialog)
  const btnClass = 'inline-flex items-center justify-center p-1.5 rounded transition-colors tap-target'
  const tooltip = (
    <div>
      <div>{t('chat.encryption.keyLockedTooltip')}</div>
      {fingerprint && (
        <div className="font-mono text-xs mt-0.5 opacity-75">{formatFingerprint(fingerprint)}</div>
      )}
    </div>
  )
  return (
    <Tooltip content={tooltip} position="bottom">
      <button
        type="button"
        onClick={() => openWebUnlockDialog()}
        className={`${btnClass} ${trustVisual('keyLocked').colorClass} hover:text-fluux-text cursor-pointer`}
        aria-label={t('chat.encryption.keyLocked')}
      >
        <Lock className="size-4" />
      </button>
    </Tooltip>
  )
}

// @scope app.encryption.shield_popover
// @hash sha256:ed32cac71d766e42
// @implements spec.stanza_encryption sha256:675e698ae3feca9f
// @ref app.encryption.conversation_state sha256:2a84b325a76f8c64 : Render accurate encryption status, partial-recipient missing-key lists, and unavailability titles from ConversationEncryptionState.
// @ref default app.e2ee.encryption_label sha256:a278ac7354e100b8
// @ref default app.e2ee.trust_visual sha256:ff46fbc5a9db4fe7
// @ref default app.hooks.use_close_on_escape sha256:fdccc287c583b14f
// @ref default app.utils.tooltip_bus sha256:604dfaced236b0bb
// Trigger live on-demand peer/room encryption refresh when opened and present actionable Room Settings / Encryption Settings shortcuts instead of misleading rejection headings.
export function EncryptionShield({
  state,
  peerName,
  conversationType = 'chat',
  onVerifyClick,
  onDisableClick,
  onEnableClick,
  onReviewKeysClick,
  onOpenEncryptionSettings,
  onOpenRoomSettings,
  onPopoverOpen,
  toggleError,
  toggling = false,
}: EncryptionShieldProps) {
  const { t } = useTranslation()
  const isGroup = conversationType === 'groupchat'
  const isPopoverState =
    state.kind !== 'checking' &&
    state.kind !== 'blocked' &&
    state.kind !== 'keyLocked' &&
    !(state.kind === 'unsupported' && !isGroup)
  const [open, setOpen] = useState(false)
  const popoverOpen = isPopoverState && open
  useCloseOnEscape(() => setOpen(false), popoverOpen)
  const togglePopover = () => {
    const next = !open
    setOpen(next)
    if (next) onPopoverOpen?.()
  }
  const containerRef = useRef<HTMLDivElement>(null)
  const menu = useAnchoredMenu(popoverOpen, { align: 'end' })
  const btnClass = 'inline-flex items-center justify-center p-1.5 rounded transition-colors tap-target'

  useEffect(() => {
    if (!isPopoverState) setOpen(false)
  }, [isPopoverState])

  useEffect(() => {
    setOpen(false)
  }, [peerName])

  useEffect(() => {
    if (!popoverOpen) return
    const resumeTooltips = suspendHoverTooltips()
    function handleOutsideClick(e: MouseEvent) {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }
    document.addEventListener('mousedown', handleOutsideClick)
    return () => {
      resumeTooltips()
      document.removeEventListener('mousedown', handleOutsideClick)
    }
  }, [popoverOpen])

  const triggerEnable = async () => {
    if (!onEnableClick || toggling) return
    if (!isGroup) {
      setOpen(false)
      await onEnableClick()
      return
    }
    const result = await Promise.resolve(onEnableClick()).then(() => true, () => false)
    if (result) setOpen(false)
  }

  const triggerDisable = async () => {
    if (!onDisableClick || toggling) return
    if (!isGroup) {
      setOpen(false)
      await onDisableClick()
      return
    }
    const result = await Promise.resolve(onDisableClick()).then(() => true, () => false)
    if (result) setOpen(false)
  }

  // Non-interactive states — no popover.
  if (state.kind === 'checking') {
    const label = isGroup
      ? t('rooms.encryptionCheckingMembers', 'Checking room members…')
      : t('chat.encryption.checking')
    return (
      <Tooltip content={label} position="bottom">
        <div className={`${btnClass} text-fluux-muted`} role="status" aria-live="polite" aria-label={label}>
          <Loader2 className="size-4 animate-spin" />
        </div>
      </Tooltip>
    )
  }

  if (state.kind === 'blocked') {
    const tooltip = (
      <div>
        <div>{t('chat.encryption.blockedTooltip')}</div>
        <div className="font-mono text-xs mt-0.5 opacity-75">{formatFingerprint(state.advertisedFingerprint)}</div>
      </div>
    )
    if (onVerifyClick) {
      return (
        <Tooltip content={tooltip} position="bottom">
          <button
            type="button"
            className={`${btnClass} ${trustVisual('keyChanged').colorClass} cursor-pointer`}
            aria-label={t('chat.encryption.blockedTooltip')}
            onClick={onVerifyClick}
          >
            <ShieldAlert className="size-4" />
          </button>
        </Tooltip>
      )
    }
    return (
      <Tooltip content={tooltip} position="bottom">
        <div className={`${btnClass} ${trustVisual('keyChanged').colorClass}`} role="status">
          <ShieldAlert className="size-4" />
        </div>
      </Tooltip>
    )
  }

  if (state.kind === 'keyLocked') {
    return <KeyLockedIcon fingerprint={state.fingerprint} />
  }

  // Every key waits for the person's decision, or for trust data from an earlier
  // version or another device. Nothing can be sent, so the header must not look
  // like a conversation without keys.
  if (state.kind === 'unsupported') {
    const pending = waitsOnlyForTrustData(state)
    const label = t(pending ? 'contacts.encryption.trustPendingTitle' : 'contacts.encryption.needsDecisionTitle')
    const colorClass = trustVisual('keyChanged').colorClass

    if (isGroup) {
      const peers = state.decisionPeers ?? []
      return (
        <div ref={containerRef} className="relative inline-flex items-center">
          <Tooltip content={label} position="bottom" disabled={open}>
            <button
              ref={menu.triggerRef}
              type="button"
              onClick={togglePopover}
              className={`${btnClass} ${colorClass} cursor-pointer`}
              aria-label={label}
              aria-expanded={open}
            >
              <ShieldAlert className="size-4" />
            </button>
          </Tooltip>
          {open && (
            <div
              ref={menu.menuRef}
              style={{ left: menu.position.x, top: menu.position.y }}
              className="fixed w-72 max-w-[calc(100vw-1rem)] rounded-lg fluux-popover z-50 py-2 overflow-hidden"
            >
              <div className="px-3 pb-1.5">
                <div className="text-sm font-medium text-fluux-yellow">{label}</div>
                <p className="text-xs text-fluux-muted mt-0.5">
                  {t('rooms.encryptionBlockedMembers', 'Some members cannot receive encrypted messages')}
                </p>
              </div>
              {peers.length > 0 && (
                <ul className="px-3 pb-1.5 space-y-1.5">
                  {peers.map((peer) => (
                    <li key={peer} className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-mono text-fluux-text truncate">{peer}</span>
                      {onReviewKeysClick && (
                        <button
                          type="button"
                          onClick={() => { setOpen(false); onReviewKeysClick(peer) }}
                          className="shrink-0 text-fluux-brand hover:underline"
                        >
                          {t('chat.encryption.heldKeys.review')}
                        </button>
                      )}
                    </li>
                  ))}
                </ul>
              )}
              {toggleError && (
                <p role="alert" className="px-3 py-1.5 text-xs text-fluux-error">{toggleError}</p>
              )}
              {onDisableClick && (
                <div className="mt-1 border-t border-[color:var(--fluux-surface-divider)] pt-1">
                  <button
                    type="button"
                    disabled={toggling}
                    className="flex w-full items-center gap-2.5 px-3 py-2 text-start text-sm text-fluux-text hover:bg-fluux-hover transition-colors disabled:opacity-50"
                    onClick={() => { void triggerDisable() }}
                  >
                    <ShieldOff className="size-4 flex-shrink-0 text-fluux-muted" />
                    {t('rooms.encryptionDisable', 'Disable OpenPGP encryption')}
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      )
    }

    const tooltip = (
      <div>
        <div>{label}</div>
        <div className="text-xs mt-0.5 opacity-75">
          {t(pending ? 'contacts.encryption.trustPendingDescription' : 'contacts.encryption.needsDecisionDescription')}
        </div>
      </div>
    )
    return (
      <Tooltip content={tooltip} position="bottom">
        {onReviewKeysClick ? (
          <button
            type="button"
            onClick={() => onReviewKeysClick()}
            className={`${btnClass} ${colorClass} cursor-pointer`}
            aria-label={label}
          >
            <ShieldAlert className="size-4" />
          </button>
        ) : (
          <div className={`${btnClass} ${colorClass}`} role="status" aria-label={label}>
            <ShieldAlert className="size-4" />
          </div>
        )}
      </Tooltip>
    )
  }

  if (state.kind === 'rejected') {
    const distrusted = !isGroup && state.distrusted === true
    const hasPluginDisabled = isGroup && state.reasons.some((r) => r.code === 'plugin-disabled')
    const hasRoomIneligible = isGroup && state.reasons.some((r) => r.code === 'room-ineligible')
    const hasMemberProblem = isGroup && state.reasons.some((r) => !!r.peer)
    const title = hasPluginDisabled
      ? t('rooms.encryptionUnavailablePluginTitle', 'OpenPGP encryption is off')
      : hasRoomIneligible
        ? t('rooms.encryptionUnavailableRoomTitle', 'Cannot enable OpenPGP in this room')
        : isGroup && hasMemberProblem
          ? t('rooms.encryptionBlockedMembers', 'Some members cannot receive encrypted messages')
          : t(distrusted ? 'contacts.encryption.distrustedTitle' : 'chat.encryption.rejectedTitle')
    const tooltipLabel = hasPluginDisabled
      ? t('rooms.encryptionUnavailablePluginDisabledTooltip', 'OpenPGP encryption is disabled')
      : hasRoomIneligible
        ? t('rooms.encryptionUnavailableRoomTooltip', 'OpenPGP encryption unavailable in this room')
        : isGroup && hasMemberProblem
          ? t('rooms.encryptionBlockedMembers', 'Some members cannot receive encrypted messages')
          : t(distrusted ? 'contacts.encryption.distrustedTitle' : 'chat.encryption.rejectedTooltip')
    return (
      <div ref={containerRef} className="relative inline-flex items-center">
        <Tooltip content={tooltipLabel} position="bottom" disabled={open}>
          <button
            ref={menu.triggerRef}
            type="button"
            onClick={togglePopover}
            className={`${btnClass} ${trustVisual('rejected').colorClass} cursor-pointer`}
            aria-label={isGroup ? title : t(distrusted ? 'contacts.encryption.distrustedTitle' : 'chat.encryption.rejected')}
            aria-expanded={open}
          >
            <ShieldX className="size-4" />
          </button>
        </Tooltip>
        {open && (
          <div
            ref={menu.menuRef}
            style={{ left: menu.position.x, top: menu.position.y }}
            className="fixed w-72 max-w-[calc(100vw-1rem)] rounded-lg fluux-popover z-50 py-2 overflow-hidden"
          >
            <div className="px-3">
              <div className="text-sm font-medium text-fluux-error mb-1.5">
                {title}
              </div>
              {distrusted ? (
                <p className="text-xs text-fluux-muted">{t('contacts.encryption.distrustedDescription')}</p>
              ) : (
                <ul className="space-y-1.5">
                  {state.reasons.map((r, i) => (
                    <li key={i} className="text-xs text-fluux-muted">
                      <span className="font-medium text-fluux-text">
                        {problemText(t, r)}
                      </span>
                      {(r.peer || r.detail) && (
                        <div className="flex items-center justify-between gap-2 mt-0.5">
                          <span className="block text-xs text-fluux-muted font-mono break-all">
                            {r.peer ?? r.detail}
                          </span>
                          {isGroup && r.peer && onReviewKeysClick && (
                            <button
                              type="button"
                              onClick={() => { setOpen(false); onReviewKeysClick(r.peer) }}
                              className="shrink-0 text-fluux-brand hover:underline"
                            >
                              {t('chat.encryption.heldKeys.review')}
                            </button>
                          )}
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              )}
              {toggleError && (
                <p role="alert" className="mt-1.5 text-xs text-fluux-error">{toggleError}</p>
              )}
            </div>
            {hasPluginDisabled && onOpenEncryptionSettings && (
              <div className="mt-2 border-t border-[color:var(--fluux-surface-divider)] pt-1">
                <button
                  type="button"
                  className="flex w-full items-center gap-2.5 px-3 py-2 text-start text-sm text-fluux-text hover:bg-fluux-hover transition-colors"
                  onClick={() => { setOpen(false); onOpenEncryptionSettings() }}
                >
                  <Settings className="size-4 flex-shrink-0 text-fluux-muted" />
                  {t('rooms.encryptionOpenSettings', 'Open Encryption Settings')}
                </button>
              </div>
            )}
            {hasRoomIneligible && onOpenRoomSettings && (
              <div className="mt-2 border-t border-[color:var(--fluux-surface-divider)] pt-1">
                <button
                  type="button"
                  className="flex w-full items-center gap-2.5 px-3 py-2 text-start text-sm text-fluux-text hover:bg-fluux-hover transition-colors"
                  onClick={() => { setOpen(false); onOpenRoomSettings() }}
                >
                  <Settings className="size-4 flex-shrink-0 text-fluux-muted" />
                  {t('rooms.encryptionOpenRoomSettings', 'Open Room Settings')}
                </button>
              </div>
            )}
            {isGroup && onDisableClick && (
              <div className="mt-2 border-t border-[color:var(--fluux-surface-divider)] pt-1">
                <button
                  type="button"
                  disabled={toggling}
                  className="flex w-full items-center gap-2.5 px-3 py-2 text-start text-sm text-fluux-text hover:bg-fluux-hover transition-colors disabled:opacity-50"
                  onClick={() => { void triggerDisable() }}
                >
                  <ShieldOff className="size-4 flex-shrink-0 text-fluux-muted" />
                  {t('rooms.encryptionDisable', 'Disable OpenPGP encryption')}
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    )
  }

  // roomUnavailable — OpenPGP is off globally, or the room does not meet
  // members-only + non-anonymous requirements. Keep the shield visible and
  // explain why (with direct Settings / Room Settings shortcuts when allowed).
  if (state.kind === 'roomUnavailable') {
    const isPluginDisabled = state.reason === 'plugin-disabled'
    const tooltipLabel = isPluginDisabled
      ? t('rooms.encryptionUnavailablePluginDisabledTooltip', 'OpenPGP encryption is disabled')
      : t('rooms.encryptionUnavailableRoomTooltip', 'OpenPGP encryption unavailable in this room')
    return (
      <div ref={containerRef} className="relative inline-flex items-center">
        <Tooltip content={tooltipLabel} position="bottom" disabled={open}>
          <button
            ref={menu.triggerRef}
            type="button"
            onClick={togglePopover}
            className={`${btnClass} text-fluux-muted hover:text-fluux-text cursor-pointer`}
            aria-label={tooltipLabel}
            aria-expanded={open}
          >
            <ShieldOff className="size-4" />
          </button>
        </Tooltip>
        {open && (
          <div
            ref={menu.menuRef}
            style={{ left: menu.position.x, top: menu.position.y }}
            className="fixed w-72 max-w-[calc(100vw-1rem)] rounded-lg fluux-popover z-50 py-2 overflow-hidden"
          >
            <div className="px-3">
              <div className="text-sm font-medium text-fluux-text mb-1">
                {isPluginDisabled
                  ? t('rooms.encryptionUnavailablePluginTitle', 'OpenPGP encryption is off')
                  : t('rooms.encryptionUnavailableRoomTitle', 'Cannot enable OpenPGP in this room')}
              </div>
              {isPluginDisabled ? (
                <p className="text-xs text-fluux-muted leading-relaxed">
                  {t('rooms.encryptionUnavailablePluginBody', 'Enable OpenPGP in Settings first to use end-to-end encryption in eligible rooms.')}
                </p>
              ) : state.isIrcGateway ? (
                <p className="text-xs text-fluux-muted leading-relaxed">
                  {t('rooms.encryptionUnavailableIrcBody', 'IRC bridge rooms do not support OpenPGP end-to-end encryption.')}
                </p>
              ) : (
                <>
                  <p className="text-xs text-fluux-muted leading-relaxed">
                    {t('rooms.encryptionUnavailableRoomBody', 'Room OpenPGP encryption requires a members-only, non-anonymous room so member real JIDs can be verified.')}
                  </p>
                  {(state.missingMembersOnly || state.missingNonAnonymous) && (
                    <ul className="mt-1.5 space-y-1 text-xs text-fluux-muted list-disc ps-4">
                      {state.missingMembersOnly && (
                        <li>{t('rooms.encryptionRequirementMembersOnly', 'Room is not set to members-only')}</li>
                      )}
                      {state.missingNonAnonymous && (
                        <li>{t('rooms.encryptionRequirementNonAnonymous', 'Room is semi-anonymous (real JIDs are hidden)')}</li>
                      )}
                    </ul>
                  )}
                  {!onOpenRoomSettings && (
                    <p className="mt-1.5 text-xs text-fluux-muted/80">
                      {t('rooms.encryptionUnavailableAskAdmin', 'Only room owners or admins can change room settings.')}
                    </p>
                  )}
                </>
              )}
            </div>
            {isPluginDisabled && onOpenEncryptionSettings && (
              <div className="mt-2 border-t border-[color:var(--fluux-surface-divider)] pt-1">
                <button
                  type="button"
                  className="flex w-full items-center gap-2.5 px-3 py-2 text-start text-sm text-fluux-text hover:bg-fluux-hover transition-colors"
                  onClick={() => { setOpen(false); onOpenEncryptionSettings() }}
                >
                  <Settings className="size-4 flex-shrink-0 text-fluux-muted" />
                  {t('rooms.encryptionOpenSettings', 'Open Encryption Settings')}
                </button>
              </div>
            )}
            {!isPluginDisabled && !state.isIrcGateway && onOpenRoomSettings && (
              <div className="mt-2 border-t border-[color:var(--fluux-surface-divider)] pt-1">
                <button
                  type="button"
                  className="flex w-full items-center gap-2.5 px-3 py-2 text-start text-sm text-fluux-text hover:bg-fluux-hover transition-colors"
                  onClick={() => { setOpen(false); onOpenRoomSettings() }}
                >
                  <Settings className="size-4 flex-shrink-0 text-fluux-muted" />
                  {t('rooms.encryptionOpenRoomSettings', 'Open Room Settings')}
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    )
  }

  // plaintextForced — open shield icon + popover to enable.
  if (state.kind === 'plaintextForced') {
    const enableLabel = isGroup
      ? (toggling
          ? t('rooms.encryptionCheckingMembers', 'Checking room members…')
          : t('rooms.encryptionEnable', 'Enable OpenPGP encryption'))
      : t('chat.encryption.enableEncryption')
    return (
      <div ref={containerRef} className="relative inline-flex items-center">
        <Tooltip content={t('chat.encryption.plaintextForcedTooltip')} position="bottom" disabled={open}>
          <button
            ref={menu.triggerRef}
            type="button"
            onClick={togglePopover}
            className={`${btnClass} text-fluux-muted hover:text-fluux-text cursor-pointer`}
            aria-label={t('chat.encryption.plaintextForced')}
            aria-expanded={open}
          >
            <ShieldOff className="size-4" />
          </button>
        </Tooltip>
        {open && (
          <div
            ref={menu.menuRef}
            style={{ left: menu.position.x, top: menu.position.y }}
            className="fixed w-64 max-w-[calc(100vw-1rem)] rounded-lg fluux-popover z-50 py-1 overflow-hidden"
          >
            {onEnableClick && (
              <button
                type="button"
                disabled={toggling}
                className="flex w-full items-center gap-2.5 px-3 py-2 text-start text-sm text-fluux-text hover:bg-fluux-hover transition-colors disabled:opacity-60"
                onClick={() => { void triggerEnable() }}
              >
                {toggling
                  ? <Loader2 className="size-4 flex-shrink-0 animate-spin text-fluux-muted" />
                  : <Shield className="size-4 flex-shrink-0 text-fluux-muted" />}
                {enableLabel}
              </button>
            )}
            {toggleError && (
              <p role="alert" className="px-3 py-1.5 text-xs text-fluux-error">{toggleError}</p>
            )}
          </div>
        )}
      </div>
    )
  }

  // encrypted — shield/lock icon + popover with key type/algorithm, verify (DM) or member summary (MUC) + disable.
  const verified = state.kind === 'encrypted' && state.trust === 'verified'
  const missingKeyPeers = isGroup && state.kind === 'encrypted' ? (state.missingKeyPeers ?? []) : []
  const hasMissingKeyPeers = missingKeyPeers.length > 0
  const Icon = verified ? ShieldCheck : Shield
  const colorClass = verified
    ? trustVisual('verified').colorClass
    : `${trustVisual('trusted').colorClass} hover:text-fluux-text`

  const keyTypeBadge =
    state.kind === 'encrypted'
      ? state.protocolId === 'openpgp' && state.isPostQuantum !== undefined && (!isGroup || state.isPostQuantum)
        ? {
            label: `OpenPGP · ${
              state.isPostQuantum
                ? t('settings.encryption.pqc.badgePostQuantum')
                : t('settings.encryption.pqc.badgeClassical')
            }`,
            pqc: state.isPostQuantum,
          }
        : {
            label: state.displayName,
            pqc: null as boolean | null,
          }
      : null
  const keyAlgorithm = state.kind === 'encrypted' ? state.keyAlgorithm : undefined

  const groupSummary = isGroup && state.kind === 'encrypted'
    ? (state.memberCount ?? 0) > 0
      ? (verified
          ? t('rooms.encryptionAllVerified', 'All {{count}} members verified', { count: state.memberCount })
          : t('rooms.encryptionMembersSummary', 'Encrypted to {{count}} members', { count: state.memberCount }))
      : hasMissingKeyPeers
        ? t('rooms.encryptionSelfOnlySummary', 'Encrypted to your own devices only')
        : null
    : null

  const tooltipContent = state.kind === 'encrypted' ? (
    <div>
      <div>{groupSummary ?? encryptionLabel(t, state, { withNewContact: !isGroup })}</div>
      {keyTypeBadge && (
        <div className="text-xs mt-0.5 opacity-90">{keyTypeBadge.label}</div>
      )}
      {keyAlgorithm && (
        <div className="font-mono text-[11px] mt-0.5 opacity-75">{keyAlgorithm}</div>
      )}
      {hasMissingKeyPeers && (
        <div className="text-xs mt-0.5 text-fluux-yellow">
          {t('rooms.encryptionPartialTooltip', '{{count}} member(s) without OpenPGP cannot read encrypted messages', { count: missingKeyPeers.length })}
        </div>
      )}
      {state.fingerprint && (
        <div className="font-mono text-xs mt-0.5 opacity-75">{formatFingerprint(state.fingerprint)}</div>
      )}
    </div>
  ) : null

  const ariaLabel = verified
    ? t('chat.encryption.encryptedTo', { name: peerName })
    : t('chat.verifyPeer.chipAriaLabel', { name: peerName })

  return (
    <div ref={containerRef} className="relative inline-flex items-center">
      <Tooltip content={tooltipContent} position="bottom" disabled={open}>
        <button
          ref={menu.triggerRef}
          type="button"
          onClick={togglePopover}
          className={`relative ${btnClass} ${colorClass} cursor-pointer`}
          aria-label={ariaLabel}
          aria-expanded={open}
        >
          <Icon className="size-4" />
          {hasMissingKeyPeers && (
            <span
              aria-hidden="true"
              className="absolute top-1 end-1 size-1.5 rounded-full bg-fluux-yellow ring-1 ring-fluux-chat"
            />
          )}
        </button>
      </Tooltip>
      {open && (
        <div
          ref={menu.menuRef}
          style={{ left: menu.position.x, top: menu.position.y }}
          className={`fixed ${hasMissingKeyPeers ? 'w-72' : 'w-64'} max-w-[calc(100vw-1rem)] rounded-lg fluux-popover z-50 py-1 overflow-hidden`}
        >
          {/* Key type + algorithm + fingerprint / group summary header */}
          <div className="px-3 py-2 text-xs text-fluux-muted border-b border-[color:var(--fluux-surface-divider)] space-y-1">
            <div className="flex items-center gap-1.5 flex-wrap">
              {keyTypeBadge && (
                <span
                  className={`text-[11px] font-medium px-1.5 py-0.5 rounded-full ${
                    keyTypeBadge.pqc === true
                      ? 'bg-fluux-green/15 text-fluux-green'
                      : keyTypeBadge.pqc === false
                        ? 'bg-fluux-yellow/15 text-fluux-yellow'
                        : 'bg-fluux-hover text-fluux-text'
                  }`}
                >
                  {keyTypeBadge.label}
                </span>
              )}
            </div>
            {keyAlgorithm && (
              <div className="font-mono text-[11px] text-fluux-muted break-all">{keyAlgorithm}</div>
            )}
            {isGroup ? (
              <>
                <div>{groupSummary ?? (state.kind === 'encrypted' ? encryptionLabel(t, state) : '')}</div>
                {hasMissingKeyPeers && (
                  <div className="mt-2 pt-2 border-t border-[color:var(--fluux-surface-divider)]">
                    <div className="flex items-center gap-1.5 text-fluux-yellow font-medium">
                      <ShieldAlert className="size-3.5 shrink-0" />
                      <span>{t('rooms.encryptionPartialPopoverTitle', 'Members without OpenPGP ({{count}})', { count: missingKeyPeers.length })}</span>
                    </div>
                    <p className="mt-0.5 text-[11px] text-fluux-muted leading-snug">
                      {t('rooms.encryptionPartialPopoverDesc', 'Encrypted messages are only sent to members with OpenPGP keys. These members cannot read them:')}
                    </p>
                    <ul className="mt-1 space-y-0.5 max-h-28 overflow-y-auto">
                      {missingKeyPeers.map((peer) => (
                        <li key={peer} className="font-mono text-[11px] text-fluux-text/80 truncate">{peer}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </>
            ) : (
              state.kind === 'encrypted' && state.fingerprint && (
                <code className="block font-mono text-[11px] text-fluux-text/85 break-all leading-snug">
                  {formatFingerprint(state.fingerprint)}
                </code>
              )
            )}
          </div>
          {!isGroup && onReviewKeysClick && (
            <button
              type="button"
              className="flex w-full items-center gap-2.5 px-3 py-2 text-start text-sm text-fluux-text hover:bg-fluux-hover transition-colors"
              onClick={() => { setOpen(false); onReviewKeysClick() }}
            >
              <Shield className="size-4 flex-shrink-0 text-fluux-muted" />
              {t('contacts.securityDetailsTitle')}
            </button>
          )}
          {!isGroup && onVerifyClick && (
            <button
              type="button"
              className="flex w-full items-center gap-2.5 px-3 py-2 text-start text-sm text-fluux-text hover:bg-fluux-hover transition-colors"
              onClick={() => { setOpen(false); onVerifyClick() }}
            >
              <ShieldCheck className={`size-4 flex-shrink-0 ${verified ? 'text-fluux-encryption' : 'text-fluux-muted'}`} />
              {verified
                ? t('chat.verifyPeer.menuViewVerified', { name: peerName })
                : t('chat.verifyPeer.dialogTitle', { name: peerName })}
            </button>
          )}
          {onDisableClick && (
            <button
              type="button"
              disabled={toggling}
              className="flex w-full items-center gap-2.5 px-3 py-2 text-start text-sm text-fluux-text hover:bg-fluux-hover transition-colors disabled:opacity-50"
              onClick={() => { void triggerDisable() }}
            >
              <ShieldOff className="size-4 flex-shrink-0 text-fluux-muted" />
              {isGroup
                ? t('rooms.encryptionDisable', 'Disable OpenPGP encryption')
                : t('chat.encryption.disableEncryption')}
            </button>
          )}
          {toggleError && (
            <p role="alert" className="px-3 py-1.5 text-xs text-fluux-error">{toggleError}</p>
          )}
        </div>
      )}
    </div>
  )
}
