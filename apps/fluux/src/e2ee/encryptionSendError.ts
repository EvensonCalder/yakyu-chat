// @scope.file app.e2ee.encryption_send_error
// @hash sha256:9519589c7f0fbd3e
// @ref default app.encryption.conversation_state sha256:2a84b325a76f8c64
// @ref default sdk.core.e2ee.errors sha256:a61985abf09cb7c7
// Maps SDK and E2EE plugin send failures to localized toast keys and provides the shared `checkEncryptionBeforeSend` pre-send gate.
// Runs before HTTP Upload in ChatView, RoomView, and ShareInbox so locked or blocked conversations never upload orphaned attachments.

import { E2EEEncryptionRequiredError, isE2EEPluginError } from '@fluux/sdk'
import {
  encryptionSendBlock,
  type ConversationEncryptionState,
  type EncryptionSendBlockReason,
} from '@/hooks/useConversationEncryptionState'

/**
 * Map a thrown send error to an i18n key for a user-facing toast, or `null`
 * when the error is unrelated to encryption (the caller should log it).
 *
 * After the SDK stopped silently downgrading to plaintext, an outbound send
 * can reject with either `E2EEEncryptionRequiredError` (no usable encryption
 * for a peer that requires it) or a plugin `E2EEPluginError` (encryption was
 * attempted and failed). The user's typed message is preserved by the
 * composer, so the toast tells them why it did not send and what to do.
 */
export function encryptionSendErrorKey(err: unknown): string | null {
  if (err instanceof E2EEEncryptionRequiredError) {
    return 'chat.encryption.sendBlockedEncryptionRequired'
  }
  if (isE2EEPluginError(err)) {
    switch (err.code) {
      case 'room-attachment-unencrypted':
        return 'rooms.openPgpAttachmentRequired'
      case 'room-membership-changed':
        return 'rooms.openPgpMembershipChanged'
      case 'peer-keys-awaiting-decision':
        return 'chat.encryption.sendBlockedKeyChanged'
      case 'peer-keys-trust-pending':
        return 'chat.encryption.sendBlockedTrustPending'
      case 'peer-keys-distrusted':
        return 'chat.encryption.sendBlockedKeysDistrusted'
      case 'peer-key-missing':
        return 'chat.encryption.sendBlockedKeyMissing'
      case 'peer-keyset-incomplete':
        return 'chat.encryption.sendBlockedKeysetIncomplete'
      case 'plugin-disabled':
        return 'chat.encryption.sendBlockedPluginDisabled'
      case 'room-ineligible':
        return 'chat.encryption.sendBlockedRoomIneligible'
      case 'key-locked':
        return 'chat.encryption.sendBlockedKeyLocked'
      case 'own-key-conflict':
        return 'chat.encryption.sendBlockedKeyConflict'
      default:
        return 'chat.encryption.sendBlockedGeneric'
    }
  }
  return null
}

/** True when every key of the contact waits for the user's decision, so Review keys can unblock the send. */
export function isKeysAwaitingDecision(err: unknown): boolean {
  return isE2EEPluginError(err) && err.code === 'peer-keys-awaiting-decision'
}

export interface EncryptionSendGateResult {
  blocked: boolean
  /** Local private key is locked — caller should open UnlockEncryptionDialog. */
  needsUnlock?: boolean
  /** i18n key explaining the block when `blocked && !needsUnlock`. */
  errorKey?: string
  /** English fallback for `errorKey`. */
  fallback?: string
}

const SEND_BLOCK_MESSAGES: Record<EncryptionSendBlockReason, { key: string; fallback?: string }> = {
  distrusted: { key: 'chat.encryption.sendBlockedKeysDistrusted' },
  'trust-pending': { key: 'chat.encryption.sendBlockedTrustPending' },
  'awaiting-decision': { key: 'chat.encryption.sendBlockedKeyChanged' },
  'peer-key-missing': {
    key: 'chat.encryption.sendBlockedKeyMissing',
    fallback: 'No encryption key is available for a recipient.',
  },
  'peer-keyset-incomplete': {
    key: 'chat.encryption.sendBlockedKeysetIncomplete',
    fallback: 'Could not verify all encryption keys right now. Try again.',
  },
  'plugin-disabled': {
    key: 'chat.encryption.sendBlockedPluginDisabled',
    fallback: 'Enable OpenPGP in Settings to send messages in this encrypted room.',
  },
  'room-ineligible': {
    key: 'chat.encryption.sendBlockedRoomIneligible',
    fallback: 'This room must be members-only and disclose real addresses for OpenPGP.',
  },
}

/**
 * Shared pre-send gate for ChatView, RoomView, and ShareInbox.
 * Run before HTTP Upload so a locked or blocked conversation never uploads
 * an unencrypted or orphaned attachment.
 */
export function checkEncryptionBeforeSend(state: ConversationEncryptionState): EncryptionSendGateResult {
  if (state.kind === 'keyLocked') {
    return { blocked: true, needsUnlock: true }
  }
  if (state.kind === 'blocked') {
    return { blocked: true, errorKey: 'chat.encryption.sendBlockedKeyChanged' }
  }
  const reason = encryptionSendBlock(state)
  if (reason) {
    const msg = SEND_BLOCK_MESSAGES[reason]
    return { blocked: true, errorKey: msg.key, fallback: msg.fallback }
  }
  return { blocked: false }
}
