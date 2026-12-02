// @scope.file app.utils.reply_encryption
// @hash sha256:eb7a9fd4ed9182e5
// Detect whether a message arrived end-to-end encrypted (decrypted, pending deferred decryption, or unsupported cipher) so reply-sending guards can strip quotes and prevent leaking encrypted content in cleartext replies.

import type { Message } from '@fluux/sdk'

/**
 * A message arrived end-to-end encrypted if it was successfully decrypted
 * (`securityContext` set), is still awaiting a deferred decrypt
 * (`encryptedPayload` set), or used an encryption protocol this client cannot
 * decrypt (`unsupportedEncryption` set). Used to decide whether quoting it in a
 * cleartext reply would leak the original — see Chat.sendMessage's strip guard.
 */
export function isEncryptedSource(
  message: Pick<Message, 'securityContext' | 'encryptedPayload' | 'unsupportedEncryption'>,
): boolean {
  return !!(message.securityContext || message.encryptedPayload || message.unsupportedEncryption)
}
