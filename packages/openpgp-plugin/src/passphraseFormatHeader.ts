// @scope.file openpgp.passphrase_format_header
// @hash sha256:e9c1efd06945392c
// Read and inject the OpenKeychain-compatible Passphrase-Format ASCII-armor header on exported backup MESSAGE files so the importer can select the right passphrase input mask. Applied only to file exports since PEP/server backups dearmor to Base64.

/**
 * Read/write the `Passphrase-Format` ASCII-armor header on a Fluux backup
 * MESSAGE. The header key matches OpenKeychain's verbatim, so a single parser
 * reads both Fluux and OpenKeychain backups; the value tells the importing
 * side which passphrase input mask to show.
 *
 * The header is added only to the *file* export — never to the PEP/server
 * backup, which dearmors to Base64 and would strip it anyway.
 */
import { USE_BIP39_BACKUP_PASSPHRASE } from './passphraseGenerator'

/** Passphrase families Fluux itself generates (see passphraseGenerator). */
export type PassphraseFormat = 'xep0373' | 'bip39'

const HEADER_KEY = 'Passphrase-Format'
const MESSAGE_HEADER = '-----BEGIN PGP MESSAGE-----'

/** The format Fluux generates for backups. */
export function currentPassphraseFormat(): PassphraseFormat {
  return USE_BIP39_BACKUP_PASSPHRASE ? 'bip39' : 'xep0373'
}

/**
 * Insert a `Passphrase-Format: <format>` armor header into an armored OpenPGP
 * MESSAGE, immediately after the BEGIN line. Idempotent; a no-op if the input
 * is not a MESSAGE block.
 */
export function withPassphraseFormatHeader(
  armored: string,
  format: PassphraseFormat = currentPassphraseFormat(),
): string {
  if (new RegExp(`^${HEADER_KEY}:`, 'm').test(armored)) return armored
  const idx = armored.indexOf(MESSAGE_HEADER)
  if (idx === -1) return armored
  const insertAt = idx + MESSAGE_HEADER.length
  return `${armored.slice(0, insertAt)}\n${HEADER_KEY}: ${format}${armored.slice(insertAt)}`
}

/**
 * Return the `Passphrase-Format` header value, or null when absent. The token
 * (`-`, `:`, space) cannot occur in Base64 body lines, so scanning the whole
 * blob is safe. Tolerates a leading BOM/whitespace.
 */
export function parseArmorPassphraseFormat(armored: string): string | null {
  if (!armored) return null
  const match = armored.match(/^Passphrase-Format:[ \t]*(\S+)[ \t]*$/m)
  return match ? match[1] : null
}
