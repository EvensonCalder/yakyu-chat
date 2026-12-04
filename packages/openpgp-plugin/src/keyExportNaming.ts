// @scope.file openpgp.key_export_naming
// @hash sha256:3179153e36461acd
// Generate descriptive, cross-platform-safe filenames for exported OpenPGP key backups embedding the sanitized account bare JID. Strips path-unsafe characters and leading/trailing dots so external tools can distinguish per-account exports without emitting hidden files or traversal segments.

/**
 * Descriptive, cross-platform-safe filenames for exported OpenPGP key files.
 *
 * Embedding the account JID makes the file self-describing once it lands in an
 * external tool (gpg, OpenKeychain, Kleopatra) and stops exports for different
 * accounts from colliding on a generic `openpgp-private-key.asc`. The key's
 * own User ID is the bare `xmpp:user@domain` (XEP-0373 §8.5, no real name), so
 * the receiving tool has nothing human-friendly to name the file from — the
 * filename is the only place we can surface which account a key belongs to.
 */

/**
 * Build the suggested filename for an exported key backup.
 *
 * @param jid   the account bare JID the key belongs to
 * @returns e.g. `openpgp-backup-alice@example.org.asc`; falls back to
 *          `openpgp-backup.asc` when the JID sanitizes to nothing
 */
export function keyExportFilename(jid: string): string {
  const safeJid = sanitizeForFilename(jid)
  return safeJid ? `openpgp-backup-${safeJid}.asc` : 'openpgp-backup.asc'
}

/**
 * Build the suggested filename for exporting a single OpenPGP key (identified
 * by its fingerprint suffix) so per-key exports don't collide with each other
 * or with full account backups.
 */
export function singleKeyExportFilename(jid: string, fingerprint: string): string {
  const safeJid = sanitizeForFilename(jid)
  const shortFp = fingerprint.replace(/[^A-Fa-f0-9]/g, '').slice(-8).toUpperCase()
  const fpPart = shortFp ? `-${shortFp}` : ''
  return safeJid ? `openpgp-key-${safeJid}${fpPart}.asc` : `openpgp-key${fpPart}.asc`
}

/**
 * Reduce a JID to characters every major filesystem accepts. Letters, digits
 * and the readable JID punctuation (`. _ @ + -`) are kept; anything else
 * (notably `/`, `\`, `:` and resource separators) becomes `_`. Runs are
 * collapsed and leading/trailing separators trimmed so we never emit a hidden
 * file (`.foo`) or a `..` path segment.
 */
function sanitizeForFilename(jid: string): string {
  return jid
    .trim()
    .replace(/[^A-Za-z0-9._@+-]/g, '_')
    .replace(/_{2,}/g, '_')
    .replace(/^[_.]+|[_.]+$/g, '')
}
