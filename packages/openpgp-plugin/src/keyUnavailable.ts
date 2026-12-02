// @scope.file openpgp.key_unavailable
// @hash sha256:78593fcfff6739b5
// Identify E2EEPluginError instances indicating the local secret key is locked or storage-unrecoverable rather than a genuine cryptographic failure. Prevents trust-state integrity checks from misreporting an unusable key as tampered storage.

import { E2EEPluginError } from '@fluux/sdk'

/**
 * True when an error means the local secret key was not usable (locked, or
 * unrecoverable / recovering) — as opposed to a genuine cryptographic failure.
 * Used to avoid mistaking "the key could not run" for "trust data was tampered".
 */
export function isSecretKeyUnavailableError(err: unknown): boolean {
  return (
    err instanceof E2EEPluginError &&
    (err.code === 'key-unrecoverable' || err.code === 'key-storage-unavailable' || err.code === 'key-locked')
  )
}
