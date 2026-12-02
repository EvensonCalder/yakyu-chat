// @scope.file app.e2ee.silent_restore
// @hash sha256:ba7e12f373e194ee
// @ref default app.openpgp.cached_unlock sha256:0017bcf0a6f872bc
// Web silent-restore coordinator that attempts to unlock an existing local OpenPGP key from a cached lease before falling back to the interactive unlock dialog.
// Extracted from `App` so lease-preserving unlock and retryable-error handling remain unit-testable in isolation.

/**
 * Web silent-restore for the OpenPGP session passphrase.
 *
 * A remembered unlock opens an existing local key without renewing its deadline.
 * If it cannot open that key, recovery still requires user interaction.
 *
 * Extracted from the App connect handler so the branch logic is unit-testable
 * without rendering the whole app.
 */
import { loadCachedUnlock, clearCachedPassphrase, webPassphraseSession } from '@fluux/openpgp-plugin'
import { isE2EEPluginError } from '@fluux/sdk'

const retryableServerErrors = new Set(['timeout', 'server-unreachable', 'server-error'])

interface UnlockCapablePlugin {
  unlock?: (passphrase: string, expiresAt?: number | null, localOnly?: boolean) => Promise<{ recovered: boolean }>
}

export type LookupUnlockPlugin = () => UnlockCapablePlugin | null | undefined

export interface AttemptCachedUnlockOptions {
  /** Bare JID of the just-connected account (null if unavailable). */
  accountJid: string | null
  /** Resolves the OpenPGP plugin, or null/undefined if not registered. */
  getUnlockPlugin: LookupUnlockPlugin
  /** Opens the interactive unlock dialog (the fallback). */
  openDialog: () => void
}

export async function attemptCachedUnlockOrPrompt({
  accountJid,
  getUnlockPlugin,
  openDialog,
}: AttemptCachedUnlockOptions): Promise<void> {
  if (!accountJid || !(await tryCachedUnlock(accountJid, getUnlockPlugin))) openDialog()
}

// @scope app.openpgp.cached_unlock
// @hash sha256:0017bcf0a6f872bc
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// @implements spec.openpgp_unlock sha256:184d69f9b5ca3872
// @ref openpgp.cached_lease sha256:7afc266fb2f97f96 : Read the authenticated lease for the exact JID without renewing it.
// @ref openpgp.unlock_lease sha256:b5f56ed110305946 : Reflect the restored lease's persistence in settings.
// @ref default openpgp.web_passphrase_cache sha256:95500b0e4384707c
// @ref default sdk.core.e2ee.errors sha256:a61985abf09cb7c7
// Unlock existing local material without extending the account's lease; clear cached credentials on non-retryable failures.
export async function tryCachedUnlock(
  accountJid: string,
  getUnlockPlugin: LookupUnlockPlugin,
): Promise<boolean> {
  const cached = await loadCachedUnlock(accountJid)
  if (!cached) return false
  const plugin = getUnlockPlugin()
  if (!plugin?.unlock) return false
  try {
    await plugin.unlock(cached.passphrase, cached.expiresAt, true)
    const session = webPassphraseSession(accountJid)
    const lease = session.get()
    if (lease?.passphrase === cached.passphrase && lease.expiresAt === cached.expiresAt) {
      session.updatePolicy(lease, cached.expiresAt, true)
    }
    return true
  } catch (error) {
    const retryableServerFailure = isE2EEPluginError(error)
      && error.kind === 'transient'
      && retryableServerErrors.has(error.code)
    if (!retryableServerFailure && getUnlockPlugin()) await clearCachedPassphrase(accountJid)
    return false
  }
}
