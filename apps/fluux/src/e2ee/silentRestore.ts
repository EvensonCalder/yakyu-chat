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
// @hash sha256:29e6933a9bce34e4
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// @ref openpgp.cached_lease sha256:2a1ee05dfd7779e9 : Read the authenticated lease for the exact JID without renewing it.
// @ref openpgp.unlock_lease sha256:71b812c58d1281bd : Reflect the restored lease's persistence in settings.
// Unlock existing local material without extending the account's lease.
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
