// @scope.file openpgp.delete_own_key
// @hash sha256:4bfab258895da6c0
// Orchestrate the settings Delete key workflow inside an own-key-change guard so reconnects cannot republish the key mid-deletion. Retracts server PEP public keys (and optionally the secret-key backup) before erasing local key material and unregistering the plugin, preserving local state if network retraction fails.

/**
 * Delete our OpenPGP key, the Encryption settings "Delete key" flow.
 *
 * Extracted from the settings screen so the whole flow, not each of its
 * steps, can be tested against the plugin.
 */

/** The OpenPGP plugin calls this flow makes; a plugin may lack any of them. */
export interface OwnKeyDeletionPlugin {
  runOwnKeyChange?: <T>(flow: () => Promise<T>) => Promise<T>
  listDecryptOnlyKeys?: () => Promise<Array<{ fingerprint: string }>>
  retractPublicKeys?: () => Promise<void>
  retractSecretKeyBackup?: () => Promise<void>
  deleteIdentity?: () => Promise<void>
}

export interface DeleteOwnKeyOptions {
  /** Also withdraw the secret-key backup from the server. */
  deleteBackup: boolean
  /** Unregisters the plugin once the key is gone. */
  unregister: () => Promise<void>
}

/**
 * Order matters. Withdraw the key from the server first, while we still have
 * an XMPP session, so peers stop discovering it. If the withdrawal throws
 * (network, server rejected the IQ), the error reaches the caller and the
 * local key material stays intact, so the user can retry without being
 * stranded. Only then erase the key here and unregister the plugin.
 *
 * Safety invariant: `deleteOwnKey` is ONLY valid when no archived decrypt-only
 * keys exist. When archived keys exist, callers MUST use
 * `deletePrimaryKeyPromotingSecondary` so deleting the active primary key can
 * never collaterally wipe archived decrypt-only keys.
 *
 * The whole flow is one change of our own key (`runOwnKeyChange`): a
 * reconnect during any step, between the withdrawal and the erasure
 * included, does not publish the key again.
 */
export async function deleteOwnKey(
  plugin: OwnKeyDeletionPlugin,
  { deleteBackup, unregister }: DeleteOwnKeyOptions,
): Promise<void> {
  const flow = async () => {
    if (plugin.listDecryptOnlyKeys) {
      const archived = await plugin.listDecryptOnlyKeys().catch(() => [])
      if (archived.length > 0) {
        throw new Error(
          'Refusing full identity wipe while archived decrypt-only keys exist; delete only the primary key via deletePrimaryKeyPromotingSecondary',
        )
      }
    }
    if (plugin.retractPublicKeys) await plugin.retractPublicKeys()
    if (deleteBackup && plugin.retractSecretKeyBackup) await plugin.retractSecretKeyBackup()
    if (plugin.deleteIdentity) await plugin.deleteIdentity()
    await unregister()
  }
  if (plugin.runOwnKeyChange) await plugin.runOwnKeyChange(flow)
  else await flow()
}
