# Multi-account architecture

The account switcher changes which client the UI displays. It does not disconnect
the old client or connect the new one. Active and background clients continue to
receive XMPP messages independently.

## Ownership

- `AccountRuntimeRegistry` owns sign-in, startup restore, account selection,
  browser tab claims and logout. The account directory contains bare JIDs, server
  and resource preferences, never passwords. A tab session or the native keychain
  holds reconnect credentials under the corresponding JID.
- Each `XMPPClient({ account })` owns its SDK stores, connection, encryption
  manager and storage scope. Async work captures its storage generation instead
  of looking up the foreground JID when it finishes. The standalone SDK stores
  are retained for integrators, not used by the production account registry.
- `AccountRuntimeRoot` supplies the selected client to React and remembers the
  route for that account. Contact lists, rooms, messages, profile, privacy and
  admin access come from that client. Theme, language and the app updater stay
  shared. Notifications carry the owning account wherever the platform supplies
  enough information to identify it.
- Logout blocks reconnection before any cleanup, retires the account client,
  then optionally erases that account's local copies. It does not erase server
  history. Export or back up OpenPGP identities separately when migrating devices.

## Platform boundaries

An OpenPGP Web unlock belongs to one account and browser profile. The default
lease expires after 24 hours even while the app is running. A trusted-browser
lease is opt-in. The client can silently reopen an existing key using a valid
cached lease; a passkey assertion or a new-key decision still requires user
interaction on the foreground account.

A browser service worker has a single Web Push subscription. Accounts with
different VAPID keys cannot share it; the app reports the conflict rather than
replacing another account's subscription. An Apple notification with no verified
recipient does not open a conversation when more than one account is present.

## Verification

The [Meta-lang contract](yakyu/engineering/architecture-contracts.md#account-ownership)
governs the lifecycle. Use `mela check --strict` after changing its implementations
and `mela context --depth 2 spec.account_runtime` to see the linked scopes.

`e2e/playwright.accounts-live.config.ts` exercises the built app with a local
ejabberd fixture. Its cases cover simultaneous delivery, switch without reconnect,
background reconnect, account-specific permissions, history restore and one-account
logout. The optional `FLUUX_ACCOUNT_PGP_FIXTURE` scenario requires two fresh
throwaway JIDs with PEP and tests cross-account encryption after a browser reload.
The SDK's `accountIdentity.live.test.ts` also checks history and same-room
membership with two full clients.
