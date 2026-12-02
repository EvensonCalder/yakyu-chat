// @scope.file sdk.hooks.shared.can_read_account_cache
// @hash sha256:b7dbc0db2fb5db24
// Gate IndexedDB cache reads to prevent cross-account data leaks when an account scope has no active JID, allowing reads only when a JID is bound or the default single-account capture scope is active.

import { captureStorageScope, type StorageScope } from '../../utils/storageScope'

export function canReadAccountCache(captureScope: StorageScope['capture'], jid: string | null): boolean {
  return jid !== null || captureScope === captureStorageScope
}
