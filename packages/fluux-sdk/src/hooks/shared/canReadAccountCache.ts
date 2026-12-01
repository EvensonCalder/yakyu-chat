import { captureStorageScope, type StorageScope } from '../../utils/storageScope'

export function canReadAccountCache(captureScope: StorageScope['capture'], jid: string | null): boolean {
  return jid !== null || captureScope === captureStorageScope
}
