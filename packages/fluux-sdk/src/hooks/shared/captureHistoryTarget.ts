// @scope.file sdk.hooks.shared.capture_history_target
// @hash sha256:bb3bfca194039bc5
// Capture the active account storage scope and entity read-state generation at the start of an async history operation so in-flight pagination aborts cleanly if the account switches or the target is deleted and recreated.

import type { ReadStateGeneration } from '../../core/types/readStateGeneration'
import type { StorageScope } from '../../utils/storageScope'

export function captureHistoryTarget(
  id: string,
  captureScope: StorageScope['capture'],
  getTargetGeneration?: (id: string) => ReadStateGeneration,
): () => boolean {
  const scope = captureScope()
  const generation = getTargetGeneration?.(id)
  return () => {
    if (!scope.isCurrent()) return false
    const current = getTargetGeneration?.(id)
    return generation?.store === current?.store && generation?.entity === current?.entity
  }
}
