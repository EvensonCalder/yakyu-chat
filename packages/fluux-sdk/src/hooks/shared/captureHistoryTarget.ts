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
