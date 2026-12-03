// @scope.file app.hooks.pending_attachment_drafts
// @hash sha256:f8f05a734aa1de2b
// Module-scoped LRU cache for per-conversation staged attachment drafts and object URL cleanup, kept free of platform/native imports so Vitest setup resets drafts without pre-evaluating native-photo mocks.

import type { PendingAttachment } from './usePendingAttachment'

export interface AttachmentDraftSlot {
  generation: number
  attachment: PendingAttachment | null
  urls: string[]
  original?: () => Promise<File>
}

const MAX_ATTACHMENT_DRAFTS = 20
export const attachmentDrafts = new Map<string, AttachmentDraftSlot>()

export function revokeDraftSlot(slot: AttachmentDraftSlot): number {
  for (const url of slot.urls) URL.revokeObjectURL(url)
  slot.urls = []
  slot.original = undefined
  slot.attachment = null
  slot.generation += 1
  return slot.generation
}

export function touchDraftSlot(key: string, slot: AttachmentDraftSlot): void {
  attachmentDrafts.delete(key)
  attachmentDrafts.set(key, slot)
  while (attachmentDrafts.size > MAX_ATTACHMENT_DRAFTS) {
    const oldestKey = attachmentDrafts.keys().next().value
    if (oldestKey === undefined || oldestKey === key) break
    const oldest = attachmentDrafts.get(oldestKey)
    if (oldest) revokeDraftSlot(oldest)
    attachmentDrafts.delete(oldestKey)
  }
}

/** Revoke and drop cached attachment drafts (all drafts, or those scoped to one account prefix). */
export function clearAttachmentDrafts(accountPrefix?: string): void {
  for (const [key, slot] of Array.from(attachmentDrafts.entries())) {
    if (accountPrefix === undefined || key.startsWith(`${accountPrefix}|`)) {
      revokeDraftSlot(slot)
      attachmentDrafts.delete(key)
    }
  }
}
