// @scope.file app.hooks.use_pending_attachment
// @hash sha256:0879a9b672624472
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default app.utils.native_photo sha256:15e268c4ef640c2e
// @ref default app.utils.photo_reduction sha256:f17de7788478198e
// Manages composer-staged file attachments, optional per-conversation attachment draft persistence across switches, and on-device iOS large-photo reduction without uploading before Send. Generation-tags async preparation and object URLs so superseded or cleared attachments are discarded and revoked without silently substituting originals on failure.

import { useCallback, useEffect, useRef, useState } from 'react'
import { platform } from '@/platform'
import { fitsUpload, preparePhoto, reduciblePhotoType, type PreparedPhoto } from '@/utils/photoReduction'
import { sharedPhoto, stagePhoto, type NativePhoto } from '@/utils/nativePhoto'
import type { ShareInbox, SharedItem } from '@/utils/shareInbox'

/** A large photo Fluux may reduce before sending (iOS, FLM-22). */
export interface PendingPhoto {
  /** The photo as received from the picker, the clipboard or the share extension; never modified. */
  name: string
  size: number
  /** Displayed dimensions of the received photo, once read. */
  width?: number
  height?: number
  status: 'preparing' | 'failed' | 'ready'
  /** Which representation Send uploads once ready. */
  mode: 'reduced' | 'original'
  /** The reduced copy, offered only when it saves enough and fits the server. */
  reduced?: { file: File; width: number; height: number }
  /** Why a prepared photo has no reduced copy to offer. */
  unchanged?: 'no-gain' | 'too-large'
  /** The server's size limit when the photo was prepared. */
  limit?: number
}

/** Pending attachment staged for sending (not yet sent) */
export interface PendingAttachment {
  /** What Send uploads. */
  file: File
  previewUrl?: string
  photo?: PendingPhoto
  // Note: attachment field is NOT included here - files are only uploaded when user clicks Send
  // This prevents accidental file uploads from drag-and-drop mistakes (privacy protection)
}

/** Send waits while a photo is prepared, after a failure until the user chooses, and while it is too large. */
export function photoBlocksSend(attachment: PendingAttachment | null | undefined, encrypted: boolean): boolean {
  const photo = attachment?.photo
  if (!photo) return false
  return photo.status !== 'ready' || !fitsUpload(attachment.file.size, photo.limit, encrypted)
}

interface AttachmentDraftSlot {
  generation: number
  attachment: PendingAttachment | null
  urls: string[]
  original?: () => Promise<File>
}

const MAX_ATTACHMENT_DRAFTS = 20
const attachmentDrafts = new Map<string, AttachmentDraftSlot>()

function revokeSlot(slot: AttachmentDraftSlot): number {
  for (const url of slot.urls) URL.revokeObjectURL(url)
  slot.urls = []
  slot.original = undefined
  slot.attachment = null
  slot.generation += 1
  return slot.generation
}

function touchDraftSlot(key: string, slot: AttachmentDraftSlot): void {
  attachmentDrafts.delete(key)
  attachmentDrafts.set(key, slot)
  while (attachmentDrafts.size > MAX_ATTACHMENT_DRAFTS) {
    const oldestKey = attachmentDrafts.keys().next().value
    if (oldestKey === undefined || oldestKey === key) break
    const oldest = attachmentDrafts.get(oldestKey)
    if (oldest) revokeSlot(oldest)
    attachmentDrafts.delete(oldestKey)
  }
}

/** Revoke and drop cached attachment drafts (all drafts, or those scoped to one account prefix). */
export function clearAttachmentDrafts(accountPrefix?: string): void {
  for (const [key, slot] of Array.from(attachmentDrafts.entries())) {
    if (accountPrefix === undefined || key.startsWith(`${accountPrefix}|`)) {
      revokeSlot(slot)
      attachmentDrafts.delete(key)
    }
  }
}

/**
 * The attachment staged in a composer, including the reduction of a large photo.
 *
 * When `draftKey` is provided (e.g. `${accountScope}|${kind}|${conversationId}`),
 * the staged attachment and its preview URL survive conversation switches and
 * view remounts until sent, explicitly removed, replaced, or evicted by LRU cap.
 *
 * Preparation, a change of representation, removal and cancellation stay on
 * the device: nothing is uploaded before Send. Off iOS a file is staged as it is.
 */
export function usePendingAttachment(limit: number | undefined, draftKey?: string) {
  const [trackedKey, setTrackedKey] = useState(draftKey)
  const [pendingAttachment, setPendingAttachment] = useState<PendingAttachment | null>(
    () => (draftKey ? attachmentDrafts.get(draftKey)?.attachment ?? null : null),
  )
  const mountedRef = useRef(true)
  useEffect(() => {
    mountedRef.current = true
    return () => { mountedRef.current = false }
  }, [])

  const activeKeyRef = useRef(draftKey)
  activeKeyRef.current = draftKey
  const ephemeralSlotRef = useRef<AttachmentDraftSlot>({ generation: 0, attachment: null, urls: [] })
  const limitRef = useRef(limit)
  limitRef.current = limit

  // Synchronously swap displayed attachment when switching conversations so the
  // previous conversation's thumbnail never flashes on the newly opened thread.
  if (trackedKey !== draftKey) {
    setTrackedKey(draftKey)
    setPendingAttachment(draftKey ? attachmentDrafts.get(draftKey)?.attachment ?? null : null)
  }

  const getSlot = useCallback((key: string | undefined): AttachmentDraftSlot => {
    if (!key) return ephemeralSlotRef.current
    let slot = attachmentDrafts.get(key)
    if (!slot) {
      slot = { generation: 0, attachment: null, urls: [] }
      touchDraftSlot(key, slot)
    }
    return slot
  }, [])

  const writeSlot = useCallback((key: string | undefined, slot: AttachmentDraftSlot, next: PendingAttachment | null) => {
    slot.attachment = next
    if (key) {
      if (next) touchDraftSlot(key, slot)
      else attachmentDrafts.delete(key)
    }
    if (mountedRef.current && activeKeyRef.current === key) {
      setPendingAttachment(next)
    }
  }, [])

  /** Ends the current attachment; results of its preparation that arrive later are ignored. */
  const release = useCallback((key: string | undefined = activeKeyRef.current) => {
    const slot = key ? attachmentDrafts.get(key) : ephemeralSlotRef.current
    if (!slot) {
      const fresh: AttachmentDraftSlot = { generation: 1, attachment: null, urls: [] }
      if (key) touchDraftSlot(key, fresh)
      return { slot: fresh, generation: fresh.generation }
    }
    const generation = revokeSlot(slot)
    if (key) attachmentDrafts.delete(key)
    return { slot, generation }
  }, [])

  // Ephemeral callers (no draftKey, e.g. ShareInbox) release URLs on unmount;
  // conversation-keyed drafts keep their object URLs alive across switches.
  useEffect(() => () => {
    if (!activeKeyRef.current) {
      revokeSlot(ephemeralSlotRef.current)
    }
  }, [])

  const preview = useCallback((slot: AttachmentDraftSlot, file: File) => {
    const url = URL.createObjectURL(file)
    slot.urls.push(url)
    return url
  }, [])

  const clear = useCallback(() => {
    const key = activeKeyRef.current
    release(key)
    setPendingAttachment(null)
  }, [release])

  const prepare = useCallback(async (
    key: string | undefined,
    slot: AttachmentDraftSlot,
    generation: number,
    received: File,
    open: () => Promise<NativePhoto>,
    original: () => Promise<File>,
    size = received.size,
  ) => {
    const live = () => slot.generation === generation
    slot.original = original
    const base = { name: received.name, size, limit: limitRef.current }
    // The received photo is not previewed: only its reduced copy is decoded at full size.
    writeSlot(key, slot, { file: received, photo: { ...base, status: 'preparing', mode: 'reduced' } })
    let prepared: PreparedPhoto
    try {
      const native = await open()
      try {
        prepared = await preparePhoto(received.name, size, native.source, base.limit)
      } finally {
        void native.done().catch(() => {})
      }
    } catch {
      // The original is never substituted silently: the user keeps it or removes the photo.
      if (live()) writeSlot(key, slot, { file: received, photo: { ...base, status: 'failed', mode: 'original' } })
      return
    }
    if (!live()) return
    if (prepared.kind === 'reduced') {
      const reduced = { file: prepared.file, ...prepared.reduced }
      writeSlot(key, slot, {
        file: prepared.file,
        previewUrl: preview(slot, prepared.file),
        photo: { ...base, ...prepared.source, status: 'ready', mode: 'reduced', reduced },
      })
      return
    }
    let file: File
    try {
      file = await original()
    } catch (error) {
      if (live()) writeSlot(key, slot, null)
      throw error
    }
    if (!live()) return
    writeSlot(key, slot, {
      file,
      previewUrl: preview(slot, file),
      photo: prepared.kind === 'skip' ? undefined : { ...base, ...prepared.source, status: 'ready', mode: 'original', unchanged: prepared.reason },
    })
  }, [preview, writeSlot])

  /** Stages a picked, pasted or dropped file. */
  const stage = useCallback((file: File) => {
    const key = activeKeyRef.current
    const { slot, generation } = release(key)
    if (!platform().reducesLargePhotos || !reduciblePhotoType(file)) {
      const media = file.type.startsWith('image/') || file.type.startsWith('video/')
      writeSlot(key, slot, { file, previewUrl: media ? preview(slot, file) : undefined })
      return
    }
    void prepare(key, slot, generation, file, () => stagePhoto(file), async () => file)
  }, [release, preview, prepare, writeSlot])

  /**
   * Stages an import of the share extension. A photo is prepared from the
   * import in place, so only the representation chosen is read into memory.
   * Rejects when the import's file cannot be read.
   */
  const stageShared = useCallback(async (item: SharedItem, api: ShareInbox) => {
    const key = activeKeyRef.current
    const { slot, generation } = release(key)
    writeSlot(key, slot, null)
    // An import carries the type the extension read, which the plugin's reader checks against the file.
    if (item.name === null || !platform().reducesLargePhotos || !reduciblePhotoType({ name: '', type: item.mime ?? '' })) {
      const file = await api.file(item)
      if (file && slot.generation === generation) {
        writeSlot(key, slot, { file, previewUrl: file.type.startsWith('image/') ? preview(slot, file) : undefined })
      }
      return
    }
    const received = new File([], item.name, { type: item.mime ?? '' })
    const original = async () => {
      const file = await api.file(item)
      if (!file) throw new Error('Missing shared file')
      return file
    }
    await prepare(key, slot, generation, received, async () => sharedPhoto(item.id), original, item.size)
  }, [release, preview, prepare, writeSlot])

  /** Switches between the reduced copy and the original, or keeps the original after a failure. */
  const choosePhoto = useCallback(async (mode: 'reduced' | 'original') => {
    const key = activeKeyRef.current
    const slot = getSlot(key)
    const current = slot.attachment
    const photo = current?.photo
    if (!current || !photo || photo.status === 'preparing' || (photo.status === 'ready' && photo.mode === mode)) return
    if (mode === 'reduced') {
      if (photo.reduced) writeSlot(key, slot, { ...current, file: photo.reduced.file, photo: { ...photo, mode } })
      return
    }
    const load = slot.original
    if (!load) return
    const generation = slot.generation
    writeSlot(key, slot, { ...current, photo: { ...photo, status: 'preparing', mode } })
    try {
      const file = await load()
      if (slot.generation !== generation) return
      slot.original = async () => file
      writeSlot(key, slot, { ...current, file, photo: { ...photo, status: 'ready', mode } })
    } catch (error) {
      if (slot.generation === generation) writeSlot(key, slot, current)
      throw error
    }
  }, [getSlot, writeSlot])

  return { pendingAttachment, stage, stageShared, choosePhoto, clear }
}
