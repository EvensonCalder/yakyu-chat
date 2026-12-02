// @scope.file app.stores.message_request_preview_store
// @hash sha256:76e190a37db65542
// Transient Zustand store holding the stranger JID currently displayed in the read-only message-request preview pane.
// Decouples the sidebar conversation list from `ChatLayout` without threading preview callbacks.

import { create } from 'zustand'

/**
 * Transient selection for the read-only "message request" preview shown in the
 * main content pane. Mirrors the search/activity preview-state pattern so the
 * (prop-less) sidebar list can set it directly and ChatLayout can read it
 * without threading a callback through ConversationList.
 */
interface MessageRequestPreviewState {
  /** JID of the stranger whose message thread is being previewed, or null. */
  previewJid: string | null
  setPreviewJid: (jid: string | null) => void
}

export const useMessageRequestPreviewStore = create<MessageRequestPreviewState>((set) => ({
  previewJid: null,
  setPreviewJid: (jid) => set({ previewJid: jid }),
}))

/** Vanilla store handle for non-React reads/writes. */
export const messageRequestPreviewStore = useMessageRequestPreviewStore
