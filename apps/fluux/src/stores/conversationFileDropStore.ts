// @scope.file app.stores.conversation_file_drop_store
// @hash sha256:2cb3a0b79d388060
// @ref default sdk.utils.storage_scope sha256:c427c4508b0b188c
// Transient handoff store carrying a file dropped onto a sidebar conversation across the conversation switch until the target composer stages it.
// Binds the offer to the originating account and auto-cancels via `chatStore` subscription if activation navigates elsewhere.

import { create } from 'zustand'
import { getStorageScopeJid, chatStore } from '@fluux/sdk'

/**
 * A file dropped on a sidebar conversation, waiting to be staged in that
 * conversation's composer.
 *
 * The drop switches conversations first, and the chat view clears its staged
 * attachment on every switch. So the file travels here: the chat view takes it
 * once the target conversation is the open one and stages it. Staging only
 * previews the file; nothing is uploaded until the user presses Send.
 */
export interface DroppedFile {
  conversationId: string
  file: File
  /** The account that was signed in when the file was dropped; another account never receives it. */
  account: string | null
}


interface ConversationFileDropState {
  pending: DroppedFile | null
  /** Call right after selecting the conversation. */
  offer: (conversationId: string, file: File, account?: string | null, owner?: typeof chatStore) => void
  /** Removes the offer if it is still the one given. */
  take: (offer: DroppedFile) => void
}

let stopWatching: (() => void) | undefined

export const useConversationFileDropStore = create<ConversationFileDropState>((set, get) => ({
  pending: null,
  offer: (conversationId, file, account = getStorageScopeJid(), owner = chatStore) => {
    stopWatching?.()
    const pending = { conversationId, file, account }
    stopWatching = owner.subscribe((state, previous) => {
      if (state.activationTarget !== previous.activationTarget && state.activationTarget !== conversationId) {
        get().take(pending)
      }
    })
    set({ pending })
  },
  take: (offer) => {
    if (get().pending !== offer) return
    stopWatching?.()
    stopWatching = undefined
    set({ pending: null })
  },
}))

