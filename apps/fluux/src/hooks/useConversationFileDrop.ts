// @scope.file app.hooks.use_conversation_file_drop
// @hash sha256:e4e3d1626a580bd4
// @ref default app.utils.native_dropped_file sha256:b1172618dd5bb757
// @ref default app.utils.tauri_file_drop sha256:73540b927e5613ae
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// Handles files dropped onto sidebar conversation rows (both browser drops and Tauri native window drops) by selecting the target conversation and staging the file in the composer without uploading.
// Discards late async native file reads if a newer drop, navigation, account change, or unmount intervenes.
import { useCallback, useEffect, useRef } from 'react'
import { getBareJid, useSDKStores } from '@fluux/sdk'
import { useConversationFileDropStore } from '@/stores/conversationFileDropStore'
import { subscribeToConversationDrop, currentNativeDropSequence } from '@/utils/tauriFileDrop'
import { readNativeDroppedFile } from '@/utils/nativeDroppedFile'

/**
 * Drop of a file on a sidebar conversation: opens that conversation and hands
 * the file to its chat view, which stages it in the composer. Nothing is
 * uploaded or sent here; that only happens when the user presses Send.
 *
 * @param select Opens a conversation, as a click on its row does.
 * @returns The handler for a file dropped on a row (browser drops); desktop
 *   drops are received by the window and routed here by their position.
 */
export function useConversationFileDrop(select: (conversationId: string) => void) {
  const { chat: chatStore, captureAccountScope, connection } = useSDKStores()
  const selectRef = useRef(select)
  selectRef.current = select

  const dropFile = useCallback((conversationId: string, file: File) => {
    selectRef.current(conversationId)
    useConversationFileDropStore.getState().offer(conversationId, file, captureAccountScope().jid, chatStore)
  }, [captureAccountScope, chatStore])

  useEffect(() => {
    // A read that finishes late is dropped when a newer drop (on a row or on the
    // chat), another conversation selection, or this list going away came first.
    let mounted = true
    const unsubscribe = subscribeToConversationDrop((conversationId, paths) => {
      const drop = currentNativeDropSequence()
      // Latched: a request for another conversation cancels this read for good,
      // even when the user comes back to the original one before it finishes.
      // Repeated requests for the same conversation (route sync) do not cancel.
      let moved = false
      const stopWatchingChat = chatStore.subscribe((state, prev) => {
        if (state.activationTarget !== prev.activationTarget) moved = true
      })
      const stopWatchingAccount = connection.subscribe((state, prev) => {
        if (getBareJid(state.jid ?? '') !== getBareJid(prev.jid ?? '')) moved = true
      })
      const stopWatching = () => { stopWatchingChat(); stopWatchingAccount() }
      void readNativeDroppedFile(paths[0]).then(
        (file) => {
          stopWatching()
          if (!mounted || moved || drop !== currentNativeDropSequence()) return
          dropFile(conversationId, file)
        },
        (err) => {
          stopWatching()
          console.error('[useConversationFileDrop] Failed to read dropped file:', err)
        },
      )
    })
    return () => {
      mounted = false
      unsubscribe()
    }
  }, [chatStore, connection, dropFile])

  return dropFile
}
