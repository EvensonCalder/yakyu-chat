// @scope.file app.components.conversation.use_saved_message_action
// @hash sha256:566cd8b2eaf631eb
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// @ref default sdk.stores.saved_store sha256:5c3e77ca4891c35d
// @ref default sdk.utils.saved_message_builder sha256:7f077b587e708f24
// Per-row hook providing saved-state lookup, save/remove toggle with capacity-limit toast handling, and direct removal against the active account's saved store. Exposes onToggleSaved as undefined for unsaveable rows (pending, failed, deleted, private) so menus omit invalid actions.

import { useCallback } from 'react'
import { useTranslation } from 'react-i18next'
import {
  buildSavedMessage, canSaveMessage, findSavedEntry, useSDKStores,
  type BaseMessage, type Message, type RoomMessage,
} from '@fluux/sdk'
import { useConnectionStore, useSavedStore } from '@fluux/sdk/react'
import { useToastStore } from '@/stores/toastStore'

/**
 * Save / Remove from saved for one message row. `onToggleSaved` is undefined
 * for a message that cannot be saved (pending, failed, deleted, private), so
 * the menus offer nothing for it.
 */
export function useSavedMessageAction(message: BaseMessage) {
  const { saved: savedStore, connection: connectionStore } = useSDKStores()
  const jid = useConnectionStore((s) => s.jid) ?? ''
  const { t } = useTranslation()
  const addToast = useToastStore((s) => s.addToast)
  const row = message as Message | RoomMessage
  const savedEntry = useSavedStore((s) => Object.keys(s.entries).length === 0
    ? undefined
    : findSavedEntry(s.entries, buildSavedMessage(row, jid, 0)))
  const saveable = canSaveMessage(row)

  const toggle = useCallback(() => {
    const state = savedStore.getState()
    const jid = connectionStore.getState().jid ?? ''
    const entry = buildSavedMessage(row, jid)
    const existing = findSavedEntry(state.entries, entry)
    if (existing) { state.remove(existing.id); return }
    if (!state.save(entry)) addToast('error', t('saved.full', { count: state.limit ?? 0 }))
  }, [row, addToast, t, savedStore, connectionStore])

  const remove = useCallback(() => {
    const state = savedStore.getState()
    const entry = buildSavedMessage(row, connectionStore.getState().jid ?? '')
    const existing = findSavedEntry(state.entries, entry)
    if (existing) state.remove(existing.id)
  }, [row, savedStore, connectionStore])

  return {
    isSaved: !!savedEntry,
    onRemoveSaved: remove,
    onToggleSaved: savedEntry || saveable ? toggle : undefined,
  }
}
