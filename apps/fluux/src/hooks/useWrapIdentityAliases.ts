// @scope.file app.hooks.use_wrap_identity_aliases
// @hash sha256:7237c637b454c883
// @ref default app.components.conversation.wrap_identity_aliases sha256:e1385625ddac78dd
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// Subscribes to chat and room message-list updates to promote code-block Wrap lines preferences across in-place message ID enrichments (archive/origin IDs) even when the message row is unmounted. Requires in-place enrichment proof so evicted-and-rehydrated lists never transfer wrap choices to look-alike messages.

import { useEffect } from 'react'
import { useSDKStores } from '@fluux/sdk'
import { inPlaceEnrichments } from '@/components/conversation/wrapIdentityAliases'
import { useWrappedCodeBlocksStore } from '@/stores/wrappedCodeBlocksStore'

type Lists = ReadonlyMap<string, readonly Parameters<typeof inPlaceEnrichments>[0][number][]>

/** Move wrap choices over every in-place enrichment between two versions of the message lists. */
export function carryWrapChoices(previous: Lists, next: Lists): void {
  if (previous === next) return
  const store = useWrappedCodeBlocksStore.getState()
  if (store.entries.length === 0) return
  for (const [scope, messages] of next) {
    const before = previous.get(scope)
    if (!before || before === messages) continue
    const wanted = new Set<string>()
    for (const entry of store.entries) if (entry.identity.scope === scope) wanted.add(entry.identity.id)
    if (wanted.size === 0) continue
    for (const [from, to] of inPlaceEnrichments(before, messages, wanted)) store.promote(from, to)
  }
}

/**
 * Keep a "Wrap lines" choice on a message whose row is not mounted (virtualized out, or in a
 * search view) when the store enriches it in place with archive or origin ids. Only that proof
 * moves a choice. A list that is evicted by a chat switch and hydrated afresh offers no proof
 * that a message is the same occurrence, so a choice whose message came back with new ids is
 * dropped rather than handed to a look-alike twin.
 */
export function useWrapIdentityAliases(): void {
  const { chat: chatStore, room: roomStore } = useSDKStores()
  useEffect(() => {
    const unsubscribeChats = chatStore.subscribe((state, previous) => carryWrapChoices(previous.messages, state.messages))
    const unsubscribeRooms = roomStore.subscribe((state, previous) => carryWrapChoices(previous.messages, state.messages))
    return () => {
      unsubscribeChats()
      unsubscribeRooms()
    }
  }, [chatStore, roomStore])
}
