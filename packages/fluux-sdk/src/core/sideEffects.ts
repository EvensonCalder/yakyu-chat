// @scope.file sdk.core.side_effects
// @hash sha256:aac57f0db68f4d25
// @ref default sdk.core.background_sync sha256:9bd0d3e5e1bc9210
// @ref default sdk.core.chat_side_effects sha256:6abfef842a8f9855
// @ref default sdk.core.conversation_sync_side_effects sha256:a18dc3e17d082964
// @ref default sdk.core.mds_side_effects sha256:6aab135e02414d34
// @ref default sdk.core.room_side_effects sha256:5bce91e59a05bc17
// @ref default sdk.core.saved_messages_side_effects sha256:54a3fa6ed21ccd02
// @ref default sdk.core.pinned_conversations_side_effects sha256:f01b3c4f92dba3e4
// Aggregate and wire all store-driven SDK side effects (chat, room, background sync, conversation sync, MDS, saved messages, and pinned conversations) under one setupStoreSideEffects() entrypoint and unified teardown callback. Re-exports individual setup helpers and options for targeted composition and testing.

/**
 * Side effects orchestrator.
 *
 * Wires up all store-based side effects (chat, room, background sync) for
 * XMPPClient.
 *
 * @packageDocumentation
 * @module Core/SideEffects
 */

import type { SideEffectHost } from './sideEffectHost'
import { setupChatSideEffects } from './chatSideEffects'
import { setupRoomSideEffects } from './roomSideEffects'
import { setupBackgroundSyncSideEffects } from './backgroundSync'
import { setupConversationSyncSideEffects } from './conversationSyncSideEffects'
import { setupMdsSideEffects } from './mdsSideEffects'
import { setupSavedMessagesSideEffects } from './savedMessagesSideEffects'
import { setupPinnedConversationsSideEffects } from './pinnedConversationsSideEffects'
import type { SideEffectsOptions } from './chatSideEffects'

// Re-export individual setup functions and types
export { setupChatSideEffects } from './chatSideEffects'
export type { SideEffectsOptions } from './chatSideEffects'
export { setupRoomSideEffects } from './roomSideEffects'
export { setupConversationSyncSideEffects } from './conversationSyncSideEffects'
export { setupMdsSideEffects } from './mdsSideEffects'
export { setupSavedMessagesSideEffects } from './savedMessagesSideEffects'
export { setupPinnedConversationsSideEffects } from './pinnedConversationsSideEffects'

/**
 * Sets up all store-based side effects for the SDK.
 *
 * This should be called once when the XMPPClient is created. It sets up
 * subscriptions that respond to state changes and trigger appropriate
 * side effects (loading cache, fetching history, etc.).
 *
 * @param client - The client driving these side effects
 * @param options - Configuration options
 * @returns Unsubscribe function to clean up all subscriptions
 *
 * @internal
 */
export function setupStoreSideEffects(
  client: SideEffectHost,
  options: SideEffectsOptions = {}
): () => void {
  const unsubscribeChat = setupChatSideEffects(client, options)
  const unsubscribeRoom = setupRoomSideEffects(client, options)
  const unsubscribeSync = setupBackgroundSyncSideEffects(client, options)
  const unsubscribeConversationSync = setupConversationSyncSideEffects(client, options)
  const unsubscribeMds = setupMdsSideEffects(client, options)
  const unsubscribeSaved = setupSavedMessagesSideEffects(client, options)
  const unsubscribePinned = setupPinnedConversationsSideEffects(client, options)

  return () => {
    unsubscribeChat()
    unsubscribeRoom()
    unsubscribeSync()
    unsubscribeConversationSync()
    unsubscribeMds()
    unsubscribeSaved()
    unsubscribePinned()
  }
}
