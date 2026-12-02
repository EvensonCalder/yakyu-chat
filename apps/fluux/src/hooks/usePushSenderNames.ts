// @scope.file app.hooks.use_push_sender_names
// @hash sha256:db4f3a1740b126a8
// @ref default app.platform.apple.conversation_mirror sha256:296330c491347aa2
// @ref default app.platform.ios.notification_previews sha256:143c2dfdcf7af572
// @ref default app.platform.ios.notification_sounds sha256:95156e17ddf38ed4
// @ref default app.platform.ios.share_suggestions sha256:b52c3fc71fcdc100
// Synchronizes the mounted XMPP session's conversation metadata, notification sounds, share suggestions, and iOS notification previews with the Apple shared-container extensions.

import { useEffect } from 'react'
import type { XMPPClient } from '@fluux/sdk/core'
import { startIOSNotificationPreviews } from '@/platform/ios/notificationPreviews'
import { startIOSShareSuggestions } from '@/platform/ios/shareSuggestions'
import { startIOSNotificationSounds } from '@/platform/ios/notificationSounds'
import { startAppleConversationMirror } from '@/platform/apple/conversationMirror'

export { pushSenderNames, type PushSenderNames } from '@/platform/apple/conversationMirror'

/** Keeps the Apple shared-conversation mirror synchronized for the mounted session. */
export function usePushSenderNames(client?: XMPPClient): void {
  const stores = client?.sdkStores
  useEffect(() => startAppleConversationMirror(stores), [stores])
  useEffect(() => startIOSNotificationSounds(stores?.connection), [stores])
  useEffect(() => startIOSShareSuggestions(stores), [stores])
  useEffect(() => client ? startIOSNotificationPreviews(client) : undefined, [client])
}
