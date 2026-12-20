// @scope.file sdk.core.types.pinned
// @hash sha256:db3c33f3197d8b74
// Define the wire-neutral PinnedConversation record pairing a bare conversation JID with its kind ('chat' | 'room').

/** One pinned conversation shortcut: a one-to-one chat or a room, by bare JID. */
export interface PinnedConversation {
  jid: string
  kind: 'chat' | 'room'
}
