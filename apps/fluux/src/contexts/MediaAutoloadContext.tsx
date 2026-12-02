// @scope.file app.contexts.media_autoload_context
// @hash sha256:7823934e328de8e2
// React context controlling whether media attachments and link previews auto-fetch on render within a conversation subtree.
// Defaults to `true` outside a provider so standalone views and unit tests keep auto-loading.

import { createContext, useContext, type ReactNode } from 'react'

/**
 * Whether media (images, video, audio, text previews, link-preview images)
 * should auto-fetch on render in the current conversation subtree.
 *
 * Defaults to `true` (today's behaviour) when no provider is present, so
 * components rendered outside a conversation view (e.g. SearchContextView,
 * unit tests) keep auto-loading. RoomView/ChatView wrap their message list
 * with a computed value.
 */
const MediaAutoloadContext = createContext<boolean>(true)

export function MediaAutoloadProvider({ autoLoad, children }: { autoLoad: boolean; children: ReactNode }) {
  return <MediaAutoloadContext.Provider value={autoLoad}>{children}</MediaAutoloadContext.Provider>
}

export function useMediaAutoload(): boolean {
  return useContext(MediaAutoloadContext)
}
