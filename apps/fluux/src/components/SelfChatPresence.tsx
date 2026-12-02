// @scope.file app.components.self_chat_presence
// @hash sha256:975d164067c73378
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.hooks.use_presence sha256:c39054f1392d78fa
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Self-chat helpers and presentation primitives (useIsSelfChat, SelfChatAvatar, SelfChatStatus) for the local account's note-to-self conversation, deriving avatar and presence from the connection store and reporting offline whenever the XMPP session is not online.
import { getBareJid, usePresence } from '@fluux/sdk'
import { useConnectionStore } from '@fluux/sdk/react'
import { useTranslation } from 'react-i18next'
import { Avatar, type AvatarProps } from './Avatar'

export function useIsSelfChat(conversationJid: string | undefined): boolean {
  return useConnectionStore(({ jid }) => !!jid && getBareJid(jid) === conversationJid)
}

function useSelfPresence() {
  const { presenceStatus } = usePresence()
  const connected = useConnectionStore((state) => state.status === 'online')
  return connected ? presenceStatus : 'offline'
}

export function SelfChatAvatar(props: AvatarProps) {
  const presence = useSelfPresence()
  const ownAvatar = useConnectionStore((state) => state.ownAvatar)
  return <Avatar {...props} avatarUrl={ownAvatar ?? props.avatarUrl} presence={presence} />
}

export function SelfChatStatus() {
  const { t } = useTranslation()
  const presence = useSelfPresence()
  return <>{t(`presence.${presence}`)}</>
}
