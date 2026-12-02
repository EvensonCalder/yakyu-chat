// @scope.file app.components.self_chat_presence
// @hash sha256:3e3452a6c7b82532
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
