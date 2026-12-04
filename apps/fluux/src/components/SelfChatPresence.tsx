// @scope.file app.components.self_chat_presence
// @hash sha256:ac511834bfbc33a9
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.hooks.use_presence sha256:c39054f1392d78fa
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Self-chat helpers and presentation primitives (useIsSelfChat, useSelfContact, SelfChatAvatar, SelfChatStatus) for the local account's note-to-self conversation and self contact entry, deriving avatar, live presence, and connected devices (current session plus other ownResources) from the connection store and presence machine.
import { useMemo } from 'react'
import { getBareJid, getLocalPart, getResource, usePresence, type Contact, type ResourcePresence } from '@fluux/sdk'
import { useConnectionStore } from '@fluux/sdk/react'
import { useTranslation } from 'react-i18next'
import { platform } from '@/platform'
import { Avatar, type AvatarProps } from './Avatar'

export function useIsSelfChat(conversationJid: string | undefined): boolean {
  return useConnectionStore(({ jid }) => !!jid && getBareJid(jid) === conversationJid)
}

function useSelfPresence() {
  const { presenceStatus } = usePresence()
  const connected = useConnectionStore((state) => state.status === 'online')
  return connected ? presenceStatus : 'offline'
}

function currentDeviceClientName(): string {
  const shell = platform().shell
  if (shell === 'mobile') return 'Fluux Mobile'
  if (shell === 'web') return 'Fluux Web'
  return 'Yakyu Chat'
}

/**
 * Live Contact representation of the local account, combining live presence,
 * own avatar/nickname, the active session resource, and any other connected
 * devices from `connectionStore.ownResources`.
 */
export function useSelfContact(fallback?: Contact): Contact | null {
  const ownJid = useConnectionStore((s) => s.jid)
  const connected = useConnectionStore((s) => s.status === 'online')
  const ownAvatar = useConnectionStore((s) => s.ownAvatar)
  const ownNickname = useConnectionStore((s) => s.ownNickname)
  const ownResources = useConnectionStore((s) => s.ownResources)
  const { presenceStatus, presenceShow, statusMessage } = usePresence()

  return useMemo(() => {
    const bareJid = ownJid ? getBareJid(ownJid) : fallback?.jid ?? null
    if (!bareJid) return null

    const ownResource = ownJid ? getResource(ownJid) : null
    const resources = new Map<string, ResourcePresence>()
    if (connected) {
      if (ownResource) {
        resources.set(ownResource, {
          show: presenceShow ?? null,
          priority: 0,
          status: statusMessage ?? undefined,
          client: currentDeviceClientName(),
        })
      }
      if (ownResources) {
        for (const [resource, pres] of ownResources.entries()) {
          if (resource !== ownResource) {
            resources.set(resource, pres)
          }
        }
      }
    }

    return {
      ...fallback,
      jid: bareJid,
      name: ownNickname || fallback?.name || getLocalPart(bareJid),
      avatar: ownAvatar ?? fallback?.avatar,
      presence: connected ? presenceStatus : 'offline',
      statusMessage: connected ? (statusMessage ?? undefined) : undefined,
      subscription: fallback?.subscription ?? 'both',
      resources: resources.size > 0 ? resources : undefined,
    }
  }, [ownJid, connected, ownAvatar, ownNickname, ownResources, presenceStatus, presenceShow, statusMessage, fallback])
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
