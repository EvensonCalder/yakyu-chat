// @scope.file app.components.member_list
// @hash sha256:7fb9c919bb9fec42
// @ref default app.utils.render_loop_detector sha256:dc25e0331103611e
// @ref default sdk.hooks.use_roster sha256:8b69631de20ba1a2
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Render the desktop groupchat right-hand member sidebar, gating store subscriptions so hidden 1:1 chats do not re-render on roster updates.

import { useTranslation } from 'react-i18next'
import { useRoster, type PresenceStatus } from '@fluux/sdk'
import { useChatStore, useConnectionStore } from '@fluux/sdk/react'
import { detectRenderLoop } from '@/utils/renderLoopDetector'
import { Avatar } from './Avatar'
import { UserInfoPopover } from './conversation/UserInfoPopover'

export function MemberList() {
  detectRenderLoop('MemberList')

  // Subscribe only to the visibility gate; message ingress must not render a hidden list.
  const activeConversationType = useChatStore((s) => s.activeConversationId
    ? s.conversationEntities.get(s.activeConversationId)?.type
    : undefined)
  if (activeConversationType !== 'groupchat') return null

  return <MemberListBody />
}

function MemberListBody() {
  const { t } = useTranslation()
  const { sortedContacts } = useRoster()
  const connectionStatus = useConnectionStore((s) => s.status)
  const forceOffline = connectionStatus !== 'online'

  // TODO: For MUC, this should show room participants, not the roster
  // For now, show roster contacts as a placeholder
  const online = sortedContacts.filter(c => (forceOffline ? 'offline' : c.presence) !== 'offline')
  const offline = sortedContacts.filter(c => (forceOffline ? 'offline' : c.presence) === 'offline')

  return (
    <aside className="w-60 bg-fluux-sidebar border-s border-[color:var(--fluux-surface-divider)] overflow-y-auto hidden lg:block">
      <div className="p-4">
        {online.length > 0 && (
          <MemberGroup
            title={`${t('presence.online')} — ${online.length}`}
            members={online.map(c => ({
              jid: c.jid,
              name: c.name,
              presence: forceOffline ? 'offline' : c.presence,
              status: c.statusMessage,
              avatar: c.avatar,
            }))}
          />
        )}

        {offline.length > 0 && (
          <MemberGroup
            title={`${t('presence.offline')} — ${offline.length}`}
            members={offline.map(c => ({
              jid: c.jid,
              name: c.name,
              presence: forceOffline ? 'offline' : c.presence,
              status: c.statusMessage,
              avatar: c.avatar,
            }))}
          />
        )}
      </div>
    </aside>
  )
}

interface Member {
  jid: string
  name: string
  presence: PresenceStatus
  status?: string
  avatar?: string
}

function MemberGroup({ title, members }: { title: string; members: Member[] }) {
  return (
    <div className="mb-6">
      <h3 className="text-xs font-semibold text-fluux-muted uppercase mb-2">
        {title}
      </h3>
      <div className="space-y-1">
        {members.map((member) => (
          <MemberItem key={member.jid} member={member} />
        ))}
      </div>
    </div>
  )
}

function MemberItem({ member }: { member: Member }) {
  return (
    <div className="flex items-center gap-3 px-2 py-1 rounded hover:bg-fluux-hover cursor-pointer">
      {/* Avatar */}
      <Avatar
        identifier={member.jid}
        name={member.name}
        avatarUrl={member.avatar}
        size="sm"
        presence={member.presence}
        presenceBorderColor="border-fluux-sidebar"
      />

      {/* Info */}
      <div className="flex-1 min-w-0">
        <UserInfoPopover jid={member.jid}>
          <p className="text-sm font-medium text-fluux-text truncate">
            {member.name}
          </p>
        </UserInfoPopover>
        {member.status && (
          <p className="text-xs text-fluux-muted truncate">
            {member.status}
          </p>
        )}
      </div>
    </div>
  )
}
