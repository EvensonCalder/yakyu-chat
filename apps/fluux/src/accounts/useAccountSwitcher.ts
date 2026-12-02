// @scope.file app.accounts.use_account_switcher
// @hash sha256:ad42377f488df166
// React hook deriving the sidebar AccountSwitcher model (presence, nickname, avatar, and combined chat+room unread count) across all active AccountRuntimes.
// Coalesces bursty SDK store and presence updates into a 200 ms throttled refresh.

import { useEffect, useState } from 'react'
import { getLocalPart, type PresenceStatus } from '@fluux/sdk'
import type { AccountSwitcherModel, SignedInAccount } from '@/components/sidebar-components/AccountSwitcher'
import type { AccountRuntime } from './AccountRuntimeRegistry'
import { useAccountRuntime } from './AccountRuntimeContext'

function readRow({ account, client }: AccountRuntime): SignedInAccount[] {
  if (!account) return []
  const { chat, room, connection } = client.sdkStores
  const status = connection.getState()
  const { value, context } = client.presenceActor.getSnapshot()
  const presence: PresenceStatus = status.status !== 'online' ? 'offline'
    : typeof value === 'object' && (value.connected === 'autoAway' || value.connected === 'autoXa') ? 'away'
      : context.lastUserPreference
  let unreadCount = room.getState().totalUnreadCount()
  for (const meta of chat.getState().conversationMeta.values()) unreadCount += meta.unreadCount
  return [{
    jid: account.jid,
    name: status.ownNickname || getLocalPart(account.jid),
    avatarUrl: status.ownAvatar ?? undefined,
    presence,
    unreadCount,
  }]
}

export function useAccountSwitcher(): AccountSwitcherModel | undefined {
  const view = useAccountRuntime()
  const accounts = view?.accounts
  const [rows, setRows] = useState<SignedInAccount[]>(() => accounts?.flatMap(readRow) ?? [])

  useEffect(() => {
    if (!accounts) return
    let timer: ReturnType<typeof setTimeout> | undefined
    const refresh = () => {
      if (timer !== undefined) return
      timer = setTimeout(() => {
        timer = undefined
        setRows(accounts.flatMap(readRow))
      }, 200)
    }
    setRows(accounts.flatMap(readRow))
    const unsubscribes = accounts.flatMap(({ client }) => {
      const { chat, room, connection } = client.sdkStores
      const presence = client.presenceActor.subscribe(refresh)
      return [
        () => presence.unsubscribe(),
        chat.subscribe((state) => state.conversationMeta, refresh),
        room.subscribe((state) => state.roomMeta, refresh),
        room.subscribe((state) => state.roomEntities, refresh),
        connection.subscribe((state) => state.status, refresh),
        connection.subscribe((state) => state.ownAvatar, refresh),
        connection.subscribe((state) => state.ownNickname, refresh),
      ]
    })
    return () => {
      clearTimeout(timer)
      unsubscribes.forEach((unsubscribe) => unsubscribe())
    }
  }, [accounts])

  return view ? {
    accounts: rows,
    activeJid: view.runtime.account?.jid ?? '',
    onSwitch: view.registry.select,
    onAdd: view.registry.add,
  } : undefined
}
