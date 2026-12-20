// @scope.file app.hooks.use_pinned_conversations
// @hash sha256:ee5bfd29851a5d14
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.stores.pinned_store sha256:7d10fe7885571bb7
// @ref default sdk.react.store_hooks sha256:02e5f8f6ede323b6
// Provide multi-account pin/unpin actions (`toggleConversationPin`, `usePinAction`) for sidebar row menus, conversation headers, and Alt+P shortcuts. Validates bare JID addresses (allowing domain-only JIDs for 1:1 service chats while requiring a localpart for rooms) and enforces one slot per bare JID across kinds.

import { useCallback } from 'react'
import { useTranslation } from 'react-i18next'
import { pinnedStore as defaultPinnedStore, type PinnedConversation, type useSDKStores } from '@fluux/sdk'
import { parseJid } from '@fluux/sdk/core'
import { usePinnedStore } from '@fluux/sdk/react'

type PinnedStoreInstance = ReturnType<typeof useSDKStores>['pinned']

function getPinJid(jid: string, kind: PinnedConversation['kind']): string {
  const { bare, local, domain } = parseJid(jid)
  if (!local || /\s/.test(bare)) return ''
  if (bare.includes('@')) return domain && !domain.includes('@') ? bare : ''
  // XMPP services can send direct messages from a domain-only JID; a MUC needs a room name.
  return kind === 'chat' ? bare : ''
}

/** Pin the conversation, or unpin it when it is pinned. */
export function toggleConversationPin(
  jid: string,
  kind: PinnedConversation['kind'],
  store: PinnedStoreInstance = defaultPinnedStore,
): void {
  const bare = getPinJid(jid, kind)
  if (!bare) return
  const state = store.getState()
  const pin = state.pins.find((p) => p.jid === bare)
  if (!pin) state.pin(bare, kind)
  else if (pin.kind === kind) state.unpin(bare)
}

export interface PinAction {
  pinned: boolean
  label: string
  toggle: () => void
}

/** Sidebar and header menus use the active account's pins store. */
export function usePinAction(jid: string, kind: PinnedConversation['kind']): PinAction | null {
  const { t } = useTranslation()
  const bare = getPinJid(jid, kind)
  const pinnedKind = usePinnedStore((s) => s.pins.find((p) => p.jid === bare)?.kind)
  const pin = usePinnedStore((s) => s.pin)
  const unpin = usePinnedStore((s) => s.unpin)
  const toggle = useCallback(() => {
    if (!bare) return
    if (!pinnedKind) pin?.(bare, kind)
    else if (pinnedKind === kind) unpin?.(bare)
  }, [bare, kind, pinnedKind, pin, unpin])
  // The account list has only one slot per bare address, not one per kind.
  if (!bare || (pinnedKind && pinnedKind !== kind)) return null
  const pinned = pinnedKind === kind
  const label = kind === 'chat'
    ? (pinned ? t('pins.unpinChat') : t('pins.pinChat'))
    : (pinned ? t('pins.unpinRoom') : t('pins.pinRoom'))
  return { pinned, label, toggle }
}
