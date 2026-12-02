// @scope.file app.components.sidebar_components.message_requests_banner
// @hash sha256:130cf2781ce1068e
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.hooks.use_blocking sha256:3dadfb7d84e6354a
// @ref default sdk.hooks.use_events sha256:bccd4e72aee7cc41
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Display pending stranger message requests above the conversation list and coordinate accept, ignore, and block actions while closing any open read-only preview for the acted-upon JID.
import { useTranslation } from 'react-i18next'
import { useEvents, useBlocking, getBareJid } from '@fluux/sdk'
import { useChatStore } from '@fluux/sdk/react'
import { useRouteSync } from '@/hooks'
import { useMessageRequestPreviewStore, messageRequestPreviewStore } from '@/stores/messageRequestPreviewStore'
import { StrangerMessageItem } from './StrangerMessageItem'

export function MessageRequestsBanner() {
  const { t } = useTranslation()
  const { strangerConversations, acceptStranger, ignoreStranger } = useEvents()
  const { blockJid } = useBlocking()
  const setActiveConversation = useChatStore((s) => s.setActiveConversation)
  const { navigateToMessages } = useRouteSync()
  const setPreviewJid = useMessageRequestPreviewStore((s) => s.setPreviewJid)

  const jids = Object.keys(strangerConversations)
  if (jids.length === 0) return null

  // Acting on a request from the sidebar closes an open preview of that stranger.
  const clearPreviewIf = (jid: string) => {
    if (messageRequestPreviewStore.getState().previewJid === jid) setPreviewJid(null)
  }

  const handleAccept = async (jid: string) => {
    await acceptStranger(jid)
    clearPreviewIf(jid)
    const bareJid = getBareJid(jid)
    void setActiveConversation(bareJid)
    navigateToMessages(bareJid)
  }
  const handleIgnore = (jid: string) => {
    ignoreStranger(jid)
    clearPreviewIf(jid)
  }
  const handleBlock = async (jid: string) => {
    await ignoreStranger(jid)
    await blockJid(jid)
    clearPreviewIf(jid)
  }

  return (
    <div className="px-2 pt-2 mb-1">
      <h3 className="text-xs font-semibold text-fluux-muted uppercase px-2 mb-2">
        {t('conversations.messageRequestsHeading')} · {jids.length}
      </h3>
      <div className="space-y-0.5">
        {jids.map((jid) => (
          <StrangerMessageItem
            key={jid}
            jid={jid}
            messages={strangerConversations[jid]}
            onSelect={setPreviewJid}
            onAccept={() => handleAccept(jid)}
            onIgnore={() => handleIgnore(jid)}
            onBlock={() => handleBlock(jid)}
          />
        ))}
      </div>
    </div>
  )
}
