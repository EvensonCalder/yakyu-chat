// @scope.file app.hooks.use_link_preview
// @hash sha256:7e61c3d8968ab53b
// @ref default app.utils.link_preview sha256:c2efdf9255a1ce56
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.hooks.use_xmpp sha256:76968f310001964f
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// Extracts the first non-image URL from a sent message, fetches OpenGraph metadata via the native/backend helper, and publishes it as an XMPP message fastening.
// Guards async completion against account switches or store replacement so previews are never attached to the wrong account.
/**
 * useLinkPreview hook - Detects URLs and fetches link previews
 *
 * Automatically detects URLs in sent messages and fetches OG metadata
 * using the Tauri backend, then sends a fastening with the preview.
 */

import { useState, useCallback, useRef } from 'react'
import { getBareJid, useSDKStores, useXMPP } from '@fluux/sdk'
import { fetchUrlMetadata, extractFirstUrl, isImageUrl } from '@/utils/linkPreview'
import type { LinkPreview, ChatMessageTarget } from '@fluux/sdk'
import i18n from 'i18next'

interface LinkPreviewState {
  isFetching: boolean
  error: string | null
}

export function useLinkPreview() {
  // Get client from context for methods (avoiding useConnection's 12+ subscriptions)
  const { client } = useXMPP()
  const stores = useSDKStores()
  const { chat: chatStore, connection } = stores
  const active = useRef(stores)
  active.current = stores
  const [state, setState] = useState<LinkPreviewState>({
    isFetching: false,
    error: null,
  })

  /**
   * Process a sent message for link previews.
   * If a URL is found, fetches metadata and sends a fastening.
   *
   * @param messageId - Sent message reference or selected identity; see {@link ChatMessageTarget}
   * @param body - The message body to scan for URLs
   * @param to - The conversation JID
   */
  const processMessageForLinkPreview = useCallback(async (
    messageId: ChatMessageTarget,
    body: string,
    to: string,
  ): Promise<void> => {
    const account = getBareJid(connection.getState().jid ?? '')
    const current = () => active.current === stores && getBareJid(connection.getState().jid ?? '') === account
    if (!account || !current()) return
    const target = chatStore.getState().getMessage(to, messageId) ?? messageId
    // Extract first URL from message
    const url = extractFirstUrl(body)
    if (!url) return

    // Skip image URLs - they're displayed inline, not as link previews
    if (isImageUrl(url)) return

    setState({ isFetching: true, error: null })

    try {
      // Fetch URL metadata using Tauri backend
      const metadata = await fetchUrlMetadata(url)
      if (!current()) return
      if (!metadata) {
        setState({ isFetching: false, error: null })
        return
      }

      // Convert to LinkPreview format
      const preview: LinkPreview = {
        url: metadata.url,
        ...(metadata.title && { title: metadata.title }),
        ...(metadata.description && { description: metadata.description }),
        ...(metadata.image && { image: metadata.image }),
        ...(metadata.site_name && { siteName: metadata.site_name }),
      }

      // Send the fastening with link preview
      await client.messages.sendLinkPreview(to, target, preview)

      if (current()) setState({ isFetching: false, error: null })
    } catch (err) {
      if (!current()) return
      console.error('Failed to fetch link preview:', err)
      setState({
        isFetching: false,
        error: err instanceof Error ? err.message : i18n.t('preview.fetchFailed'),
      })
    }
  }, [client, stores, chatStore, connection])

  return {
    ...state,
    processMessageForLinkPreview,
  }
}
