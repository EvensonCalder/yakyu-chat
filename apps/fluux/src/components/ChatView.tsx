// @scope.file app.components.chat_view
// @hash sha256:4cbad474abb28bdf
// @ref default app.commands.registry sha256:eaf0a3ecf8a523ea
// @ref default app.components.conversation.message_action_capabilities sha256:d0b9cdf27ed71398
// @ref default app.components.conversation.message_multi_select_context sha256:021339ff885c4869
// @ref default app.components.conversation.multi_select_action_bar sha256:e5b15e9cb0fa5cd9
// @ref default app.components.conversation.message_row_identity sha256:22f9515f8f8a7e1c
// @ref default app.e2ee.encryption_send_error sha256:9519589c7f0fbd3e
// @ref default app.encryption.conversation_state sha256:2a84b325a76f8c64
// @ref default app.hooks.use_conversation_thread sha256:4eaf3a03b99eb175
// @ref default app.hooks.use_draft_resume_target sha256:33d1063977d615ae
// @ref default app.hooks.use_slash_commands sha256:ae7a5468575547c4
// @ref default app.platform.ios.haptics sha256:bc1e7c7ac1d52018
// @ref default app.platform.ios.share_suggestions sha256:b52c3fc71fcdc100
// @ref default app.utils.copy_message_body sha256:989c9103a617269f
// @ref default app.utils.date_format sha256:1542069d6453934c
// @ref default app.utils.forward_message sha256:3994a709bdfa4668
// @ref default app.utils.media_autoload sha256:254bbefd46b34346
// @ref default app.utils.pending_sends sha256:459b313f8369146a
// @ref default app.utils.render_loop_detector sha256:dc25e0331103611e
// @ref default app.utils.reply_encryption sha256:eb7a9fd4ed9182e5
// @ref default app.utils.sender_color sha256:e92ba6e7aee04035
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.modules.profile sha256:df7b5006c222ee0b
// @ref default sdk.core.poll sha256:0cb1d9817be7a8f6
// @ref default sdk.e2ee.manager sha256:15de94aa550e19ae
// @ref default sdk.hooks.use_blocking sha256:3dadfb7d84e6354a
// @ref default sdk.hooks.use_chat_active sha256:3da02b170c9edd1b
// @ref default sdk.hooks.use_contact_identities sha256:a8a77f856a6bb0ae
// @ref default sdk.hooks.use_referenced_message sha256:3c3e5188200672c2
// @ref default sdk.hooks.use_roster_actions sha256:71b57e2fb8443386
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.provider.xmppprovider sha256:f2a95463cbf09024
// @ref default sdk.react.store_hooks sha256:02e5f8f6ede323b6
// Own the 1:1 chat view, memoized message list, and composer integration, using focused store selectors and ref-backed message reads to avoid re-renders during background sync and enforcing pre-send E2EE checks.

import { iosHaptic } from '@/platform/ios/haptics'
import { editableForward } from '../utils/forwardMessage'
import type { ChatMessageTarget, GapInterval } from '@fluux/sdk'
import type { MessageRowRef } from '@fluux/sdk'
import { NS_MAM } from '@fluux/sdk/xmpp'
import { messageRowId } from './conversation/messageRowIdentity'
import React, { useState, useRef, useEffect, useLayoutEffect, useCallback, useMemo, memo, type RefObject } from 'react'
import { useTranslation } from 'react-i18next'
import { format } from 'date-fns'
import { detectRenderLoop } from '@/utils/renderLoopDetector'
import type { CopyMessageMeta } from '@/utils/buildCopyText'
import { deriveCopyBody } from '@/utils/copyMessageBody'
import { useChatActive, useContactIdentities, useRosterActions, useBlocking, useReferencedMessage, getBareJid, getLocalPart, getMyReactions, useXMPPContext, useSDKStores, type Message, type ContactIdentity } from '@fluux/sdk'
import { useToastStore } from '@/stores/toastStore'
import { useConversationPlaintextOverrideStore } from '@/stores/conversationPlaintextOverrideStore'
import { VerifyPeerDialog } from './VerifyPeerDialog'
import { useChatStore, useConnectionStore, useBlockingStore } from '@fluux/sdk/react'
import { useMessageHoverState, useConversationDraft, useTimeFormat } from '@/hooks'
import { useConversationThread } from '@/hooks/useConversationThread'
import { useDraftResumeTarget, type RegisterDraftResume } from '@/hooks/useDraftResumeTarget'
import { Loader2 } from 'lucide-react'
import { MessageBubble, MessageList as MessageListComponent, shouldShowAvatar, groupHeaderIndex, buildReplyContext } from './conversation'
import type { FindOnPageHandle } from '@/hooks/useFindOnPage'
import { useConversationEncryptionState, type ConversationEncryptionState } from '@/hooks/useConversationEncryptionState'
import { HeldKeysBanner } from './HeldKeysBanner'
import { useContactSecurityRequestStore } from '@/stores/contactSecurityRequestStore'
import { useConversationFileDropStore } from '@/stores/conversationFileDropStore'
import { useWebUnlockDialogStore } from '@/stores/webUnlockDialogStore'
import { ConversationThread } from './conversation/ConversationThread'
import { computeMessageActions } from './conversation/messageActionCapabilities'
import {
  MessageMultiSelectProvider,
  buildForwardTargetForMessage,
  multiSelectCopyBody,
  type SelectableMessageEntry,
} from './conversation/messageMultiSelectContext'
import { MultiSelectComposerSlot } from './conversation/MultiSelectActionBar'
import { ChatHeader } from './ChatHeader'
import { MessageComposer, type ReplyInfo, type EditInfo, type MessageComposerHandle, type PendingAttachment } from './MessageComposer'
import { useSlashCommands } from '@/hooks/useSlashCommands'
import { visibleCommands } from '@/commands/registry'
import { CommandHelpPanel } from './composer/CommandHelpPanel'
import type { CommandContext } from '@/commands/types'
import { isEncryptedSource } from '@/utils/replyEncryption'
import { ConfirmDialog } from './ConfirmDialog'
import { computeMediaAutoload } from '@/utils/mediaAutoload'
import { useSettingsStore } from '@/stores/settingsStore'
import { auroraSenderColor } from '@/utils/senderColor'
import type { MessageListHandle } from './conversation/messageListBoundary'
import { donateIOSConversation } from '@/platform/ios/shareSuggestions'
import { trackSend } from '@/utils/pendingSends'
import { checkEncryptionBeforeSend, encryptionSendErrorKey } from '@/e2ee/encryptionSendError'

interface ChatViewProps {
  onRegisterDraftResume?: RegisterDraftResume
  onBack?: () => void
  onSwitchToMessages?: (conversationId: string) => void
  onSearchInConversation?: (conversationId: string) => void
  onShowSavedInConversation?: (conversationId: string) => void
  /** Open the contact management screen for the given JID. 1:1 chats only. */
  onShowProfile?: (jid: string) => void
  // Focus zone refs for Tab cycling
  mainContentRef?: RefObject<HTMLElement | null>
  composerRef?: RefObject<HTMLElement | null>
  /** Ref for find-on-page handle (toggle, navigate from parent shortcuts) */
  findOnPageRef?: RefObject<FindOnPageHandle | null>
}


export function ChatView({ onBack, onSwitchToMessages, onSearchInConversation, onShowSavedInConversation, onShowProfile, mainContentRef, composerRef, findOnPageRef, onRegisterDraftResume }: ChatViewProps) {
  const { chat: chatStore, captureAccountScope } = useSDKStores()
  const { setTargetMessageId, triggerAnimation } = chatStore.getState()
  const { t } = useTranslation()
  // Use useChatActive instead of useChat to avoid subscribing to the conversation list.
  // This prevents re-renders during background MAM sync of other conversations.
  const { activeConversation, firstNewMessageRow, firstNewMessageIsProvisional, firstNewMessageCount, readPointerRow, activeMessages, activeMessageIngressVersion, activeTypingUsers, sendMessage, sendReaction, sendCorrection, retractMessage, retryMessage, sendChatState, isArchived, archiveConversation, unarchiveConversation, setDraft, getDraft, clearDraft, activeAnimation, sendEasterEgg, clearAnimation, clearFirstNewMessageId, advanceReadPointer, activeHistoryState, fetchOlderHistory, loadMessagesAround, loadNewer, recenterToLatest, windowAtLiveEdge, continueChatCatchUp, targetMessageId, clearTargetMessageId } = useChatActive()
  detectRenderLoop('ChatView', activeMessageIngressVersion)
  const interiorPlacementVersion = useChatStore((state) => {
    const id = state.activeConversationId
    return id ? state.interiorPlacementVersions.get(id) ?? 0 : 0
  })
  // Use useContactIdentities instead of useRoster() to avoid re-renders on
  // presence changes. ChatView only needs contact names and avatars for display.
  const contactsByJid = useContactIdentities()
  const { addContact, removeContact, renameContact } = useRosterActions()
  const { blockJid, unblockJid } = useBlocking()
  const blockedJids = useBlockingStore((s) => s.blockedJids)
  const mediaPolicy = useSettingsStore((s) => s.mediaAutoDownload)
  // NOTE: Use focused selectors instead of useConnection() hook to avoid
  // re-renders when unrelated connection state changes (error, reconnectAttempt, etc.)
  const jid = useConnectionStore((s) => s.jid)
  const ownAvatar = useConnectionStore((s) => s.ownAvatar)
  const ownNickname = useConnectionStore((s) => s.ownNickname)
  const myBareJid = jid ? getBareJid(jid) : undefined

  // Latest messages in a ref so the composer's edit-last callback doesn't close over
  // `activeMessages` (which changes on every incoming message). This keeps the props passed
  // to the memoized MessageInput referentially stable, so the composer does not re-render
  // once per message (RenderLoopDetector warning).
  const activeMessagesRef = useRef(activeMessages)
  useLayoutEffect(() => { activeMessagesRef.current = activeMessages }, [activeMessages])
  const readActiveMessages = useCallback(() => activeMessagesRef.current, [])
  const serverInfo = useConnectionStore((state) => state.serverInfo)

  const thread = useConversationThread<Message>({
    kind: 'chat',
    id: activeConversation?.id,
    displayMessages: activeMessages,
    allMessages: activeMessages,
    readAllMessages: readActiveMessages,
    fetchOlderHistory,
    isLoadingOlder: activeHistoryState?.isLoading,
    historyGaps: activeHistoryState?.gaps,
    archiveAvailable: serverInfo ? serverInfo.features.includes(NS_MAM) : undefined,
    windowAtLiveEdge,
    recenterToLatest,
    isHistoryComplete: activeHistoryState?.isHistoryComplete,
    clearFirstNewMessageId,
    advanceReadPointer,
    setTargetMessageId,
    triggerAnimation,
    activeAnimation: activeAnimation && activeAnimation.conversationId === activeConversation?.id ? activeAnimation : null,
    clearAnimation,
    onSearchInConversation,
    onShowSavedInConversation,
    findOnPageRef,
  })
  const { setReplyingTo, focusComposer, stageAttachment, composerHandleRef } = thread

  // Reply: stage the message, then focus the composer so the user can start typing immediately.
  // Stable identity so it does not break the memo bailout of every message row.
  const handleReply = useCallback((message: Message) => {
    setReplyingTo(message)
    focusComposer()
  }, [setReplyingTo, focusComposer])

  // A file dropped on this conversation's sidebar row. It is staged here, after the thread's
  // reset on a conversation switch, because switching conversations clears the attachment.
  const isUploadSupported = thread.composerProps.isUploadSupported
  const canStageSidebarDrop = isUploadSupported || thread.isConnected
  const retryUploadDiscovery = thread.composerProps.uploadState.retryDiscovery
  const droppedOnConversation = useConversationFileDropStore((s) => s.pending)
  useEffect(() => {
    if (!droppedOnConversation || droppedOnConversation.conversationId !== activeConversation?.id) return
    useConversationFileDropStore.getState().take(droppedOnConversation)
    // A file dropped under another account is discarded, never staged for this one
    if (!canStageSidebarDrop || droppedOnConversation.account !== captureAccountScope().jid) return
    if (!isUploadSupported) retryUploadDiscovery?.()
    // The same staging as a drop on the chat: previews only, uploads on Send
    stageAttachment(droppedOnConversation.file)
    setTimeout(() => composerHandleRef.current?.focus(), 0)
  }, [droppedOnConversation, activeConversation?.id, canStageSidebarDrop, isUploadSupported, retryUploadDiscovery, stageAttachment, composerHandleRef, captureAccountScope])


  // E2EE: encryption status displayed as an icon in the chat header.
  // Hooks must run before the early return below.
  const encryptionState = useConversationEncryptionState(
    activeConversation?.type === 'chat' ? (activeConversation.id ?? null) : null,
    activeConversation?.type ?? 'chat',
  )
  const { client } = useXMPPContext()
  const addToast = useToastStore((s) => s.addToast)
  const setForcedPlaintext = useConversationPlaintextOverrideStore((s) => s.setForcedPlaintext)
  const [verifyDialogState, setVerifyDialogState] = useState<
    | { open: false }
    | {
        open: true
        peerJid: string
        peerName: string
        peerFingerprint: string
        ownFingerprint: string | null
        protocolId: string
        identityId: string | null
        alreadyVerified: boolean
      }
  >({ open: false })
  const activeConversationIdRef = useRef<string | null>(activeConversation?.id ?? null)
  activeConversationIdRef.current = activeConversation?.id ?? null
  useEffect(() => {
    setVerifyDialogState({ open: false })
  }, [activeConversation?.id])
  // The verify dialog is offered only when the protocol accepts a decision for this contact.
  const canDecideTrust =
    encryptionState.kind === 'encrypted' && (encryptionState.canVerify === true || encryptionState.canClearVerification === true)
  const handleOpenVerify = useCallback(async () => {
    if (activeConversation?.type !== 'chat' || !activeConversation?.id) return
    // The dialog shows the key in use; the decision is recorded through the SDK.
    if (encryptionState.kind !== 'encrypted' || !encryptionState.fingerprint) return
    const targetPeerJid = activeConversation.id
    const targetPeerName = activeConversation.name
    const { protocolId, fingerprint, identityId, trust } = encryptionState
    const ownFingerprint = (await client.e2ee?.getOwnFingerprint(protocolId)) ?? null
    if (activeConversationIdRef.current !== targetPeerJid) return
    setVerifyDialogState({
      open: true,
      peerJid: targetPeerJid,
      peerName: targetPeerName,
      peerFingerprint: fingerprint,
      ownFingerprint,
      protocolId,
      identityId: identityId ?? null,
      alreadyVerified: trust === 'verified',
    })
  }, [client, activeConversation, encryptionState])
  const handleEncryptionClick = useCallback(() => void handleOpenVerify(), [handleOpenVerify])
  const decideTrust = useCallback(
    async (decision: 'verified' | 'tofu', successKey: string) => {
      if (!verifyDialogState.open || !verifyDialogState.identityId) return
      const { protocolId, peerJid, identityId } = verifyDialogState
      try {
        const e2ee = client.e2ee
        if (e2ee) await e2ee.setIdentityTrust(protocolId, peerJid, identityId, decision)
        setVerifyDialogState({ open: false })
        addToast('success', t(successKey))
      } catch (err) {
        addToast('error', err instanceof Error ? err.message : String(err))
      }
    },
    [client, verifyDialogState, addToast, t],
  )
  const handleVerifyConfirm = useCallback(
    () => decideTrust('verified', 'chat.verifyPeer.confirmSuccess'),
    [decideTrust],
  )

  const requestContactSecurity = useContactSecurityRequestStore((s) => s.requestContactSecurity)
  /** Open the contact's Security details, where each held key can be trusted or verified. */
  const handleReviewKeys = useCallback((peer: string) => {
    requestContactSecurity(peer)
    onShowProfile?.(peer)
  }, [requestContactSecurity, onShowProfile])

  const handleDisableEncryption = useCallback(() => {
    if (activeConversation?.type !== 'chat' || !activeConversation?.id) return
    const jid = activeConversation.id
    setForcedPlaintext(jid, true)
    client.e2ee?.setForcedPlaintext({ kind: 'direct', peer: jid }, true)
  }, [activeConversation, setForcedPlaintext, client])

  const handleEnableEncryption = useCallback(() => {
    if (activeConversation?.type !== 'chat' || !activeConversation?.id) return
    const jid = activeConversation.id
    setForcedPlaintext(jid, false)
    client.e2ee?.setForcedPlaintext({ kind: 'direct', peer: jid }, false)
    if (!client.e2ee?.refreshPeerKeys?.(jid, { force: true })) {
      client.e2ee?.invalidateCapability(jid)
    }
  }, [activeConversation, setForcedPlaintext, client])

  // Proactively refresh peer OpenPGP keys and avatar when opening a 1:1 chat while online
  // (throttled in SDK so switching conversations stays lightweight).
  useEffect(() => {
    if (!thread.isConnected || activeConversation?.type !== 'chat' || !activeConversation.id) return
    client.e2ee?.refreshPeerKeys?.(activeConversation.id)
    void client.profile?.refreshContactAvatar?.(activeConversation.id).catch(() => {})
  }, [thread.isConnected, activeConversation?.id, activeConversation?.type, client])

  const handleRefreshAvatar = useCallback((jid: string, isOutgoing: boolean) => {
    if (!thread.isConnected) return
    if (isOutgoing) {
      void client.profile?.fetchOwnAvatar?.().catch(() => {})
    } else if (jid) {
      void client.profile?.refreshContactAvatar?.(jid, { force: true }).catch(() => {})
    }
  }, [thread.isConnected, client])

  const { formatTime: formatChatTime } = useTimeFormat()
  const multiSelectOrderedRowIds = useMemo(
    () => activeMessages.filter((msg) => !msg.isRetracted).map((msg) => messageRowId(msg) ?? msg.id),
    [activeMessages],
  )
  const resolveMultiSelectEntries = useCallback((selectedIds: ReadonlySet<string>): SelectableMessageEntry[] => {
    if (!activeConversation) return []
    const entries: SelectableMessageEntry[] = []
    for (const msg of activeMessages) {
      if (msg.isRetracted) continue
      const rowId = messageRowId(msg) ?? msg.id
      if (!selectedIds.has(rowId)) continue
      const senderName = msg.isOutgoing
        ? (ownNickname || getLocalPart(msg.from))
        : (contactsByJid.get(getBareJid(msg.from))?.name || getLocalPart(msg.from))
      const actions = computeMessageActions({
        isOutgoing: msg.isOutgoing,
        isPrivate: false,
        isLastOutgoing: false,
        counterpartGone: false,
        isIrcGateway: false,
        canModerate: false,
        reactionsEnabled: true,
      })
      entries.push({
        rowId,
        message: msg,
        senderName,
        timestamp: msg.timestamp,
        copyBody: multiSelectCopyBody(msg, t),
        canDelete: actions.canDelete,
        deleteMessage: () => retractMessage(activeConversation.id, msg),
        forwardTarget: buildForwardTargetForMessage(msg, senderName, false),
      })
    }
    return entries
  }, [activeConversation, activeMessages, ownNickname, contactsByJid, t, retractMessage])

  if (!activeConversation) return null

  // Get contact for 1:1 chats
  const contact = activeConversation.type === 'chat'
    ? contactsByJid.get(activeConversation.id)
    : undefined

  // 1:1 media trust: a peer absent from the roster contacts map is a stranger
  // (matches the SDK's roster.hasContact stranger definition). Strangers never
  // auto-load, regardless of policy. ChatView only renders type==='chat'
  // conversations; were a non-1:1 peer ever to reach here it would be absent
  // from the contacts map and so fail safe to 'direct-stranger' (deferred).
  const mediaAutoLoad = computeMediaAutoload(
    mediaPolicy,
    contactsByJid.has(activeConversation.id) ? 'direct-contact' : 'direct-stranger',
  )

  return (
    <MessageMultiSelectProvider conversationId={activeConversation.id} orderedRowIds={multiSelectOrderedRowIds}>
    <ConversationThread
      thread={thread.layout}
      mainContentRef={mainContentRef}
      mediaAutoLoad={mediaAutoLoad}
      rootClassName="flex flex-col h-full min-h-0 relative"
      header={
        <ChatHeader
          name={activeConversation.name}
          type={activeConversation.type}
          contact={contact}
          jid={activeConversation.id}
          onBack={onBack}
          onSearchInConversation={thread.handleSearchInConversation}
          onJumpToDate={thread.handleJumpToDate}
          onShowSavedInConversation={thread.handleShowSaved}
          encryptionState={encryptionState}
          onEncryptionClick={canDecideTrust ? handleEncryptionClick : undefined}
          onDisableEncryptionClick={encryptionState.kind === 'encrypted' ? handleDisableEncryption : undefined}
          onEnableEncryptionClick={encryptionState.kind === 'plaintextForced' ? handleEnableEncryption : undefined}
          onReviewKeysClick={
            activeConversation.type === 'chat' && onShowProfile
              ? () => handleReviewKeys(activeConversation.id)
              : undefined
          }
          onEncryptionPopoverOpen={
            activeConversation.type === 'chat' && thread.isConnected
              ? () => { client.e2ee?.refreshPeerKeys?.(activeConversation.id, { force: true }) }
              : undefined
          }
          onShowProfile={
            activeConversation.type === 'chat' && onShowProfile
              ? () => onShowProfile(activeConversation.id)
              : undefined
          }
          isBlocked={blockedJids.has(activeConversation.id)}
          onRenameContact={activeConversation.type === 'chat' && contact && activeConversation.id !== myBareJid ? (name) => renameContact(activeConversation.id, name) : undefined}
          onAddContact={activeConversation.type === 'chat' && !contact && activeConversation.id !== myBareJid ? () => void addContact(activeConversation.id) : undefined}
          onBlock={activeConversation.type === 'chat' && activeConversation.id !== myBareJid ? () => void blockJid(activeConversation.id) : undefined}
          onUnblock={activeConversation.type === 'chat' && activeConversation.id !== myBareJid ? () => void unblockJid(activeConversation.id) : undefined}
          onRemoveContact={activeConversation.type === 'chat' && contact && activeConversation.id !== myBareJid ? () => void removeContact(activeConversation.id) : undefined}
          isArchived={activeConversation.type === 'chat' ? isArchived(activeConversation.id) : undefined}
          onArchive={
            activeConversation.type === 'chat'
              ? () => archiveConversation(activeConversation.id)
              : undefined
          }
          onUnarchive={
            activeConversation.type === 'chat'
              ? () => unarchiveConversation(activeConversation.id)
              : undefined
          }
        />
      }
      aboveList={
        <>
          {/* Why some or all of the contact's keys receive no messages: a verified
              contact's new key waits for the user's decision, or every key was refused. */}
          {activeConversation.type === 'chat' && (
            <HeldKeysBanner
              state={encryptionState}
              peerName={activeConversation.name}
              onReview={onShowProfile ? () => handleReviewKeys(activeConversation.id) : undefined}
            />
          )}

          {/* Verify-peer dialog — opened from the encryption icon in the header */}
          {verifyDialogState.open && jid && verifyDialogState.peerJid === activeConversation.id && (
            <VerifyPeerDialog
              peerName={verifyDialogState.peerName}
              peerJid={verifyDialogState.peerJid}
              peerFingerprint={verifyDialogState.peerFingerprint}
              ownJid={jid}
              ownFingerprint={verifyDialogState.ownFingerprint}
              alreadyVerified={verifyDialogState.alreadyVerified}
              onConfirm={() => void handleVerifyConfirm()}
              onCancel={() => setVerifyDialogState({ open: false })}
              onRevoke={() => void decideTrust('tofu', 'contacts.encryption.removeVerificationSuccess')}
            />
          )}
        </>
      }
      list={
        <ChatMessageList
          {...thread.listProps}
          messages={activeMessages}
          messageIngressVersion={activeMessageIngressVersion}
          interiorPlacementVersion={interiorPlacementVersion}
          contactsByJid={contactsByJid}
          typingUsers={activeTypingUsers}
          conversationId={activeConversation.id}
          conversationType={activeConversation.type}
          sendReaction={sendReaction}
          myBareJid={myBareJid}
          ownAvatar={ownAvatar}
          ownNickname={ownNickname}
          onReply={handleReply}
          retractMessage={retractMessage}
          retryMessage={retryMessage}
          firstNewMessageRow={firstNewMessageRow}
          firstNewMessageIsProvisional={firstNewMessageIsProvisional}
          firstNewMessageCount={firstNewMessageCount}
          readPointerRow={readPointerRow}
          unreadCount={activeConversation.unreadCount}
          targetMessageId={targetMessageId}
          clearTargetMessageId={clearTargetMessageId}
          isDarkMode={thread.isDarkMode}
          onScrollToTop={fetchOlderHistory}
          onLoadAround={loadMessagesAround}
          isLoadingOlder={activeHistoryState?.isLoading ?? false}
          onLoadNewer={loadNewer}
          windowAtLiveEdge={windowAtLiveEdge}
          onJumpToLatest={recenterToLatest}
          isHistoryComplete={activeHistoryState?.isHistoryComplete ?? false}
          historyUnavailable={Boolean(activeHistoryState?.error)}
          gaps={activeHistoryState?.gaps}
          onCatchUpHistory={continueChatCatchUp}
          isCatchingUp={activeHistoryState?.isLoading ?? false}
          onRefreshAvatar={handleRefreshAvatar}
          // SDK auto-fetches cache + MAM in background, no blocking spinner needed
          isInitialLoading={false}
        />
      }
      composer={
        <MultiSelectComposerSlot resolveEntries={resolveMultiSelectEntries} formatTime={formatChatTime}>
          <MessageInput
            {...thread.composerProps}
            onRegisterDraftResume={onRegisterDraftResume}
            composerRef={composerHandleRef}
            textareaRef={composerRef as React.RefObject<HTMLTextAreaElement | null>}
            conversationId={activeConversation.id}
            conversationName={activeConversation.name}
            type={activeConversation.type}
            sendMessage={sendMessage}
            sendCorrection={sendCorrection}
            retractMessage={retractMessage}
            sendChatState={sendChatState}
            isArchived={isArchived}
            unarchiveConversation={unarchiveConversation}
            setDraft={setDraft}
            getDraft={getDraft}
            clearDraft={clearDraft}
            clearFirstNewMessageId={clearFirstNewMessageId}
            contactsByJid={contactsByJid}
            sendEasterEgg={sendEasterEgg}
            onSwitchToMessages={onSwitchToMessages}
            encryptionState={encryptionState}
            onEncryptionClick={canDecideTrust ? handleEncryptionClick : undefined}
          />
        </MultiSelectComposerSlot>
      }
    />
    </MessageMultiSelectProvider>
  )
}

export const ChatMessageList = memo(function ChatMessageList({
  messages,
  messageIngressVersion,
  interiorPlacementVersion = 0,
  contactsByJid,
  typingUsers,
  listHandleRef,
  onLiveEdgeMeasured,
  conversationId,
  conversationType,
  sendReaction,
  myBareJid,
  ownAvatar,
  ownNickname,
  onReply,
  onEdit,
  lastOutgoingMessageId,
  replyDisabled = false,
  activeReactionPickerMessageId,
  onReactionPickerChange,
  retractMessage,
  retryMessage,
  selectedMessageId,
  hasKeyboardSelection,
  showToolbarForSelection,
  firstNewMessageRow,
  firstNewMessageIsProvisional,
  firstNewMessageCount,
  readPointerRow,
  unreadCount,
  targetMessageId,
  clearTargetMessageId,
  clearFirstNewMessageId,
  onMessageSeen,
  isDarkMode,
  onScrollToTop,
  onLoadAround,
  isLoadingOlder,
  onLoadNewer,
  windowAtLiveEdge,
  onJumpToLatest,
  isHistoryComplete,
  historyUnavailable,
  isInitialLoading,
  highlightTerms,
  currentMatchId,
  lastSentMessageId,
  onJumpToDate,
  gaps,
  onCatchUpHistory,
  isCatchingUp,
  onRefreshAvatar,
}: {
  messages: Message[]
  messageIngressVersion?: number
  interiorPlacementVersion?: number
  contactsByJid: Map<string, ContactIdentity>
  typingUsers: string[]
  /** Holds the list's command handle; filled in while the list is mounted. */
  listHandleRef: RefObject<MessageListHandle | null>
  onLiveEdgeMeasured?: (atEdge: boolean) => void
  conversationId: string
  conversationType: 'chat' | 'groupchat'
  sendReaction: (to: string, messageId: ChatMessageTarget, emojis: string[], type: 'chat' | 'groupchat') => Promise<void>
  myBareJid?: string
  ownAvatar?: string | null
  ownNickname?: string | null
  onReply: (message: Message) => void
  onEdit: (message: Message) => void
  lastOutgoingMessageId: string | null
  replyDisabled?: boolean
  activeReactionPickerMessageId: string | null
  onReactionPickerChange: (messageId: string, isOpen: boolean) => void
  retractMessage: (conversationId: string, messageId: ChatMessageTarget) => Promise<void>
  retryMessage: (conversationId: string, messageId: string) => Promise<void>
  selectedMessageId: string | null
  hasKeyboardSelection: boolean
  showToolbarForSelection: boolean
  firstNewMessageRow?: MessageRowRef
  firstNewMessageIsProvisional?: boolean
  firstNewMessageCount?: number
  readPointerRow?: MessageRowRef
  /** The canonical unread count fed to every numeric surface
   *  MessageList renders (divider, floating pill, FAB badge) via the shared formatUnreadCount. */
  unreadCount?: number
  targetMessageId?: string | MessageRowRef | null
  clearTargetMessageId?: () => void
  clearFirstNewMessageId: () => void
  onMessageSeen?: (messageId: string) => void
  isDarkMode?: boolean
  onScrollToTop?: () => void
  onLoadAround?: (anchorRow: MessageRowRef, signal?: AbortSignal) => Promise<unknown> | void
  isLoadingOlder?: boolean
  onLoadNewer?: () => void
  windowAtLiveEdge?: boolean
  onJumpToLatest?: () => Promise<unknown> | void
  isHistoryComplete?: boolean
  historyUnavailable?: boolean
  isInitialLoading?: boolean
  highlightTerms?: string[]
  currentMatchId?: string
  lastSentMessageId?: string | null
  onJumpToDate?: (date: string) => void
  gaps?: readonly GapInterval[]
  onCatchUpHistory?: (gapStart: number) => void
  isCatchingUp?: boolean
  onRefreshAvatar?: (jid: string, isOutgoing: boolean) => void
}) {
  const { t } = useTranslation()
  const { formatTime, effectiveTimeFormat } = useTimeFormat()

  // Selection-aware, hover-intent toolbar hover state (stable handler identities)
  const { hoveredMessageId, handleMessageHover, handleMessageLeave } =
    useMessageHoverState({ list: listHandleRef, resetKey: conversationId })

  const formatTypingUser = (jid: string) => {
    const bareJid = getBareJid(jid)
    return contactsByJid.get(bareJid)?.name || getLocalPart(bareJid)
  }

  // Clipboard metadata for a message, faithful to ChatMessageBubble's senderName so a
  // virtualized multi-message copy reconstructs identically from the array (see
  // MessageList formatMessageForCopy). Called only at copy time, so per-render cost is nil.
  const formatMessageForCopy = (msg: Message): CopyMessageMeta => ({
    id: msg.id,
    from: msg.isOutgoing
      ? (ownNickname || getLocalPart(msg.from))
      : (contactsByJid.get(getBareJid(msg.from))?.name || getLocalPart(msg.from)),
    time: formatTime(msg.timestamp),
    body: deriveCopyBody(msg, t),
    date: format(msg.timestamp, 'yyyy-MM-dd'),
  })

  // Stable mention-color resolver: uses auroraSenderColor so 1:1 @mention pills
  // match the sender name color in the same conversation. Dep is isDarkMode only —
  // a fresh inline arrow each render would break the messageRowMemo bailout.
  const resolveMentionColor = useCallback(
    (id: string) => auroraSenderColor(id, isDarkMode ?? true),
    [isDarkMode],
  )

  // Render function for messages
  // The onMediaLoad parameter is provided by MessageList from useMessageListScroll hook
  const renderMessage = (msg: Message, idx: number, groupMessages: Message[], _showNewMarker: boolean, onMediaLoad: () => void) => (
    <ChatMessageBubble
      message={msg}
      showAvatar={shouldShowAvatar(groupMessages, idx)}
      isGroupEnd={idx === groupMessages.length - 1 || shouldShowAvatar(groupMessages, idx + 1)}
      groupSecurityContext={groupMessages[groupHeaderIndex(groupMessages, idx)].securityContext}
      avatar={msg.isOutgoing ? ownAvatar ?? undefined : contactsByJid.get(msg.from)?.avatar}
      ownAvatar={ownAvatar}
      ownNickname={ownNickname}
      conversationId={conversationId}
      conversationType={conversationType}
      sendReaction={sendReaction}
      myBareJid={myBareJid}
      contactsByJid={contactsByJid}
      onReply={onReply}
      onEdit={onEdit}
      isLastOutgoing={messageRowId(msg) === lastOutgoingMessageId}
      replyDisabled={replyDisabled}
      hideToolbar={activeReactionPickerMessageId !== null && activeReactionPickerMessageId !== messageRowId(msg)}
      onReactionPickerChange={onReactionPickerChange}
      retractMessage={retractMessage}
      retryMessage={retryMessage}
      isSelected={messageRowId(msg) === selectedMessageId}
      hasKeyboardSelection={hasKeyboardSelection}
      showToolbarForSelection={showToolbarForSelection}
      isDarkMode={isDarkMode}
      onMediaLoad={onMediaLoad}
      isHovered={hoveredMessageId === messageRowId(msg)}
      onMouseEnter={handleMessageHover}
      onMouseLeave={handleMessageLeave}
      formatTime={formatTime}
      timeFormat={effectiveTimeFormat}
      highlightTerms={highlightTerms}
      isCurrentMatch={messageRowId(msg) === currentMatchId}
      resolveMentionColor={resolveMentionColor}
      onRefreshAvatar={onRefreshAvatar}
    />
  )

  return (
    <MessageListComponent
      // Remount the message view (fresh virtualizer + scroll refs) per conversation so no
      // imperative scroll state — the @tanstack virtualizer's measurement/offset cache above
      // all — bleeds between conversations. Restoration survives via scrollStateManager (an
      // external singleton keyed by conversation id).
      key={conversationId}
      conversationId={conversationId}
      timeline={{
        messages,
        ingressVersion: messageIngressVersion,
        interiorPlacementVersion,
        history: {
          onLoadOlder: onScrollToTop,
          isLoadingOlder,
          isComplete: isHistoryComplete,
          unavailable: historyUnavailable,
          onLoadAround,
        },
        window: { atLiveEdge: windowAtLiveEdge, onLoadNewer, onJumpToLatest, onJumpToDate },
        gaps: { intervals: gaps, onCatchUp: onCatchUpHistory, isCatchingUp },
      }}
      readMarkers={{
        firstNewRow: firstNewMessageRow,
        firstNewIsProvisional: firstNewMessageIsProvisional,
        firstNewCount: firstNewMessageCount,
        readPointerRow,
        unreadCount,
        onSeen: onMessageSeen,
        onClear: clearFirstNewMessageId,
        onLiveEdgeMeasured,
      }}
      target={{ id: targetMessageId, onConsumed: clearTargetMessageId }}
      handleRef={listHandleRef}
      typing={{ users: typingUsers, format: formatTypingUser }}
      renderMessage={renderMessage}
      formatMessageForCopy={formatMessageForCopy}
      lastSentMessageId={lastSentMessageId}
      loading={isInitialLoading ? (
        <div className="flex-1 flex items-center justify-center text-fluux-muted">
          <div className="flex items-center gap-2">
            <Loader2 className="size-5 animate-spin" />
            <span>{t('chat.loadingMessages')}</span>
          </div>
        </div>
      ) : undefined}
    />
  )
})

interface ChatMessageBubbleProps {
  message: Message
  showAvatar: boolean
  isGroupEnd: boolean
  /** Security context of this row's group header (see MessageBubble's groupSecurityContext). */
  groupSecurityContext?: Message['securityContext']
  avatar?: string
  ownAvatar?: string | null
  ownNickname?: string | null
  conversationId: string
  conversationType: 'chat' | 'groupchat'
  sendReaction: (to: string, messageId: ChatMessageTarget, emojis: string[], type: 'chat' | 'groupchat') => Promise<void>
  myBareJid?: string
  contactsByJid: Map<string, ContactIdentity>
  onReply: (message: Message) => void
  onEdit: (message: Message) => void
  isLastOutgoing: boolean
  replyDisabled?: boolean
  hideToolbar?: boolean
  // Receives the row's own id so the row can be passed a STABLE handler (the id
  // is bound inside the row, not via a per-render closure in the parent).
  onReactionPickerChange?: (messageId: string, isOpen: boolean) => void
  retractMessage: (conversationId: string, messageId: ChatMessageTarget) => Promise<void>
  retryMessage: (conversationId: string, messageId: string) => Promise<void>
  isSelected?: boolean
  hasKeyboardSelection?: boolean
  showToolbarForSelection?: boolean
  isDarkMode?: boolean
  onMediaLoad?: () => void
  // Hover state for stable toolbar interaction.
  // onMouseEnter receives the row's own id so the parent can pass a stable handler.
  isHovered?: boolean
  onMouseEnter?: (messageId: string) => void
  onMouseLeave?: () => void
  // Time formatting function (respects user's 12h/24h preference)
  formatTime: (date: Date) => string
  // Effective time format for layout width calculations
  timeFormat: '12h' | '24h'
  // Highlight terms for find-on-page
  highlightTerms?: string[]
  // Whether this message is the current find-on-page match
  isCurrentMatch?: boolean
  // Stable color resolver for @mention pills (auroraSenderColor keyed on isDarkMode)
  resolveMentionColor?: (id: string) => string | undefined
  onRefreshAvatar?: (jid: string, isOutgoing: boolean) => void
}

const ChatMessageBubble = memo(function ChatMessageBubble({
  message,
  showAvatar,
  isGroupEnd,
  groupSecurityContext,
  avatar,
  ownAvatar,
  ownNickname,
  conversationId,
  conversationType,
  sendReaction,
  myBareJid,
  contactsByJid,
  onReply,
  onEdit,
  isLastOutgoing,
  replyDisabled,
  hideToolbar,
  onReactionPickerChange,
  retractMessage,
  retryMessage,
  isSelected,
  hasKeyboardSelection,
  showToolbarForSelection,
  isDarkMode,
  onMediaLoad,
  isHovered,
  onMouseEnter,
  onMouseLeave,
  formatTime,
  timeFormat,
  highlightTerms,
  isCurrentMatch,
  resolveMentionColor,
  onRefreshAvatar,
}: ChatMessageBubbleProps) {
  const { t } = useTranslation()
  const rowId = messageRowId(message)

  // Resolve the replied-to message reactively from the store. Reading a
  // render-time lookup here would freeze this memoized row on the XEP-0428
  // fallback when the quoted message only paginates in later.
  const replyTarget = useReferencedMessage({ type: 'chat', conversationId, id: message.replyTo?.id })

  // Use display name from roster, fall back to JID username
  // For outgoing messages, use own nickname if set
  const senderContact = contactsByJid.get(getBareJid(message.from))
  const senderName = message.isOutgoing
    ? (ownNickname || getLocalPart(message.from))
    : (senderContact?.name || getLocalPart(message.from))

  // Get sender color: dedicated AA-safe self color for own messages, else the
  // Aurora-tuned per-person color (consistent for known + unknown senders).
  const senderColor = message.isOutgoing
    ? 'var(--fluux-text-self)'
    : auroraSenderColor(getBareJid(message.from), isDarkMode ?? true)

  // Get my current reactions to this message (1:1 chat — always uses bare JID)
  const myReactions = getMyReactions(message.reactions, undefined, myBareJid, false)

  // Handle reaction toggle
  const handleReaction = (emoji: string) => {
    if (!myBareJid) return

    const newReactions = myReactions.includes(emoji)
      ? myReactions.filter(e => e !== emoji)
      : [...myReactions, emoji]

    void sendReaction(conversationId, message, newReactions, conversationType).then(() => iosHaptic('selection')).catch(console.error)
  }

  // Build reply context using shared helper (replyTarget resolved above)
  const replyContext = buildReplyContext(
    message,
    replyTarget,
    (originalMsg, fallbackId) => {
      // Own messages: use ownNickname or JID username
      if (originalMsg?.isOutgoing) {
        return ownNickname || getLocalPart(originalMsg.from)
      }
      if (originalMsg) {
        return contactsByJid.get(getBareJid(originalMsg.from))?.name || getLocalPart(originalMsg.from)
      }
      return fallbackId ? getLocalPart(fallbackId) : t('contacts.unknown')
    },
    (originalMsg, fallbackId, dark) => {
      // Own messages: use the dedicated AA-safe self color
      if (originalMsg?.isOutgoing) return 'var(--fluux-text-self)'
      const senderId = (originalMsg ? getBareJid(originalMsg.from) : undefined) || (fallbackId ? getBareJid(fallbackId) : undefined)
      if (!senderId) return 'var(--fluux-brand)'
      return auroraSenderColor(senderId, dark ?? true)
    },
    (originalMsg, fallbackId) => {
      const senderId = (originalMsg ? getBareJid(originalMsg.from) : undefined) || (fallbackId ? getBareJid(fallbackId) : undefined)
      // If the quoted message is from the current user, use own avatar
      if (senderId === myBareJid) {
        return {
          avatarUrl: ownAvatar || undefined,
          avatarIdentifier: senderId || 'unknown',
        }
      }
      const contact = senderId ? contactsByJid.get(senderId) : undefined
      return {
        avatarUrl: contact?.avatar,
        avatarIdentifier: senderId || 'unknown',
      }
    },
    isDarkMode,
    t,
  )

  // Get reactor display name (contact name, or username if not in roster)
  const getReactorName = (jid: string) => {
    const bareJid = getBareJid(jid)
    if (bareJid === myBareJid) return t('chat.you')
    return contactsByJid.get(bareJid)?.name || getLocalPart(jid)
  }

  // Delete confirmation state
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false)

  return (
    <>
      <MessageBubble
        message={message}
        showAvatar={showAvatar}
        isGroupEnd={isGroupEnd}
        groupSecurityContext={groupSecurityContext}
        isSelected={isSelected}
        hasKeyboardSelection={hasKeyboardSelection}
        showToolbarForSelection={showToolbarForSelection}
        hideToolbar={hideToolbar}
        isLastOutgoing={isLastOutgoing}
        replyDisabled={replyDisabled}
        isDarkMode={isDarkMode}
        isHovered={isHovered}
        onMouseEnter={() => rowId && onMouseEnter?.(rowId)}
        onMouseLeave={onMouseLeave}
        senderName={senderName}
        senderColor={senderColor}
        avatarUrl={avatar}
        avatarIdentifier={message.from}
        avatarFallbackColor={senderColor}
        senderJid={message.isOutgoing ? myBareJid : getBareJid(message.from)}
        senderContact={message.isOutgoing ? undefined : senderContact}
        onAvatarRefresh={onRefreshAvatar ? () => onRefreshAvatar(getBareJid(message.from), message.isOutgoing) : undefined}
        myReactions={myReactions}
        onReaction={handleReaction}
        getReactorName={getReactorName}
        getReactorDetails={(jid) => {
          const bareJid = getBareJid(jid)
          return {
            name: getReactorName(jid),
            avatarIdentifier: bareJid,
            avatarUrl: bareJid === myBareJid ? ownAvatar || undefined : contactsByJid.get(bareJid)?.avatar,
          }
        }}
        onReply={() => onReply(message)}
        onEdit={() => onEdit(message)}
        onDelete={async () => setShowDeleteConfirm(true)}
        onRetry={message.deliveryError ? () => {
          retryMessage(conversationId, message.id).catch((err: unknown) => {
            const key = encryptionSendErrorKey(err)
            if (key) useToastStore.getState().addToast('error', t(key))
            else console.error('Failed to resend message:', err)
          })
        } : undefined}
        onMediaLoad={onMediaLoad}
        replyContext={replyContext}
        onReactionPickerChange={(isOpen) => rowId && onReactionPickerChange?.(rowId, isOpen)}
        formatTime={formatTime}
        timeFormat={timeFormat}
        highlightTerms={highlightTerms}
        isCurrentMatch={isCurrentMatch}
        resolveMentionColor={resolveMentionColor}
      />
      {showDeleteConfirm && (
        <ConfirmDialog
          title={t('chat.deleteMessage')}
          message={t('chat.deleteMessageConfirm')}
          confirmLabel={t('chat.deleteMessage')}
          variant="danger"
          onConfirm={() => {
            setShowDeleteConfirm(false)
            void retractMessage(conversationId, message)
          }}
          onCancel={() => setShowDeleteConfirm(false)}
        />
      )}
    </>
  )
})

export const MessageInput = memo(function MessageInput({
  onRegisterDraftResume,
  composerRef,
  textareaRef,
  conversationId,
  conversationName,
  type,
  replyingTo,
  onCancelReply,
  editingMessage,
  onCancelEdit,
  sendMessage,
  sendCorrection,
  retractMessage,
  sendChatState,
  isArchived,
  unarchiveConversation,
  setDraft,
  getDraft,
  clearDraft,
  clearFirstNewMessageId,
  contactsByJid,
  onComposingChange,
  sendEasterEgg,
  isConnected,
  onEditLastMessage,
  uploadState,
  isUploadSupported,
  onFileSelect,
  uploadFile,
  pendingAttachment,
  onRemovePendingAttachment,
  onChoosePhoto,
  processLinkPreview,
  onSwitchToMessages,
  onMessageIdSent,
  encryptionState,
  onEncryptionClick,
  isDarkMode,
}: {
  onRegisterDraftResume?: RegisterDraftResume
  composerRef: React.RefObject<MessageComposerHandle | null>
  textareaRef?: React.RefObject<HTMLTextAreaElement | null>
  conversationId: string
  conversationName: string
  type: 'chat' | 'groupchat'
  onMessageIdSent?: (messageId: string) => void
  replyingTo: Message | null
  onCancelReply: () => void
  editingMessage: Message | null
  onCancelEdit: () => void
  sendMessage: (to: string, body: string, options?: { replyTo?: { id: string; to?: string; fallback?: { author: string; body: string; fromEncrypted?: boolean } }; attachment?: import('@fluux/sdk').FileAttachment }) => Promise<string>
  sendCorrection: (conversationId: string, messageId: ChatMessageTarget, newBody: string, attachment?: import('@fluux/sdk').FileAttachment) => Promise<void>
  retractMessage: (conversationId: string, messageId: ChatMessageTarget) => Promise<void>
  sendChatState: (to: string, state: import('@fluux/sdk').ChatStateNotification, onWritten?: () => void) => Promise<void>
  isArchived: (id: string) => boolean
  unarchiveConversation: (id: string) => void
  setDraft: (conversationId: string, text: string) => void
  getDraft: (conversationId: string) => string
  clearDraft: (conversationId: string) => void
  clearFirstNewMessageId: (conversationId: string) => void
  contactsByJid: Map<string, ContactIdentity>
  onComposingChange?: (isComposing: boolean) => void
  sendEasterEgg: (to: string, type: 'chat' | 'groupchat', animation: string) => Promise<void>
  isConnected: boolean
  onEditLastMessage?: () => void
  uploadState?: { isUploading: boolean; progress: number; error: string | null; clearError: () => void }
  isUploadSupported?: boolean
  onFileSelect?: (file: File) => void
  uploadFile?: (file: File, options?: { encrypt?: boolean }) => Promise<import('@fluux/sdk').FileAttachment | null>
  pendingAttachment?: PendingAttachment | null
  onRemovePendingAttachment?: () => void
  onChoosePhoto?: (mode: 'reduced' | 'original') => void
  processLinkPreview?: (messageId: string, body: string, to: string, type: 'chat' | 'groupchat') => Promise<void>
  onSwitchToMessages?: (conversationId: string) => void
  encryptionState: ConversationEncryptionState
  /** Open the verify/trust UI for the current peer. Passed through to MessageComposer's leading lock. */
  onEncryptionClick?: () => void
  /** Whether the app is in dark mode — used to compute the per-person reply-chip color. */
  isDarkMode?: boolean
}) {
  const { t } = useTranslation()
  const openWebUnlockDialog = useWebUnlockDialogStore((s) => s.openWebUnlockDialog)
  const stores = useSDKStores()
  const { chat: chatStore, captureAccountScope } = stores

  // Slash commands. A 1:1 chat supports /me, /say, /help, and /christmas; the
  // room-only commands are context-gated out of this 'chat' context, so their
  // sdk methods are never reached (they throw defensively if ever called).
  const [helpOpen, setHelpOpen] = useState(false)
  const chatCommandContext = useMemo<CommandContext>(() => {
    const notInRoom = async () => {
      throw new Error('command not available in a 1:1 chat')
    }
    return {
      kind: 'chat',
      entityJid: conversationId,
      sdk: {
        joinRoom: notInRoom,
        joinResult: notInRoom,
        changeNick: notInRoom,
        leaveRoom: notInRoom,
        setSubject: notInRoom,
        setRole: notInRoom,
        setAffiliation: notInRoom,
        invite: notInRoom,
      },
      ui: { openInviteModal: () => {}, openRoomConfig: () => {}, openHelp: () => setHelpOpen(true) },
      app: { sendEasterEgg: (animation) => sendEasterEgg(conversationId, type, animation) },
      resolveNick: () => undefined,
      t,
    }
  }, [conversationId, type, sendEasterEgg, t])
  const { resolveInput, classifyInput } = useSlashCommands(chatCommandContext)

  // Draft persistence - saves on conversation change, restores on load
  const [text, setText, consumeDraft, , restoreMessageDraft] = useConversationDraft({
    conversationId,
    draftOperations: { owner: chatStore, getDraft, setDraft, clearDraft },
    composerRef,
    editingConversationId: editingMessage?.conversationId,
  })

  useDraftResumeTarget(onRegisterDraftResume, 'chat', conversationId,
    editingMessage?.conversationId === conversationId ? 'edit' : null,
    editingMessage?.conversationId === conversationId ? editingMessage : null,
    () => {
      if (!restoreMessageDraft()) return false
      onCancelEdit()
      return true
    })

  // Convert Message to ReplyInfo for the composer
  // XEP-0461: for chat-type messages, use the client-generated id (not stanza-id, which is only for groupchat)
  const replyInfo: ReplyInfo | null = replyingTo
    ? {
        id: replyingTo.id,
        from: replyingTo.from,
        senderName: contactsByJid.get(getBareJid(replyingTo.from))?.name || getLocalPart(replyingTo.from),
        body: replyingTo.body,
        senderColor: auroraSenderColor(getBareJid(replyingTo.from), isDarkMode ?? true),
      }
    : null

  // Show a banner notice when the reply will be sent in cleartext but the
  // quoted message arrived encrypted — the SDK strips the quote in that case.
  // Excluded kinds are those where the reply will NOT go out as cleartext:
  // `encrypted` encrypts; `keyLocked` blocks until unlock then encrypts;
  // `blocked` throws on encrypt (never sent); `checking` is an in-flight probe.
  const replyQuoteHidden =
    !!replyingTo &&
    encryptionState.kind !== 'encrypted' &&
    encryptionState.kind !== 'keyLocked' &&
    encryptionState.kind !== 'blocked' &&
    encryptionState.kind !== 'checking' &&
    isEncryptedSource(replyingTo)

  // Convert Message to EditInfo for the composer
  const editInfo: EditInfo | null = editingMessage?.conversationId === conversationId
    ? {
        id: editingMessage.id,
        rowId: messageRowId(editingMessage),
        ...editableForward(editingMessage),
        attachment: editingMessage.attachment,
      }
    : null

  const handleCorrection = async (messageId: string, newBody: string, attachment?: import('@fluux/sdk').FileAttachment): Promise<boolean> => {
    await sendCorrection(conversationId, editingMessage ?? messageId, newBody, attachment)
    return true
  }

  const handleRetract = async (messageId: string): Promise<void> => {
    await retractMessage(conversationId, editingMessage ?? messageId)
  }

  const handleSend = async (text: string): Promise<boolean> => {
    const sendingScope = captureAccountScope()
    const gate = checkEncryptionBeforeSend(encryptionState)
    if (gate.blocked) {
      if (gate.needsUnlock) openWebUnlockDialog()
      else if (gate.errorKey) {
        useToastStore.getState().addToast('error', gate.fallback ? t(gate.errorKey, gate.fallback) : t(gate.errorKey))
      }
      return false
    }

    // Unarchive conversation if archived (user is actively chatting)
    // and switch to Messages view to see it in the main list
    if (type === 'chat' && isArchived(conversationId)) {
      unarchiveConversation(conversationId)
      onSwitchToMessages?.(conversationId)
    }

    // Include reply info if replying to a message (with XEP-0428 fallback for compatibility)
    // SDK resolves stanzaId vs id for the protocol reference (XEP-0461)
    let replyTo: { id: string; to: string; fallback?: { author: string; body: string; fromEncrypted?: boolean } } | undefined
    if (replyingTo) {
      // The quote is sent with the reply, so it must not carry the private name you gave the
      // contact in your contact list (the reply preview above may keep it: it stays on this device).
      // Quote the contact by address; your own messages keep your local part.
      const authorName = replyingTo.isOutgoing ? getLocalPart(replyingTo.from) : getBareJid(replyingTo.from)
      replyTo = {
        id: replyingTo.id,
        to: replyingTo.from,
        fallback: { author: authorName, body: replyingTo.body, fromEncrypted: isEncryptedSource(replyingTo) }
      }
    }

    // If there's a pending attachment, upload it first (privacy: only upload when user explicitly sends).
    // When the conversation is E2EE-active we encrypt the file bytes
    // client-side with a fresh AES-256-GCM key before upload; the key/IV
    // then ride inside the OpenPGP `<payload/>` via the SDK's stanza
    // assembly, so the HTTP Upload server stores only ciphertext.
    let attachment: import('@fluux/sdk').FileAttachment | null | undefined
    if (pendingAttachment && uploadFile) {
      const encryptAttachment = encryptionState.kind === 'encrypted'
      attachment = await uploadFile(pendingAttachment.file, { encrypt: encryptAttachment })
      if (!attachment) {
        // Upload failed - don't send the message
        return false
      }
    }

    if (!sendingScope.isCurrent()) return false

    // The body is the file URL if no text was entered, otherwise the user's text
    const body = text || attachment?.url || ''
    const messageId = await sendMessage(conversationId, body, { replyTo, attachment: attachment ?? undefined })
    void donateIOSConversation(sendingScope.jid, conversationId, type, stores)

    // Notify parent of sent message ID for animation
    onMessageIdSent?.(messageId)

    // Clear pending attachment after sending
    if (pendingAttachment) {
      onRemovePendingAttachment?.()
    }

    // The composer consumed this draft before sending; a newer draft belongs to the user.

    // Process link preview in background (don't block on it)
    // Skip when encrypted — the fastening would leak URL/title/image in cleartext
    if (processLinkPreview && text && encryptionState.kind !== 'encrypted') {
      processLinkPreview(messageId, text, conversationId, type).catch(console.error)
    }

    // Clear the "new messages" marker after a short delay (user is actively engaged)
    setTimeout(() => clearFirstNewMessageId(conversationId), 500)

    return true
  }

  const handleTypingState = async (state: 'composing' | 'paused') => {
    let written = false
    await sendChatState(conversationId, state, () => { written = true })
    return written
  }

  return (
    <>
      <MessageComposer
        ref={composerRef}
        textareaRef={textareaRef}
        placeholder={t('chat.messageTo', { name: conversationName })}
        replyingTo={replyInfo}
        onCancelReply={onCancelReply}
        replyQuoteHidden={replyQuoteHidden}
        editingMessage={editInfo}
        onCancelEdit={onCancelEdit}
        onSendCorrection={handleCorrection}
        onRetractMessage={handleRetract}
        onComposingChange={onComposingChange}
        onConsumeDraft={consumeDraft}
        onSend={(text) => trackSend(handleSend(text))}
        onSendEasterEgg={(animation) => sendEasterEgg(conversationId, type, animation)}
        typingConversationId={conversationId}
        onSendTypingState={handleTypingState}
        onFileSelect={onFileSelect}
        uploadState={uploadState}
        isUploadSupported={isUploadSupported}
        pendingAttachment={pendingAttachment}
        onRemovePendingAttachment={onRemovePendingAttachment}
        onChoosePhoto={onChoosePhoto}
        disabled={!isConnected}
        value={text}
        onValueChange={setText}
        resolveInput={resolveInput}
        classifyInput={classifyInput}
        aboveInput={helpOpen ? <CommandHelpPanel commands={visibleCommands('chat')} onClose={() => setHelpOpen(false)} /> : undefined}
        hasExternalOverlay={helpOpen}
        onEditLastMessage={onEditLastMessage}
        encryptionState={encryptionState}
        onEncryptionClick={onEncryptionClick}
      />
    </>
  )
})
