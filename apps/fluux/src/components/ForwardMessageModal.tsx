// @scope.file app.components.forward_message_modal
// @hash sha256:6e64c4850c1df7cc
// @ref default app.components.composer.mobile_enter sha256:e0528d7c8f9b47be
// @ref default app.e2ee.encryption_send_error sha256:9519589c7f0fbd3e
// @ref default app.encryption.room_preference sha256:46469b66efc54c12
// @ref default app.hooks.use_keyboard_shortcuts sha256:80f5c9c68285ab20
// @ref default app.utils.forward_message sha256:3994a709bdfa4668
// @ref default app.utils.pending_sends sha256:459b313f8369146a
// @ref default sdk.core.modules.chat sha256:8ec085f18d48f102
// @ref default sdk.hooks.use_chat_actions sha256:beda0c5bbfe34c23
// @ref default sdk.hooks.use_room_actions sha256:f869612ddfcb37f7
// @ref default sdk.hooks.use_roster sha256:8b69631de20ba1a2
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Own the message forwarding modal across 1:1 chats and joined MUC rooms, locking destination kind at selection time and refusing to forward encrypted sources into unencrypted rooms or plaintext fallbacks.

import { useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { FileAttachment } from '@fluux/sdk'
import { useChatActions, useRoomActions, useRoster, useSDKStores } from '@fluux/sdk'
import { useChatStore, useRoomStore } from '@fluux/sdk/react'
import { encryptionSendErrorKey, isKeysAwaitingDecision } from '@/e2ee/encryptionSendError'
import { roomRequiresOpenPgp } from '@/accounts/roomOpenPgpPreference'
import { formatShortcutKey } from '@/hooks/useKeyboardShortcuts'
import { useContactSecurityRequestStore } from '@/stores/contactSecurityRequestStore'
import { trackSend } from '@/utils/pendingSends'
import { composeForward, composeForwardWithCopy, type ForwardQuote } from '@/utils/forwardMessage'
import { ContactSelector } from './ContactSelector'
import { usesMobileEnterKey } from './composer/mobileEnter'
import { ModalShell } from './ModalShell'
import { TextArea } from './ui/TextInput'

import type { ForwardTarget } from './conversation/forwardMessageContext'

interface ForwardMessageModalProps {
  /** The room message link; left out for a one-to-one message, which has none. */
  link?: string
  /** The readable source text; left out when the source cannot be read. */
  quote?: ForwardQuote
  /** The source's file, sent again as a file rather than only as a link or caption. */
  attachment?: FileAttachment
  /** Multiple messages to forward chronologically, each keeping its own attachment, quote, link, and E2EE checks. */
  items?: readonly ForwardTarget[]
  /** Called right after all selected messages have been sent. */
  onSent?: () => void
  onClose: () => void
}

/** Forward one or more messages chronologically as an optional comment plus attributed quotes, files, and links. */
export function ForwardMessageModal({ link, quote, attachment, items, onSent, onClose }: ForwardMessageModalProps) {
  const targets: readonly ForwardTarget[] = items && items.length > 0 ? items : [{ link, quote, attachment }]
  const isBatch = targets.length > 1
  const { room: roomStore, captureAccountScope } = useSDKStores()
  const accountJid = captureAccountScope?.().jid ?? ''
  const { t } = useTranslation()
  const { contacts } = useRoster()
  const conversations = useChatStore(s => s.conversations)
  const rooms = useRoomStore(s => s.rooms)
  const chat = useChatActions()
  const room = useRoomActions()
  const [destination, setDestination] = useState('')
  const [comment, setComment] = useState('')
  const [sending, setSending] = useState(false)
  const [failed, setFailed] = useState<string | null>(null)
  // The contact whose keys all wait for a decision: the refusal names them and offers Review keys.
  const [heldPeer, setHeldPeer] = useState<string | null>(null)
  const requestContactSecurity = useContactSecurityRequestStore(s => s.requestContactSecurity)
  const inFlight = useRef(false)
  const commentRef = useRef<HTMLTextAreaElement>(null)
  const pickerId = useId()
  // As in the chat composer, Enter adds a line on phones; Cmd-Enter (Ctrl-Enter) sends everywhere.
  const enterAddsLine = usesMobileEnterKey()

  const chats = new Map(contacts.filter(contact => !rooms.has(contact.jid)).map(contact => [contact.jid, contact.name || contact.jid]))
  for (const conversation of conversations.values()) {
    if (conversation.type === 'chat' && !conversation.id.includes('/') && !rooms.has(conversation.id) && !chats.has(conversation.id)) {
      chats.set(conversation.id, conversation.name || conversation.id)
    }
  }
  // Encrypted quotes may go to direct chats (where the SDK enforces encryption) or
  // joined rooms that require OpenPGP for this account.
  const encryptedSource = targets.some(item => !!item.quote?.fromEncrypted)
  const joinedRooms = Array.from(rooms.values()).filter(item =>
    item.joined &&
    item.selfOccupant?.role !== 'visitor' &&
    (!encryptedSource || (Boolean(accountJid) && roomRequiresOpenPgp(accountJid, item.jid))),
  )
  const validDestination = destination.startsWith('room:')
    ? joinedRooms.some(item => item.jid === destination.slice(5))
    : destination.startsWith('chat:') && chats.has(destination.slice(5))
  // The picker lists roster contacts itself; offer the other chats and the joined rooms beside them,
  // and hide roster entries that are rooms you cannot speak in.
  const suggestions = [
    ...Array.from(chats, ([jid, name]) => ({ jid, name })),
    ...joinedRooms.map(item => ({ jid: item.jid, name: item.name || item.jid })),
  ]
  const hiddenRooms = contacts.filter(contact => rooms.has(contact.jid) && !joinedRooms.some(item => item.jid === contact.jid))
    .map(contact => contact.jid)

  // Keep the kind chosen at pick time, so a room that is left later is never sent to as a chat.
  const pick = (jid: string) => {
    const kind = joinedRooms.some(item => item.jid === jid) ? 'room' : chats.has(jid) ? 'chat' : null
    if (!kind) return
    setDestination(`${kind}:${jid}`)
    commentRef.current?.focus()
  }

  const send = async () => {
    if (inFlight.current || !validDestination) return
    inFlight.current = true
    setSending(true)
    setFailed(null)
    setHeldPeer(null)
    try {
      // The quote and link are marked as fallback: Fluux hides them when it can show the source.
      const jid = destination.slice(5)
      if (destination.startsWith('room:')) {
        if (encryptedSource && (!accountJid || !roomRequiresOpenPgp(accountJid, jid))) {
          throw new Error('Encrypted source cannot go to an unencrypted room')
        }
        const liveRoom = roomStore.getState().rooms.get(jid)
        if (!liveRoom?.joined || liveRoom.selfOccupant?.role === 'visitor') throw new Error('Room unavailable')
        for (let i = 0; i < targets.length; i++) {
          const item = targets[i]
          const { body, references } = composeForward(i === 0 ? comment : '', item.link, item.quote)
          await trackSend(room.sendMessage(jid, body, { references, ...(item.attachment && { attachment: item.attachment }) }))
        }
      } else {
        // The SDK routes known room addresses as groupchat even via chat actions.
        if (roomStore.getState().rooms.has(jid)) throw new Error('Destination changed')
        for (let i = 0; i < targets.length; i++) {
          const item = targets[i]
          const itemComment = i === 0 ? comment : ''
          const fileOptions = item.attachment ? { attachment: item.attachment } : {}
          const withCopy = composeForwardWithCopy(itemComment, item.link, item.quote)
          if (withCopy) {
            const { body, references, forwarded } = withCopy
            await trackSend(chat.sendMessage(jid, body, { references, forwarded, ...fileOptions }))
          } else {
            const { body, references } = composeForward(itemComment, item.link, item.quote)
            await trackSend(chat.sendMessage(jid, body, { references, ...fileOptions }))
          }
        }
      }
      onSent?.()
      onClose()
    } catch (err) {
      // Encryption refusals say why: the message stays unsent rather than going out as plaintext.
      if (destination.startsWith('chat:') && isKeysAwaitingDecision(err)) setHeldPeer(destination.slice(5))
      setFailed(encryptionSendErrorKey(err) ?? 'chat.forwardFailed')
    } finally {
      inFlight.current = false
      setSending(false)
    }
  }

  const modalTitle = isBatch
    ? t('chat.multiSelect.forwardTitle', { count: targets.length })
    : t('chat.forwardMessageLink')

  return (
    <ModalShell title={modalTitle} dialogLabel={modalTitle}
      dismissable={!sending} onClose={onClose} width="max-w-md" panelClassName="max-h-[90vh] flex flex-col">
      <div className="p-4 space-y-4 overflow-y-auto">
        <p className="text-sm text-fluux-muted">
          {isBatch
            ? t('chat.multiSelect.forwardDescription', { count: targets.length })
            : t(link ? 'chat.forwardLinkOnly' : 'chat.forwardQuoteOnly')}
        </p>
        {isBatch && (
          <ul className="space-y-1.5 rounded-lg bg-fluux-bg p-2.5 text-xs text-fluux-muted border border-fluux-border">
            {targets.slice(0, 3).map((item, idx) => (
              <li key={idx} className="truncate">
                {item.quote?.author ? <span className="font-medium text-fluux-text">{item.quote.author}: </span> : null}
                <span>{item.quote?.text ?? item.attachment?.name ?? item.link ?? ''}</span>
              </li>
            ))}
            {targets.length > 3 && (
              <li className="text-fluux-muted/80">{t('chat.multiSelect.forwardMore', { count: targets.length - 3 })}</li>
            )}
          </ul>
        )}
        {encryptedSource && <p className="text-sm text-fluux-muted">{t('chat.forwardEncryptedOnly')}</p>}
        <div className="text-sm text-fluux-text">
          <label htmlFor={pickerId} className="block mb-1">{t('chat.forwardDestination')}</label>
          <ContactSelector inputId={pickerId} selectedContacts={destination ? [destination.slice(5)] : []}
            onSelectionChange={jids => { if (jids.length === 0) setDestination('') }} onPick={pick}
            extraSuggestions={suggestions} excludeJids={hiddenRooms} allowTypedJid={false} disabled={sending}
            placeholder={t('chat.forwardChoose')} addMorePlaceholder="" />
          {destination && !validDestination && <p className="mt-1 text-xs text-fluux-error">{t('chat.forwardUnavailable')}</p>}
        </div>
        <label className="block text-sm text-fluux-text">
          {t('chat.forwardComment')}
          {/* Enter sends and Shift-Enter adds a line, as in the chat composer; an Enter that confirms an input-method composition is the input method's. */}
          <TextArea ref={commentRef} value={comment} onChange={event => setComment(event.target.value)} disabled={sending} rows={3}
            onKeyDown={event => {
              if (event.key !== 'Enter' || event.nativeEvent.isComposing || event.keyCode === 229) return
              if (event.metaKey || event.ctrlKey || (!event.shiftKey && !usesMobileEnterKey())) {
                event.preventDefault()
                // A held key repeats here after picking a destination with Enter: that press must not also send.
                if (!event.repeat) void send()
              }
            }}
            className="mt-1 w-full p-2 rounded bg-fluux-bg text-fluux-text border border-fluux-hover resize-none" />
        </label>
        {attachment && <p className="text-xs text-fluux-muted break-all">{attachment.name ?? attachment.url}</p>}
        {link && <p className="text-xs text-fluux-muted break-all">{link}</p>}
        {failed && heldPeer ? (
          <div role="alert" className="text-sm text-fluux-error space-y-2">
            <p>{t('chat.encryption.heldKeys.all', { name: chats.get(heldPeer) ?? heldPeer })}</p>
            <button type="button" onClick={() => { requestContactSecurity(heldPeer); onClose() }}
              className="px-3 py-1 text-xs font-medium rounded bg-fluux-hover text-fluux-text hover:bg-fluux-active">
              {t('chat.encryption.heldKeys.review')}
            </button>
          </div>
        ) : failed && <p role="alert" className="text-sm text-fluux-error">{t(failed)}</p>}
      </div>
      <div className="flex justify-end gap-2 px-4 py-3 border-t border-fluux-hover">
        <button type="button" onClick={onClose} disabled={sending}
          className="px-4 py-2 text-sm rounded text-fluux-muted hover:bg-fluux-hover disabled:opacity-50">{t('common.cancel')}</button>
        <button type="button" onClick={() => { void send() }} disabled={!validDestination || sending} aria-keyshortcuts={enterAddsLine ? 'Meta+Enter Control+Enter' : 'Enter'}
          className="px-4 py-2 text-sm rounded bg-fluux-brand text-fluux-text-on-accent hover:bg-fluux-brand-hover disabled:opacity-50 disabled:cursor-not-allowed">
          {t(sending ? 'chat.forwardSending' : 'chat.forwardSend')}
          {!sending && <kbd aria-hidden="true" className="hidden sm:inline ms-2 font-sans text-xs">{formatShortcutKey({ key: 'Enter', modifiers: enterAddsLine ? ['meta'] : [] })}</kbd>}
        </button>
      </div>
    </ModalShell>
  )
}
