// @scope.file app.components.share_inbox
// @hash sha256:d5ab359405ecd5da
// @ref default app.accounts.room_open_pgp_preference sha256:28a0b8477dcf0507
// @ref default app.e2ee.encryption_send_error sha256:9519589c7f0fbd3e
// @ref default app.encryption.conversation_state sha256:2a84b325a76f8c64
// @ref default app.encryption.room_preference sha256:46469b66efc54c12
// @ref default app.hooks.use_file_upload sha256:cd46b2bcf2a35070
// @ref default app.hooks.use_navigate_to_target sha256:f5e1364cb2dca0f6
// @ref default app.hooks.use_pending_attachment sha256:9102873fcf7ba80a
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default app.platform.ios.share_suggestions sha256:b52c3fc71fcdc100
// @ref default app.utils.pending_sends sha256:459b313f8369146a
// @ref default app.utils.share_inbox sha256:0064d13c2d028915
// @ref default sdk.hooks.use_chat_actions sha256:beda0c5bbfe34c23
// @ref default sdk.hooks.use_connection_status sha256:19dba8850c91c38a
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Native OS share-extension intake modal (mobile and macOS desktop) requiring explicit recipient confirmation before uploading and sending shared text or media. Keys the dialog by item and account JID to reset on account switch and re-validates account scope, connection, destination availability, and encryption state inside deliverShare's pre-send check.
import { useCallback, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useSDKStores, useChatActions, useConnectionStatus } from '@fluux/sdk'
import { useRoomStore, useRosterStore } from '@fluux/sdk/react'
import { platform } from '@/platform'
import { useFileUpload } from '@/hooks/useFileUpload'
import { usePendingAttachment } from '@/hooks/usePendingAttachment'
import { encryptionSendBlock, useConversationEncryptionState } from '@/hooks/useConversationEncryptionState'
import { checkEncryptionBeforeSend } from '@/e2ee/encryptionSendError'
import { useNavigateToTarget } from '@/hooks/useNavigateToTarget'
import { useWebUnlockDialogStore } from '@/stores/webUnlockDialogStore'
import { nativeShareInbox, deliverShare, resolveShareDestination, type ShareInbox as InboxAPI, type SharedItem } from '@/utils/shareInbox'
import { ModalShell } from './ModalShell'
import { ContactSelector } from './ContactSelector'
import { MessageComposer } from './MessageComposer'
import { donateIOSConversation } from '@/platform/ios/shareSuggestions'
import { trackSend } from '@/utils/pendingSends'
import { roomRequiresOpenPgp, useRoomRequiresOpenPgp } from '@/accounts/roomOpenPgpPreference'

/**
 * Imports require recipient confirmation, including account-bound system suggestions.
 *
 * A pending import is the share the user just started, so it opens at once and
 * stays open until it is sent or cancelled; cancelling discards it.
 */
export function ShareInbox({ api: suppliedAPI }: { api?: InboxAPI }) {
  const api = suppliedAPI ?? ((platform().shell === 'mobile' || (platform().shell === 'desktop' && platform().os === 'macos')) ? nativeShareInbox : null)
  const { jid } = useConnectionStatus()
  const [items, setItems] = useState<SharedItem[]>([])
  const refresh = useCallback(async () => {
    if (!api) return
    // A failed listing keeps the imports already shown; the next focus retries.
    try { setItems(await api.list()) } catch { /* keep the current items */ }
  }, [api])
  useEffect(() => {
    if (!api) return
    const resume = () => { if (document.visibilityState === 'visible') void refresh() }
    void refresh()
    window.addEventListener('focus', resume)
    document.addEventListener('visibilitychange', resume)
    return () => {
      window.removeEventListener('focus', resume)
      document.removeEventListener('visibilitychange', resume)
    }
  }, [api, refresh])
  if (!api || !items[0]) return null
  // An account change starts the import over, so it is never sent to a recipient chosen under another account.
  return <SharedItemDialog key={`${items[0].id}:${jid ?? ''}`} item={items[0]} api={api} onRemoved={refresh} />
}

function SharedItemDialog({ item, api, onRemoved }: {
  item: SharedItem; api: InboxAPI; onRemoved: () => Promise<void>
}) {
  const stores = useSDKStores()
  const { connection: connectionStore, room: roomStore, roster: rosterStore, captureAccountScope } = stores
  const { t } = useTranslation()
  const { jid, isConnected } = useConnectionStatus()
  const account = useRef({ jid, scope: captureAccountScope() })
  const [target, setTarget] = useState<{ jid: string; name: string; type: 'chat' | 'groupchat' } | null>(null)
  const [text, setText] = useState(item.text)
  const [loaded, setLoaded] = useState(false)
  const [error, setError] = useState(false)
  const [busy, setBusy] = useState(false)
  const [sent, setSent] = useState(false)
  const busyRef = useRef(false)
  const rooms = useRoomStore(s => s.rooms)
  const contacts = useRosterStore(s => s.contacts)
  const rosterAccount = useRosterStore(s => s.accountJid)
  const rosterLoaded = useRosterStore(s => s.isLoaded)
  const suggestionHandled = useRef(false)
  const [suggested, setSuggested] = useState(false)
  useEffect(() => {
    if (suggestionHandled.current || !rosterLoaded) return
    const destination = resolveShareDestination(item.suggestedDestination, jid ?? null, rosterAccount, contacts, rooms)
    if (destination) { suggestionHandled.current = true; setTarget(destination); setSuggested(true) }
  }, [item.suggestedDestination, jid, rosterAccount, rosterLoaded, contacts, rooms])
  const selectTarget = (destination: typeof target) => {
    suggestionHandled.current = true
    setSuggested(false)
    setTarget(destination)
  }
  const { sendMessage } = useChatActions()
  const upload = useFileUpload()
  const uploadCancelled = useRef(false)
  // A large photo is prepared from the import in place; only the representation chosen is loaded.
  const { pendingAttachment, stageShared, choosePhoto, clear } = usePendingAttachment(upload.maxFileSize)
  const file = pendingAttachment?.file
  const encryption = useConversationEncryptionState(target?.jid ?? null, target?.type ?? 'chat')
  const encryptRoom = useRoomRequiresOpenPgp(account.current.scope.jid, target?.type === 'groupchat' ? target.jid : '')
  const current = useRef({ connectionStore, jid, isConnected, encryption, target })
  useEffect(() => {
    current.current = { connectionStore, jid, isConnected, encryption, target }
  }, [connectionStore, jid, isConnected, encryption, target])
  const mounted = useRef(true)
  useEffect(() => { mounted.current = true; return () => { mounted.current = false } }, [])
  const unlock = useWebUnlockDialogStore(s => s.openWebUnlockDialog)
  const { navigateToConversation, navigateToRoom } = useNavigateToTarget()
  const load = useCallback(async () => {
    setError(false)
    try { await stageShared(item, api); setLoaded(true) } catch { setError(true) }
  }, [api, item, stageShared])
  useEffect(() => { void load() }, [load])
  // A contact whose keys all wait for a decision would otherwise receive the file unencrypted.
  const isEncryptionBlocked = (state: ReturnType<typeof useConversationEncryptionState>) =>
    ['checking', 'blocked', 'rejected', 'keyLocked'].includes(state.kind) || encryptionSendBlock(state) !== null
  const blocked = isEncryptionBlocked(encryption)
  const remove = async () => { await api.remove(item.id); await onRemoved() }
  const cancel = () => {
    if (busyRef.current) return
    busyRef.current = true
    setBusy(true)
    void remove().catch(() => setError(true)).finally(() => { busyRef.current = false; setBusy(false) })
  }
  const cancelUpload = () => {
    uploadCancelled.current = true
    upload.cancelUpload()
  }
  const send = async (body: string) => {
    if (!target || busyRef.current || sent) return false
    const gate = checkEncryptionBeforeSend(encryption)
    if (gate.blocked) {
      if (gate.needsUnlock) unlock()
      else setError(true)
      return false
    }
    busyRef.current = true
    setBusy(true)
    setError(false)
    uploadCancelled.current = false
    const snapshot = current.current
    try {
      await trackSend(deliverShare(body, file, {
        check: () => {
          const live = current.current
          if (!mounted.current || live.connectionStore !== snapshot.connectionStore ||
              !account.current.scope.isCurrent() || live.jid !== account.current.jid || !live.isConnected || live.target !== snapshot.target ||
              live.encryption.kind !== snapshot.encryption.kind || isEncryptionBlocked(live.encryption)) throw new Error('Share context changed')
          if (suggested) {
            const roster = rosterStore.getState()
            if (!roster.isLoaded || !resolveShareDestination(item.suggestedDestination, live.jid ?? null, roster.accountJid, roster.contacts, roomStore.getState().rooms)) throw new Error('Suggested destination unavailable')
          }
          if (target.type === 'groupchat') {
            const room = roomStore.getState().rooms.get(target.jid)
            if (!room?.joined || room.selfOccupant?.role === 'visitor') throw new Error('Room unavailable')
            const accountJid = account.current.scope.jid
            if (accountJid && roomRequiresOpenPgp(accountJid, target.jid) !== encryptRoom) {
              throw new Error('Room encryption changed during sharing')
            }
          }
        },
        upload: f => upload.uploadFile(f, { encrypt: encryption.kind === 'encrypted' }),
        send: (value, attachment) => sendMessage(target.jid, value, { attachment }),
        sent: () => {
          setSent(true)
          void donateIOSConversation(account.current.jid?.split('/')[0] ?? null, target.jid, target.type, stores)
          if (target.type === 'groupchat') navigateToRoom(target.jid)
          else navigateToConversation(target.jid)
        },
        remove,
      }))
      return true
    } catch { setError(!uploadCancelled.current); return false }
    finally { busyRef.current = false; setBusy(false) }
  }
  return <ModalShell align="top" dialogLabel={t('sharing.title')} title={t('sharing.title')} onClose={cancel} width="max-w-md" panelClassName="max-h-[80dvh] flex flex-col">
    <div className="p-4 space-y-3 overflow-y-auto min-h-0">
      <p className="text-sm text-fluux-muted">{sent ? t('sharing.sent') : t('sharing.choose')}</p>
      {!target && !sent && <>
        <ContactSelector selectedContacts={[]} onSelectionChange={() => {}}
          onPick={value => selectTarget({ jid: value, name: value, type: 'chat' })} />
        {Array.from(rooms.values()).filter(room => room.joined && room.selfOccupant?.role !== 'visitor').map(room =>
          <button type="button" key={room.jid} className="block w-full rounded p-2 text-start hover:bg-fluux-hover break-words" onClick={() => selectTarget({ jid: room.jid, name: room.name, type: 'groupchat' })}>{room.name}</button>)}
      </>}
      {target && <div className="flex items-center gap-2 min-w-0">
        <span className="truncate flex-1">{target.name}</span>
        <button type="button" disabled={busy || sent} className="p-2 text-fluux-muted" onClick={() => selectTarget(null)}>{t('common.back')}</button>
      </div>}
      {!target && <p className="whitespace-pre-wrap break-words max-h-32 overflow-y-auto">{item.text}</p>}
      {!target && item.name && <p className="break-words">{item.name}</p>}
      {error && <p role="alert" className="text-fluux-red text-sm">{t('contacts.error')}</p>}
      {!loaded && error && <button type="button" onClick={() => void load()}>{t('chat.retry')}</button>}
      {target && !sent && <MessageComposer
        placeholder={t('chat.messageTo', { name: target.name })}
        value={text} onValueChange={setText} onSend={send} commandsEnabled={false}
        onRemovePendingAttachment={clear}
        onChoosePhoto={mode => { choosePhoto(mode).catch(() => setError(true)) }}
        pendingAttachment={pendingAttachment}
        isUploadSupported={upload.isSupported}
        uploadState={{ isUploading: upload.isUploading, progress: upload.progress, file: upload.file, error: upload.error, clearError: upload.clearError, cancel: cancelUpload }}
        encryptionState={encryption} onEncryptionClick={encryption.kind === 'keyLocked' ? unlock : undefined}
        disabled={(!loaded && !pendingAttachment?.photo) || busy || !isConnected || sent}
        sendDisabled={blocked || (!!file && !upload.isSupported)}
      />}
    </div>
    {!sent && <div className="shrink-0 flex justify-end border-t border-fluux-border p-3">
      <button type="button" disabled={busy} className="px-3 py-2 rounded text-fluux-muted hover:bg-fluux-hover" onClick={cancel}>{t('common.cancel')}</button>
    </div>}
  </ModalShell>
}
