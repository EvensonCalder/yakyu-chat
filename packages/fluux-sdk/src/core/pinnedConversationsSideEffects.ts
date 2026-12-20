// @scope.file sdk.core.pinned_conversations_side_effects
// @hash sha256:f01b3c4f92dba3e4
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.logger sha256:31434abac5cb53fc
// @ref default sdk.core.modules.pinned_conversations sha256:e8ea7eb3ed350513
// @ref default sdk.stores.pinned_store sha256:7d10fe7885571bb7
// @ref default sdk.stores.sdk_stores sha256:d9849331b45ba3b6
// Synchronize local pinned-conversation edits with the account's private PEP node (docs/XEP-PINNED_CONVERSATIONS.md), reconciling initial session reads and +notify pushes before publishing debounced updates. Automatically unpins destroyed rooms and respects server refusals without overwriting unsent local edits.

/**
 * Pinned conversations sync side effect (docs/XEP-PINNED_CONVERSATIONS.md).
 *
 * Reads the private node on every fresh session, adopts `+notify` pushes from
 * the account's other clients, and publishes local edits whole after a short
 * debounce. Nothing is published before the first read was answered: a
 * publish made on a guess would replace pins another device holds.
 *
 * @module Core/PinnedConversationsSideEffects
 */

import type { SideEffectHost } from './sideEffectHost'
import type { SideEffectsOptions } from './chatSideEffects'
import { defaultStores } from '../stores/sdkStores'
import { samePins } from '../stores/pinnedStore'
import { getBareJid } from './jid'
import type { PinnedConversation } from './types/pinned'
import { logInfo, logWarn } from './logger'

const PUBLISH_DEBOUNCE_MS = 1_000
const PUBLISH_RETRY_MS = 30_000
const MAX_PUBLISH_RETRIES = 3

/** A definitive server answer, as opposed to silence or a transport failure. */
function isDefinitiveRejection(error: unknown): boolean {
  return (error as { name?: unknown } | null)?.name === 'StanzaError'
}

export function setupPinnedConversationsSideEffects(
  client: SideEffectHost,
  options: SideEffectsOptions = {},
): () => void {
  const { pinned: pinnedStore, connection: connectionStore } = options.stores ?? defaultStores
  let account: string | undefined
  // Bumped on an account change or teardown: older work must not touch the store or send.
  let epoch = 0
  let timer: ReturnType<typeof setTimeout> | undefined
  let publishing = false
  // The list a publish is sending: the server's notification of it can arrive before the publish's result.
  let inFlight: PinnedConversation[] | undefined
  let failures = 0

  const state = () => pinnedStore.getState()
  const online = () => connectionStore.getState().status === 'online'

  function clearTimer(): void {
    if (timer) clearTimeout(timer)
    timer = undefined
  }

  function schedule(delayMs = PUBLISH_DEBOUNCE_MS): void {
    clearTimer()
    timer = setTimeout(() => { timer = undefined; void publish() }, delayMs)
  }

  async function publish(): Promise<void> {
    const s = state()
    if (publishing || !s.synced || s.refused || !s.dirty || !online()) return
    const mine = epoch
    const sent = s.pins
    publishing = true
    inFlight = sent
    try {
      await client.internal.pinnedConversations.publish(sent)
      if (mine !== epoch) return
      failures = 0
      state().markPublished(sent)
      logInfo('PinnedConversations: published list')
    } catch (error) {
      if (mine !== epoch) return
      if (isDefinitiveRejection(error)) {
        // The server will not take this node: the pins stay on this device.
        logWarn(`PinnedConversations: server refused the list: ${String(error)}`)
        state().setRefused(true)
        return
      }
      failures++
      logWarn(`PinnedConversations: publish failed (${failures}): ${error instanceof Error ? error.message : String(error)}`)
      if (!timer && failures <= MAX_PUBLISH_RETRIES) schedule(PUBLISH_RETRY_MS)
    } finally {
      if (mine === epoch) {
        publishing = false
        inFlight = undefined
        // An edit made while this publish was in flight needs its own.
        if (state().dirty && !timer && failures === 0) schedule()
      }
    }
  }

  async function refresh(): Promise<void> {
    const jid = getBareJid(connectionStore.getState().jid ?? '')
    if (jid && account && account !== jid) switchAccount()
    if (jid) account = jid
    const mine = epoch
    const result = await client.internal.pinnedConversations.fetch()
    if (mine !== epoch) return
    if (result.status === 'unavailable') {
      logInfo('PinnedConversations: read unanswered; keeping the local list')
      return
    }
    if (result.status === 'refused') {
      state().setRefused(true)
      state().setSynced(true)
      return
    }
    state().setRefused(false)
    // An absent node on a fresh account holds nothing to adopt: pins already on this device seed it.
    if (result.status === 'absent') state().seed()
    else state().reconcile(result.pins)
    state().setSynced(true)
    if (state().dirty) schedule(0)
  }

  function switchAccount(): void {
    epoch += 1
    clearTimer()
    publishing = false
    failures = 0
    state().reset()
    state().hydrate()
  }

  const unsubscribePhase = client.internal.on('sessionPhase', (phase) => {
    if (phase.kind === 'fresh') {
      // A new session reads again: until it answers, nothing is published.
      state().setSynced(false)
      void refresh().catch(() => {})
    } else if (state().synced) {
      schedule(0)
    } else {
      void refresh().catch(() => {})
    }
  })

  const unsubscribeNotify = client.subscribe('pinned:synced', (update) => {
    // A push before the first read is answered is as good as a read: it is the server's list.
    // Our own publish coming back: acknowledge it, so edits made since stay edits rather than being merged against the old base.
    if (inFlight && samePins(update.pins, inFlight)) {
      state().markPublished(inFlight)
      return
    }
    state().reconcile(update.pins)
    if (state().synced && state().dirty) schedule()
  })

  // A destroyed room takes its bookmark with it, so its pin goes too.
  const unsubscribeRoomRemoved = client.subscribe('room:removed', ({ roomJid }) => state().unpin(roomJid))

  const unsubscribeStore = pinnedStore.subscribe((next, previous) => {
    if (next.pins !== previous.pins && next.dirty) {
      failures = 0
      schedule()
    }
  })

  const unsubscribeAccount = connectionStore.subscribe((next) => {
    const jid = getBareJid(next.jid ?? '')
    if (jid && account && account !== jid) { switchAccount(); account = jid }
  })

  // Going offline cancels a pending publish; the dirty flag keeps the edit for the next session.
  let previousStatus = connectionStore.getState().status
  const unsubscribeConnection = connectionStore.subscribe((next) => {
    if (next.status !== 'online' && previousStatus === 'online') clearTimer()
    previousStatus = next.status
  })

  return () => {
    epoch += 1
    clearTimer()
    unsubscribePhase(); unsubscribeNotify(); unsubscribeRoomRemoved(); unsubscribeStore(); unsubscribeAccount(); unsubscribeConnection()
  }
}
