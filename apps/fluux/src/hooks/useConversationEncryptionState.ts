// @scope.file app.encryption.conversation_state
// @hash sha256:2a84b325a76f8c64
// @implements spec.stanza_encryption sha256:675e698ae3feca9f
// @ref app.encryption.room_preference sha256:46469b66efc54c12 : Observe per-account room OpenPGP requirements to compute room encryption state and toggle eligibility.
// @ref default sdk.e2ee.manager sha256:15de94aa550e19ae : Read live conversation security, peer identities, and change subscriptions from the account E2EE manager.
// @ref default app.accounts.room_open_pgp_preference sha256:28a0b8477dcf0507
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.hooks.use_connection_status sha256:19dba8850c91c38a
// @ref default sdk.provider.xmppprovider sha256:f2a95463cbf09024
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Derive live 1:1 and room encryption state from the SDK manager, exposing partial-recipient missing-key lists, accurate room/plugin unavailability reasons, and on-demand refresh handles.
import { useCallback, useEffect, useMemo, useState } from 'react'
import { getBareJid, useConnectionStatus, useXMPPContext } from '@fluux/sdk'
import { useRoomStore } from '@fluux/sdk/react'
import type { ConversationSecurity, E2EEManager, PeerIdentity, PeerIdentityGroup, TrustState } from '@fluux/sdk'
import { useRoomRequiresOpenPgp } from '@/accounts/roomOpenPgpPreference'
import { useEncryptionSettingsStore } from '@/stores/encryptionSettingsStore'

/** Why an identity or certificate cannot receive messages, as the SDK reports it. */
export interface EncryptionProblem {
  id: string
  code: string
  detail: string
  /** Member bare JID when this problem comes from a MUC room evaluation. */
  peer?: string
}

/**
 * Per-conversation encryption status surfaced to the composer chip, the
 * header shield and the Security tab. The SDK computes it from the registered
 * protocols; the app holds no protocol branches.
 *
 * - `disabled`    — master toggle is off (and room does not require encryption),
 *                   we're not online, or there is no active conversation.
 * - `checking`    — waiting for the SDK to answer for this conversation.
 * - `encrypted`   — messages are encrypted. `trust` is the SDK's aggregate over
 *                   the keys that receive messages. `fingerprint` is the key
 *                   shown to the user (the one in use, or the first of several).
 *                   `isNew` marks a contact met recently and not verified;
 *                   `partlyVerified` a contact with a verified key whose
 *                   messages also go to a key that is not verified.
 *                   `waiting` counts the keys that receive nothing until the
 *                   user approves them (a verified contact's new keys), and
 *                   `pending` those of them that wait for the protocol to
 *                   finish preparing its trust data instead.
 *                   `canVerify` and `canClearVerification` say whether the
 *                   protocol accepts that decision for this contact now.
 * - `blocked`       — retired: no protocol produces it any more. Kept for the
 *                     surfaces that still draw it.
 * - `unsupported`   — no registered protocol can encrypt to this contact.
 *                     Composer falls back to plaintext. `needsDecision` marks a
 *                     contact (or room member) whose keys all wait for the user's decision:
 *                     nothing can be sent then (see {@link encryptionSendBlock});
 *                     `waiting` and `pending` count them as for `encrypted`;
 *                     `listError` marks keys that could not be read, with a way
 *                     to ask again. `groups` lists the keys known meanwhile.
 * - `rejected`      — keys exist (or a room requires encryption that cannot be satisfied)
 *                     and none can receive messages; `reasons` carries one entry per
 *                     problem so the UI can explain. `distrusted` marks keys the user
 *                     refused: nothing can be sent then.
 * - `plaintextForced` — user has explicitly disabled encryption for this conversation
 *                       (or an eligible room has OpenPGP off and can be toggled on).
 * - `keyLocked`     — encryption would be used, but the local private key is
 *                     locked (web session passphrase not yet entered).
 */
export type ConversationEncryptionState =
  | { kind: 'disabled' }
  | { kind: 'checking' }
  | { kind: 'plaintextForced'; protocolId?: string; displayName?: string }
  | {
      kind: 'encrypted'
      protocolId: string
      displayName: string
      fingerprint?: string
      /** True when all active encryption keys for this conversation are post-quantum. */
      isPostQuantum?: boolean
      /** Human-readable algorithm summary for the active key (e.g. `ML-DSA-65+Ed25519 · ML-KEM-768+X25519`). */
      keyAlgorithm?: string
      /** The key a trust decision applies to; set with `canVerify` or `canClearVerification`. */
      identityId?: string
      /** Every method's keys for this contact, for the Security tab's list. */
      groups?: PeerIdentityGroup[]
      /** The keys could not be listed this time; the conversation is encrypted all the same. */
      listError?: { retry: () => void }
      trust: TrustState
      isNew?: true
      partlyVerified?: true
      /** How many keys receive nothing until the user approves them. */
      waiting?: number
      /** How many of the waiting keys wait for the protocol's trust data instead. */
      pending?: number
      canVerify?: true
      canClearVerification?: true
      /** Non-self room members with usable encryption keys for a MUC. */
      memberCount?: number
      /** Non-self room members whose active keys are all verified. */
      verifiedMembers?: number
      /** Non-self room members confirmed to have no published OpenPGP public key. */
      missingKeyPeers?: string[]
    }
  | {
      kind: 'roomUnavailable'
      reason: 'plugin-disabled' | 'room-ineligible'
      missingMembersOnly?: boolean
      missingNonAnonymous?: boolean
      isIrcGateway?: boolean
    }
  | { kind: 'blocked'; pinnedFingerprint: string; advertisedFingerprint: string }
  | {
      kind: 'unsupported'
      groups?: PeerIdentityGroup[]
      needsDecision?: true
      waiting?: number
      pending?: number
      /** Blocking member bare JIDs when a MUC needs a trust decision. */
      decisionPeers?: string[]
      listError?: { retry: () => void }
    }
  | { kind: 'rejected'; reasons: EncryptionProblem[]; groups?: PeerIdentityGroup[]; distrusted?: true }
  | { kind: 'keyLocked'; fingerprint?: string; groups?: PeerIdentityGroup[]; listError?: { retry: () => void } }

/**
 * Whether every key that receives nothing waits only for the protocol to
 * finish preparing its trust data (`pending`), not for the user's decision.
 */
export function waitsOnlyForTrustData(state: { waiting?: number; pending?: number }): boolean {
  return (state.pending ?? 0) > 0 && state.pending === state.waiting
}

export type EncryptionSendBlockReason =
  | 'awaiting-decision'
  | 'trust-pending'
  | 'distrusted'
  | 'plugin-disabled'
  | 'room-ineligible'
  | 'peer-key-missing'
  | 'peer-keyset-incomplete'

/**
 * Why nothing can be sent to this conversation now, if so: every key waits for the
 * user's decision, every key waits for the protocol to finish preparing its
 * trust data, the user refused every key, or a required encrypted room cannot
 * satisfy its encryption requirements. The SDK then refuses to encrypt and
 * never sends plaintext, so a send must not start, nor an upload.
 */
export function encryptionSendBlock(
  state: ConversationEncryptionState,
): EncryptionSendBlockReason | null {
  if (state.kind === 'unsupported' && state.needsDecision) {
    return waitsOnlyForTrustData(state) ? 'trust-pending' : 'awaiting-decision'
  }
  if (state.kind === 'rejected') {
    if (state.reasons.some((r) => r.code === 'plugin-disabled')) return 'plugin-disabled'
    if (state.reasons.some((r) => r.code === 'room-ineligible')) return 'room-ineligible'
    if (state.distrusted) return 'distrusted'
    if (state.reasons.some((r) => r.code === 'peer-key-missing')) return 'peer-key-missing'
    if (state.reasons.some((r) => r.code === 'peer-keyset-incomplete' || !!r.peer)) return 'peer-keyset-incomplete'
  }
  return null
}

/** The identity to show for a conversation: the one in use, or the first of several in use. */
function shownIdentity(identities: PeerIdentity[]): PeerIdentity | undefined {
  return identities.find((i) => i.usedForEncryption)
}

async function resolveDirectState(manager: E2EEManager, peer: string, retry: () => void): Promise<ConversationEncryptionState> {
  const listFailed: ConversationEncryptionState = { kind: 'unsupported', listError: { retry } }
  const security: ConversationSecurity = await manager.getConversationSecurity({ kind: 'direct', peer })
  switch (security.kind) {
    case 'plaintextForced':
      return { kind: 'plaintextForced' }
    case 'unsupported':
      return { kind: 'unsupported' }
    case 'needsDecision': {
      // Nothing can receive messages yet, but the person can still decide on each key.
      const groups = await manager.listPeerIdentities(peer)
      // The manager leaves out a plugin whose listing failed this time; that is a failure to retry.
      if (!groups.some((g) => g.protocolId === security.protocolId)) return listFailed
      return {
        kind: 'unsupported',
        needsDecision: true,
        groups,
        ...(security.waiting > 0 ? { waiting: security.waiting } : {}),
        ...(security.pending > 0 ? { pending: security.pending } : {}),
      }
    }
    case 'unusable': {
      // The SDK could not read the keys: say so and offer another try, not "no encryption" or "invalid".
      // A protocol was chosen for this contact, so messages and attachments still go out encrypted
      // with it: keep the conversation encrypted rather than let an upload fall back to plaintext.
      if (security.problems.some((p) => p.code === 'listing-failed')) {
        return { kind: 'encrypted', protocolId: security.protocolId, displayName: security.displayName, trust: 'unknown', groups: [], listError: { retry } }
      }
      if (security.problems.length === 0) return { kind: 'unsupported' }
      // The reasons are known already; the rows are a bonus if the listing fails.
      const groups = await manager.listPeerIdentities(peer).catch(() => [])
      return {
        kind: 'rejected',
        reasons: security.problems,
        ...(groups.length > 0 ? { groups } : {}),
        // Keys the user refused are still the contact's keys: the protocol stays chosen
        // and refuses to send, so the conversation never falls back to plaintext.
        ...(security.problems.some((p) => p.code === 'distrusted') ? { distrusted: true as const } : {}),
      }
    }
    case 'locked': {
      // The conversation is locked whatever the listing says; a missing group only adds a list error.
      const groups = await manager.listPeerIdentities(peer).catch((): PeerIdentityGroup[] => [])
      const group = groups.find((g) => g.protocolId === security.protocolId)
      return {
        kind: 'keyLocked',
        fingerprint: group && shownIdentity(group.identities)?.fingerprint,
        groups,
        ...(group ? {} : { listError: { retry } }),
      }
    }
    case 'encrypted': {
      // The manager already said messages are encrypted. A listing that fails now must not
      // downgrade that: the state stays encrypted and carries a list error to retry.
      const groups = await manager.listPeerIdentities(peer).catch((): PeerIdentityGroup[] => [])
      const group = groups.find((g) => g.protocolId === security.protocolId)
      const used = group?.identities.filter((i) => i.usedForEncryption) ?? []
      const shown = shownIdentity(group?.identities ?? [])
      // A decision is offered only for a contact with exactly one key in use.
      const only = used.length === 1 ? used[0] : undefined
      const keyAlgorithm = shown?.algorithm
      const hasPqcMetadata = used.some((i) => typeof i.isPostQuantum === 'boolean')
      const isPostQuantum =
        security.protocolId === 'openpgp' && hasPqcMetadata
          ? used.every((i) => i.isPostQuantum === true)
          : undefined
      return {
        kind: 'encrypted',
        protocolId: security.protocolId,
        displayName: security.displayName,
        trust: security.trust,
        groups,
        ...(group ? {} : { listError: { retry } }),
        ...((security.fingerprint ?? shown?.fingerprint) ? { fingerprint: security.fingerprint ?? shown?.fingerprint } : {}),
        ...(isPostQuantum !== undefined ? { isPostQuantum } : {}),
        ...(keyAlgorithm ? { keyAlgorithm } : {}),
        ...(only ? { identityId: only.id } : {}),
        ...(security.isNew ? { isNew: true as const } : {}),
        ...(security.partlyVerified ? { partlyVerified: true as const } : {}),
        ...(security.waiting > 0 ? { waiting: security.waiting } : {}),
        ...(security.pending > 0 ? { pending: security.pending } : {}),
        ...(only?.allowedDecisions.includes('verified') ? { canVerify: true as const } : {}),
        ...(only?.allowedDecisions.includes('tofu') && only.trust === 'verified' ? { canClearVerification: true as const } : {}),
      }
    }
  }
}

async function resolveMucState(
  manager: E2EEManager,
  room: string,
  participants: string[],
  required: boolean,
  eligible: boolean,
  retry: () => void,
): Promise<ConversationEncryptionState> {
  const security: ConversationSecurity = await manager.getConversationSecurity({
    kind: 'muc',
    room,
    participants,
    required,
    eligible,
  })
  switch (security.kind) {
    case 'plaintextForced':
      return { kind: 'plaintextForced', protocolId: 'openpgp', displayName: 'OpenPGP' }
    case 'unsupported':
      return { kind: 'unsupported' }
    case 'locked':
      return { kind: 'keyLocked' }
    case 'needsDecision':
      return {
        kind: 'unsupported',
        needsDecision: true,
        ...(security.waiting > 0 ? { waiting: security.waiting } : {}),
        ...(security.pending > 0 ? { pending: security.pending } : {}),
        ...(security.peers?.length ? { decisionPeers: security.peers } : {}),
      }
    case 'unusable': {
      if (security.problems.some((p) => p.code === 'listing-failed') && security.problems.every((p) => p.code === 'listing-failed')) {
        return { kind: 'encrypted', protocolId: security.protocolId, displayName: security.displayName, trust: 'unknown', listError: { retry } }
      }
      if (security.problems.length === 0) return { kind: 'unsupported' }
      return {
        kind: 'rejected',
        reasons: security.problems,
        ...(security.problems.some((p) => p.code === 'distrusted') ? { distrusted: true as const } : {}),
      }
    }
    case 'encrypted': {
      let isPostQuantum: boolean | undefined
      if (security.protocolId === 'openpgp') {
        const pgpPlugin = manager.getPlugin?.('openpgp') as
          | {
              isOwnKeyPostQuantum?: () => boolean
              getPeerEncryptionStrength?: (peer: string) => 'post-quantum' | 'classical' | 'none'
            }
          | null
          | undefined
        if (pgpPlugin?.isOwnKeyPostQuantum) {
          const ownPqc = pgpPlugin.isOwnKeyPostQuantum()
          const missingSet = new Set(security.missingKeyPeers ?? [])
          const peersToCheck = participants.filter((p) => !missingSet.has(p))
          if (peersToCheck.length === 0) {
            isPostQuantum = ownPqc
          } else if (pgpPlugin.getPeerEncryptionStrength) {
            const peerStrengths = peersToCheck
              .map((p) => pgpPlugin.getPeerEncryptionStrength!(p))
              .filter((s) => s !== 'none')
            isPostQuantum =
              ownPqc && (peerStrengths.length === 0 || peerStrengths.every((s) => s === 'post-quantum'))
          }
        }
      }
      return {
        kind: 'encrypted',
        protocolId: security.protocolId,
        displayName: security.displayName,
        trust: security.trust,
        ...(isPostQuantum !== undefined ? { isPostQuantum } : {}),
        ...(security.partlyVerified ? { partlyVerified: true as const } : {}),
        ...(security.waiting > 0 ? { waiting: security.waiting } : {}),
        ...(security.pending > 0 ? { pending: security.pending } : {}),
        ...(security.memberCount !== undefined ? { memberCount: security.memberCount } : {}),
        ...(security.verifiedMembers !== undefined ? { verifiedMembers: security.verifiedMembers } : {}),
        ...(security.missingKeyPeers?.length ? { missingKeyPeers: security.missingKeyPeers } : {}),
      }
    }
  }
}

/**
 * Per-manager in-memory cache of the last resolved ConversationEncryptionState,
 * keyed by (account, conversationType, peer, pluginRegisteredAt, room policy).
 * Prevents the header shield from flashing back to `checking` on every chat
 * switch while `useEffect` silently revalidates against the SDK in the
 * background. WeakMap ensures entries are scoped to one E2EEManager instance
 * and garbage-collected on logout/account switch.
 */
interface CachedEncryptionEntry {
  peer: string
  participants: ReadonlySet<string> | null
  state: ConversationEncryptionState
}

const encryptionStateCache = new WeakMap<E2EEManager, Map<string, CachedEncryptionEntry>>()
const MAX_CACHED_CONVERSATION_STATES = 200

function getManagerCache(manager: E2EEManager): Map<string, CachedEncryptionEntry> {
  let map = encryptionStateCache.get(manager)
  if (!map) {
    map = new Map()
    encryptionStateCache.set(manager, map)
  }
  return map
}

function readCachedEncryptionState(
  manager: E2EEManager,
  cacheKey: string,
): ConversationEncryptionState | null {
  return encryptionStateCache.get(manager)?.get(cacheKey)?.state ?? null
}

function writeCachedEncryptionState(
  manager: E2EEManager,
  cacheKey: string,
  peer: string,
  participants: readonly string[] | null,
  state: ConversationEncryptionState,
): void {
  // Never cache transient listing/network failures so retries and re-visits
  // always probe fresh instead of replaying an error state.
  if ('listError' in state && state.listError) return
  const map = getManagerCache(manager)
  map.delete(cacheKey)
  map.set(cacheKey, {
    peer,
    participants: participants ? new Set(participants) : null,
    state,
  })
  if (map.size > MAX_CACHED_CONVERSATION_STATES) {
    const oldest = map.keys().next().value
    if (oldest !== undefined) map.delete(oldest)
  }
}

function invalidateCachedEncryptionState(manager: E2EEManager, changed: string | null): void {
  const map = encryptionStateCache.get(manager)
  if (!map) return
  if (changed === null) {
    map.clear()
    return
  }
  for (const [key, entry] of map) {
    if (entry.peer === changed || entry.participants?.has(changed)) {
      map.delete(key)
    }
  }
}

/**
 * Hook powering the composer's encryption chip and header shield for both
 * 1:1 chats and MUC rooms. Asks the SDK's E2EEManager for the conversation's
 * security whenever the conversation, room policy/membership, or key state
 * changes. The manager probes and caches, so a repeated question is cheap.
 */
export function useConversationEncryptionState(
  peerJid: string | null,
  conversationType: 'chat' | 'groupchat',
): ConversationEncryptionState {
  // Subscribe via the narrow useConnectionStatus (status/jid/error) rather than
  // useConnection (~16 fields). This hook is mounted per active conversation and
  // reads only `status`, so the broad subscription re-rendered the encryption chip
  // on unrelated connection churn (ownAvatar, reconnectAttempt, serverInfo, ...).
  const { status, jid } = useConnectionStatus()
  const account = getBareJid(jid ?? '')
  const { client } = useXMPPContext()
  // The master toggle for end-to-end encryption.
  const encryptionEnabled = useEncryptionSettingsStore((s) => s.openpgpEnabled)
  // Changes when a plugin finishes registering, so the question is asked again
  // after async plugin init instead of staying `disabled`.
  const pluginRegisteredAt = useEncryptionSettingsStore((s) => s.pluginRegisteredAt)
  const online = status === 'online'

  const isGroup = conversationType === 'groupchat'
  const requiresOpenPgp = useRoomRequiresOpenPgp(account, isGroup && peerJid ? peerJid : '')
  const room = useRoomStore((s) => (isGroup && peerJid ? s.getRoom(peerJid) : undefined))

  const roomEligible = Boolean(
    room?.joined &&
    room.isMembersOnly === true &&
    room.isNonAnonymous === true &&
    !room.isIrcGateway,
  )

  const affiliatedMembers = room?.affiliatedMembers
  const occupants = room?.occupants
  const participants = useMemo(() => {
    if (conversationType !== 'groupchat' || (!affiliatedMembers && !occupants)) return [] as string[]
    const set = new Set<string>()
    for (const member of affiliatedMembers ?? []) {
      if (member.jid) set.add(getBareJid(member.jid))
    }
    for (const occ of occupants?.values() ?? []) {
      if (occ.jid) set.add(getBareJid(occ.jid))
    }
    if (account) set.delete(account)
    return [...set].sort()
  }, [conversationType, affiliatedMembers, occupants, account])

  const participantsKey = participants.join('\u0000')

  // Narrow dep from `client` (which some consumers re-create per render,
  // and every test mock re-creates per render) down to the one stable handle
  // we read. The manager keeps its reference for the session.
  const e2eeManager = client.e2ee ?? null

  // For a required-OpenPGP room where the global E2EE toggle is off or no manager exists,
  // fail closed with `rejected` (plugin-disabled) — never `disabled` or a fake `encrypted`.
  const mucPluginDisabled = isGroup && !!peerJid && online && requiresOpenPgp && (!encryptionEnabled || !e2eeManager)

  const applicable =
    online &&
    !!peerJid &&
    !!e2eeManager &&
    encryptionEnabled &&
    (!isGroup || requiresOpenPgp || roomEligible)

  const cacheKey = peerJid
    ? `${account}\u0000${conversationType}\u0000${peerJid}\u0000${pluginRegisteredAt}\u0000${
        isGroup ? `${requiresOpenPgp ? 1 : 0}|${roomEligible ? 1 : 0}|${participantsKey}` : ''
      }`
    : null

  // The SDK's last answer, tagged with the conversation it answers for so a change of
  // conversation shows cached state for visited chats or `checking` for unvisited ones,
  // never the previous contact's state.
  const [answer, setAnswer] = useState<{
    account: string
    manager: E2EEManager
    peer: string
    conversationType: 'chat' | 'groupchat'
    state: ConversationEncryptionState
  } | null>(null)
  const [revision, setRevision] = useState(0)
  const retry = useCallback(() => setRevision((r) => r + 1), [])

  useEffect(() => {
    if (!applicable || !e2eeManager || !peerJid) return
    const participantSet = isGroup ? new Set(participantsKey ? participantsKey.split('\u0000') : []) : null
    return e2eeManager.onConversationSecurityChanged((changed) => {
      invalidateCachedEncryptionState(e2eeManager, changed)
      if (changed === null || changed === peerJid || participantSet?.has(changed)) {
        setRevision((r) => r + 1)
      }
    })
  }, [account, applicable, e2eeManager, peerJid, isGroup, participantsKey])

  useEffect(() => {
    if (!applicable || !e2eeManager || !peerJid || !cacheKey) return
    let cancelled = false
    const participantList = isGroup ? (participantsKey ? participantsKey.split('\u0000') : []) : null
    const query = isGroup
      ? resolveMucState(
          e2eeManager,
          peerJid,
          participantList ?? [],
          requiresOpenPgp,
          roomEligible,
          retry,
        )
      : resolveDirectState(e2eeManager, peerJid, retry)
    void query.then(
      (state) => {
        if (!cancelled) {
          writeCachedEncryptionState(e2eeManager, cacheKey, peerJid, participantList, state)
          setAnswer({ account, manager: e2eeManager, peer: peerJid, conversationType, state })
        }
      },
      // A failed question is not a correctness signal: we just cannot encrypt right now.
      () => {
        if (!cancelled) {
          setAnswer({
            account,
            manager: e2eeManager,
            peer: peerJid,
            conversationType,
            state: isGroup && requiresOpenPgp
              ? { kind: 'rejected', reasons: [{ id: peerJid, code: 'peer-keyset-incomplete', detail: '' }] }
              : { kind: 'unsupported', listError: { retry } },
          })
        }
      },
    )
    return () => {
      cancelled = true
    }
  }, [account, applicable, cacheKey, e2eeManager, peerJid, conversationType, isGroup, participantsKey, requiresOpenPgp, roomEligible, pluginRegisteredAt, revision, retry])

  if (mucPluginDisabled && peerJid) {
    return { kind: 'rejected', reasons: [{ id: peerJid, code: 'plugin-disabled', detail: '' }] }
  }
  if (isGroup && !!peerJid && online && room?.joined && !requiresOpenPgp) {
    if (!encryptionEnabled || !e2eeManager) {
      return { kind: 'roomUnavailable', reason: 'plugin-disabled' }
    }
    if (!roomEligible) {
      return {
        kind: 'roomUnavailable',
        reason: 'room-ineligible',
        missingMembersOnly: room.isMembersOnly !== true,
        missingNonAnonymous: room.isNonAnonymous !== true,
        isIrcGateway: room.isIrcGateway === true,
      }
    }
  }
  if (!applicable) return { kind: 'disabled' }
  if (
    answer !== null &&
    answer.account === account &&
    answer.manager === e2eeManager &&
    answer.peer === peerJid &&
    answer.conversationType === conversationType
  ) {
    return answer.state
  }
  if (e2eeManager && cacheKey) {
    const cached = readCachedEncryptionState(e2eeManager, cacheKey)
    if (cached) return cached
  }
  return { kind: 'checking' }
}
