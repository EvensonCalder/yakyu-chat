// @scope.file app.hooks.use_room_member_key_status
// @hash sha256:14acd5fea03413f6
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.e2ee.manager sha256:15de94aa550e19ae
// @ref default sdk.hooks.use_connection_status sha256:d877f0a516c3073c
// @ref default sdk.provider.xmppprovider sha256:e179b82ec71b6f9a
// Resolves per-member OpenPGP public key statuses (self, verified, trusted, needs-attention, missing) in bounded concurrency batches for joined non-IRC rooms. Proactively refreshes peer keys and re-evaluates on E2EEManager conversation security changes.

import { useEffect, useMemo, useState } from 'react'
import { getBareJid, useConnectionStatus, useXMPPContext, type Room } from '@fluux/sdk'
import { useEncryptionSettingsStore } from '@/stores/encryptionSettingsStore'

/** Per-member OpenPGP public key status shown in the room member panel. */
export type RoomMemberKeyStatus =
  | 'self'
  | 'verified'
  | 'trusted'
  | 'needs-attention'
  | 'missing'

const EMPTY_STATUS_MAP: ReadonlyMap<string, RoomMemberKeyStatus> = new Map()
const CONCURRENCY = 6

/**
 * Resolves each room member's OpenPGP public key status (verified, trusted/has key,
 * needs attention, or missing) when OpenPGP is enabled for the current account.
 *
 * Uses E2EEManager's warm capability cache and re-evaluates automatically on
 * `onConversationSecurityChanged` so member shields update live as keys arrive
 * or are verified.
 */
export function useRoomMemberKeyStatus(room: Room): ReadonlyMap<string, RoomMemberKeyStatus> {
  const { status, jid } = useConnectionStatus()
  const { client } = useXMPPContext()
  const openpgpEnabled = useEncryptionSettingsStore((s) => s.openpgpEnabled)
  const pluginRegisteredAt = useEncryptionSettingsStore((s) => s.pluginRegisteredAt)
  const account = getBareJid(jid ?? '')
  const e2eeManager = client.e2ee ?? null
  const online = status === 'online'

  const memberJids = useMemo(() => {
    if (!room.joined || room.isIrcGateway) return [] as string[]
    const set = new Set<string>()
    for (const occ of room.occupants.values()) {
      if (occ.jid) set.add(getBareJid(occ.jid))
    }
    for (const member of room.affiliatedMembers ?? []) {
      if (member.jid) set.add(getBareJid(member.jid))
    }
    return [...set].sort()
  }, [room.joined, room.isIrcGateway, room.occupants, room.affiliatedMembers])

  const memberJidsKey = memberJids.join('\u0000')
  const active = online && openpgpEnabled && !!e2eeManager && !room.isIrcGateway && memberJids.length > 0

  const [revision, setRevision] = useState(0)
  const [statusMap, setStatusMap] = useState<ReadonlyMap<string, RoomMemberKeyStatus>>(EMPTY_STATUS_MAP)

  useEffect(() => {
    if (!active || !e2eeManager) return
    const memberList = memberJidsKey ? memberJidsKey.split('\u0000') : []
    const memberSet = new Set(memberList)
    // Proactively refresh peer OpenPGP keys when the member panel opens for a
    // room (throttled per peer inside E2EEManager) so newly published keys show
    // up without trusting stale negative cache entries.
    for (const peer of memberList) {
      if (peer !== account) {
        e2eeManager.refreshPeerKeys?.(peer)
      }
    }
    return e2eeManager.onConversationSecurityChanged((changed) => {
      if (changed === null || memberSet.has(changed)) {
        setRevision((r) => r + 1)
      }
    })
  }, [active, e2eeManager, account, memberJidsKey])

  useEffect(() => {
    if (!active || !e2eeManager) {
      setStatusMap(EMPTY_STATUS_MAP)
      return
    }
    const plugin = e2eeManager.getPlugin('openpgp')
    if (!plugin) {
      setStatusMap(EMPTY_STATUS_MAP)
      return
    }

    let cancelled = false
    const jids = memberJidsKey ? memberJidsKey.split('\u0000') : []

    async function resolveOne(bareJid: string): Promise<[string, RoomMemberKeyStatus]> {
      if (bareJid === account) {
        const ownFp = await Promise.resolve(plugin?.getOwnFingerprint?.()).catch(() => null)
        return [bareJid, ownFp ? 'self' : 'missing']
      }
      try {
        const sec = await e2eeManager!.getConversationSecurity({ kind: 'direct', peer: bareJid })
        switch (sec.kind) {
          case 'encrypted':
            return [bareJid, sec.trust === 'verified' ? 'verified' : 'trusted']
          case 'needsDecision':
            return [bareJid, 'needs-attention']
          case 'unusable':
            return [bareJid, sec.problems.length > 0 ? 'needs-attention' : 'missing']
          case 'locked':
            return [bareJid, 'trusted']
          case 'plaintextForced': {
            const groups = await e2eeManager!.listPeerIdentities(bareJid)
            const pgp = groups.find((g) => g.protocolId === 'openpgp')
            const usable = pgp?.identities.filter((i) => i.usedForEncryption) ?? []
            if (usable.length > 0) {
              const allVerified = usable.every((i) => i.trust === 'verified')
              return [bareJid, allVerified ? 'verified' : 'trusted']
            }
            if ((pgp?.identities.length ?? 0) > 0) return [bareJid, 'needs-attention']
            return [bareJid, 'missing']
          }
          case 'unsupported':
          default:
            return [bareJid, 'missing']
        }
      } catch {
        return [bareJid, 'missing']
      }
    }

    void (async () => {
      const next = new Map<string, RoomMemberKeyStatus>()
      for (let i = 0; i < jids.length; i += CONCURRENCY) {
        if (cancelled) return
        const chunk = jids.slice(i, i + CONCURRENCY)
        const results = await Promise.all(chunk.map(resolveOne))
        if (cancelled) return
        for (const [peer, peerStatus] of results) {
          next.set(peer, peerStatus)
        }
      }
      if (!cancelled) setStatusMap(next)
    })()

    return () => {
      cancelled = true
    }
  }, [active, e2eeManager, account, memberJidsKey, pluginRegisteredAt, revision])

  return active ? statusMap : EMPTY_STATUS_MAP
}
