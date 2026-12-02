// @scope.file sdk.hooks.use_contact_time
// @hash sha256:dfc0a2efc2a8d72b
// Query a 1:1 contact's XEP-0202 entity time offset and tick their formatted local clock every minute using a UTC-shifted Intl.DateTimeFormat to avoid double-applying the host timezone. Guards async replies against stale JIDs when switching conversations.

import { useState, useEffect, useRef } from 'react'
import { useXMPPContext } from '../provider'

/**
 * Hook that queries a contact's entity time (XEP-0202) and returns their
 * local time, updated every minute.
 *
 * Only queries for 1:1 contacts (pass null to skip for group chats).
 * Results are cached per session — switching back to a conversation
 * won't re-query. Contacts that don't support XEP-0202 are negatively
 * cached to avoid repeated failed queries.
 *
 * When the contact's best resource changes (e.g., they travel and connect
 * from a different timezone), the cache is invalidated and a fresh query
 * is sent automatically.
 *
 * @param bareJid - The contact's bare JID, or null to skip
 * @param locale - Optional BCP-47 locale tag for formatting (defaults to runtime locale)
 * @returns The contact's formatted local time, or null if unavailable
 *
 * @example
 * ```tsx
 * function ChatHeader({ jid, type }: { jid: string; type: 'chat' | 'groupchat' }) {
 *   const localTime = useContactTime(type === 'chat' ? jid : null)
 *   return localTime ? <span>{localTime}</span> : null
 * }
 * ```
 */
export function useContactTime(bareJid: string | null, locale?: string): string | null {
  const { client } = useXMPPContext()
  const [offsetMinutes, setOffsetMinutes] = useState<number | null>(null)
  const [time, setTime] = useState<string | null>(null)
  const queriedJidRef = useRef<string | null>(null)

  // Query entity time when bareJid changes
  useEffect(() => {
    if (!bareJid) {
      setOffsetMinutes(null)
      setTime(null)
      queriedJidRef.current = null
      return
    }

    // Reset display while querying (no stale data from previous contact)
    setOffsetMinutes(null)
    setTime(null)
    queriedJidRef.current = bareJid

    client.contacts.getLocalTimeOffset(bareJid).then((offset) => {
      // Only update if we're still looking at the same contact
      if (queriedJidRef.current !== bareJid) return
      setOffsetMinutes(offset)
    })
  }, [bareJid, client])

  // Compute and tick the displayed time
  useEffect(() => {
    if (offsetMinutes === null) {
      setTime(null)
      return
    }

    const computeTime = () => {
      // Contact's local time = UTC + their offset (in minutes).
      // Format in UTC timezone so the already-shifted wall-clock fields render
      // directly in the target locale without double-applying the host timezone.
      const contactLocalMs = Date.now() + offsetMinutes * 60000
      const contactDate = new Date(contactLocalMs)

      setTime(
        new Intl.DateTimeFormat(locale, {
          hour: 'numeric',
          minute: '2-digit',
          timeZone: 'UTC',
        }).format(contactDate),
      )
    }

    computeTime()
    const interval = setInterval(computeTime, 60000)
    return () => clearInterval(interval)
  }, [offsetMinutes, locale])

  return time
}
