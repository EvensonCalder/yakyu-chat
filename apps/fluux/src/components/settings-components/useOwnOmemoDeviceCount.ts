// @scope.file app.components.settings_components.use_own_omemo_device_count
// @hash sha256:cf47074a2da46e3f
// @ref default omemo_plugin.device_lists sha256:6e95426f6e6d2a70
// @ref default omemo_plugin.devices sha256:64494246c9ed94e0
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.hooks.use_connection sha256:596fddc760600bc9
// @ref default sdk.provider.xmppprovider sha256:e179b82ec71b6f9a
// Query the count of unique OMEMO device IDs published across the account's OMEMO 2 and legacy PEP lists without reading fingerprints or activating an OMEMO plugin. Returns `null` whenever offline, loading, or either list fails to read so callers never display a misleading zero.
import { useEffect, useState } from 'react'
import { useConnection, useXMPPContext, getBareJid } from '@fluux/sdk'
import { pepAccessFor, readOwnDeviceLists } from '@fluux/omemo-plugin/devices'

/**
 * How many OMEMO devices other apps registered on the account (OMEMO 2 and legacy lists together, one per device id).
 * null while unknown: offline, still reading, or the lists couldn't be read.
 */
export function useOwnOmemoDeviceCount(): number | null {
  const { status, jid } = useConnection()
  const { client } = useXMPPContext()
  const online = status === 'online' && !!jid
  const accountJid = jid ? getBareJid(jid) : ''
  const [count, setCount] = useState<number | null>(null)

  useEffect(() => {
    if (!online) {
      setCount(null)
      return
    }
    let cancelled = false
    readOwnDeviceLists(pepAccessFor(client), accountJid, { withFingerprints: false })
      .then((lists) => {
        if (cancelled) return
        const ids = new Set<number>()
        for (const read of [lists.omemo2, lists.legacy]) {
          if (!read.ok) {
            setCount(null)
            return
          }
          for (const device of read.devices) ids.add(device.id)
        }
        setCount(ids.size)
      })
      .catch(() => {
        if (!cancelled) setCount(null)
      })
    return () => {
      cancelled = true
    }
  }, [online, client, accountJid])

  return count
}
