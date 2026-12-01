import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useXMPPContext } from '@fluux/sdk'
import { RoomOpenPgpStorageError, setRoomRequiresOpenPgp, useRoomRequiresOpenPgp } from '@/accounts/roomOpenPgpPreference'
import { Toggle } from './ui/Toggle'

export function RoomOpenPgpSetting({ roomJid }: { roomJid: string }) {
  const { t } = useTranslation()
  const { client } = useXMPPContext()
  const scope = client.sdkStores.captureAccountScope()
  const enabled = useRoomRequiresOpenPgp(scope.jid, roomJid)
  const [checking, setChecking] = useState(false)
  const [error, setError] = useState('')
  const id = useId()
  const descriptionId = useId()

  async function change(required: boolean) {
    if (!scope.jid) return
    setError('')
    setChecking(true)
    try {
      if (required) {
        if (!client.e2ee?.getPlugin('openpgp')) {
          setError('rooms.openPgpEnableAccount')
          return
        }
        await client.rooms.queryRoomOpenPgpRecipients(roomJid)
      }
      if (scope.isCurrent()) setRoomRequiresOpenPgp(scope.jid, roomJid, required)
    } catch (err) {
      setError(err instanceof RoomOpenPgpStorageError ? 'rooms.openPgpStorageError' : 'rooms.openPgpRoomUnavailable')
    } finally {
      setChecking(false)
    }
  }

  return (
    <section className="fluux-card space-y-2 p-4">
      <div className="flex items-center justify-between gap-4">
        <label htmlFor={id} className="text-sm font-semibold text-fluux-text">{t('rooms.openPgpRequire')}</label>
        <Toggle id={id} aria-describedby={descriptionId} checked={enabled}
          disabled={!scope.jid} loading={checking} onChange={change} preserveFocusWhileLoading />
      </div>
      <p id={descriptionId} className="text-xs text-fluux-muted">{t('rooms.openPgpDescription')}</p>
      {error && (
        <p role="alert" className="text-xs text-fluux-error">
          {error === 'rooms.openPgpStorageError'
            ? t('rooms.openPgpStorageError', 'Could not save the encryption setting on this device.')
            : t(error)}
        </p>
      )}
    </section>
  )
}
