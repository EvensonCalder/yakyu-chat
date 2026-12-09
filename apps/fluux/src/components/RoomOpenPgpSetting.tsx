// @scope.file app.components.room_open_pgp_setting
// @hash sha256:ddc42bc60f60883b
// @ref default app.accounts.room_open_pgp_preference sha256:28a0b8477dcf0507
// @ref default sdk.e2ee.manager sha256:15de94aa550e19ae
// @ref default sdk.provider.xmppprovider sha256:f2a95463cbf09024
// Per-room OpenPGP requirement toggle persisted per account via roomOpenPgpPreference. Before enabling, verifies the account OpenPGP plugin is active and queries room recipients via queryRoomOpenPgpRecipients, surfacing unavailable-room or storage errors inline.
import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useXMPPContext } from '@fluux/sdk'
import { RoomOpenPgpStorageError, setRoomRequiresOpenPgp, useRoomRequiresOpenPgp } from '@/accounts/roomOpenPgpPreference'
import { InfoTooltip } from './ui/InfoTooltip'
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
        <div className="flex items-center gap-1.5 min-w-0">
          <label htmlFor={id} className="text-sm font-semibold text-fluux-text">{t('rooms.openPgpRequire')}</label>
          <InfoTooltip
            label={t('rooms.openPgpRequire')}
            content={t('rooms.openPgpDescription')}
          />
        </div>
        <Toggle id={id} aria-describedby={descriptionId} checked={enabled}
          disabled={!scope.jid} loading={checking} onChange={change} preserveFocusWhileLoading />
      </div>
      <span id={descriptionId} className="sr-only">{t('rooms.openPgpDescription')}</span>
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
