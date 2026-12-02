import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useXMPPContext, type Contact } from '@fluux/sdk'
import { useEventsStore } from '@fluux/sdk/react'
import { InfoTooltip } from '@/components/ui/InfoTooltip'
import { Toggle } from '@/components/ui/Toggle'

// @scope app.privacy.contact_presence
// @hash sha256:d045cafbfcb869fb
// @implements spec.activity_privacy sha256:b705b58a5f8c6954
// @ref sdk.privacy.presence_sharing sha256:589c72e5dd268b18 : Change the active account's server authorization and surface confirmation failures.
// @ref default sdk.provider.xmppprovider sha256:e179b82ec71b6f9a
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Render the current roster permission and let the user control only the contact's access to their own presence.
export function PresencePrivacyCard({ contact, connected }: { contact: Contact; connected: boolean }) {
  const { t } = useTranslation()
  const { client } = useXMPPContext()
  const toggleId = useId()
  const descriptionId = useId()
  const [saving, setSaving] = useState(false)
  const [failed, setFailed] = useState(false)
  const requested = useEventsStore(state => state.subscriptionRequests.some(request => request.from === contact.jid))
  const subscribed = contact.subscription === 'both' || contact.subscription === 'from'
  const checked = subscribed || !!contact.presencePreApproved
  const canAuthorize = connected && (requested || client.contacts.canAuthorizePresence(contact.jid))
  const change = async (enabled: boolean) => {
    setSaving(true)
    setFailed(false)
    try {
      await client.contacts.setPresenceSharing(contact.jid, enabled)
    } catch {
      setFailed(true)
    } finally {
      setSaving(false)
    }
  }

  return (
    <section className="fluux-card space-y-2 p-4">
      <div className="flex items-center justify-between gap-4">
        <div className="flex items-center gap-1.5 min-w-0">
          <label htmlFor={toggleId} className="text-sm font-semibold text-fluux-text">{t('contacts.sharePresence')}</label>
          <InfoTooltip
            label={t('contacts.sharePresence')}
            content={t('contacts.sharePresenceDescription')}
          />
        </div>
        <Toggle id={toggleId} aria-describedby={descriptionId} checked={checked}
          onChange={change} disabled={!connected || (!checked && !canAuthorize)} loading={saving} preserveFocusWhileLoading />
      </div>
      <span id={descriptionId} className="sr-only">{t('contacts.sharePresenceDescription')}</span>
      {!connected && <p className="text-xs text-fluux-muted">{t('contacts.sharePresenceOffline')}</p>}
      {connected && !checked && !canAuthorize && <p className="text-xs text-fluux-muted">{t('contacts.sharePresenceNeedsRequest')}</p>}
      {contact.presencePreApproved && !subscribed && <p className="text-xs text-fluux-muted">{t('contacts.sharePresencePreApproved')}</p>}
      {failed && <p role="alert" className="text-xs text-fluux-error">{t('contacts.sharePresenceError')}</p>}
    </section>
  )
}
