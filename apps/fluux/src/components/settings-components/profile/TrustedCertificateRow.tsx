// @scope.file app.components.settings_components.profile.trusted_certificate_row
// @hash sha256:27058df8533a57ae
// @ref default app.components.ui.settings_row sha256:45fc9087694849e0
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default app.components.certificate_fingerprint sha256:26a93e9c1d066c81
// @ref default app.utils.certificate_trust sha256:d95bc52b32b61966
// @ref default sdk.hooks.use_connection sha256:f9afb00ac154c943
// Display an account's natively pinned server key or legacy certificate fingerprint inside Profile → Account and provide a one-click Forget action to restore standard CA verification.

import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useConnection } from '@fluux/sdk'
import { SettingsRow } from '@/components/ui/SettingsRow'
import { platform } from '@/platform'
import { CertificateFingerprint } from '@/components/CertificateFingerprint'
import { forgetTrustedCertificate, getTrustedCertificate, type TrustedCertificate } from '@/utils/certificateTrust'

/** Legacy pins are still certificate fingerprints, not server key fingerprints. */
export function TrustedCertificateRow() {
  const { t } = useTranslation()
  const { jid } = useConnection()
  const [saved, setSaved] = useState<TrustedCertificate | null>(null)
  const [error, setError] = useState('')
  const supported = platform().nativeXmppProxy

  useEffect(() => {
    if (!supported || !jid) return
    let live = true
    setSaved(null)
    getTrustedCertificate(jid).then(found => { if (live) setSaved(found) }, () => undefined)
    return () => { live = false }
  }, [supported, jid])

  if (!supported || !jid || !saved) return null

  const forget = async () => {
    try {
      await forgetTrustedCertificate(jid)
      setSaved(null)
    } catch (failure) {
      setError(t('login.certificate.failed', { error: String(failure) }))
    }
  }

  // The translation places the fingerprint; this marker is where its element goes.
  const keyPin = saved.pinKind === 'spki-sha256'
  const [before, after] = t(
    keyPin ? 'profile.trustedServerKeyDescription' : 'profile.trustedCertificateDescription',
    { domain: saved.domain, fingerprint: '\uFFFC' },
  ).split('\uFFFC')

  return (
    <SettingsRow
      label={t(keyPin ? 'login.certificate.trustedKey' : 'profile.trustedCertificate')}
      description={
        error || (
          <>
            {before}
            <span className="font-mono text-[11px] text-fluux-text">
              <CertificateFingerprint value={saved.fingerprint} />
            </span>
            {after}
          </>
        )
      }
      // The button drops below the text rather than squeezing a fingerprint into a few characters a line.
      className="flex-wrap [&>div:first-child]:basis-48 [&>div:first-child]:grow [&_p]:break-words"
    >
      <button
        type="button"
        data-testid="trusted-certificate-forget"
        onClick={forget}
        className="focus-ring rounded-lg border border-fluux-border bg-fluux-bg px-3 py-1.5 text-sm font-medium text-fluux-text transition-colors hover:bg-fluux-hover"
      >
        {t(keyPin ? 'login.certificate.forgetKey' : 'login.certificate.forget')}
      </button>
    </SettingsRow>
  )
}
