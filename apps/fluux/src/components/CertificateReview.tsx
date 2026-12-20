// @scope.file app.components.certificate_review
// @hash sha256:7233eeb9747893ad
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default app.utils.certificate_trust sha256:d95bc52b32b61966
// @ref default app.components.certificate_fingerprint sha256:26a93e9c1d066c81
// Render the native TLS server key / certificate review panel inside LoginErrorPanel, allowing the user to inspect certificate details and SHA-256 SPKI fingerprint, optionally compare an administrator-provided fingerprint, forget an outdated pin, or approve one explicit handshake retry with Cancel as the focused default.

import { useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { platform } from '@/platform'
import {
  forgetTrustedCertificate,
  getCertificateReview,
  normalizeFingerprint,
  trustCertificate,
  withdrawCertificateReview,
  type CertificateReview as Review,
} from '@/utils/certificateTrust'
import { CertificateFingerprint } from './CertificateFingerprint'

interface CertificateReviewProps {
  /** Bare address the refused sign-in was for. */
  account: string
  /** The refusal text; a new one is a new attempt and withdraws the review. */
  rawError: string
  /** Signs in again; the native side runs a fresh handshake. */
  onRetry: (certificateApproval?: string) => void
  onCancelApproval?: (challenge: string) => void
}

/** The review compares the public key, but approval is usable only by a fresh handshake of the exact reviewed leaf. */
export function CertificateReview({ account, rawError, onRetry, onCancelApproval }: CertificateReviewProps) {
  const { t, i18n } = useTranslation()
  const [review, setReview] = useState<Review | null>(null)
  const [open, setOpen] = useState(false)
  const [typed, setTyped] = useState('')
  const [message, setMessage] = useState('')
  const submitted = useRef<string | null>(null)
  const activeChallenge = useRef<string | null>(null)
  const handedOff = useRef<string | null>(null)
  const { nativeXmppProxy: supported, shell } = platform()
  const mobile = shell === 'mobile'
  const warningId = useId()

  useEffect(() => {
    if (!supported) return
    let live = true
    let challenge: string | null = null
    setReview(null)
    setOpen(false)
    setTyped('')
    setMessage('')
    getCertificateReview(account).then(found => {
      if (!live) return
      challenge = found?.challenge ?? null
      activeChallenge.current = challenge
      setReview(found)
    }, () => undefined)
    // Leaving, editing the address or a new attempt withdraws what was approved or pending.
    return () => {
      live = false
      activeChallenge.current = null
      if (challenge && challenge !== handedOff.current) {
        void withdrawCertificateReview(account, challenge).catch(() => undefined)
      }
    }
  }, [account, rawError, supported])

  if (!supported || !review) return null

  const date = (seconds: number) =>
    new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium' }).format(new Date(seconds * 1000))
  const empty = typed.trim() === ''
  const matches = normalizeFingerprint(typed) === review.fingerprint
  const mismatch = !empty && !matches
  const showRisk = !mobile || empty
  const fail = (error: unknown) => setMessage(t('login.certificate.failed', { error: String(error) }))

  const forget = async () => {
    try {
      await forgetTrustedCertificate(account)
      await withdrawCertificateReview(account, review.challenge)
      setReview(null)
      setOpen(false)
      setMessage(t('login.certificate.forgotten'))
    } catch (error) {
      fail(error)
    }
  }

  const cancel = () => {
    setOpen(false)
    setTyped('')
    if (submitted.current !== review.challenge) return
    activeChallenge.current = null
    setReview(null)
    onCancelApproval?.(review.challenge)
    void withdrawCertificateReview(account, review.challenge).catch(() => undefined)
  }

  const trust = async () => {
    try {
      if (!review.reviewable || mismatch || submitted.current === review.challenge) return
      submitted.current = review.challenge
      try {
        await trustCertificate(account, review.challenge, empty ? review.fingerprint : typed)
      } catch (error) {
        submitted.current = null
        void withdrawCertificateReview(account, review.challenge).catch(() => undefined)
        throw error
      }
      if (activeChallenge.current === review.challenge) {
        handedOff.current = review.challenge
        onRetry(review.challenge)
      } else {
        void withdrawCertificateReview(account, review.challenge).catch(() => undefined)
      }
    } catch (error) {
      fail(error)
    }
  }

  const legacyMismatch = review.kind === 'changed'
  const keyMismatch = review.kind === 'key-changed'
  const changed = legacyMismatch || keyMismatch

  return (
    <div
      className="mt-2.5 space-y-2.5 border-t border-fluux-red/30 pt-2.5 text-fluux-text"
      data-testid="certificate-review"
      data-kind={review.kind}
    >
      {changed && (
        <div className="space-y-2 rounded-lg border border-[color:var(--fluux-surface-divider)] bg-fluux-bg/80 p-2.5">
          <p className="text-xs font-semibold text-fluux-text">
            {t(keyMismatch ? 'login.certificate.keyChangedTitle' : 'login.certificate.changedTitle')}
          </p>
          <dl className="space-y-1.5 text-xs">
            <div>
              <dt className="text-fluux-muted">
                {t(keyMismatch ? 'login.certificate.trustedKey' : 'login.certificate.trusted')}
              </dt>
              <dd
                className="mt-0.5 font-mono text-[11px] leading-relaxed text-fluux-text"
                data-testid="certificate-saved-fingerprint"
              >
                <CertificateFingerprint value={review.savedFingerprint ?? ''} />
              </dd>
            </div>
            <div>
              <dt className="text-fluux-muted">
                {t(keyMismatch ? 'login.certificate.fingerprint' : 'login.certificate.sent')}
              </dt>
              <dd
                className="mt-0.5 font-mono text-[11px] leading-relaxed text-fluux-text"
                data-testid="certificate-sent-fingerprint"
              >
                <CertificateFingerprint
                  value={legacyMismatch ? review.presentedLeafFingerprint : review.fingerprint}
                />
              </dd>
            </div>
          </dl>
          {!review.reviewable && (
            <p className="text-xs text-fluux-muted">{t('login.certificate.notReviewable')}</p>
          )}
        </div>
      )}

      {!open && (
        <div className="flex flex-wrap gap-2">
          {review.reviewable && (
            <button
              type="button"
              data-testid="certificate-open"
              onClick={() => setOpen(true)}
              className="focus-ring rounded-lg bg-fluux-brand px-3 py-1.5 text-sm font-medium text-fluux-text-on-accent transition-colors hover:bg-fluux-brand-hover"
            >
              {t('login.certificate.review')}
            </button>
          )}
          {changed && (
            <button
              type="button"
              data-testid="certificate-forget"
              onClick={forget}
              className="focus-ring rounded-lg border border-fluux-border bg-fluux-bg px-3 py-1.5 text-sm font-medium text-fluux-text transition-colors hover:bg-fluux-hover"
            >
              {t(keyMismatch ? 'login.certificate.forgetKey' : 'login.certificate.forget')}
            </button>
          )}
        </div>
      )}

      {open && (
        <div
          className="space-y-3 rounded-lg border border-[color:var(--fluux-surface-divider)] bg-fluux-bg/90 p-3"
          role="group"
          aria-label={t('login.certificate.review')}
        >
          <p className="text-xs leading-relaxed text-fluux-text">
            {t(mobile ? 'login.certificate.mobileIntro' : 'login.certificate.intro')}
          </p>
          <dl className="space-y-1.5 text-xs">
            <div>
              <dt className="text-fluux-muted">{t('login.certificate.account')}</dt>
              <dd className="break-all text-fluux-text">{review.account}</dd>
            </div>
            <div>
              <dt className="text-fluux-muted">{t('login.certificate.domain')}</dt>
              <dd className="break-all text-fluux-text">{review.domain}</dd>
            </div>
            <div>
              <dt className="text-fluux-muted">{t('login.certificate.address')}</dt>
              <dd className="break-all text-fluux-text">
                {review.host}:{review.port} · {t(`profile.tls.route_${review.route}`)}
              </dd>
            </div>
            <div>
              <dt className="text-fluux-muted">
                {t('login.certificate.validity', {
                  from: date(review.notBefore),
                  to: date(review.notAfter),
                })}
              </dt>
            </div>
            <div>
              <dt className="text-fluux-muted">{t('login.certificate.fingerprint')}</dt>
              <dd
                className="mt-1 rounded-md border border-[color:var(--fluux-surface-divider)] bg-fluux-sidebar px-2.5 py-1.5 font-mono text-[11px] leading-relaxed text-fluux-text select-all"
                data-testid="certificate-fingerprint"
              >
                <CertificateFingerprint value={review.fingerprint} />
              </dd>
            </div>
          </dl>

          <label className="block text-xs font-medium text-fluux-text">
            {t('login.certificate.paste')}
            <input
              type="text"
              dir="ltr"
              data-testid="certificate-typed"
              value={typed}
              onChange={event => {
                if (submitted.current === review.challenge) cancel()
                else setTyped(event.target.value)
              }}
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="off"
              spellCheck={false}
              aria-invalid={mismatch}
              aria-describedby={mobile && showRisk ? warningId : undefined}
              className={`mt-1.5 w-full rounded-lg border bg-fluux-bg px-2.5 py-1.5 font-mono text-xs text-fluux-text placeholder:text-fluux-muted ${
                mismatch ? 'border-fluux-red' : 'border-fluux-border'
              }`}
            />
          </label>

          {mismatch && (
            <p role="alert" className="text-xs text-fluux-error">
              {t('login.certificate.mismatch')}
            </p>
          )}
          {showRisk && (
            <p id={mobile ? warningId : undefined} className="text-xs leading-relaxed text-fluux-muted">
              {t('login.certificate.risk')}
            </p>
          )}

          <div className="flex flex-wrap gap-2 pt-0.5">
            <button
              type="button"
              autoFocus
              data-testid="certificate-cancel"
              onClick={cancel}
              className="focus-ring rounded-lg bg-fluux-brand px-3 py-1.5 text-sm font-medium text-fluux-text-on-accent transition-colors hover:bg-fluux-brand-hover"
            >
              {t('login.certificate.cancel')}
            </button>
            <button
              type="button"
              data-testid="certificate-trust"
              disabled={mismatch}
              onClick={trust}
              className="focus-ring rounded-lg border border-fluux-border bg-fluux-sidebar px-3 py-1.5 text-sm font-medium text-fluux-text transition-colors hover:bg-fluux-hover disabled:cursor-not-allowed disabled:opacity-50"
            >
              {t('login.certificate.trust')}
            </button>
          </div>
        </div>
      )}

      {message && (
        <p role="status" className="text-xs text-fluux-muted">
          {message}
        </p>
      )}
    </div>
  )
}
