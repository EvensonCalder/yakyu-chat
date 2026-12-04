// @scope.file app.components.delete_openpgp_key_dialog
// @hash sha256:0e38e8f5ad186be0
// Own the confirmation modal for destroying the local OpenPGP identity key, exposing an opt-in server-backup deletion toggle only when a backup exists and surfacing partial failures inline.

import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, Loader2 } from 'lucide-react'
import { InfoTooltip } from './ui/InfoTooltip'
import { ModalOverlay } from './ModalOverlay'

interface ArchivedKeyOption {
  fingerprint: string
  isPostQuantum?: boolean
  primaryAlgorithm?: string
}

interface DeleteOpenpgpKeyDialogProps {
  /**
   * Fingerprint of the key about to be destroyed — displayed so the user
   * can double-check they're deleting the one they expected.
   */
  fingerprint: string
  /**
   * Archived decrypt-only keys currently stored on this device. When non-empty,
   * deleting the active primary key deletes ONLY the primary key and promotes
   * one archived key to primary instead of wiping the account vault.
   */
  archivedKeys?: ArchivedKeyOption[]
  /**
   * Whether a server-side backup currently exists. Controls whether the
   * "also delete my backup" opt-in checkbox is rendered — only shown when
   * deleting the last remaining key (no archived keys left).
   */
  backupExists: boolean
  /**
   * Called with the user's final choice. `deleteBackup` is true only when
   * the user explicitly opted in. When `archivedKeys` is non-empty,
   * `promoteFingerprint` identifies which archived key will become primary.
   */
  onConfirm: (options: { deleteBackup: boolean; promoteFingerprint?: string }) => Promise<void>
  onCancel: () => void
}

export function DeleteOpenpgpKeyDialog({
  fingerprint,
  archivedKeys = [],
  backupExists,
  onConfirm,
  onCancel,
}: DeleteOpenpgpKeyDialogProps) {
  const { t } = useTranslation()

  const hasArchived = archivedKeys.length > 0
  const [deleteBackup, setDeleteBackup] = useState(false)
  const [selectedPromoteFp, setSelectedPromoteFp] = useState<string>(
    () => archivedKeys[0]?.fingerprint ?? '',
  )
  const [isRunning, setIsRunning] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const effectivePromoteFp =
    hasArchived && archivedKeys.some((k) => k.fingerprint === selectedPromoteFp)
      ? selectedPromoteFp
      : archivedKeys[0]?.fingerprint

  const handleConfirm = useCallback(async () => {
    setIsRunning(true)
    setError(null)
    try {
      await onConfirm(
        hasArchived
          ? { deleteBackup: false, promoteFingerprint: effectivePromoteFp }
          : { deleteBackup },
      )
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
      setIsRunning(false)
    }
  }, [onConfirm, hasArchived, effectivePromoteFp, deleteBackup])

  return (
    <ModalOverlay
      onClose={onCancel}
      width="max-w-md"
      panelClassName="max-h-[calc(100vh-2rem)] flex flex-col overflow-hidden"
      dismissable={!isRunning}
    >
        <div className="px-5 pt-5 pb-3">
          <h3 className="text-lg font-semibold text-fluux-text">
            {t('settings.encryption.deleteKeyConfirmTitle')}
          </h3>
        </div>

        <div className="flex-1 overflow-y-auto min-h-0 px-5">
          <div className="flex gap-2 p-3 mb-4 rounded-lg bg-yellow-500/10 text-xs text-fluux-muted leading-snug">
            <AlertTriangle className="size-4 text-fluux-yellow flex-shrink-0 mt-0.5" />
            <p className="font-medium text-fluux-text">
              {hasArchived
                ? t('settings.encryption.deleteKeyPromoteMessage', {
                    fingerprint: formatFingerprint(fingerprint),
                  })
                : t('settings.encryption.deleteKeyConfirmMessage', {
                    fingerprint: formatFingerprint(fingerprint),
                  })}
            </p>
          </div>

          {hasArchived && (
            <div className="mb-4 space-y-2">
              <p className="text-xs font-medium text-fluux-muted">
                {t('settings.encryption.deleteKeyPromoteSelectLabel')}
              </p>
              <div className="space-y-1.5">
                {archivedKeys.map((item) => {
                  const checked = effectivePromoteFp === item.fingerprint
                  return (
                    <label
                      key={item.fingerprint}
                      className={`flex items-start gap-2 p-2.5 rounded-lg border cursor-pointer transition-colors ${
                        checked
                          ? 'border-fluux-accent bg-fluux-accent/10'
                          : 'border-fluux-hover bg-fluux-surface hover:bg-fluux-hover/50'
                      }`}
                    >
                      <input
                        type="radio"
                        name="promote-archived-key"
                        value={item.fingerprint}
                        checked={checked}
                        disabled={isRunning}
                        onChange={() => setSelectedPromoteFp(item.fingerprint)}
                        className="mt-0.5 flex-shrink-0 cursor-pointer"
                      />
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <code className="block text-xs font-mono text-fluux-text break-all">
                          {formatFingerprint(item.fingerprint)}
                        </code>
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="text-[11px] text-fluux-muted">
                            {item.isPostQuantum
                              ? t('settings.encryption.pqc.badgePostQuantum')
                              : t('settings.encryption.pqc.badgeClassical')}
                          </span>
                          {item.primaryAlgorithm && (
                            <span className="text-[11px] font-mono text-fluux-muted">
                              · {item.primaryAlgorithm}
                            </span>
                          )}
                        </div>
                      </div>
                    </label>
                  )
                })}
              </div>
            </div>
          )}

          {!hasArchived && backupExists && (
            <div className="flex items-center gap-1.5 mb-4">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={deleteBackup}
                  disabled={isRunning}
                  onChange={(e) => setDeleteBackup(e.target.checked)}
                  className="flex-shrink-0 cursor-pointer"
                />
                <span className="text-sm text-fluux-text leading-snug">
                  {t('settings.encryption.deleteKeyAlsoBackup')}
                </span>
              </label>
              <InfoTooltip
                label={t('settings.encryption.deleteKeyAlsoBackup')}
                content={t('settings.encryption.deleteKeyAlsoBackupHint')}
              />
            </div>
          )}

          {error && (
            <p className="text-xs text-fluux-error mb-3 break-words">
              {error}
            </p>
          )}
        </div>

        <div className="px-5 pb-5 pt-3 flex gap-2 justify-end">
          <button
            type="button"
            onClick={onCancel}
            disabled={isRunning}
            className="px-4 py-2 text-sm text-fluux-text bg-fluux-hover hover:bg-fluux-active rounded-lg transition-colors disabled:opacity-50"
          >
            {t('common.cancel')}
          </button>
          <button
            type="button"
            onClick={handleConfirm}
            disabled={isRunning}
            className="flex items-center gap-1.5 px-4 py-2 text-sm text-white bg-red-500 hover:bg-red-600 rounded-lg transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {isRunning && <Loader2 className="size-3.5 animate-spin" />}
            {t('settings.encryption.deleteKeyConfirmAction')}
          </button>
        </div>
    </ModalOverlay>
  )
}

/** Same hex-grouping used elsewhere in EncryptionSettings for readability. */
function formatFingerprint(fp: string): string {
  return fp.match(/.{1,4}/g)?.join(' ') ?? fp
}
