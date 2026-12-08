import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ShieldCheck, ShieldAlert, ArrowUpCircle, FileDown, FileUp, Trash2, RefreshCw, Cloud, KeyRound, Copy, Check } from 'lucide-react'
import {
  parseArmorPassphraseFormat,
  type SecondaryKeyInfo,
  type ServerPublishedKeyInfo,
} from '@fluux/openpgp-plugin'
import { SettingsDisclosure } from '@/components/ui/SettingsDisclosure'
import { InfoTooltip } from '@/components/ui/InfoTooltip'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { BackupPassphraseDialog } from '@/components/BackupPassphraseDialog'
import { RestorePassphraseDialog } from '@/components/RestorePassphraseDialog'
import { useToastStore } from '@/stores/toastStore'

export interface OpenPgpPqcPlugin {
  getOwnKeyInfo?: () => {
    fingerprint: string
    version?: number
    primaryAlgorithm?: string
    encryptionAlgorithms?: string[]
    isPostQuantum?: boolean
  } | null
  upgradeToPostQuantum?: () => Promise<{ fingerprint: string }>
  getCachedDecryptOnlyKeys?: () => SecondaryKeyInfo[]
  listDecryptOnlyKeys?: () => Promise<SecondaryKeyInfo[]>
  importDecryptOnlyKey?: (
    armoredOrBackup: string,
    passphrase: string,
  ) => Promise<SecondaryKeyInfo[]>
  removeDecryptOnlyKey?: (fingerprint: string) => Promise<void>
  promoteDecryptOnlyKeyToPrimary?: (fingerprint: string) => Promise<{ fingerprint: string }>
  exportSingleKeyToFile?: (fingerprint: string, passphrase: string) => Promise<boolean>
  pickKeyFile?: () => Promise<string | null>
  pickBackupFile?: () => Promise<string | null>
  listServerPublishedKeys?: () => Promise<ServerPublishedKeyInfo[]>
  retractServerPublishedKey?: (fingerprint: string) => Promise<void>
}

interface OpenPgpPqcControlsProps {
  plugin: OpenPgpPqcPlugin | null | undefined
  fingerprint: string
  refreshNonce?: number
  onUpgraded: (newFingerprint: string) => void
  onCopyFingerprint?: () => void
  isFingerprintCopied?: boolean
  onExportPrimary?: () => void
  onRotatePrimary?: () => void
  isRotating?: boolean
  supportsRotation?: boolean
  onDeletePrimary?: () => void
  isDeletingPrimary?: boolean
}

function formatCompactFingerprint(fp: string): string {
  const upper = fp.toUpperCase()
  const groups = upper.match(/.{1,4}/g) ?? [upper]
  if (groups.length <= 6) return groups.join(' ')
  return `${groups.slice(0, 3).join(' ')} … ${groups.slice(-3).join(' ')}`
}

function formatFingerprintMultiline(fp: string): string {
  const groups = fp.toUpperCase().match(/.{1,4}/g) ?? [fp.toUpperCase()]
  const perLine = groups.length > 10 ? 8 : 5
  const lines: string[] = []
  for (let i = 0; i < groups.length; i += perLine) {
    lines.push(groups.slice(i, i + perLine).join(' '))
  }
  return lines.join('\n')
}

export function OpenPgpPqcControls({
  plugin,
  fingerprint,
  refreshNonce = 0,
  onUpgraded,
  onCopyFingerprint,
  isFingerprintCopied = false,
  onExportPrimary,
  onRotatePrimary,
  isRotating = false,
  supportsRotation = true,
  onDeletePrimary,
  isDeletingPrimary = false,
}: OpenPgpPqcControlsProps) {
  const { t } = useTranslation()
  const addToast = useToastStore((s) => s.addToast)

  const ownKeyInfo = plugin?.getOwnKeyInfo?.() ?? null
  const isPostQuantum = ownKeyInfo?.isPostQuantum === true
  const showClassicalUpgrade = Boolean(ownKeyInfo && !isPostQuantum && plugin?.upgradeToPostQuantum)

  const [showUpgradeConfirm, setShowUpgradeConfirm] = useState(false)
  const [isUpgrading, setIsUpgrading] = useState(false)

  const [secondaryKeys, setSecondaryKeys] = useState<SecondaryKeyInfo[]>(
    () => plugin?.getCachedDecryptOnlyKeys?.() ?? [],
  )
  const [pendingRemoveSecondary, setPendingRemoveSecondary] = useState<string | null>(null)
  const [isRemovingSecondary, setIsRemovingSecondary] = useState(false)
  const [pendingPromoteFp, setPendingPromoteFp] = useState<string | null>(null)
  const [isPromoting, setIsPromoting] = useState(false)
  const [pendingExportFp, setPendingExportFp] = useState<string | null>(null)
  const [pendingImportArmored, setPendingImportArmored] = useState<string | null>(null)

  const [serverKeys, setServerKeys] = useState<ServerPublishedKeyInfo[] | null>(null)
  const [isLoadingServerKeys, setIsLoadingServerKeys] = useState(false)
  const [pendingRetractFp, setPendingRetractFp] = useState<string | null>(null)
  const [isRetracting, setIsRetracting] = useState(false)

  const refreshSecondaryKeys = useCallback(async () => {
    if (!plugin?.listDecryptOnlyKeys) return
    try {
      const list = await plugin.listDecryptOnlyKeys()
      setSecondaryKeys(list)
    } catch {
      // Leave previous state intact on transient read error
    }
  }, [plugin])

  const refreshServerKeys = useCallback(async () => {
    if (!plugin?.listServerPublishedKeys) return
    setIsLoadingServerKeys(true)
    try {
      const list = await plugin.listServerPublishedKeys()
      setServerKeys(list)
    } catch {
      addToast('error', t('settings.encryption.serverPublishedKeys.loadFailed'))
    } finally {
      setIsLoadingServerKeys(false)
    }
  }, [plugin, addToast, t])

  useEffect(() => {
    void refreshSecondaryKeys()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [plugin, fingerprint, refreshNonce])

  useEffect(() => {
    void refreshServerKeys()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [plugin, fingerprint, refreshNonce])

  const handleUpgradeConfirm = async () => {
    if (!plugin?.upgradeToPostQuantum) return
    setIsUpgrading(true)
    try {
      const next = await plugin.upgradeToPostQuantum()
      setShowUpgradeConfirm(false)
      onUpgraded(next.fingerprint)
      await refreshSecondaryKeys()
      await refreshServerKeys()
      addToast('success', t('settings.encryption.pqc.upgradeSuccess'))
    } catch {
      addToast('error', t('settings.encryption.pqc.upgradeFailed'))
    } finally {
      setIsUpgrading(false)
    }
  }

  const handleImportDecryptOnlyClick = async () => {
    const pickFile = plugin?.pickKeyFile ?? plugin?.pickBackupFile
    if (!pickFile || !plugin?.importDecryptOnlyKey) return
    try {
      const armored = await pickFile.call(plugin)
      if (!armored) return
      setPendingImportArmored(armored)
    } catch {
      addToast('error', t('settings.encryption.decryptOnlyKeys.importFailed'))
    }
  }

  const handleImportDecryptOnlyConfirm = async (passphrase: string) => {
    if (!plugin?.importDecryptOnlyKey || !pendingImportArmored) return
    const added = await plugin.importDecryptOnlyKey(pendingImportArmored, passphrase)
    setPendingImportArmored(null)
    await refreshSecondaryKeys()
    if (added.length > 0) {
      addToast('success', t('settings.encryption.decryptOnlyKeys.importSuccess', { count: added.length }))
    } else {
      addToast('info', t('settings.encryption.decryptOnlyKeys.alreadyImported'))
    }
  }

  const handleRemoveSecondaryConfirm = async () => {
    if (!plugin?.removeDecryptOnlyKey || !pendingRemoveSecondary) return
    setIsRemovingSecondary(true)
    try {
      await plugin.removeDecryptOnlyKey(pendingRemoveSecondary)
      setPendingRemoveSecondary(null)
      await refreshSecondaryKeys()
      addToast('success', t('settings.encryption.decryptOnlyKeys.removeSuccess'))
    } catch {
      addToast('error', t('settings.encryption.decryptOnlyKeys.removeFailed'))
    } finally {
      setIsRemovingSecondary(false)
    }
  }

  const handlePromoteConfirm = async () => {
    if (!plugin?.promoteDecryptOnlyKeyToPrimary || !pendingPromoteFp) return
    setIsPromoting(true)
    try {
      const next = await plugin.promoteDecryptOnlyKeyToPrimary(pendingPromoteFp)
      setPendingPromoteFp(null)
      onUpgraded(next.fingerprint)
      await refreshSecondaryKeys()
      await refreshServerKeys()
      addToast('success', t('settings.encryption.decryptOnlyKeys.promoteSuccess'))
    } catch {
      addToast('error', t('settings.encryption.decryptOnlyKeys.promoteFailed'))
    } finally {
      setIsPromoting(false)
    }
  }

  const handleRetractServerConfirm = async () => {
    if (!plugin?.retractServerPublishedKey || !pendingRetractFp) return
    setIsRetracting(true)
    try {
      await plugin.retractServerPublishedKey(pendingRetractFp)
      setPendingRetractFp(null)
      await refreshServerKeys()
      addToast('success', t('settings.encryption.serverPublishedKeys.retractSuccess'))
    } catch {
      addToast('error', t('settings.encryption.serverPublishedKeys.retractFailed'))
    } finally {
      setIsRetracting(false)
    }
  }

  const handleExportSingleKeyConfirm = async (passphrase: string) => {
    if (!plugin?.exportSingleKeyToFile || !pendingExportFp) {
      throw new Error(t('settings.encryption.backupPluginUnavailable'))
    }
    const saved = await plugin.exportSingleKeyToFile(pendingExportFp, passphrase)
    setPendingExportFp(null)
    if (saved) {
      addToast('success', t('settings.encryption.exportFileSuccess'))
    }
  }

  const algorithmSummary = ownKeyInfo
    ? [ownKeyInfo.primaryAlgorithm, ...(ownKeyInfo.encryptionAlgorithms ?? [])]
        .filter(Boolean)
        .join(' · ')
    : null

  const handleExportPrimaryClick = () => {
    if (plugin?.exportSingleKeyToFile) {
      setPendingExportFp(ownKeyInfo?.fingerprint ?? fingerprint)
    } else if (onExportPrimary) {
      onExportPrimary()
    }
  }

  return (
    <div className="space-y-3">
      {/* Dedicated Primary Key section: clear title, key type, full fingerprint, and unified actions */}
      <div
        className={`p-3 rounded-lg space-y-2.5 ${
          showClassicalUpgrade
            ? 'border border-fluux-yellow/40 bg-fluux-yellow/5'
            : 'fluux-card'
        }`}
      >
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-2">
            <span className="text-sm font-medium text-fluux-text">
              {t('settings.encryption.primaryKeyTitle')}
            </span>
            {ownKeyInfo && (
              <>
                {isPostQuantum ? (
                  <ShieldCheck className="size-4 text-fluux-green flex-shrink-0" />
                ) : (
                  <ShieldAlert className="size-4 text-fluux-yellow flex-shrink-0" />
                )}
                <span
                  className={`text-xs font-medium px-2 py-0.5 rounded-full ${
                    isPostQuantum
                      ? 'bg-fluux-green/15 text-fluux-green'
                      : 'bg-fluux-yellow/15 text-fluux-yellow'
                  }`}
                >
                  {isPostQuantum
                    ? t('settings.encryption.pqc.badgePostQuantum')
                    : t('settings.encryption.pqc.badgeClassical')}
                </span>
              </>
            )}
          </div>
          {algorithmSummary && (
            <span className="text-xs font-mono text-fluux-muted">{algorithmSummary}</span>
          )}
        </div>

        {/* Full primary fingerprint + copy button */}
        <div className="flex items-start gap-2 rounded bg-fluux-bg/50 border border-fluux-hover px-2.5 py-2">
          <code className="flex-1 text-xs font-mono text-fluux-text whitespace-pre-line leading-relaxed select-all">
            {formatFingerprintMultiline(fingerprint)}
          </code>
          {onCopyFingerprint && (
            <button
              type="button"
              onClick={onCopyFingerprint}
              className="p-1.5 text-fluux-muted hover:text-fluux-text rounded hover:bg-fluux-hover transition-colors tap-target"
              title={t('settings.encryption.copyFingerprint')}
              aria-label={t('settings.encryption.copyFingerprint')}
            >
              {isFingerprintCopied ? (
                <Check className="size-3.5 text-fluux-green" />
              ) : (
                <Copy className="size-3.5" />
              )}
            </button>
          )}
        </div>

        {/* Unified primary key action buttons: Export, Rotate (+ ?), Delete */}
        {(plugin?.exportSingleKeyToFile || onExportPrimary || onRotatePrimary || onDeletePrimary) && (
          <div className="flex items-center gap-1.5 flex-wrap pt-0.5">
            {(plugin?.exportSingleKeyToFile || onExportPrimary) && (
              <button
                type="button"
                onClick={handleExportPrimaryClick}
                className="flex items-center gap-1 px-2.5 py-1 text-xs bg-fluux-hover hover:bg-fluux-active text-fluux-text rounded transition-colors"
              >
                <FileDown className="size-3" />
                {t('settings.encryption.decryptOnlyKeys.exportAction')}
              </button>
            )}
            {onRotatePrimary && supportsRotation && (
              <div className="inline-flex items-center gap-1">
                <button
                  type="button"
                  onClick={onRotatePrimary}
                  disabled={isRotating}
                  className="flex items-center gap-1 px-2.5 py-1 text-xs bg-fluux-hover hover:bg-fluux-active text-fluux-text rounded transition-colors disabled:opacity-50 disabled:cursor-wait"
                >
                  <RefreshCw className={`size-3 ${isRotating ? 'animate-spin' : ''}`} />
                  {t('settings.encryption.rotateAction')}
                </button>
                <InfoTooltip
                  label={t('settings.encryption.rotateLabel')}
                  content={t('settings.encryption.rotateDescription')}
                />
              </div>
            )}
            {onDeletePrimary && (
              <button
                type="button"
                onClick={onDeletePrimary}
                disabled={isDeletingPrimary}
                className="flex items-center gap-1 px-2.5 py-1 text-xs bg-fluux-red/10 hover:bg-fluux-red/20 text-fluux-error rounded transition-colors disabled:opacity-50 disabled:cursor-wait"
              >
                <Trash2 className="size-3" />
                {t('settings.encryption.deleteKeyAction')}
              </button>
            )}
          </div>
        )}

        {showClassicalUpgrade && (
          <div className="space-y-2 pt-1.5 border-t border-fluux-yellow/25">
            <p className="text-xs text-fluux-muted leading-snug">
              {t('settings.encryption.pqc.upgradeDescription')}
            </p>
            <button
              type="button"
              onClick={() => setShowUpgradeConfirm(true)}
              disabled={isUpgrading}
              className="flex items-center gap-1.5 px-3 py-1.5 text-sm bg-fluux-brand hover:bg-fluux-brand-hover text-fluux-text-on-accent rounded transition-colors disabled:opacity-50"
            >
              <ArrowUpCircle className="size-3.5" />
              {t('settings.encryption.pqc.upgradeAction')}
            </button>
          </div>
        )}
      </div>

      {/* Decrypt-only archived secondary keys vault */}
      {plugin?.listDecryptOnlyKeys && (
        <SettingsDisclosure
          title={
            secondaryKeys.length > 0
              ? `${t('settings.encryption.decryptOnlyKeys.title')} (${secondaryKeys.length})`
              : t('settings.encryption.decryptOnlyKeys.title')
          }
        >
          <p className="text-xs text-fluux-muted leading-snug">
            {t('settings.encryption.decryptOnlyKeys.description')}
          </p>

          {secondaryKeys.length === 0 ? (
            <p className="text-xs text-fluux-muted">
              {t('settings.encryption.decryptOnlyKeys.empty')}
            </p>
          ) : (
            <ul className="space-y-2">
              {secondaryKeys.map((key) => (
                <li
                  key={key.fingerprint}
                  className="flex items-center justify-between gap-2 p-2 rounded bg-fluux-bg/50 border border-fluux-hover"
                >
                  <div className="min-w-0">
                    <code
                      className="block text-xs font-mono text-fluux-text truncate"
                      title={key.fingerprint}
                    >
                      {formatCompactFingerprint(key.fingerprint)}
                    </code>
                    <span className="text-xs text-fluux-muted">
                      {key.isPostQuantum
                        ? t('settings.encryption.pqc.badgePostQuantum')
                        : t('settings.encryption.pqc.badgeClassical')}
                      {key.primaryAlgorithm ? ` · ${key.primaryAlgorithm}` : ''}
                    </span>
                  </div>
                  <div className="flex items-center gap-1.5 flex-shrink-0 flex-wrap justify-end">
                    {plugin.exportSingleKeyToFile && (
                      <button
                        type="button"
                        onClick={() => setPendingExportFp(key.fingerprint)}
                        disabled={isPromoting || isRemovingSecondary}
                        className="flex items-center gap-1 px-2 py-1 text-xs bg-fluux-hover hover:bg-fluux-active text-fluux-text rounded transition-colors"
                      >
                        <FileDown className="size-3" />
                        {t('settings.encryption.decryptOnlyKeys.exportAction')}
                      </button>
                    )}
                    {plugin.promoteDecryptOnlyKeyToPrimary && (
                      <button
                        type="button"
                        onClick={() => setPendingPromoteFp(key.fingerprint)}
                        disabled={isPromoting || isRemovingSecondary}
                        className="flex items-center gap-1 px-2 py-1 text-xs bg-fluux-hover hover:bg-fluux-active text-fluux-text rounded transition-colors"
                      >
                        <KeyRound className="size-3" />
                        {t('settings.encryption.decryptOnlyKeys.promoteAction')}
                      </button>
                    )}
                    {plugin.removeDecryptOnlyKey && (
                      <button
                        type="button"
                        onClick={() => setPendingRemoveSecondary(key.fingerprint)}
                        disabled={isRemovingSecondary || isPromoting}
                        className="flex items-center gap-1 px-2 py-1 text-xs bg-fluux-red/10 hover:bg-fluux-red/20 text-fluux-error rounded transition-colors"
                      >
                        <Trash2 className="size-3" />
                        {t('settings.encryption.decryptOnlyKeys.removeAction')}
                      </button>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          )}

          {plugin.importDecryptOnlyKey && (plugin.pickKeyFile || plugin.pickBackupFile) && (
            <button
              type="button"
              onClick={() => {
                void handleImportDecryptOnlyClick()
              }}
              className="flex items-center gap-1.5 px-3 py-1.5 text-sm bg-fluux-hover hover:bg-fluux-active text-fluux-text rounded transition-colors"
            >
              <FileUp className="size-3.5" />
              {t('settings.encryption.decryptOnlyKeys.importAction')}
            </button>
          )}
        </SettingsDisclosure>
      )}

      {/* Server-published PEP public keys manager */}
      {plugin?.listServerPublishedKeys && (
        <SettingsDisclosure
          title={
            serverKeys
              ? `${t('settings.encryption.serverPublishedKeys.title')} (${serverKeys.length})`
              : t('settings.encryption.serverPublishedKeys.title')
          }
        >
          <div className="flex items-center justify-between gap-2">
            <p className="text-xs text-fluux-muted leading-snug">
              {t('settings.encryption.serverPublishedKeys.description')}
            </p>
            <button
              type="button"
              onClick={() => {
                void refreshServerKeys()
              }}
              disabled={isLoadingServerKeys}
              className="p-1.5 text-fluux-muted hover:text-fluux-text rounded hover:bg-fluux-hover transition-colors flex-shrink-0"
              title={t('settings.encryption.serverPublishedKeys.refreshAction')}
              aria-label={t('settings.encryption.serverPublishedKeys.refreshAction')}
            >
              <RefreshCw className={`size-3.5 ${isLoadingServerKeys ? 'animate-spin' : ''}`} />
            </button>
          </div>

          {!serverKeys || serverKeys.length === 0 ? (
            <p className="text-xs text-fluux-muted">
              {isLoadingServerKeys
                ? t('settings.encryption.backupStatusChecking')
                : t('settings.encryption.serverPublishedKeys.empty')}
            </p>
          ) : (
            <ul className="space-y-2">
              {serverKeys.map((item) => (
                <li
                  key={item.fingerprint}
                  className="flex items-center justify-between gap-2 p-2 rounded bg-fluux-bg/50 border border-fluux-hover"
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <Cloud className="size-3 text-fluux-muted flex-shrink-0" />
                      <code
                        className="text-xs font-mono text-fluux-text truncate"
                        title={item.fingerprint}
                      >
                        {formatCompactFingerprint(item.fingerprint)}
                      </code>
                      {item.isLocalPrimary && (
                        <span className="text-[11px] px-1.5 py-0.5 rounded bg-fluux-brand/15 text-fluux-brand font-medium">
                          {t('settings.encryption.serverPublishedKeys.currentDevice')}
                        </span>
                      )}
                    </div>
                    <span className="block text-xs text-fluux-muted">
                      {!item.dataNodePresent
                        ? t('settings.encryption.serverPublishedKeys.missingDataNode')
                        : item.isPostQuantum
                          ? t('settings.encryption.pqc.badgePostQuantum')
                          : t('settings.encryption.pqc.badgeClassical')}
                      {item.primaryAlgorithm ? ` · ${item.primaryAlgorithm}` : ''}
                    </span>
                  </div>
                  {!item.isLocalPrimary && plugin.retractServerPublishedKey && (
                    <button
                      type="button"
                      onClick={() => setPendingRetractFp(item.fingerprint)}
                      disabled={isRetracting}
                      className="flex items-center gap-1 px-2 py-1 text-xs bg-fluux-red/10 hover:bg-fluux-red/20 text-fluux-error rounded transition-colors flex-shrink-0"
                    >
                      <Trash2 className="size-3" />
                      {t('settings.encryption.serverPublishedKeys.retractAction')}
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </SettingsDisclosure>
      )}

      {showUpgradeConfirm && (
        <ConfirmDialog
          title={t('settings.encryption.pqc.upgradeConfirmTitle')}
          message={t('settings.encryption.pqc.upgradeConfirmMessage')}
          confirmLabel={t('settings.encryption.pqc.upgradeConfirmAction')}
          variant="warning"
          onConfirm={() => {
            void handleUpgradeConfirm()
          }}
          onCancel={() => {
            if (!isUpgrading) setShowUpgradeConfirm(false)
          }}
        />
      )}

      {pendingPromoteFp && (
        <ConfirmDialog
          title={t('settings.encryption.decryptOnlyKeys.promoteConfirmTitle')}
          message={t('settings.encryption.decryptOnlyKeys.promoteConfirmMessage')}
          confirmLabel={t('settings.encryption.decryptOnlyKeys.promoteConfirmAction')}
          variant="warning"
          onConfirm={() => {
            void handlePromoteConfirm()
          }}
          onCancel={() => {
            if (!isPromoting) setPendingPromoteFp(null)
          }}
        />
      )}

      {pendingRemoveSecondary && (
        <ConfirmDialog
          title={t('settings.encryption.decryptOnlyKeys.removeConfirmTitle')}
          message={t('settings.encryption.decryptOnlyKeys.removeConfirmMessage')}
          confirmLabel={t('settings.encryption.decryptOnlyKeys.removeConfirmAction')}
          variant="danger"
          onConfirm={() => {
            void handleRemoveSecondaryConfirm()
          }}
          onCancel={() => {
            if (!isRemovingSecondary) setPendingRemoveSecondary(null)
          }}
        />
      )}

      {pendingRetractFp && (
        <ConfirmDialog
          title={t('settings.encryption.serverPublishedKeys.retractConfirmTitle')}
          message={t('settings.encryption.serverPublishedKeys.retractConfirmMessage')}
          confirmLabel={t('settings.encryption.serverPublishedKeys.retractConfirmAction')}
          variant="danger"
          onConfirm={() => {
            void handleRetractServerConfirm()
          }}
          onCancel={() => {
            if (!isRetracting) setPendingRetractFp(null)
          }}
        />
      )}

      {pendingExportFp && (
        <BackupPassphraseDialog
          title={t('settings.encryption.exportFileDialogTitle')}
          body={t('settings.encryption.exportFileDialogBody')}
          confirmLabel={t('settings.encryption.exportFileAction')}
          onConfirm={handleExportSingleKeyConfirm}
          onCancel={() => setPendingExportFp(null)}
        />
      )}

      {pendingImportArmored && (
        <RestorePassphraseDialog
          hideReplaceWarning
          title={t('settings.encryption.decryptOnlyKeys.importDialogTitle')}
          body={t('settings.encryption.decryptOnlyKeys.importDialogBody')}
          confirmLabel={t('settings.encryption.decryptOnlyKeys.importAction')}
          mode="import"
          isBackupCode={parseArmorPassphraseFormat(pendingImportArmored) === 'xep0373'}
          onConfirm={handleImportDecryptOnlyConfirm}
          onCancel={() => setPendingImportArmored(null)}
        />
      )}
    </div>
  )
}
