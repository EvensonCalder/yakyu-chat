// @scope.file app.components.settings_components.storage_settings
// @hash sha256:44607ff11c58a579
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default app.utils.media_cache sha256:1219a595d6ba0bf7
// @ref default fluux.core_bridge.index sha256:1439f9524931c2cd
// @ref default fluux.core_bridge.runtime_singleton sha256:43b6aaa0a661c65e
// @ref default fluux.core_bridge.adapter.project_to_sdk_stores sha256:6eead037e790b11c
// @ref default sdk.utils.search_index sha256:21f18d310d5688b8
// @ref default sdk.utils.storage_scope sha256:c427c4508b0b188c
// Display and clear the native media cache size, and expose a troubleshooting disclosure for full-text search index rebuilding with live progress and opening the native logs folder on supported platforms.
import { useState, useEffect, useCallback } from 'react'
import { useTranslation } from 'react-i18next'
import { Trash2, Loader2, Check, Search, FolderOpen, Download } from 'lucide-react'
import { formatBytes } from '@/hooks'
import { getMediaCacheSize, clearMediaCache } from '@/utils/mediaCache'
import { getStorageScopeJid, rebuildSearchIndex } from '@fluux/sdk'
import type { Message, RebuildProgress, RoomMessage } from '@fluux/sdk'
import {
  getActiveCoreBridge,
  isRustCoreEnabled,
  mapChatMessageRecord,
  mapRoomMessageRecord,
  type MessageRecord,
} from '@/core-bridge'
import { InfoTooltip } from '@/components/ui/InfoTooltip'
import { SettingsSection } from '@/components/ui/SettingsSection'
import { SettingsDisclosure } from '@/components/ui/SettingsDisclosure'
import { platform } from '@/platform'
import { formatStoreLine } from '@/utils/storeDiagnostics'

export function StorageSettings() {
  const { t } = useTranslation()
  const [cacheSize, setCacheSize] = useState<number | null>(null)
  const [isClearing, setIsClearing] = useState(false)
  const [cleared, setCleared] = useState(false)
  const [isRebuilding, setIsRebuilding] = useState(false)
  const [rebuilt, setRebuilt] = useState<number | false>(false)
  const [progress, setProgress] = useState<RebuildProgress | null>(null)
  const [diagnostics, setDiagnostics] = useState<'idle' | 'saving' | 'saved' | 'failed'>('idle')

  const loadCacheSize = useCallback(async () => {
    setCacheSize(null)
    const size = await getMediaCacheSize()
    setCacheSize(size)
  }, [])

  useEffect(() => {
    void loadCacheSize()
  }, [loadCacheSize])

  const handleClear = async () => {
    setIsClearing(true)
    setCleared(false)
    await clearMediaCache()
    setCacheSize(0)
    setIsClearing(false)
    setCleared(true)
    // Reset "cleared" feedback after a few seconds
    setTimeout(() => setCleared(false), 3000)
  }

  const handleRebuildIndex = async () => {
    setIsRebuilding(true)
    setRebuilt(false)
    setProgress(null)
    try {
      const bridge = isRustCoreEnabled() ? getActiveCoreBridge() : null
      let count: number
      if (bridge) {
        const scopedJid = typeof getStorageScopeJid === 'function' ? getStorageScopeJid() : null
        const snapshot = await bridge.getSnapshot(scopedJid ?? undefined)
        const activeAccount =
          (scopedJid
            ? snapshot.accounts.find((a) => a.accountJid.toLowerCase() === scopedJid.toLowerCase())
            : undefined) ?? snapshot.accounts[0]
        if (activeAccount && activeAccount.conversations.length > 0) {
          const accountJid = activeAccount.accountJid
          const conversations = activeAccount.conversations
          count = await rebuildSearchIndex((p) => setProgress(p), {
            scopeJid: accountJid,
            iterateBatches: async (onBatch) => {
              const PAGE_SIZE = 200
              const MAX_PAGES_PER_CONV = 250
              for (const conv of conversations) {
                const seenIds = new Set<string>()
                let beforeTs: number | undefined
                for (let pageIdx = 0; pageIdx < MAX_PAGES_PER_CONV; pageIdx++) {
                  const rows = await bridge.dispatch<MessageRecord[]>({
                    type: 'loadMessages',
                    account_jid: accountJid,
                    conversation_jid: conv.jid,
                    before_timestamp_ms: beforeTs,
                    limit: PAGE_SIZE,
                  })
                  if (!Array.isArray(rows) || rows.length === 0) break
                  const fresh: (Message | RoomMessage)[] = []
                  let oldestTs = Number.POSITIVE_INFINITY
                  for (const rec of rows) {
                    if (rec.timestamp_ms < oldestTs) oldestTs = rec.timestamp_ms
                    if (seenIds.has(rec.id)) continue
                    seenIds.add(rec.id)
                    fresh.push(
                      conv.kind === 'groupchat'
                        ? mapRoomMessageRecord(rec)
                        : mapChatMessageRecord(rec),
                    )
                  }
                  if (fresh.length === 0) break
                  await onBatch(fresh)
                  if (rows.length < PAGE_SIZE || !Number.isFinite(oldestTs)) break
                  if (beforeTs !== undefined && oldestTs >= beforeTs) break
                  beforeTs = oldestTs
                }
              }
            },
          })
        } else {
          count = await rebuildSearchIndex((p) => setProgress(p), {
            scopeJid: activeAccount?.accountJid,
            iterateBatches: async () => {},
          })
        }
      } else {
        count = await rebuildSearchIndex((p) => setProgress(p))
      }
      setRebuilt(count)
      setTimeout(() => setRebuilt(false), 5000)
    } catch (error) {
      console.error('[StorageSettings] Search index rebuild failed:', error)
    } finally {
      setIsRebuilding(false)
      setProgress(null)
    }
  }

  const handleOpenLogs = async () => {
    try {
      const { invoke } = await import('@tauri-apps/api/core')
      await invoke('open_logs_folder')
    } catch (error) {
      console.error('[StorageSettings] Failed to open logs folder:', error)
    }
  }

  const handleSaveDiagnostics = async () => {
    setDiagnostics('saving')
    try {
      const { invoke } = await import('@tauri-apps/api/core')
      const saved = await invoke<boolean>('save_diagnostics', {
        exportNote: formatStoreLine('[Export]'),
      })
      setDiagnostics(saved ? 'saved' : 'idle')
    } catch (error) {
      console.error('[StorageSettings] Failed to save diagnostics:', error)
      setDiagnostics('failed')
    }
  }

  const progressPercent = progress && progress.total > 0
    ? Math.round((progress.indexed / progress.total) * 100)
    : 0

  return (
    <section className="w-full space-y-8">
      <SettingsSection
        title={t('settings.storage.mediaCache')}
        titleExtra={
          <InfoTooltip
            label={t('settings.storage.mediaCache')}
            content={t('settings.storage.mediaCacheDescription')}
          />
        }
      >
        <div className="flex flex-wrap items-center justify-between gap-4 p-4 fluux-card">
          <div className="space-y-1">
            <p className="text-xs text-fluux-muted">{t('settings.storage.cacheSize')}</p>
            <p className="text-lg font-semibold text-fluux-text">
              {cacheSize === null ? t('settings.storage.calculating') : formatBytes(cacheSize)}
            </p>
          </div>
          <button
            type="button"
            onClick={handleClear}
            disabled={isClearing || cacheSize === 0}
            className="flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-colors
              bg-fluux-hover hover:bg-fluux-border text-fluux-text
              disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {isClearing ? (
              <Loader2 className="size-4 animate-spin" />
            ) : cleared ? (
              <Check className="size-4 text-fluux-green" />
            ) : (
              <Trash2 className="size-4" />
            )}
            {cleared ? t('settings.storage.cacheCleared') : t('settings.storage.clearCache')}
          </button>
        </div>
      </SettingsSection>

      <SettingsDisclosure title={t('settings.storage.troubleshooting')} stayOpen={isRebuilding}>
        {/* Search index */}
        <SettingsSection
          title={t('settings.storage.searchIndex', 'Search Index')}
          titleExtra={
            <InfoTooltip
              label={t('settings.storage.searchIndex', 'Search Index')}
              content={t('settings.storage.searchIndexDescription', 'The search index allows full-text search across your message history. Rebuild it if search results seem incomplete.')}
            />
          }
        >
          <div className="space-y-4">
            {/* Progress bar */}
            {isRebuilding && progress && progress.total > 0 && (
              <div className="space-y-1">
                <div className="h-2 rounded-full bg-fluux-hover overflow-hidden">
                  <div
                    className="h-full rounded-full bg-fluux-brand transition-all duration-300"
                    style={{ width: `${progressPercent}%` }}
                  />
                </div>
                <p role="status" className="text-xs text-fluux-muted text-end">
                  {progress.indexed} / {progress.total} ({progressPercent}%)
                </p>
              </div>
            )}

            <button
              type="button"
              onClick={handleRebuildIndex}
              disabled={isRebuilding}
              className="flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-colors
                bg-fluux-hover hover:bg-fluux-border text-fluux-text
                disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {isRebuilding ? (
                <Loader2 className="size-4 animate-spin" />
              ) : rebuilt !== false ? (
                <Check className="size-4 text-fluux-green" />
              ) : (
                <Search className="size-4" />
              )}
              {isRebuilding
                ? t('settings.storage.rebuildingIndex', 'Rebuilding…')
                : rebuilt !== false
                  ? t('settings.storage.indexRebuilt', '{{count}} messages indexed', { count: rebuilt })
                  : t('settings.storage.rebuildIndex', 'Rebuild search index')}
            </button>
          </div>
        </SettingsSection>

        {platform().hasNativeLogFiles && (
          <SettingsSection
            title={t('settings.storage.logs')}
            titleExtra={
              <InfoTooltip
                label={t('settings.storage.logs')}
                content={t('settings.storage.logsDescription')}
              />
            }
          >
            <button
              type="button"
              onClick={() => void handleOpenLogs()}
              className="flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-colors bg-fluux-hover hover:bg-fluux-border text-fluux-text"
            >
              <FolderOpen className="size-4" />
              {t('settings.storage.openLogs')}
            </button>
            <p className="mt-4 mb-2 text-xs text-fluux-muted">
              {t('settings.storage.saveDiagnosticsDescription')}
            </p>
            <button
              type="button"
              onClick={() => void handleSaveDiagnostics()}
              disabled={diagnostics === 'saving'}
              className="flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-colors bg-fluux-hover hover:bg-fluux-border text-fluux-text disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {diagnostics === 'saving' ? (
                <Loader2 className="size-4 animate-spin" />
              ) : diagnostics === 'saved' ? (
                <Check className="size-4 text-fluux-green" />
              ) : (
                <Download className="size-4" />
              )}
              {diagnostics === 'saved'
                ? t('settings.storage.diagnosticsSaved')
                : t('settings.storage.saveDiagnostics')}
            </button>
            {diagnostics === 'failed' && (
              <p role="alert" className="mt-2 text-xs text-fluux-red">
                {t('settings.storage.diagnosticsSaveFailed')}
              </p>
            )}
          </SettingsSection>
        )}
      </SettingsDisclosure>
    </section>
  )
}
