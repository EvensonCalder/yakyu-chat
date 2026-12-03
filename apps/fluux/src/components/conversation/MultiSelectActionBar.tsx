// @scope.file app.components.conversation.multi_select_action_bar
// @hash sha256:e5b15e9cb0fa5cd9
// @ref default app.components.conversation.message_multi_select_context sha256:a2bc12cea85ada7a
// @ref default app.components.forward_message_modal sha256:6e64c4850c1df7cc
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default app.utils.clipboard sha256:f41505c6f890b4be
// @ref default sdk.hooks.use_saved_messages sha256:100a1ef0f32dd5f3
// Bottom batch-action toolbar shown while multi-select message mode is active: forwards messages chronologically, saves savable entries, copies `[time] Sender: body` lines, and disables Delete with an explanatory tooltip whenever any selected message cannot be deleted.

import { useMemo, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { BookmarkPlus, Copy, Forward, Trash2, X } from 'lucide-react'
import { useSavedMessages } from '@fluux/sdk'
import { useToastStore } from '@/stores/toastStore'
import { copyToClipboard } from '@/utils/clipboard'
import { platform } from '@/platform'
import { Tooltip } from '../Tooltip'
import { ModalShell } from '../ModalShell'
import { ForwardMessageModal } from '../ForwardMessageModal'
import {
  formatMessagesForMultiCopy,
  useMessageMultiSelect,
  type SelectableMessageEntry,
} from './messageMultiSelectContext'

interface MultiSelectActionBarProps {
  /** Selected entries in chronological timeline order. */
  entries: readonly SelectableMessageEntry[]
  formatTime: (date: Date) => string
}

export function MultiSelectActionBar({ entries, formatTime }: MultiSelectActionBarProps) {
  const { t, i18n } = useTranslation()
  const multiSelect = useMessageMultiSelect()
  const savedMessages = useSavedMessages()
  const addToast = useToastStore((s) => s.addToast)
  const [showForwardModal, setShowForwardModal] = useState(false)
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false)
  const [deleting, setDeleting] = useState(false)

  const count = entries.length
  const forwardTargets = useMemo(
    () => entries.flatMap((entry) => (entry.forwardTarget ? [entry.forwardTarget] : [])),
    [entries],
  )
  const savableEntries = useMemo(
    () => entries.filter((entry) => savedMessages.canSave(entry.message) && !savedMessages.isSaved(entry.message)),
    [entries, savedMessages],
  )
  const copyableEntries = useMemo(
    () => entries.filter((entry) => entry.copyBody.trim().length > 0),
    [entries],
  )
  const hasUndeletable = entries.some((entry) => !entry.canDelete)
  const canDeleteAll = count > 0 && !hasUndeletable

  if (!multiSelect?.isActive) return null

  const handleCopy = async () => {
    if (copyableEntries.length === 0) return
    const text = formatMessagesForMultiCopy(copyableEntries, formatTime, t, i18n.language)
    await copyToClipboard(text)
    addToast('success', t('chat.multiSelect.copied', { count: copyableEntries.length }))
    multiSelect.exit()
  }

  const handleSave = () => {
    if (savableEntries.length === 0) return
    let savedCount = 0
    let hitLimit = false
    for (const entry of savableEntries) {
      const result = savedMessages.save(entry.message)
      if (result === 'saved') savedCount++
      else if (result === 'limit') {
        hitLimit = true
        break
      }
    }
    if (savedCount > 0) {
      addToast('success', t('chat.multiSelect.saved', { count: savedCount }))
    }
    if (hitLimit) {
      addToast('error', t('saved.limitReached'))
    }
    multiSelect.exit()
  }

  const handleConfirmDelete = async () => {
    if (!canDeleteAll || deleting) return
    setDeleting(true)
    const failed = await deleteEntriesInOrder(entries)
    setDeleting(false)
    if (failed > 0) {
      addToast('error', t('chat.multiSelect.deletePartialFailed', { count: failed }))
    }
    setShowDeleteConfirm(false)
    multiSelect.exit()
  }

  const deleteTooltip = hasUndeletable
    ? t('chat.multiSelect.deleteDisabledHint')
    : t('chat.multiSelect.delete')

  return (
    <>
      <div
        data-multi-select-bar
        className={`composer-form px-3 sm:px-4 ${platform().os === 'ios' ? 'pb-safe-2' : 'pb-safe'} pt-2 border-t border-fluux-border bg-fluux-chat`}
      >
        <div className="flex items-center justify-between gap-2 min-w-0 rounded-xl bg-fluux-hover px-2.5 py-2 border border-fluux-border">
          <div className="flex items-center gap-1.5 min-w-0">
            <Tooltip content={t('common.cancel')} position="top">
              <button
                type="button"
                onClick={multiSelect.exit}
                aria-label={t('common.cancel')}
                className="p-1.5 rounded-lg text-fluux-muted hover:text-fluux-text hover:bg-fluux-bg/70 transition-colors shrink-0"
              >
                <X className="size-4" />
              </button>
            </Tooltip>
            <span className="text-sm font-medium text-fluux-text truncate">
              {t('chat.multiSelect.selectedCount', { count })}
            </span>
          </div>

          <div className="flex items-center gap-1 shrink-0">
            <Tooltip content={t('chat.multiSelect.forward')} position="top">
              <button
                type="button"
                disabled={forwardTargets.length === 0}
                onClick={() => setShowForwardModal(true)}
                aria-label={t('chat.multiSelect.forward')}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-sm font-medium text-fluux-text hover:bg-fluux-bg/70 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <Forward className="size-4 rtl-mirror shrink-0" />
                <span className="hidden sm:inline">{t('chat.multiSelect.forward')}</span>
              </button>
            </Tooltip>

            <Tooltip
              content={savableEntries.length === 0 && count > 0 ? t('chat.multiSelect.saveDisabledHint') : t('chat.multiSelect.save')}
              position="top"
            >
              <span className="inline-flex">
                <button
                  type="button"
                  disabled={savableEntries.length === 0}
                  onClick={handleSave}
                  aria-label={t('chat.multiSelect.save')}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-sm font-medium text-fluux-text hover:bg-fluux-bg/70 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  <BookmarkPlus className="size-4 shrink-0" />
                  <span className="hidden sm:inline">{t('chat.multiSelect.save')}</span>
                </button>
              </span>
            </Tooltip>

            <Tooltip content={t('chat.multiSelect.copy')} position="top">
              <button
                type="button"
                disabled={copyableEntries.length === 0}
                onClick={() => { void handleCopy() }}
                aria-label={t('chat.multiSelect.copy')}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-sm font-medium text-fluux-text hover:bg-fluux-bg/70 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <Copy className="size-4 shrink-0" />
                <span className="hidden sm:inline">{t('chat.multiSelect.copy')}</span>
              </button>
            </Tooltip>

            <Tooltip content={deleteTooltip} position="top">
              <span className="inline-flex">
                <button
                  type="button"
                  disabled={!canDeleteAll}
                  onClick={() => setShowDeleteConfirm(true)}
                  aria-label={deleteTooltip}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-sm font-medium text-fluux-error hover:bg-fluux-red/10 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  <Trash2 className="size-4 shrink-0" />
                  <span className="hidden sm:inline">{t('chat.multiSelect.delete')}</span>
                </button>
              </span>
            </Tooltip>
          </div>
        </div>
      </div>

      {showForwardModal && forwardTargets.length > 0 && (
        <ForwardMessageModal
          items={forwardTargets}
          onSent={() => multiSelect.exit()}
          onClose={() => setShowForwardModal(false)}
        />
      )}

      {showDeleteConfirm && (
        <ModalShell
          title={t('chat.multiSelect.deleteConfirmTitle', { count })}
          dialogLabel={t('chat.multiSelect.deleteConfirmTitle', { count })}
          dismissable={!deleting}
          onClose={() => setShowDeleteConfirm(false)}
          width="max-w-sm"
        >
          <div className="p-4 text-sm text-fluux-muted">
            {t('chat.multiSelect.deleteConfirmBody', { count })}
          </div>
          <div className="flex justify-end gap-2 px-4 py-3 border-t border-fluux-hover">
            <button
              type="button"
              disabled={deleting}
              onClick={() => setShowDeleteConfirm(false)}
              className="px-4 py-2 text-sm rounded text-fluux-muted hover:bg-fluux-hover disabled:opacity-50"
            >
              {t('common.cancel')}
            </button>
            <button
              type="button"
              disabled={deleting}
              onClick={() => { void handleConfirmDelete() }}
              className="px-4 py-2 text-sm rounded bg-fluux-red text-white hover:opacity-90 disabled:opacity-50"
            >
              {t('chat.multiSelect.delete')}
            </button>
          </div>
        </ModalShell>
      )}
    </>
  )
}

/** Swap the composer slot for MultiSelectActionBar while multi-select mode is active without doing selection work while idle. */
export function MultiSelectComposerSlot({
  resolveEntries,
  formatTime,
  children,
}: {
  resolveEntries: (selectedIds: ReadonlySet<string>) => SelectableMessageEntry[]
  formatTime: (date: Date) => string
  children: ReactNode
}) {
  const multiSelect = useMessageMultiSelect()
  const entries = useMemo(
    () => (multiSelect?.isActive ? resolveEntries(multiSelect.selectedIds) : []),
    [multiSelect, resolveEntries],
  )
  if (multiSelect?.isActive) {
    return <MultiSelectActionBar entries={entries} formatTime={formatTime} />
  }
  return <>{children}</>
}

async function deleteEntriesInOrder(entries: readonly SelectableMessageEntry[]): Promise<number> {
  let failed = 0
  for (const entry of entries) {
    try {
      await entry.deleteMessage()
    } catch {
      failed++
    }
  }
  return failed
}
