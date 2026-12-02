// @scope.file app.components.confirm_dialog
// @hash sha256:4f60e7cb310d7423
// Render a reusable danger or warning confirmation modal over ModalOverlay that locks dismissal and action buttons while the confirmed async operation is busy.

import type { ComponentProps } from 'react'
import { useTranslation } from 'react-i18next'
import { ModalOverlay } from './ModalOverlay'

interface ConfirmDialogProps {
  panelProps?: ComponentProps<typeof ModalOverlay>['panelProps']
  descriptionId?: string
  onPanelKeyDown?: ComponentProps<typeof ModalOverlay>['onPanelKeyDown']
  title: string
  message: string
  confirmLabel: string
  onConfirm: () => void
  onCancel: () => void
  variant?: 'danger' | 'warning'
  /** The confirmed action is running: it cannot be cancelled or dismissed until it settles. */
  busy?: boolean
}

export function ConfirmDialog({
  title,
  message,
  confirmLabel,
  onConfirm,
  onCancel,
  variant = 'danger',
  busy = false,
  panelProps,
  descriptionId,
  onPanelKeyDown,
}: ConfirmDialogProps) {
  const { t } = useTranslation()

  const confirmColors = variant === 'warning'
    ? 'bg-fluux-yellow hover:bg-fluux-yellow/90 text-fluux-bg'
    : 'bg-fluux-red hover:bg-fluux-red/90 text-white'

  return (
    <ModalOverlay onPanelKeyDown={onPanelKeyDown} panelProps={panelProps} onClose={onCancel} dismissable={!busy} panelClassName="p-4">
      {({ close }) => (
        <>
          <h3 className="text-lg font-semibold text-fluux-text mb-2">{title}</h3>
          <p id={descriptionId} className="text-sm text-fluux-muted mb-4">{message}</p>
          <div className="flex gap-2 justify-end">
            <button
              type="button"
              onClick={close}
              disabled={busy}
              className="px-4 py-2 text-sm text-fluux-text bg-fluux-hover hover:bg-fluux-active
                         rounded-lg transition-colors"
            >
              {t('common.cancel')}
            </button>
            <button
              type="button"
              onClick={onConfirm}
              disabled={busy}
              className={`px-4 py-2 text-sm font-medium ${confirmColors}
                         rounded-lg transition-colors`}
            >
              {confirmLabel}
            </button>
          </div>
        </>
      )}
    </ModalOverlay>
  )
}
