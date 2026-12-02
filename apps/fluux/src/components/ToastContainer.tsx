// @scope.file app.components.toast_container
// @hash sha256:e66cb89544bff10f
// Portal-mounted toast and room arrival banner stack with polite announcements and actions. Reposition on pane layout or viewport changes, capping height above the composer without polling while notices are open.
import { useLayoutEffect, useRef } from 'react'
import { createPortal } from 'react-dom'
import { useTranslation } from 'react-i18next'
import { X, CheckCircle2, AlertCircle, Info } from 'lucide-react'
import { RoomAvatar } from '@/components/RoomAvatar'
import { useToastStore, type ToastType } from '@/stores/toastStore'

const iconMap: Record<ToastType, typeof CheckCircle2> = {
  success: CheckCircle2,
  error: AlertCircle,
  info: Info,
}

const colorMap: Record<ToastType, { border: string; icon: string }> = {
  success: { border: 'border-s-fluux-green', icon: 'text-fluux-green' },
  error: { border: 'border-s-fluux-red', icon: 'text-fluux-error' },
  info: { border: 'border-s-fluux-brand', icon: 'text-fluux-brand' },
}

const GAP_PX = 12

interface StackBox {
  top: number | null
  maxHeight: number | null
}

/**
 * Where the notice stack goes: just under the main pane's header (and the
 * find-in-conversation bar when open), and no taller than the space above the
 * composer, so notices never cover what is being typed. The stack scrolls when
 * its notices do not fit. Both are null when no pane header / composer is on
 * screen (settings, empty state), which falls back to a fixed top offset.
 */
function measureStack(header: Element | null, find: Element | null, composer: Element | null): StackBox {
  if (!header) return { top: null, maxHeight: null }
  let bottom = header.getBoundingClientRect().bottom
  if (find) bottom = Math.max(bottom, find.getBoundingClientRect().bottom + 8)
  // Follow the visible area when a mobile keyboard moves the visual viewport.
  const vv = window.visualViewport
  const top = Math.max(bottom + GAP_PX, (vv?.offsetTop ?? 0) + GAP_PX)
  const maxHeight = composer
    ? Math.max(0, composer.getBoundingClientRect().top - GAP_PX - top)
    : null
  return { top, maxHeight }
}

export function ToastContainer() {
  const { t } = useTranslation()
  const toasts = useToastStore((s) => s.toasts)
  const removeToast = useToastStore((s) => s.removeToast)

  const stackRef = useRef<HTMLDivElement>(null)
  const hasToasts = toasts.length > 0

  useLayoutEffect(() => {
    const stack = stackRef.current
    if (!hasToasts || !stack) return
    let frame = 0
    let anchors: (Element | null)[] = []
    let lastBox: StackBox = { top: null, maxHeight: null }

    // Apply placement in the same rendering update as a Find wrap, without waiting for a React commit.
    // The stack disables transitions because reduced motion still sets a nonzero duration.
    const place = () => {
      const main = document.querySelector('main')
      const header = main?.querySelector('header') ?? null
      const find = document.querySelector('[data-find-on-page-bar]')
      const composer = main?.querySelector('.composer-form') ?? null
      const nextAnchors = [main, header, find, composer]
      if (nextAnchors.some((anchor, index) => anchor !== anchors[index])) {
        observer?.disconnect()
        for (const anchor of nextAnchors) {
          if (anchor) observer?.observe(anchor, { box: 'border-box' })
        }
        anchors = nextAnchors
      }
      const next = measureStack(header, find, composer)
      if (next.top !== lastBox.top) stack.style.top = next.top === null ? '' : `${next.top}px`
      if (next.maxHeight !== lastBox.maxHeight) {
        stack.style.maxHeight = next.maxHeight === null ? '' : next.maxHeight === 0 ? '0' : `${next.maxHeight}px`
      }
      lastBox = next
    }
    const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(place)

    const schedule = () => {
      if (document.hidden || frame) return
      frame = requestAnimationFrame(() => {
        frame = 0
        place()
      })
    }
    const mutations = new MutationObserver(schedule)
    mutations.observe(document.getElementById('root') ?? document.body, { childList: true, subtree: true })
    const viewport = window.visualViewport
    viewport?.addEventListener('resize', schedule)
    viewport?.addEventListener('scroll', schedule)
    window.addEventListener('resize', schedule)
    window.addEventListener('scroll', schedule)
    document.addEventListener('visibilitychange', schedule)
    place()
    return () => {
      cancelAnimationFrame(frame)
      observer?.disconnect()
      mutations.disconnect()
      viewport?.removeEventListener('resize', schedule)
      viewport?.removeEventListener('scroll', schedule)
      window.removeEventListener('resize', schedule)
      window.removeEventListener('scroll', schedule)
      document.removeEventListener('visibilitychange', schedule)
      stack.style.top = ''
      stack.style.maxHeight = ''
    }
  }, [hasToasts])

  // Arrival banners are announced politely; focus never moves.
  const announced = [...toasts].reverse().find((toast) => toast.onClick)?.message ?? ''

  return createPortal(
    <>
    <div aria-live="polite" className="sr-only">{announced}</div>
    {hasToasts && <div
      ref={stackRef}
      className="fixed top-[calc(env(safe-area-inset-top)+4.5rem)] end-4 z-[9999] flex flex-col gap-2 overflow-y-auto overscroll-contain pointer-events-none transition-none"
      data-toast-stack
    >
      {toasts.map((toast) => {
        const Icon = iconMap[toast.type]
        const colors = colorMap[toast.type]
        const hasAction = Boolean(toast.onClick)
        return (
          <div
            key={toast.id}
            role={hasAction ? 'button' : 'status'}
            tabIndex={hasAction ? 0 : undefined}
            onClick={hasAction ? () => { toast.onClick!(); removeToast(toast.id) } : undefined}
            onKeyDown={hasAction ? (e) => { if (e.key === 'Enter' || e.key === ' ') { toast.onClick!(); removeToast(toast.id) } } : undefined}
            className={`pointer-events-auto flex items-center gap-3 px-4 py-3
                        bg-fluux-sidebar border border-fluux-border border-s-4
                        ${colors.border}
                        rounded-lg shadow-lg animate-toast-in
                        max-w-sm min-w-[280px]
                        ${hasAction ? 'cursor-pointer' : ''}`}
          >
            {toast.roomBanner ? (
              <>
                <RoomAvatar identifier={toast.roomBanner.roomJid} name={toast.roomBanner.roomName}
                  avatarUrl={toast.roomBanner.avatarUrl} size="md" className="shrink-0" />
                <div className="text-sm text-fluux-text flex-1 min-w-0 break-words">
                  <div className="font-semibold truncate">{toast.roomBanner.kind === 'message' ? toast.roomBanner.sender : toast.roomBanner.roomName}</div>
                  <div className="line-clamp-2">
                    {toast.roomBanner.kind === 'message' && <span className="text-fluux-muted">{toast.roomBanner.roomName}: </span>}
                    {toast.roomBanner.body}
                  </div>
                </div>
              </>
            ) : (
              <>
                <Icon className={`size-5 shrink-0 ${colors.icon}`} />
                <span className="text-sm text-fluux-text flex-1 line-clamp-3 break-words">{toast.message}</span>
              </>
            )}
            <button
              type="button"
              onClick={(e) => { e.stopPropagation(); removeToast(toast.id) }}
              className="p-0.5 rounded hover:bg-fluux-hover text-fluux-muted hover:text-fluux-text shrink-0"
              aria-label={t('common.dismiss')}
            >
              <X className="size-4" />
            </button>
          </div>
        )
      })}
    </div>}
    </>,
    document.body
  )
}
