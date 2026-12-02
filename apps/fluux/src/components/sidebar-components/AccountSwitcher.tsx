// @scope.file app.components.sidebar_components.account_switcher
// @hash sha256:949649286d3b9d39
// @ref default app.hooks.use_close_on_escape sha256:6d7893b1fc56e2ee
// @ref default app.utils.tooltip_bus sha256:604dfaced236b0bb
// Render the multi-account switcher trigger and keyboard-navigable popover inside the account footer, showing per-account presence and unread badges while coordinating focus restoration, Escape dismissal, and hover-tooltip suspension.
import { useEffect, useId, useLayoutEffect, useRef, useState, type KeyboardEvent } from 'react'
import { Check, ChevronUp, Plus } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { PresenceStatus } from '@fluux/sdk'
import { useClickOutside } from '@/hooks'
import { useCloseOnEscape } from '@/hooks/useCloseOnEscape'
import { suspendHoverTooltips } from '@/utils/tooltipBus'
import { Avatar } from '../Avatar'

export interface SignedInAccount {
  jid: string
  name: string
  avatarUrl?: string
  presence: PresenceStatus
  unreadCount: number
}

export interface AccountSwitcherModel {
  accounts: readonly SignedInAccount[]
  activeJid: string
  onSwitch: (jid: string) => void
  onAdd: () => void
}

export function AccountSwitcher({ accounts, activeJid, onSwitch, onAdd, onOpen }: AccountSwitcherModel & { onOpen: () => void }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const menuId = useId()
  const wrapper = useRef<HTMLDivElement>(null)
  const trigger = useRef<HTMLButtonElement>(null)
  const menu = useRef<HTMLDivElement>(null)

  const close = (restoreFocus = false) => {
    setOpen(false)
    if (restoreFocus) trigger.current?.focus()
  }
  const show = () => {
    onOpen()
    setOpen(true)
  }

  useClickOutside(wrapper, () => close(), open)
  useCloseOnEscape(() => close(true), open)
  useEffect(() => {
    if (!open) return
    return suspendHoverTooltips()
  }, [open])

  const menuItems = () => Array.from(menu.current?.querySelectorAll<HTMLButtonElement>('button') ?? [])

  useLayoutEffect(() => {
    if (!open) return
    const items = menuItems()
    const current = items.find((item) => item.getAttribute('aria-checked') === 'true')
    ;(current ?? items[0])?.focus()
  }, [open])

  const handleMenuKey = (event: KeyboardEvent) => {
    if (event.key === 'Tab') {
      close(true)
      return
    }
    const items = menuItems()
    const index = items.findIndex((item) => item === document.activeElement)
    const last = items.length - 1
    let next: number
    switch (event.key) {
      case 'ArrowUp': next = index > 0 ? index - 1 : last; break
      case 'ArrowDown': next = index < last ? index + 1 : 0; break
      case 'Home': next = 0; break
      case 'End': next = last; break
      default: return
    }
    event.preventDefault()
    event.stopPropagation()
    items[next]?.focus()
  }

  const itemClass = 'focus-ring-inset flex min-h-11 w-full items-center gap-2.5 rounded-md px-2 py-1.5 text-start text-sm text-fluux-text hover:bg-fluux-hover focus-visible:bg-fluux-hover'
  return (
    <div ref={wrapper} className="flex flex-shrink-0 items-center">
      <button
        ref={trigger}
        type="button"
        title={t('accounts.switcher')}
        aria-label={t('accounts.switcher')}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        className="focus-ring flex h-12 w-10 items-center justify-center rounded-e-lg border-s border-[color:var(--fluux-surface-divider)] text-fluux-muted hover:bg-fluux-hover hover:text-fluux-text transition-colors"
        onClick={() => (open ? close() : show())}
        onKeyDown={(event) => {
          if (event.key !== 'ArrowUp' && event.key !== 'ArrowDown') return
          event.preventDefault()
          event.stopPropagation()
          if (!open) show()
        }}
      >
        <ChevronUp className="size-4" aria-hidden="true" />
      </button>
      {open && (
        <div
          ref={menu}
          id={menuId}
          role="menu"
          aria-label={t('accounts.switcher')}
          onKeyDown={handleMenuKey}
          className="absolute bottom-full end-0 z-50 mb-2 flex max-h-[min(24rem,65dvh)] w-full min-w-0 flex-col overflow-hidden rounded-lg p-1 fluux-popover"
        >
          <div role="group" aria-label={t('accounts.signedIn')} className="min-h-0 overflow-y-auto overscroll-contain">
            {accounts.map((account) => {
              const current = activeJid === account.jid
              return (
                <button
                  type="button"
                  key={account.jid}
                  role="menuitemradio"
                  aria-checked={current}
                  tabIndex={-1}
                  onClick={() => { close(true); if (!current) onSwitch(account.jid) }}
                  className={`${itemClass}${current ? ' bg-fluux-hover' : ''}`}
                >
                  <Avatar size="sm" identifier={account.jid} name={account.name} avatarUrl={account.avatarUrl} presence={account.presence} />
                  <span className="flex min-w-0 flex-1 flex-col">
                    <span dir="auto" className="truncate font-medium">{account.name}</span>
                    <span dir="ltr" className="truncate text-start text-xs text-fluux-muted" title={account.jid}>{account.jid}</span>
                  </span>
                  {account.unreadCount > 0 && (
                    <span className="shrink-0 rounded-full bg-fluux-brand px-1.5 text-xs text-fluux-text-on-accent" aria-label={t('rooms.unreadMessages', { count: account.unreadCount, displayCount: account.unreadCount })}>
                      {account.unreadCount > 99 ? '99+' : account.unreadCount}
                    </span>
                  )}
                  {current && <Check className="size-4 shrink-0 text-fluux-green" aria-hidden="true" />}
                </button>
              )
            })}
          </div>
          {accounts.length > 0 && <div className="my-1 border-t border-[color:var(--fluux-surface-divider)]" role="separator" />}
          <button type="button" role="menuitem" tabIndex={-1} className={`${itemClass} shrink-0`} onClick={() => { close(true); onAdd() }}>
            <Plus className="size-4 shrink-0 text-fluux-muted" aria-hidden="true" />
            {t('accounts.add')}
          </button>
        </div>
      )}
    </div>
  )
}
