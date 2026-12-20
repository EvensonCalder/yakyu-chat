// @scope.file app.components.settings_components.about_settings
// @hash sha256:d34cd096601698d3
// @ref default app.components.ui.settings_row sha256:45fc9087694849e0
// @ref default app.constants.ui sha256:85ad16ea411d3b0c
// @ref default app.hooks.use_is_mobile_web sha256:dad0b8d9b0b8fa50
// @ref default app.stores.modal_store sha256:ee1c21cb9fc0ea30
// Render Settings → General → About with Yakyu Chat build metadata, one-click clipboard copy, open-source attributions, and quick help actions (What's New, Keyboard Shortcuts, Report an Issue).

import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Code, Copy, Check, ExternalLink, Keyboard, Sparkles } from 'lucide-react'
import { Tooltip } from '@/components/Tooltip'
import { SettingsGroup } from '@/components/ui/SettingsGroup'
import { SettingsRow } from '@/components/ui/SettingsRow'
import { REPORT_ISSUE_URL } from '@/constants/ui'
import { useIsMobileWeb } from '@/hooks/useIsMobileWeb'
import { useModalStore } from '@/stores/modalStore'

export function AboutSettings() {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)
  const copyTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  const isMobile = useIsMobileWeb()
  const openModal = useModalStore((s) => s.open)

  useEffect(() => () => clearTimeout(copyTimer.current), [])

  const copyVersionInfo = async () => {
    const info = `Yakyu Chat ${__APP_VERSION__}\nCommit: ${__GIT_COMMIT__}`
    try {
      await navigator.clipboard.writeText(info)
      setCopied(true)
      clearTimeout(copyTimer.current)
      copyTimer.current = setTimeout(() => setCopied(false), 2000)
    } catch (err) {
      console.error('Failed to copy:', err)
    }
  }

  return (
    <section className="w-full space-y-4">
      <div className="fluux-card p-6 text-center select-text">
        <img
          src="/logo.png"
          alt="Yakyu Chat"
          className="size-16 mx-auto mb-4"
        />
        <h3 className="text-xl font-bold text-fluux-text mb-1">Yakyu Chat</h3>
        <p className="text-fluux-muted text-sm mb-1">
          {t('about.version', { version: __APP_VERSION__ })}
        </p>
        <p className="text-fluux-brand text-xs font-medium mb-2">
          {t('about.edition')}
        </p>
        <div className="flex items-center justify-center gap-2 mb-4">
          <p className="text-fluux-muted text-xs font-mono">
            {__GIT_COMMIT__}
          </p>
          <Tooltip content={copied ? t('common.copied') : t('about.copyVersionInfo')}>
            <button
              type="button"
              aria-label={t('about.copyVersionInfo')}
              onClick={copyVersionInfo}
              className="focus-ring p-1 text-fluux-muted hover:text-fluux-text rounded hover:bg-fluux-hover transition-colors"
            >
              {copied ? (
                <Check className="size-3.5 text-green-500" />
              ) : (
                <Copy className="size-3.5" />
              )}
            </button>
          </Tooltip>
          <span role="status" className="sr-only">
            {copied ? t('common.copied') : ''}
          </span>
        </div>
        <p className="text-fluux-text text-sm mb-4">
          {t('about.description')}
        </p>
        <a
          href="https://github.com/EvensonCalder/yakyu-chat"
          target="_blank"
          rel="noopener noreferrer"
          className="focus-ring inline-flex items-center gap-1.5 rounded text-fluux-muted text-xs hover:text-fluux-brand mb-4"
        >
          <Code className="size-3.5" />
          {t('about.viewOnGithub')}
        </a>
        <p className="text-fluux-muted text-xs leading-relaxed">
          {t('about.basedOn', 'Based on Fluux Messenger by')}{' '}
          <a
            href="https://github.com/processone/fluux-messenger"
            target="_blank"
            rel="noopener noreferrer"
            className="text-fluux-brand hover:underline"
          >
            ProcessOne
          </a>
          {' '}(GNU AGPLv3)
        </p>
        <p className="mt-2 text-fluux-muted text-xs leading-relaxed">
          <a
            href="https://github.com/jdecked/twemoji/tree/v17.0.2"
            target="_blank"
            rel="noopener noreferrer"
            className="text-fluux-brand hover:underline"
          >
            Twemoji
          </a>
          {' · Twitter, Inc. · '}
          <a
            href="https://creativecommons.org/licenses/by/4.0/"
            target="_blank"
            rel="noopener noreferrer"
            className="text-fluux-brand hover:underline"
          >
            CC BY 4.0
          </a>
        </p>
      </div>

      <SettingsGroup>
        <SettingsRow
          label={t('menu.whatsNew')}
          onClick={(event) => {
            event.currentTarget.focus()
            openModal('changelog')
          }}
        >
          <Sparkles className="size-4 text-fluux-muted" aria-hidden="true" />
        </SettingsRow>
        {!isMobile && (
          <SettingsRow
            label={t('menu.keyboardShortcuts')}
            onClick={(event) => {
              event.currentTarget.focus()
              openModal('shortcutHelp')
            }}
          >
            <Keyboard className="size-4 text-fluux-muted" aria-hidden="true" />
          </SettingsRow>
        )}
        <a
          href={REPORT_ISSUE_URL}
          target="_blank"
          rel="noopener noreferrer"
          className="flex items-center justify-between gap-4 px-4 py-3 text-sm text-fluux-text fluux-card-row-hover transition-colors"
        >
          {t('menu.reportIssue')}
          <ExternalLink className="size-4 text-fluux-muted" aria-hidden="true" />
        </a>
      </SettingsGroup>
    </section>
  )
}
