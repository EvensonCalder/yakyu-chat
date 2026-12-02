// @scope.file app.components.about_modal
// @hash sha256:c15a0ccc92d6fd3c
// Render the About modal displaying build version, git commit, license attribution, and one-click clipboard copy of version metadata.

import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Code, Copy, Check } from 'lucide-react'
import { Tooltip } from './Tooltip'
import { ModalShell } from './ModalShell'

interface AboutModalProps {
  onClose: () => void
}

export function AboutModal({ onClose }: AboutModalProps) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)

  const copyVersionInfo = async () => {
    const info = `Yakyu Chat ${__APP_VERSION__}\nCommit: ${__GIT_COMMIT__}`
    try {
      await navigator.clipboard.writeText(info)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    } catch (err) {
      console.error('Failed to copy:', err)
    }
  }

  return (
    <ModalShell title={t('about.title')} onClose={onClose} width="max-w-xs">
      <div className="p-6 text-center">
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
              onClick={copyVersionInfo}
              className="p-1 text-fluux-muted hover:text-fluux-text rounded hover:bg-fluux-hover"
            >
              {copied ? (
                <Check className="size-3.5 text-green-500" />
              ) : (
                <Copy className="size-3.5" />
              )}
            </button>
          </Tooltip>
        </div>
        <p className="text-fluux-text text-sm mb-4">
          {t('about.description')}
        </p>
        <a
          href="https://github.com/EvensonCalder/yakyu-chat"
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1.5 text-fluux-muted text-xs hover:text-fluux-brand mb-4"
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
          <a href="https://github.com/jdecked/twemoji/tree/v17.0.2" target="_blank" rel="noopener noreferrer"
            className="text-fluux-brand hover:underline">Twemoji</a>
          {' · Twitter, Inc. · '}
          <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener noreferrer"
            className="text-fluux-brand hover:underline">CC BY 4.0</a>
        </p>
      </div>
    </ModalShell>
  )
}
