// @scope.file app.e2ee.app_desktop_host
// @hash sha256:55e4037b6aef05ef
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// Desktop and mobile host adapter supplying key-file save/pick I/O (`OpenPGPFileIO`) and macOS-desktop detection to the OpenPGP plugin. Uses lazy-loaded Tauri dialog/fs plugins on desktop and iOS, and browser download/file-input fallback on Android where those plugins are not registered.
// Keeps `@fluux/openpgp-plugin` free of direct Tauri dialog, filesystem, and platform imports.

/**
 * App adapter for the desktop plugin's host facts: the native key-file dialogs
 * ({@link OpenPGPFileIO}) and whether this is the macOS desktop app. Built by
 * `registerPlugins` (and the demo fixtures) and spread into the plugin's
 * options; the plugin itself imports no Tauri dialog, filesystem or platform
 * module. The Tauri plugins load on first use, as before.
 */

import type { OpenPGPFileIO } from '@fluux/openpgp-plugin'
import { platform } from '@/platform'

const KEY_FILE_FILTERS = [{ name: 'OpenPGP Armor', extensions: ['asc', 'pgp', 'gpg'] }]

function createBrowserFileIO(): OpenPGPFileIO {
  return {
    async saveFile(defaultName, armored) {
      const blob = new Blob([armored], { type: 'text/plain' })
      const url = URL.createObjectURL(blob)
      try {
        const a = document.createElement('a')
        a.href = url
        a.download = defaultName
        document.body.appendChild(a)
        a.click()
        document.body.removeChild(a)
      } finally {
        URL.revokeObjectURL(url)
      }
      return true
    },
    async pickFile() {
      return new Promise((resolve) => {
        const input = document.createElement('input')
        input.type = 'file'
        input.accept = '.asc,.pgp,.gpg'
        input.style.display = 'none'
        document.body.appendChild(input)
        input.onchange = () => {
          const file = input.files?.[0]
          document.body.removeChild(input)
          if (!file) {
            resolve(null)
            return
          }
          const reader = new FileReader()
          reader.onload = () => resolve(reader.result as string)
          reader.onerror = () => resolve(null)
          reader.readAsText(file)
        }
        input.oncancel = () => {
          document.body.removeChild(input)
          resolve(null)
        }
        input.click()
      })
    },
  }
}

export function createAppFileIO(): OpenPGPFileIO {
  const { shell, os } = platform()
  if (shell === 'mobile' && os === 'android') {
    return createBrowserFileIO()
  }
  return {
    async saveFile(defaultName, armored) {
      const { save } = await import('@tauri-apps/plugin-dialog')
      const filePath = await save({ defaultPath: defaultName, filters: KEY_FILE_FILTERS })
      if (!filePath) return false
      const { writeTextFile } = await import('@tauri-apps/plugin-fs')
      await writeTextFile(filePath, armored)
      return true
    },
    async pickFile() {
      const { open } = await import('@tauri-apps/plugin-dialog')
      const result = await open({ multiple: false, filters: KEY_FILE_FILTERS })
      if (!result) return null
      const filePath = typeof result === 'string' ? result : result[0]
      if (!filePath) return null
      const { readTextFile } = await import('@tauri-apps/plugin-fs')
      return readTextFile(filePath)
    },
  }
}

/** True on the macOS desktop app; false on other desktops, iOS and the web. */
export function isMacosDesktop(): boolean {
  const { shell, os } = platform()
  return shell === 'desktop' && os === 'macos'
}

/** The plugin options the host supplies: file dialogs and the macOS-desktop fact. */
export function createAppDesktopHost(): { fileIO: OpenPGPFileIO; macosDesktop: boolean } {
  return { fileIO: createAppFileIO(), macosDesktop: isMacosDesktop() }
}
