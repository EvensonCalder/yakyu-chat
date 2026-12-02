// @scope.file app.utils.open_in_browser
// @hash sha256:b572e50b3d682716
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// Open external URLs in the system browser across shells, dispatching to @tauri-apps/plugin-opener on mobile, @tauri-apps/plugin-shell on desktop, and window.open with noopener,noreferrer on web/PWA.

import { platform } from '@/platform'

/**
 * Open a URL in the user's default browser.
 *
 * Native shells hand off to the OS browser. iOS uses the opener plugin exposed
 * by its capability set; desktop retains the shell plugin. Web/PWA falls back
 * to `window.open` with `noopener,noreferrer`.
 */
export async function openInBrowser(url: string): Promise<void> {
  if (platform().opensLinksInSystemBrowser) {
    if (platform().shell === 'mobile') {
      const { openUrl } = await import('@tauri-apps/plugin-opener')
      await openUrl(url)
    } else {
      const { open } = await import('@tauri-apps/plugin-shell')
      await open(url)
    }
  } else {
    window.open(url, '_blank', 'noopener,noreferrer')
  }
}
