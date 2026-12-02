// @scope.file app.hooks.use_external_link_handler
// @hash sha256:3f3c21760b2a70a0
// @ref default app.utils.external_link_handler sha256:ff4caa11039e7553
// Mounts and tears down the global external link click interceptor (setupExternalLinkHandler).
// Routes xmpp: links inside Fluux across platforms while delegating native HTTP links to the system browser.
import { useEffect } from 'react'
import { setupExternalLinkHandler } from '@/utils/externalLinkHandler'

/**
 * Routes XMPP links inside Fluux on every platform; native HTTP links use
 * the system browser. Ordinary web HTTP links keep browser navigation.
 */
export function useExternalLinkHandler(): void {
  useEffect(() => {
    const cleanup = setupExternalLinkHandler()
    return () => { cleanup?.() }
  }, [])
}
