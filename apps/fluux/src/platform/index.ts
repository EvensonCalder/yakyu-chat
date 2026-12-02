// @scope.file app.platform.index
// @hash sha256:89e1a64e265e0a8e
// @ref default app.platform.capabilities sha256:32fac08bd04675c3
// Classify native hosts using plugin-os and browsers using mobile-first OS detection. Cache the derived capabilities for downstream callers.
// Exposes test override/reset helpers and the macOS communication opt-in check.

/**
 * The platform this build is running on, detected once.
 *
 * Detection reads globals, so it happens here and nowhere else. Everything
 * downstream takes the resulting {@link PlatformCapabilities} record, which
 * makes a call site's platform assumption visible in its code and lets a test
 * state one directly instead of impersonating a host.
 *
 * @packageDocumentation
 * @module Platform
 */

import { platform as nativePlatform, version as nativeVersion } from '@tauri-apps/plugin-os'
import {
  deriveCapabilities,
  type PlatformCapabilities,
  type PlatformOS,
  type PlatformShell,
} from './capabilities'

export {
  deriveCapabilities,
  type PlatformCapabilities,
  type PlatformOS,
  type PlatformShell,
} from './capabilities'

/**
 * Tauri injects `__TAURI_INTERNALS__` into the webview before any app code
 * runs, which is the only signal available synchronously at module scope.
 */
function detectHost(): { shell: PlatformShell; os: PlatformOS } {
  if (typeof window === 'undefined' || !('__TAURI_INTERNALS__' in window)) {
    return { shell: 'web', os: detectOS() }
  }
  try {
    const os = nativePlatform()
    if (os === 'ios' || os === 'android') return { shell: 'mobile', os }
    if (os === 'macos' || os === 'windows' || os === 'linux') return { shell: 'desktop', os }
  } catch {
    // Older shells may lack the injected OS record.
  }
  const os = detectOS()
  return { shell: os === 'ios' || os === 'android' ? 'mobile' : 'desktop', os }
}

/**
 * Match mobile OS identifiers before their desktop compatibility strings.
 * iPad Safari may report a Mac identity in desktop browsing mode.
 */
export function detectOS(): PlatformOS {
  if (typeof navigator === 'undefined') return 'other'
  const platformName = navigator.platform ?? ''
  const haystack = `${platformName} ${navigator.userAgent ?? ''}`.toLowerCase()
  if (haystack.includes('android')) return 'android'
  if (/iphone|ipad|ipod/.test(haystack) || (platformName === 'MacIntel' && (navigator.maxTouchPoints ?? 0) > 1)) {
    return 'ios'
  }
  // Linux is tested first so an ambiguous string resolves to the conservative
  // answer: `hasInAppUpdates` is the capability that turns on Linux's absence,
  // and shipping a self-updater into a distro-managed install is the costly
  // direction to get wrong. No real host matches two of these.
  if (haystack.includes('linux')) return 'linux'
  if (haystack.includes('win')) return 'windows'
  if (haystack.includes('mac')) return 'macos'
  return 'other'
}

/** True on an iPhone or iPad in the native app or a browser. */
export function isIosDevice(): boolean {
  return platform().os === 'ios'
}

/** Device identity stays mobile when a phone rotates or gains a mouse; touch desktops stay desktop. */
export function isMobileDevice(): boolean {
  const { shell, os } = platform()
  if (shell !== 'web') return shell === 'mobile'
  return os === 'ios' || os === 'android'
}

let current: PlatformCapabilities | null = null

/**
 * The current platform.
 *
 * Detected on first call and cached: the host cannot change under a running
 * app, and several callers read this at module scope.
 */
export function platform(): PlatformCapabilities {
  if (!current) {
    const { shell, os } = detectHost()
    // The actual Mac host must confirm its version; unknown versions fail closed for WidgetKit.
    // Pure inventory derivation and test overrides without a version describe a current host.
    let osVersion: string | undefined
    if (shell === 'desktop' && os === 'macos') {
      try { osVersion = nativeVersion() ?? '' } catch { osVersion = '' }
    }
    current = deriveCapabilities(shell, os, osVersion)
  }
  return current
}

/**
 * Override the platform for a test, and restore it afterwards.
 *
 * Prefer this to mocking the module: it exercises the real capability
 * derivation, so a test cannot describe a platform that could not exist.
 *
 * @example
 * ```ts
 * const restore = setPlatformForTesting({ shell: 'desktop', os: 'windows' })
 * afterEach(restore)
 * ```
 */
export function setPlatformForTesting(
  host: { shell: PlatformShell; os?: PlatformOS; osVersion?: string } | PlatformCapabilities
): () => void {
  const previous = current
  current = 'nativeKeychain' in host ? host : deriveCapabilities(host.shell, host.os ?? 'other', host.osVersion)
  return () => {
    current = previous
  }
}

/** Forget the cached detection so the next {@link platform} call re-runs it. */
export function resetPlatformDetection(): void {
  current = null
}

/** Pre-module opt-in supplied only by the feature-enabled standard-identity macOS host. */
export function communicationAvailable(): boolean {
  return typeof window !== 'undefined' && window.__FLUUX_COMMUNICATION__ === true
}
