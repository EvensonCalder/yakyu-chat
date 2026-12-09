// @scope.file app.utils.startup_diagnostics
// @hash sha256:2fbc05da30d2b813
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// Emit a one-shot startup diagnostics log line recording runtime engine capabilities (such as content-visibility: auto support and user agent) so field performance logs distinguish unsupported webview engines from regressions.
import { platform } from '@/platform'

/**
 * One-shot startup diagnostics line for fluux.log.
 *
 * Records engine capabilities that silently change how fixes behave in the
 * field. Motivating case: the message-list perf fix relies on
 * `content-visibility: auto` — engines that predate it (WebKitGTK < 2.46)
 * ignore the property and the fix is a no-op. Without this line, a "still
 * freezing on 0.16.1" report is ambiguous; with it, the first grep answers
 * whether the fix could even apply.
 */
export interface DisplayFacts {
  pixelRatio: number
  width: number
  height: number
  /** Absent when the WebGL query throws. */
  webgl?: string
}

export function formatStartupCapabilities(
  supports: (property: string, value: string) => boolean,
  userAgent: string,
  display: DisplayFacts
): string {
  let contentVisibility: string
  try {
    contentVisibility = supports('content-visibility', 'auto') ? 'supported' : 'UNSUPPORTED'
  } catch {
    contentVisibility = 'unknown'
  }

  return (
    `[StartupDiagnostics] content-visibility=${contentVisibility} ` +
    `pixel_ratio=${display.pixelRatio} window=${display.width}x${display.height} ` +
    `webgl="${display.webgl ?? 'unknown'}" ua=${userAgent}`
  )
}

/**
 * The renderer WebGL names: the unmasked GPU string where the engine exposes
 * it, otherwise its generic `RENDERER` value; `unavailable` without a context.
 */
export function readWebglRenderer(createContext: () => WebGLRenderingContext | null): string | undefined {
  try {
    const gl = createContext()
    if (!gl) return 'unavailable'
    const info = gl.getExtension('WEBGL_debug_renderer_info')
    const renderer = gl.getParameter(info ? info.UNMASKED_RENDERER_WEBGL : gl.RENDERER) as unknown
    return typeof renderer === 'string' && renderer ? renderer : undefined
  } catch {
    return undefined
  }
}

/** Log the capabilities line once. */
export function logStartupCapabilities(): void {
  logToFile(
    formatStartupCapabilities(
      (property, value) => CSS.supports(property, value),
      navigator.userAgent,
      {
        pixelRatio: window.devicePixelRatio,
        width: window.innerWidth,
        height: window.innerHeight,
        webgl: readWebglRenderer(() => document.createElement('canvas').getContext('webgl')),
      }
    )
  )
}

/**
 * console.info, reaching fluux.log even this early: the desktop host starts
 * forwarding the console only once the page has finished loading.
 */
export function logToFile(line: string): void {
  console.info(line)
  if (!platform().hasNativeLogFiles) return
  if ((window as { __consoleForwardingActive?: boolean }).__consoleForwardingActive) return
  void import('@tauri-apps/api/core')
    .then(({ invoke }) => invoke('log_to_terminal', { level: 'info', message: line }))
    .catch(() => {})
}
