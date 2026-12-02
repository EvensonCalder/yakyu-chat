// @scope.file sdk.hooks.use_console
// @hash sha256:7b590d3aba697b0c
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Expose reactive XML debug console state (visibility, panel height, and captured stanza entries) and stable control actions bound to the active console store.

import { useCallback, useMemo } from 'react'
import { useSDKStores } from '../provider/SDKStoresContext'
import { useConsoleStore } from '../react/storeHooks'

/**
 * Hook for the XMPP debug console.
 *
 * Provides access to the raw XML packet log for debugging and development.
 * The console captures all incoming and outgoing XMPP stanzas.
 *
 * @returns An object containing console state and actions
 *
 * @example Toggle console visibility
 * ```tsx
 * function ConsoleToggle() {
 *   const { isOpen, toggle } = useConsole()
 *
 *   return (
 *     <button onClick={toggle}>
 *       {isOpen ? 'Hide' : 'Show'} Console
 *     </button>
 *   )
 * }
 * ```
 *
 * @example Displaying XMPP packets
 * ```tsx
 * function XmppConsole() {
 *   const { entries, clearEntries, isOpen, height, setHeight } = useConsole()
 *
 *   if (!isOpen) return null
 *
 *   return (
 *     <div style={{ height }}>
 *       <button onClick={clearEntries}>Clear</button>
 *       <ul>
 *         {entries.map((entry, i) => (
 *           <li key={i} className={entry.type}>
 *             <span>{entry.type === 'incoming' ? '←' : '→'}</span>
 *             <pre>{entry.content}</pre>
 *             <time>{entry.timestamp.toISOString()}</time>
 *           </li>
 *         ))}
 *       </ul>
 *     </div>
 *   )
 * }
 * ```
 *
 * @example Resizable console panel
 * ```tsx
 * function ResizableConsole() {
 *   const { height, setHeight } = useConsole()
 *
 *   const handleDrag = (e: { clientY: number }) => {
 *     setHeight(window.innerHeight - e.clientY)
 *   }
 *
 *   return (
 *     <div style={{ height }}>
 *       <div className="resize-handle" onMouseDown={handleDrag} />
 *     </div>
 *   )
 * }
 * ```
 *
 * @category Hooks
 */
export function useConsole() {
  const { console: consoleStore } = useSDKStores()
  const isOpen = useConsoleStore((s) => s.isOpen)
  const height = useConsoleStore((s) => s.height)
  const entries = useConsoleStore((s) => s.entries)

  const toggle = useCallback(() => {
    consoleStore.getState().toggle()
  }, [consoleStore])

  const setOpen = useCallback((open: boolean) => {
    consoleStore.getState().setOpen(open)
  }, [consoleStore])

  const setHeight = useCallback((height: number) => {
    consoleStore.getState().setHeight(height)
  }, [consoleStore])

  const clearEntries = useCallback(() => {
    consoleStore.getState().clearEntries()
  }, [consoleStore])

  // Memoize actions object to prevent re-renders when only state changes
  const actions = useMemo(
    () => ({
      toggle,
      setOpen,
      setHeight,
      clearEntries,
    }),
    [toggle, setOpen, setHeight, clearEntries]
  )

  // Memoize the entire return value to prevent render loops
  return useMemo(
    () => ({
      // State
      isOpen,
      height,
      entries,

      // Actions (spread memoized actions)
      ...actions,
    }),
    [isOpen, height, entries, actions]
  )
}
