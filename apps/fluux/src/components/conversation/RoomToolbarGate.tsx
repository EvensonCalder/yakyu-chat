// @scope.file app.components.conversation.room_toolbar_gate
// @hash sha256:6e7e813c07263fab
// Defers mounting idle message hover toolbars during initial room entry until two animation frames after populated rows commit, flushing synchronously on Tab so keyboard navigation never misses controls.
import { createContext, useLayoutEffect, useState, type ReactNode } from 'react'
import { flushSync } from 'react-dom'

export const RoomToolbarsPending = createContext(false)

// One schedule for the first populated list in each room. React can finish
// deferred work before the browser has painted the positioned message rows.
export function RoomToolbarGate({ children, hasMessages }: { children: ReactNode; hasMessages: boolean }) {
  const [pending, setPending] = useState(true)

  useLayoutEffect(() => {
    if (!pending || !hasMessages) return
    let frame = requestAnimationFrame(() => {
      frame = requestAnimationFrame(() => setPending(false))
    })
    // The browser chooses the next focus target immediately after keydown.
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'Tab') flushSync(() => setPending(false))
    }
    window.addEventListener('keydown', onKeyDown, true)
    return () => {
      cancelAnimationFrame(frame)
      window.removeEventListener('keydown', onKeyDown, true)
    }
  }, [pending, hasMessages])

  return <RoomToolbarsPending.Provider value={pending}>{children}</RoomToolbarsPending.Provider>
}
