// @scope.file app.hooks.use_modal_input
// @hash sha256:6a6a4c6d8b44e8f4
// Auto-focuses and selects the text of a modal input or textarea element on mount, returning its ref.
// Leaves Escape dismissal to ModalShell.
import { useRef, useEffect } from 'react'

/**
 * Hook for modal input fields - auto-focuses and selects input on mount.
 * Escape key handling is provided by ModalShell.
 */
export function useModalInput<T extends HTMLInputElement | HTMLTextAreaElement>() {
  const inputRef = useRef<T>(null)

  useEffect(() => {
    inputRef.current?.focus()
    inputRef.current?.select()
  }, [])

  return inputRef
}
