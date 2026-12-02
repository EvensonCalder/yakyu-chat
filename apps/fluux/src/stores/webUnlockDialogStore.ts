// @scope.file app.stores.web_unlock_dialog_store
// @hash sha256:cf5c484a3656b210
// Minimal Zustand store controlling visibility of the root-mounted `UnlockEncryptionDialog` on web.
// Lets headers, encrypted placeholders, and settings open the single unlock modal without prop drilling or duplicate mounts.

import { create } from 'zustand'

/**
 * Cross-component control for the {@link UnlockEncryptionDialog} mount.
 *
 * The dialog is rendered once at the App root and any component (chat
 * header lock icon, encrypted-message placeholder, settings page) can
 * open it by calling `openWebUnlockDialog()`. Keeping the open flag in a
 * zustand store avoids prop-drilling a setter through the component tree
 * and prevents duplicate dialog mounts.
 */
interface WebUnlockDialogState {
  isOpen: boolean
  openWebUnlockDialog: () => void
  closeWebUnlockDialog: () => void
}

export const useWebUnlockDialogStore = create<WebUnlockDialogState>((set) => ({
  isOpen: false,
  openWebUnlockDialog: () => set({ isOpen: true }),
  closeWebUnlockDialog: () => set({ isOpen: false }),
}))
