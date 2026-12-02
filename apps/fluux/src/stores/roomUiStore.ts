// @scope.file app.stores.room_ui_store
// @hash sha256:915eb30ab3839d60
// Lightweight Zustand bridge holding open-state flags for the room configuration and invite modals.
// Lets slash commands executed inside `RoomView` open modals rendered by `RoomHeader` without prop drilling.

import { create } from 'zustand'

interface RoomUiState {
  configModalOpen: boolean
  inviteModalOpen: boolean
  openConfig: () => void
  closeConfig: () => void
  openInvite: () => void
  closeInvite: () => void
}

/**
 * Bridges room-chrome modal open-state so slash commands (run in RoomView) can
 * open modals that are rendered in RoomHeader without threading props.
 */
export const useRoomUiStore = create<RoomUiState>((set) => ({
  configModalOpen: false,
  inviteModalOpen: false,
  openConfig: () => set({ configModalOpen: true }),
  closeConfig: () => set({ configModalOpen: false }),
  openInvite: () => set({ inviteModalOpen: true }),
  closeInvite: () => set({ inviteModalOpen: false }),
}))
