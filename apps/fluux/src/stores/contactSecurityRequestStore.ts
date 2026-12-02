// @scope.file app.stores.contact_security_request_store
// @hash sha256:a9e01ee8915e1a2c
// One-shot Zustand handoff requesting that a contact's profile open directly to its Security details view.
// Bridges conversation held-keys notices and forward-dialog refusals to ChatLayout and ContactProfile without prop drilling.

import { create } from 'zustand'

/**
 * A request to open a contact's Security details when their profile shows.
 *
 * The held-keys notice in a conversation and the Forward dialog's refusal make
 * it. A pending request navigates to the contact's profile (the chat layout
 * does this when the contact is not already selected); the profile opens
 * Security details for that contact and clears the request.
 */
interface ContactSecurityRequestState {
  /** The contact whose Security details should open, if any. */
  jid: string | null
  requestContactSecurity: (jid: string) => void
  clearContactSecurityRequest: () => void
}

export const useContactSecurityRequestStore = create<ContactSecurityRequestState>((set) => ({
  jid: null,
  requestContactSecurity: (jid) => set({ jid }),
  clearContactSecurityRequest: () => set({ jid: null }),
}))
