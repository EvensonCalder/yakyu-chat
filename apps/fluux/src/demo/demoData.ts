// @scope.file app.demo.demo_data
// @hash sha256:d830405cb8d3bf54
// Assembles the complete default DemoData payload (contacts, presences, conversations, rooms, subscription requests, password-gated MUC invite, stranger messages, and own resources) with fresh relative timestamps.
// Kept separate from the marketing showcase scene because e2e tests depend on these specific threads and edge-case fixtures.

/**
 * Demo data orchestrator — assembles all demo content from modular files.
 *
 * All data uses relative timestamps so the demo always looks fresh.
 * Called from demo.tsx and passed to DemoClient.
 */

import type { DemoData, DemoAnimationStep } from '@fluux/sdk/demo'
import { SELF, DOMAIN, CONFERENCE, BOARD_ROOM_PASSWORD } from './constants'
import { DEMO_CONTACTS, DEMO_PRESENCES } from './contacts'
import { getDemoConversations, getDemoMessages } from './conversations'
import { getDemoRooms } from './rooms'
import { buildDemoAnimation } from './animation'

/** Build all demo data with fresh relative timestamps. */
export function buildDemoData(): DemoData {
  return {
    self: SELF,
    contacts: DEMO_CONTACTS,
    presences: DEMO_PRESENCES,
    conversations: getDemoConversations(),
    messages: getDemoMessages(),
    rooms: getDemoRooms(),
    subscriptionRequests: [`olivia@${DOMAIN}`, `alex@${DOMAIN}`],
    mucInvitations: [
      // Password-protected, and the invitation carries no password: accepting it
      // has to ask for one (issue #1126). Same password as the Board room.
      { roomJid: `design-team@${CONFERENCE}`, from: `ava@${DOMAIN}`, reason: 'Join us for the redesign kickoff', requiredPassword: BOARD_ROOM_PASSWORD },
    ],
    strangerMessages: [
      { from: `recruiter@${DOMAIN}`, body: 'Hi! Are you open to new roles?' },
      { from: `newcomer@${DOMAIN}`, body: 'Hello, found you via the community list.' },
    ],
    ownResources: [
      { resource: 'desktop-7m0lds', show: null, priority: 50, client: 'Fluux Desktop' },
      { resource: 'mobile-k9x2Qp', show: 'away', priority: 10, client: 'Fluux Mobile' },
    ],
  }
}

export { buildDemoAnimation }
export type { DemoAnimationStep }
