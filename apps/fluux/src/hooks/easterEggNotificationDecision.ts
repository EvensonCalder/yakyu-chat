// @scope.file app.hooks.easter_egg_notification_decision
// @hash sha256:4c7908cf07946c9a
// Pure notification decision rule for received easter-egg animations.
// Suppresses notifications for own sends and active conversations (which play inline via store bindings), notifying only for inactive conversations.
export interface EasterEggContext {
  isOwn: boolean
  isActive: boolean
}

export type EasterEggDecision = { kind: 'none' } | { kind: 'notify' }

/**
 * Pure decision for a received easter egg.
 * - none    if it is our own send (already played on send)
 * - none    if the conversation is active (the store binding plays it there)
 * - notify  otherwise — toast + store a pending egg for on-open replay
 */
export function decideEasterEggNotification(ctx: EasterEggContext): EasterEggDecision {
  if (ctx.isOwn) return { kind: 'none' }
  if (ctx.isActive) return { kind: 'none' }
  return { kind: 'notify' }
}
