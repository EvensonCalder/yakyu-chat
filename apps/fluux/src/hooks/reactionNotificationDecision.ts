// @scope.file app.hooks.reaction_notification_decision
// @hash sha256:9e7fc1a45e300c6b
// Pure decision function mapping a live reaction event and UI context to none, mention, or toast. Suppresses MAM replays, empty reactions, non-outgoing targets, and reactions on the active conversation's last message where the inline badge suffices.

export interface ReactionEvent {
  conversationId: string
  messageId: string
  reactorName: string
  emojis: string[]
  isLive: boolean
}

export interface ReactionContext {
  activeConversationId: string | null
  isLastMessage: boolean
  isOwnOutgoing: boolean
}

export type ReactionDecision = { kind: 'none' } | { kind: 'toast' } | { kind: 'mention' }

/**
 * Pure decision function: given a reaction event and current UI context,
 * determine how (if at all) to notify the user.
 *
 * Rules:
 * - none  if !isLive (MAM replay), no emojis, or not our own outgoing message
 * - none  if the conversation is active AND the reacted message is the last one
 *         (the reaction badge in the message bubble is sufficient feedback)
 * - mention if the conversation is active AND the reacted message is NOT the last
 * - toast  if the conversation is not active at all
 */
export function decideReactionNotification(ev: ReactionEvent, ctx: ReactionContext): ReactionDecision {
  if (!ev.isLive || ev.emojis.length === 0 || !ctx.isOwnOutgoing) return { kind: 'none' }

  if (ev.conversationId === ctx.activeConversationId) {
    return ctx.isLastMessage ? { kind: 'none' } : { kind: 'mention' }
  }

  return { kind: 'toast' }
}
