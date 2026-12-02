// @scope.file app.components.conversation.scroll_gate
// @hash sha256:58576e1821a228e1
// Time-window helper checking whether an active reassert loop or its 250ms post-write settle grace window is in effect. Provides auxiliary write-settling gating while live-list user movement attribution remains owned by ViewportSession.

/**
 * Time-window predicate for post-write settling.
 *
 * Live-list movement attribution is owned by ViewportSession; see
 * docs/2026-07-23-scroll-positioning-contract.md.
 */

/**
 * Grace period, in milliseconds, used by this predicate after a programmatic write.
 */
export const PROGRAMMATIC_SETTLE_MS = 250

/**
 * Whether a reassert loop or its post-write grace period is active. This predicate alone does not
 * establish whether the reader moved.
 */
export function isProgrammaticScroll(
  reassertLoopActive: boolean,
  now: number,
  lastProgrammaticScrollAt: number,
): boolean {
  return reassertLoopActive || now - lastProgrammaticScrollAt < PROGRAMMATIC_SETTLE_MS
}
