// @scope.file sdk.stores.shared.resident_window
// @hash sha256:5b36158ee3ae8efd
// Holds the configurable per-conversation in-memory sliding-window message bound (5000 in production) with a clamped dev/test setter so pagination, eviction, and jump-to-latest paths can be exercised with small backlogs.

/**
 * The sliding-window bound: the maximum number of messages kept RESIDENT in memory per
 * conversation. The rest live durably in IndexedDB (+ MAM on the server) and are paged in/out
 * as the window slides. Production value is 5000.
 *
 * It is read through {@link getResidentWindowSize} (not a bare const) so a DEV/DEMO/TEST caller
 * can shrink it via {@link setResidentWindowSize} — this lets the sliding / load-newer /
 * jump-to-latest paths be exercised in an e2e with a few hundred messages instead of seeding
 * 5000+ (reaching the real cap by scrolling would take ~100 load-older triggers). It is NEVER
 * changed in production; the demo gates the setter behind a `?window=` URL param.
 */
const DEFAULT_RESIDENT_WINDOW_SIZE = 5000

let residentWindowSize = DEFAULT_RESIDENT_WINDOW_SIZE

/** Current sliding-window bound (messages kept resident per conversation). */
export function getResidentWindowSize(): number {
  return residentWindowSize
}

/**
 * DEV/DEMO/TEST ONLY — shrink (or restore) the resident window so the sliding path is testable
 * with a small backlog. Clamped to a sane floor. Pass {@link DEFAULT_RESIDENT_WINDOW_SIZE} to reset.
 */
export function setResidentWindowSize(size: number): void {
  residentWindowSize = Math.max(1, Math.floor(size))
}
