// @scope.file app.utils.avatar_recovery
// @hash sha256:5bfdb2a2af2804fd
// Coalesces broken avatar `blob:` URL reports and DOM scans into a single SDK cache refresh, enforcing debounce, global cooldown, and bounded per-URL cooldowns to recover WebKit-reclaimed blobs without retry loops.
/**
 * Bridge between avatar <img> elements that failed to load a `blob:` URL and the
 * SDK call that mints fresh URLs from the avatar cache.
 *
 * WebKit can reclaim a blob's backing store while the page is alive (sleep,
 * backgrounding). The URL string then stays the same, so nothing in the stores
 * changes and a failed <img> never gets a reason to retry. Reports from many
 * avatars are coalesced into one refresh, and cooldowns keep a URL that stays
 * broken after a refresh from triggering refreshes in a loop.
 */

const DEBOUNCE_MS = 250
const GLOBAL_COOLDOWN_MS = 5_000
const PER_URL_COOLDOWN_MS = 30_000
const MAX_TRACKED_URLS = 500

type RecoveryHandler = () => void | Promise<void>

let handler: RecoveryHandler | null = null
let timer: ReturnType<typeof setTimeout> | null = null
let inFlight = false
let lastRunAt = 0
const reportedAt = new Map<string, number>()
const queued = new Set<string>()

export function registerAvatarBlobRecovery(next: RecoveryHandler): () => void {
  handler = next
  return () => {
    if (handler === next) handler = null
    if (timer) {
      clearTimeout(timer)
      timer = null
    }
    queued.clear()
  }
}

function run(): void {
  timer = null
  const current = handler
  if (!current || queued.size === 0) {
    queued.clear()
    return
  }
  const wait = lastRunAt + GLOBAL_COOLDOWN_MS - Date.now()
  if (inFlight || wait > 0) {
    timer = setTimeout(run, Math.max(wait, DEBOUNCE_MS))
    return
  }
  queued.clear()
  inFlight = true
  lastRunAt = Date.now()
  Promise.resolve()
    .then(current)
    .catch(() => {})
    .finally(() => { inFlight = false })
}

export function reportBrokenAvatarBlobUrl(url: string): void {
  if (!handler || !url.startsWith('blob:')) return
  const now = Date.now()
  const previous = reportedAt.get(url)
  if (previous !== undefined && now - previous < PER_URL_COOLDOWN_MS) return
  if (reportedAt.size >= MAX_TRACKED_URLS) {
    const oldest = reportedAt.keys().next().value
    if (oldest !== undefined) reportedAt.delete(oldest)
  }
  reportedAt.set(url, now)
  queued.add(url)
  if (!timer) timer = setTimeout(run, DEBOUNCE_MS)
}

/** Report avatar `blob:` images under `root` that finished loading with no pixels. */
export function scanBrokenAvatarBlobs(root: ParentNode = document): void {
  for (const img of root.querySelectorAll<HTMLImageElement>('img[data-avatar-image][src^="blob:"]')) {
    if (img.complete && img.naturalWidth === 0) reportBrokenAvatarBlobUrl(img.src)
  }
}

export function _resetAvatarBlobRecoveryForTesting(): void {
  handler = null
  if (timer) clearTimeout(timer)
  timer = null
  inFlight = false
  lastRunAt = 0
  reportedAt.clear()
  queued.clear()
}
