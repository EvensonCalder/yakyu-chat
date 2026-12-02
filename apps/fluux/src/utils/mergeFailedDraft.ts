// @scope.file app.utils.merge_failed_draft
// @hash sha256:1adf2e1e1aad7a63
// Preserves failed outgoing message text by appending it to any newer composer draft unless empty or identical, keeping failed messages recoverable without clobbering active typing.
/** Keep failed text recoverable without replacing the user's newer draft. */
export function mergeFailedDraft(current: string, failed: string): string {
  if (!failed.trim() || current === failed) return current
  return current ? `${current}\n\n${failed}` : failed
}
