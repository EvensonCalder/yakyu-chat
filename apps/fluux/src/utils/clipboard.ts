// @scope.file app.utils.clipboard
// @hash sha256:f41505c6f890b4be
// Copies plain text to the clipboard via the async Clipboard API with a hidden-textarea `execCommand('copy')` fallback for restricted or non-secure webview contexts.
export async function copyToClipboard(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text)
  } catch {
    const textarea = document.createElement('textarea')
    textarea.value = text
    document.body.appendChild(textarea)
    textarea.select()
    document.execCommand('copy')
    document.body.removeChild(textarea)
  }
}
