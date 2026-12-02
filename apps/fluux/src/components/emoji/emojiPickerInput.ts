// @scope.file app.components.emoji.picker_input
// @hash sha256:577c18382b09469a
// @ref app.ui.emoji_picker sha256:67b16efcbe366350 : Recognize input whose target belongs to the picker, including retargeted events from its open shadow grid.
// Identify input owned by a nested emoji picker before a conversation scroll observer reacts.
export function isEmojiPickerInput(event: Pick<Event, 'target'>): boolean {
  return event.target instanceof Element && event.target.closest('em-emoji-picker') !== null
}
