// @scope.file app.commands.parse_slash_input
// @hash sha256:485446c632187e75
// Registry-independent tokenizer classifying raw composer text into plain messages, literal escape hatches (`//`, `/say`), XEP-0245 `/me` passthroughs, or parsed slash commands.
// Lowercases parsed command names without consulting the command registry for existence.

import type { ParsedInput } from './types'

/**
 * Classify raw composer text without consulting the command registry.
 * The registry decides whether a `command` name is known; this only tokenizes.
 */
export function parseSlashInput(text: string): ParsedInput {
  if (!text.startsWith('/')) return { kind: 'message' }
  // Escape hatch: "//foo" sends "/foo" literally.
  if (text.startsWith('//')) return { kind: 'literal', text: text.slice(1) }
  // "/me <action>" is sent verbatim (XEP-0245); requires the trailing space.
  if (text.startsWith('/me ')) return { kind: 'passthrough', text }
  // "/say <text>" sends <text> literally (lets a message start with a slash).
  if (text === '/say') return { kind: 'literal', text: '' }
  if (text.startsWith('/say ')) return { kind: 'literal', text: text.slice(5) }
  // General "/name args".
  const rest = text.slice(1)
  const spaceIdx = rest.search(/\s/)
  const name = (spaceIdx === -1 ? rest : rest.slice(0, spaceIdx)).toLowerCase()
  const args = spaceIdx === -1 ? '' : rest.slice(spaceIdx + 1)
  return { kind: 'command', name, args }
}
