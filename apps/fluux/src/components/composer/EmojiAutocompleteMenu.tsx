// @scope.file app.components.composer.emoji_autocomplete_menu
// @hash sha256:642bccefbe706bb2
// @ref default app.components.composer.autocomplete_aria sha256:d2890a43b3825e29
// @ref default app.hooks.use_floating_layer_bounds sha256:18ed7c9cde8f72f5
// @ref default app.hooks.use_keyboard_scroll_claim sha256:39b38d9026e1cf8f
// @ref default app.components.emoji.emoji_glyph sha256:d6df51dffabf2f91
// Renders the inline `:shortcode:` emoji completion listbox popover above the composer, preventing mousedown focus theft from the input while coordinating keyboard scroll claims, outside-pointer dismissal, and ARIA option IDs.
// Displays a short code once when custom artwork has no separate name.

import { useKeyboardScrollClaim } from '../../hooks/useKeyboardScrollClaim'
import { useEffect, useRef } from 'react'
import { useFloatingLayerBounds } from '@/hooks/useFloatingLayerBounds'
import { useTranslation } from 'react-i18next'
import { autocompleteOptionId } from './autocompleteAria'
import { EmojiGlyph } from '../emoji/EmojiGlyph'
import type { EmojiMatch } from '../../hooks/useEmojiAutocomplete'

interface EmojiAutocompleteMenuProps {
  id: string
  matches: EmojiMatch[]
  selectedIndex: number
  /** Up/Down moves made by the key handler; a selection change without a new move is a reset. */
  navSerial?: number
  onSelect: (index: number) => void
  onDismiss: () => void
}

/**
 * Inline emoji completion dropdown popover rendered above the message composer input field.
 */
export function EmojiAutocompleteMenu({ id, matches, selectedIndex, navSerial, onSelect, onDismiss }: EmojiAutocompleteMenuProps) {
  const { t } = useTranslation()
  const selectedRef = useRef<HTMLButtonElement>(null)
  const claimKeyboardScroll = useKeyboardScrollClaim(navSerial)
  const menuRef = useRef<HTMLDivElement>(null)
  useFloatingLayerBounds(menuRef, matches.length > 0)

  // Keep the keyboard-highlighted item visible as selection moves past the popover edges.
  useEffect(() => {
    claimKeyboardScroll(selectedRef.current)
    selectedRef.current?.scrollIntoView({ block: 'nearest' })
  }, [selectedIndex, navSerial, claimKeyboardScroll])

  // Dismiss on a pointer press anywhere outside the popover.
  useEffect(() => {
    const handlePointerDown = (e: PointerEvent) => {
      if (!menuRef.current?.contains(e.target as Node)) {
        onDismiss()
      }
    }
    document.addEventListener('pointerdown', handlePointerDown, true)
    return () => document.removeEventListener('pointerdown', handlePointerDown, true)
  }, [onDismiss])

  if (matches.length === 0) return null

  return (
    <div
      id={id}
      ref={menuRef}
      role="listbox"
      aria-label={t('chat.emojiSuggestions')}
      className="absolute bottom-full inset-x-4 mb-2 max-h-48 overflow-y-auto fluux-popover rounded-lg p-1 z-30 flex flex-col"
    >
      {matches.map((match, idx) => (
        <button
          key={match.id}
          id={autocompleteOptionId(id, match.id)}
          ref={idx === selectedIndex ? selectedRef : undefined}
          type="button"
          role="option"
          aria-selected={idx === selectedIndex}
          tabIndex={-1}
          onMouseDown={(event) => event.preventDefault()}
          onClick={() => onSelect(idx)}
          className={`w-full px-2.5 py-2 rounded-md text-start text-sm flex items-center gap-3 transition-colors ${
            idx === selectedIndex
              ? 'bg-fluux-brand text-fluux-text-on-accent'
              : 'hover:bg-fluux-hover text-fluux-text'
          }`}
        >
          <span className="text-lg leading-none" aria-hidden="true">
            <EmojiGlyph glyph={match.native} />
          </span>
          <span className="font-mono text-xs font-semibold">:{match.id}:</span>
          {(match.name !== match.id || match.native !== `:${match.id}:`) && (
            <span
              className={`text-xs truncate ${
                idx === selectedIndex ? 'text-fluux-text-on-accent/70' : 'text-fluux-muted'
              }`}
            >
              {match.name}
            </span>
          )}
        </button>
      ))}
    </div>
  )
}
