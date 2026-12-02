// @scope.file app.components.easter_eggs.easter_egg_animation
// @hash sha256:087ec9bff90ad7fc
// Dispatch wire-controlled easter-egg animation names to their full-screen overlay components via a closed registry, safely rendering nothing for unknown or future-client animation names.
import type { ComponentType } from 'react'
import { ChristmasAnimation } from './ChristmasAnimation'
import { FireworksAnimation } from './FireworksAnimation'

/**
 * Wire animation name → overlay component. Adding a new easter egg means one
 * entry here plus a command in `commands/registry.ts` — the views stay
 * untouched.
 */
const ANIMATIONS: Record<string, ComponentType<{ onComplete: () => void; senderName?: string }>> = {
  christmas: ChristmasAnimation,
  fireworks: FireworksAnimation,
}

interface EasterEggAnimationProps {
  animation: string
  onComplete: () => void
  senderName?: string
}

/** Full-screen easter-egg overlay dispatcher. Unknown names (e.g. eggs from newer clients) render nothing. */
export function EasterEggAnimation({ animation, onComplete, senderName }: EasterEggAnimationProps) {
  // `animation` is wire-controlled (any contact/occupant can send it): only accept the map's own
  // properties, so prototype-chain keys like '__proto__'/'constructor'/'toString' never resolve.
  const Overlay = Object.hasOwn(ANIMATIONS, animation) ? ANIMATIONS[animation] : undefined
  if (!Overlay) return null
  return <Overlay onComplete={onComplete} senderName={senderName} />
}
