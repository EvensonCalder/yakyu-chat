// @scope.file sdk.diagnostics.badge_identity
// @hash sha256:042c3795404cbe33
// @ref default sdk.utils.uuid sha256:b50b6d8792ea2067
// Correlate message and stanza objects across diagnostic publications via a process-wide Symbol.for WeakMap registry shared across compiled entry points. Keeps diagnostic correlation keys off message objects so they are never persisted or confused with row identity.

import { generateUUID } from '../utils/uuid'

// Module entry points share one weak map. No diagnostic field is added to a
// message, persisted by a cache, or confused with the product's row identity.
const registryKey = Symbol.for('fluux.sdk.badge-diagnostic-occurrences')
const registry = globalThis as typeof globalThis & Record<symbol, WeakMap<object, string> | undefined>
const occurrences = registry[registryKey] ??= new WeakMap<object, string>()

/** Read or propagate a key already minted by a subscribed diagnostic publisher. */
export function badgeMessageKey(message: object, stanza?: object): string | undefined {
  const key = occurrences.get(message) ?? (stanza && occurrences.get(stanza))
  if (key) {
    occurrences.set(message, key)
    if (stanza) occurrences.set(stanza, key)
  }
  return key
}

/** Call only inside a publishDiagnostic builder: an occurrence needs no wire identity. */
export function createBadgeMessageKey(source: object): string {
  let key = occurrences.get(source)
  if (!key) {
    key = generateUUID()
    occurrences.set(source, key)
  }
  return key
}
