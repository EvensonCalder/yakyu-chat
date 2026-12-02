// @scope.file sdk.core.types.stanza
// @hash sha256:96fd4788185fa196
// Define XMLElementData, the SDK's library-independent, JSON-serializable structural XML element representation. Keeps ltx/@xmpp/client Element types confined to the transport boundary so TypeScript, WASM, and native IPC bridges share one portable element shape.

/**
 * The SDK's own element shape, independent of any XML library.
 *
 * @module Core/Types/Stanza
 */

/**
 * Minimal structural form of an XMPP element, JSON-serializable by
 * construction.
 *
 * This is the one element shape the SDK exposes. It exists so that no consumer
 * has to type against ltx: the host converts to and from an `@xmpp/client`
 * Element at the boundary, and the raw type stays on `@fluux/sdk/xmpp`.
 * Being plain data is also what lets the same contract be implemented in
 * TypeScript or fronted by a native runtime (Rust over Tauri, WASM), where an
 * ltx object could not cross the bridge.
 *
 * @category Core
 */
export interface XMLElementData {
  name: string
  attrs: Record<string, string>
  children: Array<XMLElementData | string>
}
