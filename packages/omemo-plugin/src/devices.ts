// @scope.file omemo_plugin.devices
// @hash sha256:64494246c9ed94e0
// @ref default sdk.xmpp.pep sha256:f7ef4d01fb0dd574
// Public subpath entrypoint (@fluux/omemo-plugin/devices) exposing own-account OMEMO device list reads/removals and a direct XMPPClient PEP adapter for pre-activation device management.

// Entry `@fluux/omemo-plugin/devices`: the account's own OMEMO device lists, readable and editable with no plugin
// registered. Reading an OMEMO 2 fingerprint loads `@fluux/omemo` lazily, for the Ed25519 to Curve25519 conversion.
import type { XMPPClient } from '@fluux/sdk/core'
import { queryPepNode, publishPepNode } from '@fluux/sdk/xmpp'
import type { OwnPepAccess } from './deviceLists'

export { readOwnDeviceLists, removeOwnDevices } from './deviceLists'
export type {
  DeviceListProtocol,
  DeviceListRead,
  OwnDevice,
  OwnDeviceLists,
  OwnPepAccess,
  RemoveResult,
} from './deviceLists'

/** Reads and writes the account's own PEP through a connected client, with no plugin registered. */
export function pepAccessFor(client: XMPPClient): OwnPepAccess {
  return {
    query: (jid, node, maxItems) => queryPepNode(client, jid, node, maxItems),
    publish: (node, item, options) => publishPepNode(client, node, item, options),
  }
}
