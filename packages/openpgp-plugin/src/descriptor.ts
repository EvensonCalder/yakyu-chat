// @scope.file openpgp.descriptor
// @hash sha256:cce57430635e65dd
// Declare the shared XEP-0373 (OpenPGP for XMPP) E2EEProtocolDescriptor consumed by both desktop and web plugins. Publishes the urn:xmpp:openpgp:im:0 disco feature, security level, and static protocol capability flags.

/** Shared XEP-0373 protocol descriptor. */

import type { E2EEProtocolDescriptor } from '@fluux/sdk'

const OX_IM_FEATURE = 'urn:xmpp:openpgp:im:0'

export const OPENPGP_DESCRIPTOR: E2EEProtocolDescriptor = {
  id: 'openpgp',
  displayName: 'OpenPGP (XEP-0373)',
  securityLevel: 30,
  discoFeatures: [OX_IM_FEATURE],
  features: {
    forwardSecrecy: false,
    postCompromiseSecurity: false,
    multiDevice: true,
    groupChat: true,
    asynchronous: true,
    deniability: false,
  },
}
