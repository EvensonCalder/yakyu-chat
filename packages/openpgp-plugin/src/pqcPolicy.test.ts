import { describe, it, expect } from 'vitest'
import { selectEncryptionCerts, hasPostQuantumCert, type CachedPeerCert } from './peerCertCache'
import * as wasm from '@fluux/sequoia-wasm'

describe('PQC-preferred exclusive recipient selection & cross-key compatibility', () => {
  const mkCert = (fp: string, isPostQuantum?: boolean, active = true): CachedPeerCert => ({
    fingerprint: fp,
    publicArmored: `ARMOR-${fp}`,
    keychainBacked: false,
    active,
    ...(isPostQuantum !== undefined ? { isPostQuantum } : {}),
  })

  it('selects ONLY active PQC certs when a peer advertises both PQC and classical keys', () => {
    const pqc = mkCert('A'.repeat(64), true)
    const v4 = mkCert('B'.repeat(40), false)
    const legacyUnknown = mkCert('C'.repeat(40), undefined)

    const selected = selectEncryptionCerts([v4, pqc, legacyUnknown])
    expect(selected).toEqual([pqc])
    expect(hasPostQuantumCert([v4, pqc])).toBe(true)
  })

  it('falls back to all active classical certs when peer has no active PQC key', () => {
    const v4 = mkCert('B'.repeat(40), false)
    const rsa = mkCert('C'.repeat(40), false)
    const retiredPqc = mkCert('A'.repeat(64), true, false)

    const selected = selectEncryptionCerts([v4, rsa, retiredPqc])
    expect(selected).toEqual([v4, rsa])
    expect(hasPostQuantumCert([v4, rsa, retiredPqc])).toBe(false)
  })

  it('interoperates across RFC 9980 PQC, classical v6, v4 Curve25519, RSA, and NIST P-256 peers', async () => {
    const alicePqc = await wasm.generateKey('xmpp:alice@example.com', 'v6-pqc')
    const bobV6Classical = await wasm.generateKey('xmpp:bob@example.com', 'v6-cv25519')
    const carolV4 = await wasm.generateKey('xmpp:carol@example.com', 'v4-cv25519')

    // Also generate real RSA-2048 and NIST P-256 keys via openpgp.js to prove foreign public key compatibility!
    const openpgp = await import('openpgp')
    const { privateKey: daveRsa } = await openpgp.generateKey({
      type: 'rsa',
      rsaBits: 2048,
      userIDs: [{ name: 'xmpp:dave@example.com' }],
      format: 'object',
    })
    const { privateKey: erinP256 } = await openpgp.generateKey({
      type: 'ecc',
      curve: 'nistP256',
      userIDs: [{ name: 'xmpp:erin@example.com' }],
      format: 'object',
    })

    const vDave = await wasm.validateCert(daveRsa.toPublic().armor())
    expect(vDave.hasEncryptionSubkey).toBe(true)
    expect(vDave.isPostQuantum).toBe(false)
    expect(vDave.primaryAlgorithm).toBe('RSA')

    const vErin = await wasm.validateCert(erinP256.toPublic().armor())
    expect(vErin.hasEncryptionSubkey).toBe(true)
    expect(vErin.isPostQuantum).toBe(false)

    // Encrypt one message from PQC Alice to all 4 diverse classical/v6 peer key types simultaneously!
    const ct = await wasm.encryptAndSign(
      alicePqc.secretArmored,
      [
        bobV6Classical.publicArmored,
        carolV4.publicArmored,
        daveRsa.toPublic().armor(),
        erinP256.toPublic().armor(),
      ],
      'hello heterogeneous XMPP peers',
    )

    for (const [label, secret] of [
      ['alice-pqc', alicePqc.secretArmored],
      ['bob-v6', bobV6Classical.secretArmored],
      ['carol-v4', carolV4.secretArmored],
      ['dave-rsa', daveRsa.armor()],
      ['erin-p256', erinP256.armor()],
    ] as const) {
      const dec = await wasm.decryptAndVerify([secret], ct, [alicePqc.publicArmored], 3_600_000)
      expect(dec.plaintext, label).toBe('hello heterogeneous XMPP peers')
      expect(dec.signatureVerified, label).toBe(true)
      expect(dec.decryptedWithPqc, label).toBe(label === 'alice-pqc')
    }
  })
})
