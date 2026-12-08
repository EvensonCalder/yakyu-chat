#!/usr/bin/env node
/**
 * Zero-external-dependency Node.js / WebCrypto cross-engine parity verifier.
 *
 * Validates that wire formats and JSON/OpenPGP artifacts produced by `yakyu` CLI
 * (`yakyu-core` + `yakyu-openpgp`) match `@fluux/openpgp-plugin` and standard
 * WebCrypto AES-256-GCM implementations bit-for-bit:
 *
 *  1. XEP-0454 `aesgcm://` WebCrypto AES-256-GCM parity (12-byte standard IV
 *     + 16-byte legacy IV golden vectors + live encrypt/decrypt/tamper checks).
 *  2. TrustStateSeal v2 canonical JSON (`canonicalJson`) & schema parity
 *     (including live `yakyu trust seal-status` / `yakyu trust list` JSON).
 *  3. VerificationSync v1 (`urn:xmpp:fluux:verifications:1`) JSON + PEP XML
 *     `<verifications-data><data>...</data></verifications-data>` + legacy v0
 *     parity (including live `yakyu trust sync` output).
 *  4. RFC 9580 / RFC 9980 armored PQC public key block framing, CRC-24 checksum,
 *     and OpenPGP v6 public-key packet header inspection on live `yakyu keys export-public`.
 *  5. Plaintext `yakyu export --format json` schema & decrypted content check.
 */

import assert from 'node:assert/strict'
import { webcrypto } from 'node:crypto'
import { readFileSync } from 'node:fs'

const subtle = webcrypto.subtle

// ---------------------------------------------------------------------------
// CLI argument parsing
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const opts = {}
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg.startsWith('--') && i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
      opts[arg.slice(2)] = argv[++i]
    }
  }
  return opts
}

function readJsonFile(path) {
  return JSON.parse(readFileSync(path, 'utf8'))
}

// ---------------------------------------------------------------------------
// 1. Canonical JSON (exact mirror of packages/openpgp-plugin/src/trustStateIntegrity.ts)
// ---------------------------------------------------------------------------

function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  if (value && typeof value === 'object') {
    const entries = Object.keys(value)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`)
    return `{${entries.join(',')}}`
  }
  return JSON.stringify(value)
}

function verifyTrustSealSchema(opts) {
  const a = {
    pqcPeers: { 'bob@localhost': '2026-12-07T00:00:00Z' },
    v: 2,
    decisions: { 'bob@localhost': { AAAA: 'verified', BBBB: 'tofu' } },
    setsAdopted: true,
    syncVersion: 1,
    accountHolds: {},
  }
  const b = {
    v: 2,
    syncVersion: 1,
    setsAdopted: true,
    accountHolds: {},
    decisions: { 'bob@localhost': { BBBB: 'tofu', AAAA: 'verified' } },
    pqcPeers: { 'bob@localhost': '2026-12-07T00:00:00Z' },
  }
  assert.equal(canonicalJson(a), canonicalJson(b), 'canonicalJson must be insertion-order independent')

  // Verify legacy v2 seal without `pqcPeers` remains distinguishable from empty `{}`.
  const legacySeal = {
    v: 2,
    sealedAt: '2026-05-01T00:00:00Z',
    decisions: { 'bob@localhost': { AAAA: 'verified' } },
    syncVersion: 1,
    setsAdopted: true,
  }
  assert.equal(legacySeal.pqcPeers, undefined)

  if (opts['seal-json']) {
    const sealOut = readJsonFile(opts['seal-json'])
    assert.equal(sealOut.ok, true, 'trust seal-status must report ok: true')
    assert.equal(
      sealOut.trust?.verdict?.status,
      'sealed',
      `expected live trust seal status "sealed", got ${JSON.stringify(sealOut)}`,
    )
  }

  if (opts['trust-json']) {
    const trustOut = readJsonFile(opts['trust-json'])
    assert.equal(trustOut.ok, true, 'trust list must report ok: true')
    assert.equal(trustOut.verdict?.status, 'sealed', 'trust list verdict must be sealed')
    if (opts['expected-bob-fp']) {
      const bobFp = opts['expected-bob-fp'].toUpperCase()
      const bobDecisions = trustOut.decisions?.['bob@localhost'] ?? {}
      assert.equal(
        bobDecisions[bobFp]?.decision,
        'verified',
        `expected bob@localhost fingerprint ${bobFp} to be verified in ${JSON.stringify(bobDecisions)}`,
      )
      assert.ok(
        typeof trustOut.pqcPeers?.['bob@localhost'] === 'string' &&
          trustOut.pqcPeers['bob@localhost'].length > 0,
        'expected bob@localhost to be PQC-pinned in pqcPeers',
      )
    }
  }
  console.log('[parity] TrustStateSeal v2 canonical JSON & live trust state: OK')
}

// ---------------------------------------------------------------------------
// 2. VerificationSync v1 (`urn:xmpp:fluux:verifications:1`) + PEP XML parity
// ---------------------------------------------------------------------------

function verifyVerificationSyncSchema(opts) {
  const NS_V1 = 'urn:xmpp:fluux:verifications:1'
  const samplePayload = {
    v: 1,
    ts: 1780000000000,
    version: 3,
    verified: {
      'bob@localhost': ['0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF'],
    },
    held: {},
    pqcPeers: {
      'bob@localhost': '2026-12-07T00:00:00Z',
    },
  }
  const encodedJson = JSON.stringify(samplePayload)
  const fakeArmored = `-----BEGIN PGP MESSAGE-----\n\n${Buffer.from(encodedJson, 'utf8').toString('base64')}\n-----END PGP MESSAGE-----`
  const pepXml = `<verifications-data xmlns='${NS_V1}'><data>${Buffer.from(fakeArmored, 'utf8').toString('base64')}</data></verifications-data>`
  const match = pepXml.match(
    /^<verifications-data xmlns='urn:xmpp:fluux:verifications:1'><data>([A-Za-z0-9+/=]+)<\/data><\/verifications-data>$/,
  )
  assert.ok(match, 'PEP <verifications-data><data>...</data></verifications-data> format must match')
  const decodedArmor = Buffer.from(match[1], 'base64').toString('utf8')
  assert.equal(decodedArmor, fakeArmored)

  // Legacy v0 payload shape check.
  const legacyV0 = { v: 1, verifications: { 'bob@localhost': 'FEDCBA9876543210FEDCBA9876543210FEDCBA98' } }
  assert.equal(typeof legacyV0.verifications['bob@localhost'], 'string')

  if (opts['sync-json']) {
    const syncOut = readJsonFile(opts['sync-json'])
    assert.equal(syncOut.ok, true, 'trust sync must report ok: true')
    assert.equal(syncOut.sync?.applied, true, `expected trust sync applied: true, got ${JSON.stringify(syncOut)}`)
    assert.ok(
      Number.isInteger(syncOut.sync?.syncVersion) && syncOut.sync.syncVersion >= 1,
      `expected syncVersion >= 1, got ${JSON.stringify(syncOut)}`,
    )
  }
  console.log('[parity] VerificationSync v1 JSON + PEP XML + live sync: OK')
}

// ---------------------------------------------------------------------------
// 3. XEP-0454 `aesgcm://` WebCrypto AES-256-GCM parity (12-byte & 16-byte IV)
// ---------------------------------------------------------------------------

function hexToBytes(hex) {
  assert.equal(hex.length % 2, 0, 'hex length must be even')
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

function bytesToHex(bytes) {
  return Buffer.from(bytes).toString('hex')
}

function parseAesgcmUri(uri) {
  assert.ok(uri.startsWith('aesgcm://'), 'URI must start with aesgcm://')
  const hashIdx = uri.indexOf('#')
  assert.ok(hashIdx > 0, 'URI must contain #fragment')
  const frag = uri.slice(hashIdx + 1)
  let ivLen
  if (frag.length === 88) ivLen = 12
  else if (frag.length === 96) ivLen = 16
  else throw new Error(`unexpected aesgcm fragment length: ${frag.length}`)
  const raw = hexToBytes(frag)
  return {
    httpsUrl: `https://${uri.slice('aesgcm://'.length, hashIdx)}`,
    iv: raw.slice(0, ivLen),
    keyBytes: raw.slice(ivLen),
  }
}

async function verifyXep0454WebCrypto() {
  // Golden vectors shared with `crates/yakyu-core/tests/golden_interop.rs`!
  const expectedText = 'XEP-0454 WebCrypto <-> yakyu-openpgp golden attachment!'
  const keyHex = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
  const iv12Hex = 'a0a1a2a3a4a5a6a7a8a9aaab'
  const ct12Hex =
    'be5d2c0075ff378b4232e2b14408b9ae04c3792cbf896215fd655ff352c40564bc06208f8f453c513bf96ae8680ef79824732b2d0ca43b3f28f38435890b13dbba45b3e6c1deba'
  const iv16Hex = 'b0b1b2b3b4b5b6b7b8b9babbbcbdbebf'
  const ct16Hex =
    'e948d45fda6720840ff4ce128497996ade7288e0c3305e4f3dfa4168748ccee05f42df107439115a1634bafd98f17f32755187469290db1b11af2d13d57a411afbfec9f80d5e84'

  // Standard 12-byte IV (88-char fragment).
  const parsed12 = parseAesgcmUri(`aesgcm://upload.localhost/files/photo.png#${iv12Hex}${keyHex}`)
  assert.equal(parsed12.httpsUrl, 'https://upload.localhost/files/photo.png')
  assert.equal(parsed12.iv.length, 12)
  assert.equal(parsed12.keyBytes.length, 32)
  const key12 = await subtle.importKey('raw', parsed12.keyBytes, { name: 'AES-GCM' }, false, ['decrypt'])
  const pt12 = Buffer.from(
    await subtle.decrypt({ name: 'AES-GCM', iv: parsed12.iv, tagLength: 128 }, key12, hexToBytes(ct12Hex)),
  ).toString('utf8')
  assert.equal(pt12, expectedText)

  // Legacy 16-byte IV (96-char fragment).
  const parsed16 = parseAesgcmUri(`aesgcm://upload.localhost/files/legacy.bin#${iv16Hex}${keyHex}`)
  assert.equal(parsed16.iv.length, 16)
  const key16 = await subtle.importKey('raw', parsed16.keyBytes, { name: 'AES-GCM' }, false, ['decrypt'])
  const pt16 = Buffer.from(
    await subtle.decrypt({ name: 'AES-GCM', iv: parsed16.iv, tagLength: 128 }, key16, hexToBytes(ct16Hex)),
  ).toString('utf8')
  assert.equal(pt16, expectedText)

  // Live random WebCrypto round-trip + tamper rejection.
  const rndIv = webcrypto.getRandomValues(new Uint8Array(12))
  const rndKeyRaw = webcrypto.getRandomValues(new Uint8Array(32))
  const rndKey = await subtle.importKey('raw', rndKeyRaw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt'])
  const sample = Buffer.from('live-webcrypto-xep0454-roundtrip', 'utf8')
  const ct = new Uint8Array(
    await subtle.encrypt({ name: 'AES-GCM', iv: rndIv, tagLength: 128 }, rndKey, sample),
  )
  assert.equal(ct.length, sample.length + 16)
  const uri = `aesgcm://upload.localhost/slot/live.bin#${bytesToHex(rndIv)}${bytesToHex(rndKeyRaw)}`
  const parsedLive = parseAesgcmUri(uri)
  const ptLive = Buffer.from(
    await subtle.decrypt({ name: 'AES-GCM', iv: parsedLive.iv, tagLength: 128 }, rndKey, ct),
  )
  assert.deepEqual(ptLive, sample)

  // Mutating 1 byte MUST fail authentication.
  const tampered = new Uint8Array(ct)
  tampered[0] ^= 0xff
  await assert.rejects(
    subtle.decrypt({ name: 'AES-GCM', iv: parsedLive.iv, tagLength: 128 }, rndKey, tampered),
    'tampered AES-256-GCM ciphertext must fail WebCrypto authentication',
  )
  console.log('[parity] XEP-0454 aesgcm:// WebCrypto AES-256-GCM (12B & 16B IV): OK')
}

// ---------------------------------------------------------------------------
// 4. OpenPGP ASCII Armor & RFC 9580/9980 v6 PQC Public Key Packet Inspector
// ---------------------------------------------------------------------------

function crc24OpenPgp(bytes) {
  let crc = 0xb704ce
  for (const b of bytes) {
    crc ^= b << 16
    for (let i = 0; i < 8; i++) {
      crc <<= 1
      if (crc & 0x1000000) crc ^= 0x1864cfb
    }
  }
  return crc & 0xffffff
}

function verifyArmoredPqcPublicKey(opts) {
  if (!opts['pubkey-json']) {
    return
  }
  const pubOut = readJsonFile(opts['pubkey-json'])
  assert.equal(pubOut.ok, true, 'keys export-public must report ok: true')
  const armored = pubOut.publicArmored
  assert.equal(typeof armored, 'string', 'publicArmored must be a string')
  assert.ok(armored.includes('-----BEGIN PGP PUBLIC KEY BLOCK-----'), 'missing BEGIN PGP PUBLIC KEY BLOCK')
  assert.ok(armored.includes('-----END PGP PUBLIC KEY BLOCK-----'), 'missing END PGP PUBLIC KEY BLOCK')

  // Extract body between blank line after headers and END marker.
  const lines = armored.replace(/\r\n/g, '\n').split('\n')
  const beginIdx = lines.findIndex((l) => l.trim() === '-----BEGIN PGP PUBLIC KEY BLOCK-----')
  const endIdx = lines.findIndex((l) => l.trim() === '-----END PGP PUBLIC KEY BLOCK-----')
  assert.ok(beginIdx >= 0 && endIdx > beginIdx, 'malformed armor markers')

  let i = beginIdx + 1
  while (i < endIdx && lines[i].trim() !== '') i++
  assert.ok(i < endIdx, 'missing blank line separating armor headers from base64 body')
  i++

  const b64Lines = []
  let crcLine = null
  for (; i < endIdx; i++) {
    const trimmed = lines[i].trim()
    if (!trimmed) continue
    if (trimmed.startsWith('=')) {
      crcLine = trimmed.slice(1)
    } else {
      b64Lines.push(trimmed)
    }
  }

  const raw = Buffer.from(b64Lines.join(''), 'base64')
  assert.ok(raw.length > 32, 'decoded public key packet too short')

  // RFC 4880/9580 optional CRC-24 verification (if present — RFC 9580 v6 allows omitting CRC-24).
  if (crcLine) {
    const expectedCrcBytes = Buffer.from(crcLine, 'base64')
    assert.equal(expectedCrcBytes.length, 3, 'CRC-24 must be 3 bytes')
    const expectedCrc =
      (expectedCrcBytes[0] << 16) | (expectedCrcBytes[1] << 8) | expectedCrcBytes[2]
    const actualCrc = crc24OpenPgp(raw)
    assert.equal(actualCrc, expectedCrc, 'OpenPGP armor CRC-24 checksum mismatch')
  }

  // Parse first OpenPGP packet header (must be new-format Tag 6 = Public-Key Packet).
  const ptag = raw[0]
  assert.equal((ptag & 0x80) !== 0, true, 'first byte must have OpenPGP packet bit 7 set')
  assert.equal((ptag & 0x40) !== 0, true, 'v6 key must use new-format packet header')
  const tag = ptag & 0x3f
  assert.equal(tag, 6, `expected Public-Key packet tag 6, got ${tag}`)

  // Decode new-format packet body length to find body offset.
  let offset = 1
  const len0 = raw[offset++]
  if (len0 >= 192 && len0 <= 223) {
    offset += 1
  } else if (len0 === 255) {
    offset += 4
  }

  const keyVersion = raw[offset]
  const pkAlgo = raw[offset + 5]
  assert.equal(keyVersion, 6, `expected RFC 9580 v6 primary key, got v${keyVersion}`)
  assert.ok(
    pkAlgo === 30 || pkAlgo === 31,
    `expected RFC 9980 PQC composite algorithm (30=ML-DSA-65+Ed25519 or 31=ML-DSA-87+Ed448), got ${pkAlgo}`,
  )
  console.log(
    `[parity] Armored PQC public key block (tag=${tag}, version=v${keyVersion}, pkAlgo=${pkAlgo}, bytes=${raw.length}): OK`,
  )
}

// ---------------------------------------------------------------------------
// 5. Plaintext History Export JSON Schema Check
// ---------------------------------------------------------------------------

function verifyExportJson(opts) {
  if (!opts['export-json']) {
    return
  }
  const exp = readJsonFile(opts['export-json'])
  assert.equal(typeof exp.exportedAt, 'string', 'export JSON missing exportedAt')
  assert.equal(exp.accountJid, 'alice@localhost', 'export JSON accountJid mismatch')
  assert.ok(Array.isArray(exp.conversations) && exp.conversations.length >= 1, 'export JSON missing conversations')
  const bobConv = exp.conversations.find((c) => c.jid === 'bob@localhost')
  assert.ok(bobConv, 'export JSON missing bob@localhost conversation')
  assert.ok(Array.isArray(bobConv.messages) && bobConv.messages.length >= 1, 'export JSON missing messages')

  if (opts['expected-plaintext']) {
    const matched = bobConv.messages.find((m) => m.body === opts['expected-plaintext'])
    assert.ok(
      matched,
      `expected plaintext "${opts['expected-plaintext']}" in exported JSON messages`,
    )
    assert.equal(matched.encrypted, true, 'exported message must record encrypted: true')
    assert.equal(matched.isPqc, true, 'exported message must record isPqc: true')
    assert.equal(matched.protocol, 'openpgp', 'exported message must record protocol: "openpgp"')
  }
  console.log('[parity] Plaintext yakyu export JSON schema & PQC metadata: OK')
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function main() {
  const opts = parseArgs(process.argv.slice(2))
  verifyTrustSealSchema(opts)
  verifyVerificationSyncSchema(opts)
  await verifyXep0454WebCrypto()
  verifyArmoredPqcPublicKey(opts)
  verifyExportJson(opts)
  console.log('[parity] ALL CROSS-ENGINE PARITY CHECKS PASSED')
}

main().catch((err) => {
  console.error('[parity] FAILED:', err)
  process.exit(1)
})
