import { describe, it, expect } from 'vitest'
import { xml } from '@xmpp/client'
import {
  buildFileSharingElement,
  parseFileSharingElement,
} from './StatelessFileSharing'
import { attachmentElements } from './attachmentElements'
import { parseOobData } from './messagingUtils'
import { encryptFile, decryptFile } from './MediaEncryption'
import {
  NS_SFS,
  NS_ESFS,
  NS_URL_DATA,
  NS_FILE_METADATA,
  NS_OOB,
  NS_THUMBS,
  ESFS_CIPHER_AES_256_GCM,
} from '../namespaces'
import { CLIENT_FEATURES } from '../caps'
import {
  decryptStanzaInPlace,
} from '../e2ee/stanzaDecrypt'
import {
  E2EEManager,
  InMemoryStorageBackend,
  type E2EEPlugin,
  type E2EEProtocolDescriptor,
  type XMPPPrimitives,
} from '../e2ee'
import { serialize as serializePayloadEnvelope } from '../e2ee/payloadEnvelope'

function makeBytes(length: number, seed: number): Uint8Array {
  const bytes = new Uint8Array(length)
  for (let i = 0; i < length; i++) bytes[i] = (seed + i * 17) & 0xff
  return bytes
}

describe('XEP-0447 Stateless File Sharing + XEP-0448 Encrypted SFS', () => {
  describe('buildFileSharingElement & parseFileSharingElement (plaintext XEP-0447)', () => {
    it('round-trips an unencrypted image with full XEP-0446 metadata and inline disposition', () => {
      const el = buildFileSharingElement({
        url: 'https://upload.example.org/files/sunset.jpg',
        name: 'sunset.jpg',
        mediaType: 'image/jpeg',
        size: 230145,
        width: 1920,
        height: 1080,
      })

      expect(el).not.toBeNull()
      expect(el!.name).toBe('file-sharing')
      expect(el!.attrs.xmlns).toBe(NS_SFS)
      expect(el!.attrs.disposition).toBe('inline')

      const fileEl = el!.getChild('file', NS_FILE_METADATA)
      expect(fileEl?.getChildText('name')).toBe('sunset.jpg')
      expect(fileEl?.getChildText('media-type')).toBe('image/jpeg')
      expect(fileEl?.getChildText('size')).toBe('230145')
      expect(fileEl?.getChildText('width')).toBe('1920')
      expect(fileEl?.getChildText('height')).toBe('1080')

      const sourcesEl = el!.getChild('sources')
      const urlDataEl = sourcesEl?.getChild('url-data', NS_URL_DATA)
      expect(urlDataEl?.attrs.target).toBe('https://upload.example.org/files/sunset.jpg')

      const stanza = xml('message', { to: 'bob@example.org', type: 'chat' }, el!)
      const parsed = parseFileSharingElement(stanza)
      expect(parsed).toEqual({
        url: 'https://upload.example.org/files/sunset.jpg',
        name: 'sunset.jpg',
        mediaType: 'image/jpeg',
        size: 230145,
        width: 1920,
        height: 1080,
      })
    })

    it('uses attachment disposition for non-media documents', () => {
      const el = buildFileSharingElement({
        url: 'https://upload.example.org/files/report.pdf',
        name: 'report.pdf',
        mediaType: 'application/pdf',
        size: 4096,
      })

      expect(el?.attrs.disposition).toBe('attachment')
    })

    it('rejects unsafe URL schemes such as javascript: or data:', () => {
      const stanza = xml(
        'message',
        { from: 'eve@example.org', type: 'chat' },
        xml(
          'file-sharing',
          { xmlns: NS_SFS },
          xml('file', { xmlns: NS_FILE_METADATA }, xml('name', {}, 'evil.png')),
          xml(
            'sources',
            {},
            xml('url-data', { xmlns: NS_URL_DATA, target: 'javascript:alert(1)' }),
          ),
        ),
      )

      expect(parseFileSharingElement(stanza)).toBeUndefined()
    })

    it('validates thumbnail width and height and drops malformed or non-positive dimensions', () => {
      const makeThumbStanza = (width: string, height: string) =>
        xml(
          'message',
          { from: 'alice@example.org', type: 'chat' },
          xml(
            'file-sharing',
            { xmlns: NS_SFS },
            xml(
              'file',
              { xmlns: NS_FILE_METADATA },
              xml('name', {}, 'video.mp4'),
              xml('media-type', {}, 'video/mp4'),
              xml('thumbnail', {
                xmlns: NS_THUMBS,
                uri: 'https://upload.example.org/thumb.jpg',
                'media-type': 'image/jpeg',
                width,
                height,
              }),
            ),
            xml(
              'sources',
              {},
              xml('url-data', { xmlns: NS_URL_DATA, target: 'https://upload.example.org/video.mp4' }),
            ),
          ),
        )

      expect(parseFileSharingElement(makeThumbStanza('320', '180'))?.thumbnail).toEqual({
        uri: 'https://upload.example.org/thumb.jpg',
        mediaType: 'image/jpeg',
        width: 320,
        height: 180,
      })

      for (const [w, h] of [['abc', '180'], ['320', 'NaN'], ['0', '180'], ['320', '-10']]) {
        const parsed = parseFileSharingElement(makeThumbStanza(w, h))
        expect(parsed).toBeDefined()
        expect(parsed!.thumbnail).toBeUndefined()
      }
    })
  })

  describe('XEP-0448 Encrypted Stateless File Sharing (AES-256-GCM)', () => {
    it('encodes and decodes XEP-0448 <encrypted> with base64 32B key, 12B IV, and nested HTTPS <url-data>', () => {
      const key = makeBytes(32, 0x11)
      const iv = makeBytes(12, 0x7a)

      const el = buildFileSharingElement({
        url: 'https://upload.example.org/file_share/abc123.bin',
        name: 'photo.png',
        mediaType: 'image/png',
        size: 54321,
        width: 800,
        height: 600,
        encryption: { cipher: 'aes-256-gcm', key, iv },
      })

      expect(el).not.toBeNull()
      const sourcesEl = el!.getChild('sources')
      const encryptedEl = sourcesEl?.getChild('encrypted', NS_ESFS)
      expect(encryptedEl).toBeDefined()
      expect(encryptedEl!.attrs.cipher).toBe(ESFS_CIPHER_AES_256_GCM)
      expect(encryptedEl!.getChildText('key')).toBe(Buffer.from(key).toString('base64'))
      expect(encryptedEl!.getChildText('iv')).toBe(Buffer.from(iv).toString('base64'))

      const innerSources = encryptedEl!.getChild('sources', NS_SFS) ?? encryptedEl!.getChild('sources')
      const urlData = innerSources?.getChild('url-data', NS_URL_DATA)
      expect(urlData?.attrs.target).toBe('https://upload.example.org/file_share/abc123.bin')

      // Must NOT emit a plaintext url-data sibling outside <encrypted>
      expect(sourcesEl?.getChild('url-data', NS_URL_DATA)).toBeUndefined()

      // Round-trip parse from stanza
      const stanza = xml('message', { from: 'alice@example.org', type: 'chat' }, el!)
      const parsed = parseFileSharingElement(stanza)
      expect(parsed).toBeDefined()
      expect(parsed!.url).toBe('https://upload.example.org/file_share/abc123.bin')
      expect(parsed!.name).toBe('photo.png')
      expect(parsed!.mediaType).toBe('image/png')
      expect(parsed!.size).toBe(54321)
      expect(parsed!.width).toBe(800)
      expect(parsed!.height).toBe(600)
      expect(parsed!.encryption).toEqual({
        cipher: 'aes-256-gcm',
        key,
        iv,
      })
    })

    it('end-to-end encrypts bytes with MediaEncryption, encodes as XEP-0448, parses, and decrypts back identically', async () => {
      const originalBytes = new TextEncoder().encode('PNG-binary-image-payload-for-XEP-0448-test')
      const encrypted = await encryptFile(originalBytes)

      const sfsEl = buildFileSharingElement({
        url: 'https://upload.example.org/file_share/ciphertext.bin',
        name: 'secret.png',
        mediaType: 'image/png',
        size: originalBytes.length,
        encryption: { cipher: 'aes-256-gcm', key: encrypted.key, iv: encrypted.iv },
      })!

      const parsed = parseOobData(xml('message', { from: 'bob@example.org', type: 'chat' }, sfsEl))
      expect(parsed?.encryption).toBeDefined()
      expect(parsed?.name).toBe('secret.png')
      expect(parsed?.mediaType).toBe('image/png')

      const decrypted = await decryptFile(
        encrypted.ciphertext,
        parsed!.encryption!.key,
        parsed!.encryption!.iv,
      )
      expect(decrypted).toEqual(originalBytes)
    })

    it('rejects XEP-0448 with unsupported cipher, wrong key/IV length, or non-HTTPS URL', () => {
      const key32 = Buffer.from(makeBytes(32, 1)).toString('base64')
      const iv12 = Buffer.from(makeBytes(12, 2)).toString('base64')
      const shortKey = Buffer.from(makeBytes(16, 3)).toString('base64')
      const shortIv = Buffer.from(makeBytes(8, 4)).toString('base64')

      const makeStanza = (cipher: string, keyB64: string, ivB64: string, target: string) =>
        xml(
          'message',
          { from: 'alice@example.org', type: 'chat' },
          xml(
            'file-sharing',
            { xmlns: NS_SFS },
            xml('file', { xmlns: NS_FILE_METADATA }, xml('name', {}, 'a.png')),
            xml(
              'sources',
              {},
              xml(
                'encrypted',
                { xmlns: NS_ESFS, cipher },
                xml('key', {}, keyB64),
                xml('iv', {}, ivB64),
                xml(
                  'sources',
                  { xmlns: NS_SFS },
                  xml('url-data', { xmlns: NS_URL_DATA, target }),
                ),
              ),
            ),
          ),
        )

      // Unsupported cipher
      expect(
        parseFileSharingElement(
          makeStanza('urn:xmpp:ciphers:aes-128-gcm-nopadding:0', key32, iv12, 'https://upload.example.org/a.bin'),
        ),
      ).toBeUndefined()

      // Wrong key length (16 instead of 32 bytes)
      expect(
        parseFileSharingElement(
          makeStanza(ESFS_CIPHER_AES_256_GCM, shortKey, iv12, 'https://upload.example.org/a.bin'),
        ),
      ).toBeUndefined()

      // Wrong IV length (8 instead of 12 bytes)
      expect(
        parseFileSharingElement(
          makeStanza(ESFS_CIPHER_AES_256_GCM, key32, shortIv, 'https://upload.example.org/a.bin'),
        ),
      ).toBeUndefined()

      // Plaintext HTTP target refused for encrypted source
      expect(
        parseFileSharingElement(
          makeStanza(ESFS_CIPHER_AES_256_GCM, key32, iv12, 'http://upload.example.org/a.bin'),
        ),
      ).toBeUndefined()
    })
  })

  describe('integration with attachmentElements, parseOobData, stanzaDecrypt, and caps', () => {
    it('attachmentElements emits both XEP-0447/0448 <file-sharing> and legacy XEP-0066 OOB fallback', () => {
      const key = makeBytes(32, 0x33)
      const iv = makeBytes(12, 0x44)
      const wireUrl = `aesgcm://upload.example.org/uuid.bin#${Buffer.from(iv).toString('hex')}${Buffer.from(key).toString('hex')}`

      const els = attachmentElements(
        {
          url: 'https://upload.example.org/uuid.bin',
          name: 'screenshot.png',
          mediaType: 'image/png',
          size: 12345,
          width: 640,
          height: 480,
          encryption: { cipher: 'aes-256-gcm', key, iv },
          thumbnail: {
            uri: 'https://upload.example.org/thumb.bin',
            mediaType: 'image/jpeg',
            width: 160,
            height: 120,
            encryption: { cipher: 'aes-256-gcm', key: makeBytes(32, 0x55), iv: makeBytes(12, 0x66) },
          },
        },
        wireUrl,
        0,
        wireUrl.length,
        (u, enc) => (enc ? `aesgcm://${new URL(u).host}${new URL(u).pathname}#${Buffer.from(enc.iv).toString('hex')}${Buffer.from(enc.key).toString('hex')}` : u),
      )

      const sfsEl = els.find((e) => e.name === 'file-sharing' && e.attrs.xmlns === NS_SFS)
      const oobEl = els.find((e) => e.name === 'x' && e.attrs.xmlns === NS_OOB)
      expect(sfsEl).toBeDefined()
      expect(oobEl).toBeDefined()

      // Parsing the combined stanza recovers metadata, XEP-0448 encryption, AND thumbnail
      const stanza = xml('message', { from: 'alice@example.org', type: 'chat' }, ...els)
      const parsed = parseOobData(stanza)
      expect(parsed).toBeDefined()
      expect(parsed!.name).toBe('screenshot.png')
      expect(parsed!.mediaType).toBe('image/png')
      expect(parsed!.encryption).toEqual({ cipher: 'aes-256-gcm', key, iv })
      expect(parsed!.thumbnail?.mediaType).toBe('image/jpeg')
      expect(parsed!.thumbnail?.encryption).toBeDefined()
      expect(oobEl!.getChild('thumbnail', NS_THUMBS)).toBeDefined()
    })

    it('stanzaDecrypt allows <file-sharing xmlns="urn:xmpp:sfs:0"> inside an E2EE decrypted payload', async () => {
      const key = makeBytes(32, 0xaa)
      const iv = makeBytes(12, 0xbb)
      const sfsEl = buildFileSharingElement({
        url: 'https://upload.example.org/enc.bin',
        name: 'cat.jpg',
        mediaType: 'image/jpeg',
        size: 9876,
        encryption: { cipher: 'aes-256-gcm', key, iv },
      })!

      const TEST_NS = 'urn:test:sfs-e2ee:0'
      const descriptor: E2EEProtocolDescriptor = {
        id: 'test-sfs',
        displayName: 'Test SFS',
        securityLevel: 10,
        features: {
          forwardSecrecy: false,
          postCompromiseSecurity: false,
          multiDevice: false,
          groupChat: false,
          asynchronous: true,
          deniability: false,
        },
      }
      const plugin: E2EEPlugin = {
        descriptor,
        init: async () => {},
        shutdown: async () => {},
        ensureIdentity: async () => ({ fingerprint: 'FP-1' }),
        probePeer: async () => ({ supported: true, ttl: 300 }),
        openConversation: async (target) => ({ protocolId: 'test-sfs', state: { target } }),
        closeConversation: async () => {},
        encrypt: async () => ({
          protocolId: 'test-sfs',
          stanzaElement: { name: 'enc', attrs: { xmlns: TEST_NS }, children: [] },
        }),
        decrypt: async () => ({
          plaintext: new TextEncoder().encode(serializePayloadEnvelope([sfsEl])),
          senderDevice: { jid: 'alice@example.org', deviceId: 'dev1' },
          securityContext: { protocolId: 'test-sfs', trust: 'tofu' },
        }),
        tryClaimInbound: (child) =>
          child.name === 'enc' && child.attrs?.xmlns === TEST_NS
            ? { protocolId: 'test-sfs', stanzaElement: child }
            : null,
        getVerificationMethods: () => [],
        startVerification: async () => { throw new Error('unused') },
        getPeerTrust: async () => 'tofu',
        getDeviceTrust: async () => 'tofu',
      }

      const xmpp: XMPPPrimitives = {
        sendStanza: async () => {},
        queryDisco: async () => ({ features: [], identities: [] }),
        publishPEP: async () => {},
        retractPEP: async () => {},
        deletePEP: async () => {},
        queryPEP: async () => [],
        subscribePEP: () => ({ unsubscribe: () => {} }),
      }
      const manager = new E2EEManager({
        account: { jid: 'bob@example.org' },
        xmpp,
        storage: new InMemoryStorageBackend(),
      })
      await manager.register(plugin)

      const stanza = xml(
        'message',
        { from: 'alice@example.org/gajim', to: 'bob@example.org', type: 'chat', id: 'sfs-1' },
        xml('enc', { xmlns: TEST_NS }),
      )

      const res = await decryptStanzaInPlace(stanza, manager, 'alice@example.org')
      expect(res.attempted).toBe(true)
      expect(stanza.getChild('file-sharing', NS_SFS)).toBeDefined()

      const parsed = parseOobData(stanza)
      expect(parsed).toMatchObject({
        url: 'https://upload.example.org/enc.bin',
        name: 'cat.jpg',
        mediaType: 'image/jpeg',
        size: 9876,
      })
      expect(parsed?.encryption).toEqual({ cipher: 'aes-256-gcm', key, iv })
    })

    it('advertises XEP-0447 and XEP-0448 in CLIENT_FEATURES', () => {
      expect(CLIENT_FEATURES).toContain(NS_SFS)
      expect(CLIENT_FEATURES).toContain(NS_ESFS)
    })

    it('emits XEP-0428 fallback indication for urn:xmpp:sfs:0 alongside OOB fallback', () => {
      const url = 'https://upload.example.org/files/clip.mp4'
      const body = `${url}\nWatch this`
      const els = attachmentElements(
        { url, name: 'clip.mp4', mediaType: 'video/mp4', size: 1024 },
        body,
        0,
        url.length,
      )
      const sfsFallback = els.find(
        (e) => e.name === 'fallback' && e.attrs.xmlns === 'urn:xmpp:fallback:0' && e.attrs.for === NS_SFS,
      )
      expect(sfsFallback).toBeDefined()
      const range = sfsFallback?.getChild('body')
      expect(range?.attrs.start).toBe('0')
      expect(range?.attrs.end).toBe(String(url.length))
    })

    it('golden backward-compatibility freeze: parses frozen v1 XEP-0447, XEP-0448, and XEP-0454 wire fixtures identically', () => {
      // Frozen wire fixtures — NEVER remove support for previously emitted formats.
      const key = makeBytes(32, 0x21)
      const iv = makeBytes(12, 0x43)
      const keyB64 = Buffer.from(key).toString('base64')
      const ivB64 = Buffer.from(iv).toString('base64')
      const aesgcmUri = `aesgcm://upload.example.org/legacy.bin#${Buffer.from(iv).toString('hex')}${Buffer.from(key).toString('hex')}`

      // 1. Legacy XEP-0066 + XEP-0454 aesgcm:// (no <file-sharing>)
      const legacyOob = xml(
        'message',
        { from: 'alice@example.org', type: 'chat' },
        xml('x', { xmlns: NS_OOB }, xml('url', {}, aesgcmUri)),
        xml('file', { xmlns: NS_FILE_METADATA }, xml('name', {}, 'legacy.jpg'), xml('media-type', {}, 'image/jpeg')),
      )
      expect(parseOobData(legacyOob)).toEqual({
        url: 'https://upload.example.org/legacy.bin',
        name: 'legacy.jpg',
        mediaType: 'image/jpeg',
        encryption: { cipher: 'aes-256-gcm', key, iv },
      })

      // 2. XEP-0447 plaintext SFS with explicit urn:xmpp:sfs:0 <sources>
      const sfsPlain = xml(
        'message',
        { from: 'alice@example.org', type: 'chat' },
        xml(
          'file-sharing',
          { xmlns: NS_SFS, disposition: 'inline' },
          xml('file', { xmlns: NS_FILE_METADATA }, xml('name', {}, 'pic.png'), xml('media-type', {}, 'image/png'), xml('size', {}, '512')),
          xml('sources', { xmlns: NS_SFS }, xml('url-data', { xmlns: NS_URL_DATA, target: 'https://upload.example.org/pic.png' })),
        ),
      )
      expect(parseOobData(sfsPlain)).toEqual({
        url: 'https://upload.example.org/pic.png',
        name: 'pic.png',
        mediaType: 'image/png',
        size: 512,
      })

      // 3. XEP-0448 encrypted SFS v0
      const sfsEncrypted = xml(
        'message',
        { from: 'alice@example.org', type: 'chat' },
        xml(
          'file-sharing',
          { xmlns: NS_SFS, disposition: 'inline' },
          xml('file', { xmlns: NS_FILE_METADATA }, xml('name', {}, 'clip.mp4'), xml('media-type', {}, 'video/mp4'), xml('size', {}, '2048')),
          xml(
            'sources',
            {},
            xml(
              'encrypted',
              { xmlns: NS_ESFS, cipher: ESFS_CIPHER_AES_256_GCM },
              xml('key', {}, keyB64),
              xml('iv', {}, ivB64),
              xml('sources', { xmlns: NS_SFS }, xml('url-data', { xmlns: NS_URL_DATA, target: 'https://upload.example.org/clip.bin' })),
            ),
          ),
        ),
      )
      expect(parseOobData(sfsEncrypted)).toEqual({
        url: 'https://upload.example.org/clip.bin',
        name: 'clip.mp4',
        mediaType: 'video/mp4',
        size: 2048,
        encryption: { cipher: 'aes-256-gcm', key, iv },
      })
    })
  })
})
