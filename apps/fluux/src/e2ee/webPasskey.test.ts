// @vitest-environment node
import { IDBFactory, IDBObjectStore } from 'fake-indexeddb'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  enrollWebPasskey, getWebPasskey, isWebPasskeyRevisionCurrent, removeAllWebPasskeys, removeWebPasskey, supportsWebPasskey,
  unlockWebPasskey, unlockWebPasskeyWithRevision, WebPasskeyError,
} from './webPasskey'

const accountJid = 'alice@example.com'
const fingerprint = 'aabbccdd'
const unlockOptions = { accountJid, fingerprint }
const passphrase = '\uFEFF secret 🔑 \ud800'
const enrollmentOptions = { ...unlockOptions, passphrase }
const origin = new URL('https://chat.example.test:4433')
const defaultPrf = new Uint8Array(32).fill(42)
const tryCreate = vi.fn(makeAttestation)
const tryGet = vi.fn(makeAssertion)

function bytes(value: BufferSource): Buffer<ArrayBuffer> {
  return Buffer.from(value instanceof ArrayBuffer
    ? new Uint8Array(value)
    : new Uint8Array(value.buffer, value.byteOffset, value.byteLength))
}

class MockAttestation {
  constructor(readonly clientDataJSON: ArrayBuffer, private readonly authenticatorData: ArrayBuffer) {}

  getAuthenticatorData() {
    return this.authenticatorData
  }
}

class MockAssertion {
  readonly signature = Uint8Array.of(1).buffer
  readonly userHandle = null

  constructor(readonly clientDataJSON: ArrayBuffer, readonly authenticatorData: ArrayBuffer) {}
}

class MockCredential {
  readonly type = 'public-key'
  readonly id: string

  constructor(
    readonly rawId: ArrayBuffer,
    readonly response: MockAttestation | MockAssertion,
    private readonly extensions: AuthenticationExtensionsClientOutputs,
  ) {
    this.id = bytes(rawId).toString('base64url')
  }

  getClientExtensionResults() {
    return this.extensions
  }
}

interface ResponseOverrides {
  credentialId?: ArrayBuffer
  clientData?: Record<string, unknown>
  flags?: number
  extensions?: AuthenticationExtensionsClientOutputs
}

function clientData(type: string, challenge: BufferSource, overrides: ResponseOverrides) {
  return new TextEncoder().encode(JSON.stringify({
    type, challenge: bytes(challenge).toString('base64url'), origin: origin.origin, crossOrigin: false,
    ...overrides.clientData,
  })).buffer
}

async function authenticatorData(rpId: string, flags: number, attestedId?: ArrayBuffer) {
  const data = new Uint8Array(attestedId ? 56 + attestedId.byteLength : 37)
  data.set(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(rpId))))
  data[32] = flags
  if (attestedId) {
    new DataView(data.buffer).setUint16(53, attestedId.byteLength)
    data.set(new Uint8Array(attestedId), 55)
    data[data.length - 1] = 0xa0
  }
  return data.buffer
}

async function makeAttestation(
  { publicKey }: CredentialCreationOptions,
  overrides: ResponseOverrides = {},
) {
  const { challenge, rp } = publicKey!
  const id = overrides.credentialId ?? crypto.getRandomValues(new Uint8Array(32)).buffer
  const response = new MockAttestation(
    clientData('webauthn.create', challenge, overrides),
    await authenticatorData(rp.id!, overrides.flags ?? 0x45, id),
  )
  return new MockCredential(id, response, overrides.extensions ?? {
    prf: { enabled: true, results: { first: defaultPrf.slice().buffer } },
  })
}

async function makeAssertion(
  { publicKey }: CredentialRequestOptions,
  overrides: ResponseOverrides = {},
) {
  const { allowCredentials, challenge, rpId } = publicKey!
  const id = overrides.credentialId ?? Uint8Array.from(bytes(allowCredentials![0].id)).buffer
  const response = new MockAssertion(
    clientData('webauthn.get', challenge, overrides),
    await authenticatorData(rpId!, overrides.flags ?? 0x05),
  )
  const prfBuffer = new Uint8Array(34)
  prfBuffer.set(defaultPrf, 1)
  return new MockCredential(id, response, overrides.extensions ?? {
    prf: { results: { first: prfBuffer.subarray(1, 33) } },
  })
}

function gate() {
  let enter!: () => void
  let release!: () => void
  const entered = new Promise<void>((resolve) => { enter = resolve })
  const released = new Promise<void>((resolve) => { release = resolve })
  return { entered, enter, released, release }
}

interface StoredFixture {
  revision: string
  enrollment?: { fingerprint: string; ciphertext: ArrayBuffer; iv: ArrayBuffer }
}

async function storedRecord(update?: (record: StoredFixture) => void): Promise<StoredFixture | undefined> {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open('fluux-web-passkey', 1)
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
  })
  try {
    return await new Promise((resolve, reject) => {
      const transaction = db.transaction('accounts', update ? 'readwrite' : 'readonly')
      const store = transaction.objectStore('accounts')
      const request = store.get(accountJid)
      request.onsuccess = () => {
        if (update) {
          const record = request.result as StoredFixture
          update(record)
          store.put(record, accountJid)
        }
      }
      transaction.oncomplete = () => resolve(request.result)
      transaction.onabort = () => reject(transaction.error)
    })
  } finally {
    db.close()
  }
}

beforeEach(() => {
  tryCreate.mockReset()
  tryGet.mockReset()
  vi.stubGlobal('indexedDB', new IDBFactory())
  vi.stubGlobal('isSecureContext', true)
  vi.stubGlobal('location', origin)
  vi.stubGlobal('navigator', { credentials: { create: tryCreate, get: tryGet } })
  vi.stubGlobal('PublicKeyCredential', MockCredential)
  vi.stubGlobal('AuthenticatorAttestationResponse', MockAttestation)
  vi.stubGlobal('AuthenticatorAssertionResponse', MockAssertion)
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('web passkey enrollment', () => {
  it.each(['registration', 'assertion'])('uses PRF at %s and unlocks for the same bare JID and key', async (source) => {
    if (source === 'assertion') {
      tryCreate.mockImplementationOnce((options) => makeAttestation(options, { extensions: { prf: { enabled: true } } }))
    }
    const derive = vi.spyOn(crypto.subtle, 'deriveKey')
    const signal = new AbortController().signal
    expect(supportsWebPasskey()).toBe(true)
    expect(await getWebPasskey(accountJid, signal)).toBe(false)
    await enrollWebPasskey({ ...enrollmentOptions, accountJid: `${accountJid}/mobile`, fingerprint: 'AA BB CC DD', signal })

    const create = tryCreate.mock.calls[0][0]
    const registration = create.publicKey!
    expect(create.signal).toBe(signal)
    expect(registration.rp?.id).toBe(origin.hostname)
    expect(registration.authenticatorSelection).toMatchObject({ residentKey: 'required', userVerification: 'required' })
    expect(registration.user.name).not.toContain(accountJid)
    const salt = bytes(registration.extensions!.prf!.eval!.first)
    expect(salt).toHaveLength(32)
    expect(bytes(registration.user.id)).toHaveLength(32)

    const saved = (await storedRecord())!.enrollment!
    expect(Object.keys(saved).sort()).toEqual([
      'accountJid', 'ciphertext', 'credentialId', 'fingerprint', 'iv', 'origin', 'rpId', 'salt', 'userId',
    ])
    expect(saved.iv.byteLength).toBe(12)
    expect(bytes(saved.ciphertext)).not.toEqual(bytes(defaultPrf))
    expect(bytes(saved.ciphertext).includes('secret')).toBe(false)

    expect(await getWebPasskey(`${accountJid}/desktop`, signal)).toBe(true)
    expect(tryGet).toHaveBeenCalledTimes(source === 'assertion' ? 1 : 0)
    expect(await unlockWebPasskey({ ...unlockOptions, signal })).toBe(passphrase)

    const created = await tryCreate.mock.results[0].value
    const challenges = [bytes(registration.challenge).toString('hex')]
    for (const [request] of tryGet.mock.calls) {
      expect(request.signal).toBe(signal)
      const assertion = request.publicKey!
      expect(assertion).toMatchObject({ rpId: origin.hostname, userVerification: 'required' })
      expect(assertion.allowCredentials).toHaveLength(1)
      expect(assertion.allowCredentials![0].type).toBe('public-key')
      expect(bytes(assertion.allowCredentials![0].id).equals(bytes(created.rawId))).toBe(true)
      expect(bytes(assertion.extensions!.prf!.eval!.first)).toEqual(salt)
      expect(bytes(assertion.challenge)).toHaveLength(32)
      challenges.push(bytes(assertion.challenge).toString('hex'))
    }
    expect(new Set(challenges).size).toBe(challenges.length)
    expect(derive.mock.calls.map((args) => args.slice(3))).toEqual([[false, ['encrypt']], [false, ['decrypt']]])
  })

  it('rejects unsupported or malformed PRF without clobbering an existing enrollment', async () => {
    tryCreate.mockImplementationOnce((options) => makeAttestation(options, { extensions: {} }))
    await expect(enrollWebPasskey(enrollmentOptions)).rejects.toMatchObject({ code: 'unsupported' })
    expect(await getWebPasskey(accountJid)).toBe(false)
    expect(await storedRecord()).toBeUndefined()
    await enrollWebPasskey(enrollmentOptions)
    tryCreate.mockImplementationOnce((options) => makeAttestation(options, {
      extensions: { prf: { enabled: true, results: { first: new Uint8Array(31) } } },
    }))
    await expect(enrollWebPasskey({ ...enrollmentOptions, passphrase: 'replacement' })).rejects.toMatchObject({ code: 'failed' })
    expect(await unlockWebPasskey(unlockOptions)).toBe(passphrase)
  })

  it('denies enrollment without user verification and denies insecure WebAuthn', async () => {
    tryCreate.mockImplementationOnce((options) => makeAttestation(options, { flags: 0x41 }))
    await expect(enrollWebPasskey(enrollmentOptions)).rejects.toMatchObject({ code: 'failed' })
    vi.stubGlobal('isSecureContext', false)
    expect(supportsWebPasskey()).toBe(false)
    await expect(enrollWebPasskey(enrollmentOptions)).rejects.toBeInstanceOf(WebPasskeyError)
    await expect(unlockWebPasskey(unlockOptions)).rejects.toMatchObject({ code: 'unsupported' })
    expect(tryCreate).toHaveBeenCalledTimes(1)
  })

  it('rejects a different account, fingerprint, or origin before opening a prompt', async () => {
    await enrollWebPasskey(enrollmentOptions)
    expect(await getWebPasskey(accountJid, undefined, 'eeff')).toBe(false)
    expect(await getWebPasskey(accountJid, undefined, 'AA BB CC DD')).toBe(true)
    expect(await getWebPasskey(accountJid)).toBe(true)
    await expect(unlockWebPasskey({ ...unlockOptions, accountJid: 'bob@example.com' })).rejects.toMatchObject({ code: 'missing' })
    await expect(unlockWebPasskey({ ...unlockOptions, fingerprint: 'eeff' })).rejects.toMatchObject({ code: 'mismatch' })
    vi.stubGlobal('location', new URL('https://chat.example.test:4444'))
    expect(await getWebPasskey(accountJid)).toBe(false)
    await expect(unlockWebPasskey(unlockOptions)).rejects.toMatchObject({ code: 'mismatch' })
    expect(tryGet).not.toHaveBeenCalled()
  })

  it.each<{
    label: string
    overrides: ResponseOverrides
    code: string
  }>([
    { label: 'wrong credential', overrides: { credentialId: Uint8Array.of(1).buffer }, code: 'mismatch' },
    { label: 'missing UV', overrides: { flags: 0x01 }, code: 'failed' },
    { label: 'wrong challenge', overrides: { clientData: { challenge: 'forged' } }, code: 'failed' },
    { label: 'cross-origin client data', overrides: { clientData: { crossOrigin: true } }, code: 'failed' },
    { label: 'missing PRF', overrides: { extensions: {} }, code: 'unsupported' },
    { label: 'wrong PRF key', overrides: { extensions: { prf: { results: { first: new Uint8Array(32) } } } }, code: 'failed' },
  ])('rejects an assertion with $label', async ({ overrides, code }) => {
    await enrollWebPasskey(enrollmentOptions)
    tryGet.mockImplementationOnce((options) => makeAssertion(options, overrides))
    await expect(unlockWebPasskey(unlockOptions)).rejects.toMatchObject({ code })
  })

  it('authenticates the stored fingerprint with the ciphertext', async () => {
    await enrollWebPasskey(enrollmentOptions)
    await storedRecord((record) => { record.enrollment!.fingerprint = 'eeff' })
    await expect(unlockWebPasskey({ ...unlockOptions, fingerprint: 'eeff' })).rejects.toMatchObject({ code: 'failed' })
    expect(tryGet).toHaveBeenCalledOnce()
  })

  it('reports a canceled browser prompt and honors an abort even when the browser resolves it', async () => {
    await enrollWebPasskey(enrollmentOptions)
    tryGet.mockRejectedValueOnce(new DOMException('Dismissed', 'NotAllowedError'))
    await expect(unlockWebPasskey(unlockOptions)).rejects.toMatchObject({ code: 'canceled' })
    const controller = new AbortController()
    tryGet.mockImplementationOnce(async (options) => {
      const assertion = await makeAssertion(options)
      controller.abort()
      return assertion
    })
    await expect(unlockWebPasskey({ ...unlockOptions, signal: controller.signal })).rejects.toMatchObject({ code: 'canceled' })
    await expect(getWebPasskey(accountJid, controller.signal)).rejects.toMatchObject({ code: 'canceled' })
    expect(await getWebPasskey(accountJid)).toBe(true)
  })

  it('rolls back a replacement when its write succeeds but the transaction is canceled', async () => {
    await enrollWebPasskey(enrollmentOptions)
    const controller = new AbortController()
    const put = IDBObjectStore.prototype.put
    vi.spyOn(IDBObjectStore.prototype, 'put').mockImplementation(function (
      this: IDBObjectStore, record: StoredFixture & { pending?: string }, key,
    ) {
      const request = put.call(this, record, key)
      if (record.enrollment && !record.pending) {
        request.addEventListener('success', () => controller.abort(), { once: true })
      }
      return request
    })
    await expect(enrollWebPasskey({
      ...enrollmentOptions, passphrase: 'replacement', signal: controller.signal,
    })).rejects.toMatchObject({ code: 'canceled' })
    expect(await unlockWebPasskey(unlockOptions)).toBe(passphrase)
  })

  it.each(['remove', 'replace', 'wipe'])('withholds an in-flight passphrase after another connection can %s the enrollment', async (change) => {
    await enrollWebPasskey(enrollmentOptions)
    const previous = (await storedRecord())!
    const pause = gate()
    const decrypt = crypto.subtle.decrypt.bind(crypto.subtle)
    vi.spyOn(crypto.subtle, 'decrypt').mockImplementationOnce(async (...args) => {
      const plaintext = await decrypt(...args)
      pause.enter()
      await pause.released
      return plaintext
    })
    const pending = unlockWebPasskey(unlockOptions)
    const rejected = expect(pending).rejects.toMatchObject({ code: 'revoked' })
    await pause.entered
    try {
      if (change === 'replace') {
        await enrollWebPasskey({ ...enrollmentOptions, passphrase: 'replacement' })
        const replacement = (await storedRecord())!
        expect(bytes(replacement.enrollment!.iv).equals(bytes(previous.enrollment!.iv))).toBe(false)
        const [first, second] = tryCreate.mock.calls.map(([options]) => options.publicKey!)
        expect(bytes(second.user.id).equals(bytes(first.user.id))).toBe(false)
        expect(bytes(second.extensions!.prf!.eval!.first).equals(bytes(first.extensions!.prf!.eval!.first))).toBe(false)
      } else {
        if (change === 'remove') await removeWebPasskey(`${accountJid}/mobile`)
        else await removeAllWebPasskeys()
        expect(await storedRecord()).toBeUndefined()
      }
    } finally {
      pause.release()
      await rejected
    }
    if (change === 'replace') expect(await unlockWebPasskey(unlockOptions)).toBe('replacement')
    else expect(await getWebPasskey(accountJid)).toBe(false)
  })

  it('lets the caller verify the exact enrollment across a separate asynchronous unlock', async () => {
    await enrollWebPasskey(enrollmentOptions)
    const result = await unlockWebPasskeyWithRevision(unlockOptions)
    expect(result.passphrase).toBe(passphrase)
    expect(await isWebPasskeyRevisionCurrent(`${accountJid}/mobile`, result.revision)).toBe(true)
    expect(await isWebPasskeyRevisionCurrent('bob@example.com', result.revision)).toBe(false)
    await enrollWebPasskey(enrollmentOptions)
    expect(await isWebPasskeyRevisionCurrent(accountJid, result.revision)).toBe(false)
    const replacement = await unlockWebPasskeyWithRevision(unlockOptions)
    await removeWebPasskey(accountJid)
    expect(await isWebPasskeyRevisionCurrent(accountJid, replacement.revision)).toBe(false)
  })

  it.each(['account', 'all accounts'])('prevents a first enrollment from writing after wiping %s', async (scope) => {
    const secondAccount = 'bob@example.com'
    await enrollWebPasskey({ ...enrollmentOptions, accountJid: secondAccount })
    const pause = gate()
    tryCreate.mockImplementationOnce(async (options) => {
      pause.enter()
      await pause.released
      return makeAttestation(options)
    })
    const pending = enrollWebPasskey(enrollmentOptions)
    const rejected = expect(pending).rejects.toMatchObject({ code: 'revoked' })
    await pause.entered
    try {
      if (scope === 'account') await removeWebPasskey(accountJid)
      else await removeAllWebPasskeys()
    } finally {
      pause.release()
      await rejected
    }
    expect(await getWebPasskey(accountJid)).toBe(false)
    expect(await storedRecord()).toBeUndefined()
    expect(await getWebPasskey(secondAccount)).toBe(scope === 'account')
    await enrollWebPasskey(enrollmentOptions)
    expect(await unlockWebPasskey(unlockOptions)).toBe(passphrase)
  })

  it('keeps the active enrollment during a pending replacement and commits only the current attempt', async () => {
    await enrollWebPasskey(enrollmentOptions)
    const pause = gate()
    tryCreate.mockImplementationOnce(async (options) => {
      pause.enter()
      await pause.released
      return makeAttestation(options)
    })
    const pending = enrollWebPasskey({ ...enrollmentOptions, passphrase: 'stale attempt' })
    const rejected = expect(pending).rejects.toMatchObject({ code: 'revoked' })
    await pause.entered
    try {
      expect(await unlockWebPasskey(unlockOptions)).toBe(passphrase)
      await enrollWebPasskey({ ...enrollmentOptions, passphrase: 'current attempt' })
    } finally {
      pause.release()
      await rejected
    }
    expect(await unlockWebPasskey(unlockOptions)).toBe('current attempt')
  })
})
