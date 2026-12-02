// @scope.file app.openpgp.passkeys
// @hash sha256:4c662008c8874073
// @implements spec.openpgp_unlock sha256:184d69f9b5ca3872
// @ref default openpgp.fingerprint_compare sha256:afbf11e45ab427ef
// @ref default sdk.core.jid sha256:c00739073e04c890
// Enroll, unwrap and revoke verified browser credentials without sharing account secrets.

import { getBareJid } from '@fluux/sdk'
import { normalizeFingerprint } from '@fluux/openpgp-plugin'

export type WebPasskeyErrorCode = 'unsupported' | 'missing' | 'canceled' | 'mismatch' | 'revoked' | 'failed'

export class WebPasskeyError extends Error {
  constructor(readonly code: WebPasskeyErrorCode, message: string, options?: ErrorOptions) {
    super(message, options)
    this.name = 'WebPasskeyError'
  }
}

interface UnlockOptions {
  accountJid: string
  fingerprint: string
  signal?: AbortSignal
}

interface EnrollOptions extends UnlockOptions {
  passphrase: string
}

interface Enrollment {
  accountJid: string
  fingerprint: string
  origin: string
  rpId: string
  credentialId: ArrayBuffer
  userId: ArrayBuffer
  salt: ArrayBuffer
  iv: ArrayBuffer
  ciphertext: ArrayBuffer
}

interface AccountRecord {
  revision?: string
  enrollment?: Enrollment
  pending?: string
}

const DATABASE = 'fluux-web-passkey'
const STORE = 'accounts'
const CONTEXT = 'fluux-openpgp-passkey-v1'
const RP_NAME = 'Yakyu Chat'
const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true })

/** Checks for the browser APIs. PRF availability is determined for the credential during enrollment or unlock. */
export function supportsWebPasskey(): boolean {
  const location = globalThis.location
  const credentials = globalThis.navigator?.credentials
  return globalThis.isSecureContext === true
    && !!location?.hostname && (location.protocol === 'https:' || location.protocol === 'http:')
    && typeof globalThis.PublicKeyCredential === 'function'
    && typeof credentials?.create === 'function' && typeof credentials.get === 'function'
    && !!globalThis.crypto?.subtle && typeof globalThis.crypto.getRandomValues === 'function'
    && !!globalThis.indexedDB
}

function requireSupport(): void {
  if (!supportsWebPasskey()) {
    throw new WebPasskeyError('unsupported', 'Passkey unlock is unavailable in this browser.')
  }
}

function accountKey(accountJid: string): string {
  const bareJid = getBareJid(accountJid)
  if (!bareJid) throw new WebPasskeyError('mismatch', 'A passkey requires an account.')
  return bareJid
}

function fingerprintKey(fingerprint: string): string {
  const normalized = normalizeFingerprint(fingerprint)
  if (!normalized) throw new WebPasskeyError('mismatch', 'A passkey requires a key fingerprint.')
  return normalized
}

function canceled(): WebPasskeyError {
  return new WebPasskeyError('canceled', 'The passkey operation was canceled.')
}

function checkSignal(signal?: AbortSignal): void {
  if (signal?.aborted) throw canceled()
}

function revoked(): WebPasskeyError {
  return new WebPasskeyError('revoked', 'The passkey enrollment changed during the operation.')
}

async function operation<Result>(run: () => Promise<Result>): Promise<Result> {
  try {
    return await run()
  } catch (error) {
    if (error instanceof WebPasskeyError) throw error
    throw new WebPasskeyError('failed', 'The passkey operation failed.', { cause: error })
  }
}

function openDatabase(): Promise<IDBDatabase> {
  if (!globalThis.indexedDB) {
    throw new WebPasskeyError('unsupported', 'IndexedDB is unavailable in this browser.')
  }
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DATABASE, 1)
    let blocked = false
    request.onblocked = () => {
      blocked = true
      reject(new WebPasskeyError('failed', 'Another tab is blocking passkey storage.'))
    }
    request.onupgradeneeded = () => {
      if (blocked) request.transaction!.abort()
      else request.result.createObjectStore(STORE)
    }
    request.onerror = () => reject(request.error)
    request.onsuccess = () => {
      const db = request.result
      db.onversionchange = () => db.close()
      if (blocked) db.close()
      else resolve(db)
    }
  })
}

async function withRecord<Result>(
  accountJid: string | undefined,
  mode: 'readonly' | 'readwrite',
  useRecord: (record: AccountRecord | undefined, store: IDBObjectStore) => Result,
  signal?: AbortSignal,
): Promise<Result> {
  checkSignal(signal)
  const db = await openDatabase()
  try {
    checkSignal(signal)
    return await new Promise((resolve, reject) => {
      const transaction = db.transaction(STORE, mode)
      const store = transaction.objectStore(STORE)
      let result: Result
      let failure: unknown
      const abort = () => {
        try {
          transaction.abort()
        } catch (error) {
          if (!(error instanceof DOMException) || error.name !== 'InvalidStateError') throw error
        }
      }
      signal?.addEventListener('abort', abort, { once: true })
      transaction.onabort = () => {
        signal?.removeEventListener('abort', abort)
        reject(failure ?? (signal?.aborted ? canceled() : transaction.error))
      }
      transaction.oncomplete = () => {
        signal?.removeEventListener('abort', abort)
        resolve(result)
      }
      const apply = (record: AccountRecord | undefined) => {
        try {
          result = useRecord(record, store)
        } catch (error) {
          failure = error
          abort()
        }
      }
      if (accountJid === undefined) {
        apply(undefined)
      } else {
        const request = store.get(accountJid)
        request.onsuccess = () => apply(request.result)
      }
    })
  } finally {
    db.close()
  }
}

function readRecord(accountJid: string, signal?: AbortSignal): Promise<AccountRecord | undefined> {
  return withRecord(accountJid, 'readonly', (record) => record, signal)
}

function randomBytes(length: number) {
  return crypto.getRandomValues(new Uint8Array(length))
}

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function isBuffer(value: unknown, length?: number): value is ArrayBuffer {
  return value instanceof ArrayBuffer && (length === undefined || value.byteLength === length)
}

function matches(value: unknown, expected: Uint8Array): boolean {
  return isBuffer(value, expected.byteLength)
    && new Uint8Array(value).every((byte, index) => byte === expected[index])
}

function validCredentialId(value: unknown): value is ArrayBuffer {
  return isBuffer(value) && value.byteLength > 0 && value.byteLength <= 1023
}

async function requestCredential(run: () => Promise<Credential | null>, signal?: AbortSignal) {
  checkSignal(signal)
  let credential: Credential | null
  try {
    credential = await run()
  } catch (error) {
    checkSignal(signal)
    if (error instanceof DOMException) {
      if (error.name === 'NotAllowedError' || error.name === 'AbortError') throw canceled()
      if (error.name === 'NotSupportedError') {
        throw new WebPasskeyError('unsupported', 'The requested passkey operation is unavailable.')
      }
    }
    throw error
  }
  checkSignal(signal)
  if (!credential) throw canceled()
  if (!(credential instanceof PublicKeyCredential) || credential.type !== 'public-key'
    || !validCredentialId(credential.rawId) || credential.id !== base64url(new Uint8Array(credential.rawId))) {
    throw new WebPasskeyError('failed', 'The browser returned an invalid passkey credential.')
  }
  return credential
}

async function verifyResponse(
  response: AuthenticatorResponse,
  authenticatorData: ArrayBuffer,
  scope: Pick<Enrollment, 'origin' | 'rpId'>,
  type: 'webauthn.create' | 'webauthn.get',
  challenge: Uint8Array,
): Promise<void> {
  if (!isBuffer(response.clientDataJSON) || !isBuffer(authenticatorData) || authenticatorData.byteLength < 37) {
    throw new WebPasskeyError('failed', 'The browser returned an invalid passkey response.')
  }
  const clientData = JSON.parse(decoder.decode(response.clientDataJSON))
  if (!clientData || clientData.type !== type || clientData.challenge !== base64url(challenge)
    || clientData.origin !== scope.origin || (clientData.crossOrigin !== undefined && clientData.crossOrigin !== false)) {
    throw new WebPasskeyError('failed', 'The passkey response does not match this request.')
  }
  const rpIdHash = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(scope.rpId)))
  const flags = new Uint8Array(authenticatorData)[32]
  if (!matches(authenticatorData.slice(0, 32), rpIdHash) || (flags & 0x05) !== 0x05
    || Boolean(flags & 0x40) !== (type === 'webauthn.create')) {
    throw new WebPasskeyError('failed', 'The authenticator did not verify the user for this relying party.')
  }
}

function requirePrf(value: BufferSource | undefined) {
  if (value === undefined) {
    throw new WebPasskeyError('unsupported', 'This passkey cannot produce a PRF result.')
  }
  const view = ArrayBuffer.isView(value) ? value : undefined
  const buffer = view ? view.buffer : value
  if (!isBuffer(buffer) || (view?.byteLength ?? buffer.byteLength) !== 32) {
    throw new WebPasskeyError('failed', 'The passkey returned an invalid PRF result.')
  }
  return new Uint8Array(buffer, view?.byteOffset ?? 0, 32)
}

async function assertPrf(enrollment: Omit<Enrollment, 'iv' | 'ciphertext'>, signal?: AbortSignal) {
  const challenge = randomBytes(32)
  const { credentialId, rpId, salt, userId } = enrollment
  const credential = await requestCredential(() => navigator.credentials.get({
    publicKey: {
      challenge,
      rpId,
      allowCredentials: [{ type: 'public-key', id: credentialId }],
      userVerification: 'required',
      extensions: { prf: { eval: { first: salt } } },
    },
    signal,
  }), signal)
  const response = credential.response
  if (!matches(credential.rawId, new Uint8Array(credentialId))) {
    throw new WebPasskeyError('mismatch', 'The authenticator returned a different passkey.')
  }
  if (!(response instanceof AuthenticatorAssertionResponse) || !isBuffer(response.signature)
    || response.signature.byteLength === 0
    || (response.userHandle !== null && !matches(response.userHandle, new Uint8Array(userId)))) {
    throw new WebPasskeyError('failed', 'The browser returned an invalid passkey assertion.')
  }
  await verifyResponse(response, response.authenticatorData, enrollment, 'webauthn.get', challenge)
  return requirePrf(credential.getClientExtensionResults().prf?.results?.first)
}

async function deriveKey(prf: Uint8Array<ArrayBuffer>, salt: ArrayBuffer, usage: 'encrypt' | 'decrypt') {
  try {
    const material = await crypto.subtle.importKey('raw', prf, 'HKDF', false, ['deriveKey'])
    return await crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt, info: encoder.encode(CONTEXT) },
      material, { name: 'AES-GCM', length: 256 }, false, [usage],
    )
  } finally {
    prf.fill(0)
  }
}

function encryptionParams(enrollment: Omit<Enrollment, 'ciphertext'>, revision: string): AesGcmParams {
  const { accountJid, fingerprint, origin, rpId, credentialId, userId, iv } = enrollment
  return {
    name: 'AES-GCM',
    iv,
    additionalData: encoder.encode(JSON.stringify([
      CONTEXT, accountJid, fingerprint, origin, rpId, base64url(new Uint8Array(credentialId)),
      base64url(new Uint8Array(userId)), revision,
    ])),
  }
}

function matchesLocation(enrollment: Enrollment, accountJid: string): boolean {
  return enrollment.accountJid === accountJid
    && enrollment.origin === globalThis.location?.origin && enrollment.rpId === globalThis.location?.hostname
}

export async function getWebPasskey(
  accountJid: string,
  signal?: AbortSignal,
  expectedFingerprint?: string,
): Promise<boolean> {
  return operation(async () => {
    const bareJid = accountKey(accountJid)
    const enrollment = (await readRecord(bareJid, signal))?.enrollment
    checkSignal(signal)
    return !!enrollment && matchesLocation(enrollment, bareJid)
      && (expectedFingerprint === undefined || enrollment.fingerprint === normalizeFingerprint(expectedFingerprint))
  })
}

async function createEnrollment(
  { accountJid, fingerprint, passphrase, signal }: EnrollOptions,
  revision: string,
): Promise<Enrollment> {
  const origin = location.origin
  const rpId = location.hostname
  const userId = randomBytes(32).buffer
  const salt = randomBytes(32).buffer
  const challenge = randomBytes(32)
  const credential = await requestCredential(() => navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { id: rpId, name: RP_NAME },
      user: { id: userId, name: `${RP_NAME} encryption`, displayName: `${RP_NAME} encryption` },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      attestation: 'none',
      extensions: { prf: { eval: { first: salt } } },
    },
    signal,
  }), signal)
  const response = credential.response
  if (!(response instanceof AuthenticatorAttestationResponse)) {
    throw new WebPasskeyError('failed', 'The browser returned an invalid passkey attestation.')
  }
  if (typeof response.getAuthenticatorData !== 'function') {
    throw new WebPasskeyError('unsupported', 'This browser cannot inspect passkey authenticator data.')
  }
  const authenticatorData = response.getAuthenticatorData()
  await verifyResponse(response, authenticatorData, { origin, rpId }, 'webauthn.create', challenge)
  const credentialId = credential.rawId
  if (authenticatorData.byteLength < 55) {
    throw new WebPasskeyError('failed', 'The passkey attestation is truncated.')
  }
  const credentialIdLength = new DataView(authenticatorData).getUint16(53)
  if (authenticatorData.byteLength <= 55 + credentialIdLength
    || !matches(authenticatorData.slice(55, 55 + credentialIdLength), new Uint8Array(credentialId))) {
    throw new WebPasskeyError('failed', 'The passkey attestation contains a different credential ID.')
  }
  const extension = credential.getClientExtensionResults().prf
  if (extension?.enabled !== true) {
    throw new WebPasskeyError('unsupported', 'This passkey does not support PRF.')
  }
  const enrollment = { accountJid, fingerprint, origin, rpId, credentialId, userId, salt }
  const prf = extension.results === undefined
    ? await assertPrf(enrollment, signal)
    : requirePrf(extension.results.first)
  const key = await deriveKey(prf, salt, 'encrypt')
  const metadata = { ...enrollment, iv: randomBytes(12).buffer }
  const plaintext = encoder.encode(JSON.stringify(passphrase))
  try {
    const ciphertext = await crypto.subtle.encrypt(encryptionParams(metadata, revision), key, plaintext)
    return { ...metadata, ciphertext }
  } finally {
    plaintext.fill(0)
  }
}

function discardPending(accountJid: string, revision: string): Promise<void> {
  return withRecord(accountJid, 'readwrite', (current, store) => {
    if (current?.pending !== revision) return
    if (current.enrollment) {
      store.put({ revision: current.revision, enrollment: current.enrollment } satisfies AccountRecord, accountJid)
    } else {
      store.delete(accountJid)
    }
  })
}

export async function enrollWebPasskey({ accountJid, fingerprint, passphrase, signal }: EnrollOptions): Promise<void> {
  return operation(async () => {
    checkSignal(signal)
    requireSupport()
    const bareJid = accountKey(accountJid)
    const keyFingerprint = fingerprintKey(fingerprint)
    const revision = base64url(randomBytes(32))
    await withRecord(bareJid, 'readwrite', (current, store) => {
      store.put({ ...current, pending: revision } satisfies AccountRecord, bareJid)
    }, signal)
    try {
      const enrollment = await createEnrollment({ accountJid: bareJid, fingerprint: keyFingerprint, passphrase, signal }, revision)
      await withRecord(bareJid, 'readwrite', (current, store) => {
        if (current?.pending !== revision) throw revoked()
        store.put({ revision, enrollment } satisfies AccountRecord, bareJid)
      }, signal)
    } catch (error) {
      await discardPending(bareJid, revision).catch(() => undefined)
      throw error
    }
  })
}

export async function unlockWebPasskey(options: UnlockOptions): Promise<string> {
  return (await unlockWebPasskeyWithRevision(options)).passphrase
}

export async function unlockWebPasskeyWithRevision({
  accountJid, fingerprint, signal,
}: UnlockOptions): Promise<{ passphrase: string; revision: string }> {
  return operation(async () => {
    checkSignal(signal)
    requireSupport()
    const bareJid = accountKey(accountJid)
    const keyFingerprint = fingerprintKey(fingerprint)
    const record = await readRecord(bareJid, signal)
    const enrollment = record?.enrollment
    if (!record?.revision || !enrollment) throw new WebPasskeyError('missing', 'No passkey is enrolled for this account.')
    if (!matchesLocation(enrollment, bareJid) || enrollment.fingerprint !== keyFingerprint) {
      throw new WebPasskeyError('mismatch', 'The passkey enrollment is for a different account, key, or origin.')
    }
    if (!validCredentialId(enrollment.credentialId) || !isBuffer(enrollment.userId, 32)
      || !isBuffer(enrollment.salt, 32) || !isBuffer(enrollment.iv, 12)
      || !isBuffer(enrollment.ciphertext) || enrollment.ciphertext.byteLength < 16) {
      throw new WebPasskeyError('failed', 'The stored passkey enrollment is invalid.')
    }
    const prf = await assertPrf(enrollment, signal)
    const key = await deriveKey(prf, enrollment.salt, 'decrypt')
    const plaintext = new Uint8Array(await crypto.subtle.decrypt(
      encryptionParams(enrollment, record.revision), key, enrollment.ciphertext,
    ))
    try {
      const current = await readRecord(bareJid, signal)
      checkSignal(signal)
      if (current?.revision !== record.revision || !current.enrollment) throw revoked()
      const passphrase: unknown = JSON.parse(decoder.decode(plaintext))
      if (typeof passphrase !== 'string') throw new WebPasskeyError('failed', 'The stored passphrase is invalid.')
      return { passphrase, revision: record.revision }
    } finally {
      plaintext.fill(0)
    }
  })
}

/** Checks whether an already-unlocked enrollment is still current after work by the caller. */
export async function isWebPasskeyRevisionCurrent(
  accountJid: string,
  revision: string,
  signal?: AbortSignal,
): Promise<boolean> {
  return operation(async () => {
    const bareJid = accountKey(accountJid)
    const record = await readRecord(bareJid, signal)
    checkSignal(signal)
    return record?.revision === revision && !!record.enrollment && matchesLocation(record.enrollment, bareJid)
  })
}

/** Clears this account's local enrollment and revokes any pending enrollment for the account. */
export async function removeWebPasskey(accountJid: string): Promise<void> {
  return operation(async () => {
    const bareJid = accountKey(accountJid)
    await withRecord(bareJid, 'readwrite', (_record, store) => {
      store.delete(bareJid)
    })
  })
}

/** Clears local passkey storage for every account and revokes pending enrollments. */
export async function removeAllWebPasskeys(): Promise<void> {
  return operation(async () => {
    await withRecord(undefined, 'readwrite', (_record, store) => {
      store.clear()
    })
  })
}
