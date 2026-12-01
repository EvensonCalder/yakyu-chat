/**
 * registerE2EEPlugins error surfacing: a failed registration must land in
 * `encryptionSettingsStore.registrationError` as a typed (kind, code) pair
 * so the settings UI can explain the failure immediately — most notably
 * `pep-unsupported` on servers without PEP (issue #414).
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { buildScopedStorageKey, E2EEPluginError } from '@fluux/sdk'
import type { XMPPClient } from '@fluux/sdk/core'
import { setSecurityAccount } from '@/accounts/securityAccount'
import { getOpenPGPTrustView, setOpenPGPTrustView, type OpenPGPTrustView } from './openpgpTrustView'
import { registerE2EEPlugins, unregisterE2EEPlugins } from './registerPlugins'
import { rehydrateEncryptionSettings, useEncryptionSettingsStore } from '@/stores/encryptionSettingsStore'

// Force the desktop path: no dynamic IndexedDB/openpgp.js imports, and the
// SequoiaPgpPlugin constructor is stubbed below.
// The desktop build registers the keychain-backed plugin.
import { setPlatformForTesting } from '@/platform'
setPlatformForTesting({ shell: 'desktop', os: 'macos' })
vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn() }))
import { SequoiaPgpPlugin } from '@fluux/openpgp-plugin'
vi.mock('@fluux/openpgp-plugin', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@fluux/openpgp-plugin')>()),
  SequoiaPgpPlugin: vi.fn(function SequoiaPgpPluginMock() {
    return {}
  }),
}))

const webBackend = vi.hoisted(() => ({ open: vi.fn().mockResolvedValue(undefined) }))
vi.mock('./IndexedDBStorageBackend', () => ({
  IndexedDBStorageBackend: vi.fn(function IndexedDBStorageBackendMock() {
    return webBackend
  }),
}))
import { IndexedDBStorageBackend } from './IndexedDBStorageBackend'
vi.mock('@fluux/openpgp-plugin/web', () => ({
  WebOpenPGPPlugin: vi.fn(function WebOpenPGPPluginMock() {
    return { web: true }
  }),
}))
import { WebOpenPGPPlugin } from '@fluux/openpgp-plugin/web'
import { LocalStorageStorageBackend } from './LocalStorageStorageBackend'

type Logger = ReturnType<NonNullable<XMPPClient['e2ee']>['getDiagnosticLogger']>

function makeClient(register: () => Promise<void>, logger: Logger = {
  info: vi.fn(), debug: vi.fn(), warn: vi.fn(), error: message => console.error(message),
}): XMPPClient {
  return {
    e2ee: {
      getPlugin: () => null,
      register,
      getDiagnosticLogger: () => logger,
      getAccountJid: () => 'me@example.com',
      setForcedPlaintext: vi.fn(),
    },
    setE2EEStorageBackend: vi.fn(),
  } as unknown as XMPPClient
}

describe('registerE2EEPlugins failure surfacing', () => {
  let errorSpy: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    useEncryptionSettingsStore.setState({
      openpgpEnabled: true,
      pluginRegisteredAt: 0,
      registrationError: null,
    })
    // The catch path intentionally logs — keep test output pristine.
    errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
  })

  afterEach(() => {
    errorSpy.mockRestore()
  })

  it('stores kind + code from an E2EEPluginError (pep-unsupported)', async () => {
    const client = makeClient(() =>
      Promise.reject(
        new E2EEPluginError(
          'permanent',
          'pep-unsupported',
          'account JID does not advertise PEP (XEP-0163)',
        ),
      ),
    )

    await registerE2EEPlugins(client)

    expect(useEncryptionSettingsStore.getState().registrationError).toEqual({
      kind: 'permanent',
      code: 'pep-unsupported',
    })
    expect(errorSpy).toHaveBeenCalled()
  })

  it('classifies non-plugin errors into a typed code', async () => {
    const client = makeClient(() => Promise.reject(new Error('request timed out')))

    await registerE2EEPlugins(client)

    expect(useEncryptionSettingsStore.getState().registrationError).toEqual({
      kind: 'transient',
      code: 'timeout',
    })
  })

  it('clears a previous failure when registration succeeds', async () => {
    useEncryptionSettingsStore
      .getState()
      .notifyPluginRegistrationFailed({ kind: 'permanent', code: 'pep-unsupported' })
    const client = makeClient(() => Promise.resolve())

    await registerE2EEPlugins(client)

    const state = useEncryptionSettingsStore.getState()
    expect(state.registrationError).toBeNull()
    expect(state.pluginRegisteredAt).toBe(1)
  })

  it('logs a diagnostic when called before the manager is ready', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    try {
      await registerE2EEPlugins({ e2ee: null } as unknown as XMPPClient)
      expect(warn).toHaveBeenCalledExactlyOnceWith('[Fluux] Cannot register OpenPGP: E2EE manager is not ready')
      expect(useEncryptionSettingsStore.getState().pluginRegisteredAt).toBe(0)
      expect(useEncryptionSettingsStore.getState().registrationError).toBeNull()
    } finally {
      warn.mockRestore()
    }
  })

  it('shares a pending registration for the same manager', async () => {
    let release!: () => void
    const register = vi.fn(() => new Promise<void>(resolve => { release = resolve }))
    const client = makeClient(register)
    const first = registerE2EEPlugins(client)
    const second = registerE2EEPlugins(client)
    await vi.waitFor(() => expect(register).toHaveBeenCalledTimes(1))
    release()
    await Promise.all([first, second])
    expect(useEncryptionSettingsStore.getState().pluginRegisteredAt).toBe(1)
  })

  it('cancels an initializing plugin when disabled and retries after re-enable', async () => {
    let release!: () => void
    const firstInit = new Promise<void>((resolve) => { release = resolve })
    const register = vi.fn(() => Promise.resolve()).mockReturnValueOnce(firstInit)
    const unregister = vi.fn().mockResolvedValue(undefined)
    const client = makeClient(register)
    client.e2ee!.unregister = unregister

    const first = registerE2EEPlugins(client)
    await vi.waitFor(() => expect(register).toHaveBeenCalledOnce())
    useEncryptionSettingsStore.getState().setOpenpgpEnabled(false)
    await unregisterE2EEPlugins(client)
    expect(unregister).toHaveBeenCalledExactlyOnceWith('openpgp')

    useEncryptionSettingsStore.getState().setOpenpgpEnabled(true)
    const second = registerE2EEPlugins(client)
    release()
    await Promise.all([first, second])

    expect(register).toHaveBeenCalledTimes(2)
    expect(useEncryptionSettingsStore.getState().pluginRegisteredAt).toBe(1)
  })
})

describe('registerE2EEPlugins engine', () => {
  afterEach(() => {
    setPlatformForTesting({ shell: 'desktop', os: 'macos' })
  })

  it('registers the native engine on iOS, as on desktop, with storage that survives a restart', async () => {
    setPlatformForTesting({ shell: 'mobile', os: 'ios' })
    useEncryptionSettingsStore.setState({ openpgpEnabled: true, pluginRegisteredAt: 0, registrationError: null })
    vi.mocked(SequoiaPgpPlugin).mockClear()
    const register = vi.fn().mockResolvedValue(undefined)
    const client = makeClient(register)

    await registerE2EEPlugins(client)

    expect(SequoiaPgpPlugin).toHaveBeenCalledTimes(1)
    expect(register).toHaveBeenCalledTimes(1)
    // The plugin's trust decisions go to a per-account store kept by the app, set before it registers.
    expect(client.setE2EEStorageBackend).toHaveBeenCalledWith(expect.any(LocalStorageStorageBackend), 'openpgp')
    expect(vi.mocked(client.setE2EEStorageBackend).mock.invocationCallOrder[0])
      .toBeLessThan(register.mock.invocationCallOrder[0])
  })
})


describe('OpenPGP registration diagnostics', () => {
  const logger = { info: vi.fn(), debug: vi.fn(), warn: vi.fn(), error: vi.fn() }
  beforeEach(() => {
    vi.clearAllMocks()
    useEncryptionSettingsStore.setState({ openpgpEnabled: true, pluginRegisteredAt: 0, registrationError: null })
  })
  afterEach(() => vi.restoreAllMocks())

  it('names initialization while it is pending, then records completion and duration', async () => {
    let finish!: () => void
    let now = 1000
    vi.spyOn(performance, 'now').mockImplementation(() => now)
    const register = vi.fn(() => new Promise<void>(resolve => { finish = resolve }))
    const operation = registerE2EEPlugins(makeClient(register, logger))
    await vi.waitFor(() => expect(register).toHaveBeenCalled())
    expect(logger.info).toHaveBeenCalledWith('OpenPGP registration: state=started phase=initialize-native elapsedMs=0')
    expect(logger.info.mock.calls.some(([line]) => line.includes('state=ready'))).toBe(false)
    now = 1250; finish(); await operation
    expect(logger.info).toHaveBeenCalledWith('OpenPGP registration: state=ready phase=complete elapsedMs=250')
    expect(useEncryptionSettingsStore.getState().pluginRegisteredAt).toBe(1)
  })

  it('records a typed terminal failure without the exception payload', async () => {
    const privateDetail = 'synthetic secret payload must stay out of diagnostics'
    const client = makeClient(async () => { throw new E2EEPluginError('transient', 'timeout', privateDetail) }, logger)
    await registerE2EEPlugins(client)
    expect(logger.error).toHaveBeenCalledWith(expect.stringMatching(/^OpenPGP registration: state=failed phase=initialize-native elapsedMs=\d+ kind=transient code=timeout$/))
    expect(JSON.stringify(logger.error.mock.calls)).not.toContain(privateDetail)
    expect(useEncryptionSettingsStore.getState().registrationError).toEqual({ kind: 'transient', code: 'timeout' })
  })
})

describe('registerE2EEPlugins web branch', () => {
  afterEach(() => {
    setPlatformForTesting({ shell: 'desktop', os: 'macos' })
  })

  it('opens the IndexedDB backend for the account, hands it to the client, then registers the web plugin', async () => {
    setPlatformForTesting({ shell: 'web', os: 'linux' })
    useEncryptionSettingsStore.setState({ openpgpEnabled: true, pluginRegisteredAt: 0, registrationError: null })
    vi.mocked(SequoiaPgpPlugin).mockClear()
    vi.mocked(WebOpenPGPPlugin).mockClear()
    vi.mocked(IndexedDBStorageBackend).mockClear()
    webBackend.open.mockClear()
    const register = vi.fn().mockResolvedValue(undefined)
    const client = makeClient(register)
    const setBackend = vi.fn()
    ;(client as unknown as { setE2EEStorageBackend: typeof setBackend }).setE2EEStorageBackend = setBackend

    await registerE2EEPlugins(client)

    expect(SequoiaPgpPlugin).not.toHaveBeenCalled()
    expect(IndexedDBStorageBackend).toHaveBeenCalledWith('me@example.com')
    expect(webBackend.open).toHaveBeenCalledTimes(1)
    expect(setBackend).toHaveBeenCalledWith(webBackend)
    expect(WebOpenPGPPlugin).toHaveBeenCalledTimes(1)
    expect(register).toHaveBeenCalledWith(expect.objectContaining({ web: true }), expect.any(Function))
    expect(useEncryptionSettingsStore.getState().pluginRegisteredAt).toBe(1)
  })
})

describe('unregisterE2EEPlugins', () => {
  function clientWith(plugin: unknown, unregister: () => Promise<void>): XMPPClient {
    return { e2ee: { getPlugin: () => plugin, unregister } } as unknown as XMPPClient
  }

  it('does nothing without a manager', async () => {
    await expect(unregisterE2EEPlugins({ e2ee: null } as unknown as XMPPClient)).resolves.toBeUndefined()
  })

  it('does nothing when OpenPGP is not registered', async () => {
    const unregister = vi.fn()
    await unregisterE2EEPlugins(clientWith(null, unregister))
    expect(unregister).not.toHaveBeenCalled()
  })

  it('unregisters the openpgp plugin once', async () => {
    const unregister = vi.fn().mockResolvedValue(undefined)
    await unregisterE2EEPlugins(clientWith({}, unregister))
    expect(unregister).toHaveBeenCalledExactlyOnceWith('openpgp')
  })

  it('logs and swallows an unregistration failure', async () => {
    const error = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      await expect(
        unregisterE2EEPlugins(clientWith({}, () => Promise.reject(new Error('boom')))),
      ).resolves.toBeUndefined()
      expect(error).toHaveBeenCalledWith('[Fluux] E2EE plugin unregistration failed:', expect.any(Error))
    } finally {
      error.mockRestore()
    }
  })
})

describe('registerE2EEPlugins multi-account and first-login ordering', () => {
  const ALICE = 'alice@example.test'
  const BOB = 'bob@example.test'
  let errorSpy: ReturnType<typeof vi.spyOn>

  function makeAccountClient(
    accountJid: string,
    registerBehavior?: (plugin: unknown) => Promise<void>,
  ) {
    let registered: OpenPGPTrustView | null = null
    const trustView: OpenPGPTrustView = {
      getTrustState: () => ({ status: 'sealed' }),
      getOwnKeyConflict: () => null,
      getKeyDecisions: () => ({}),
      subscribeTrustView: () => () => {},
    }
    const logger: Logger = {
      info: vi.fn(), debug: vi.fn(), warn: vi.fn(), error: vi.fn(),
    }
    const client = {
      e2ee: {
        getPlugin: () => registered,
        register: vi.fn(async (plugin: unknown) => {
          if (registerBehavior) await registerBehavior(plugin)
          registered = trustView
        }),
        onConversationSecurityChanged: () => () => {},
        getDiagnosticLogger: () => logger,
        getAccountJid: () => accountJid,
        setForcedPlaintext: vi.fn(),
      },
      setE2EEStorageBackend: vi.fn(),
    } as unknown as XMPPClient
    return { client, trustView }
  }

  beforeEach(() => {
    localStorage.clear()
    setSecurityAccount(undefined)
    setOpenPGPTrustView(null)
    useEncryptionSettingsStore.setState({
      openpgpEnabled: false,
      pluginRegisteredAt: 0,
      pluginRegisteredAtByAccount: {},
      registrationError: null,
      registrationErrorByAccount: {},
    })
    errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
  })

  afterEach(() => {
    setSecurityAccount(undefined)
    setOpenPGPTrustView(null)
    errorSpy.mockRestore()
  })

  it('records background registration readiness and error state until that account becomes foreground', async () => {
    localStorage.setItem(buildScopedStorageKey('fluux-e2ee-openpgp-enabled', ALICE), '0')
    localStorage.setItem(buildScopedStorageKey('fluux-e2ee-openpgp-enabled', BOB), '1')
    setSecurityAccount(ALICE)
    rehydrateEncryptionSettings({ pluginRegistered: false })

    const bob = makeAccountClient(BOB)
    await registerE2EEPlugins(bob.client)

    // Foreground Alice is unaffected while Bob registered in the background.
    expect(useEncryptionSettingsStore.getState().pluginRegisteredAt).toBe(0)
    expect(getOpenPGPTrustView()).toBeNull()

    // Switching foreground to Bob immediately reflects Bob's completed registration.
    setSecurityAccount(BOB)
    rehydrateEncryptionSettings({ pluginRegistered: Boolean(bob.client.e2ee?.getPlugin('openpgp')) })
    expect(useEncryptionSettingsStore.getState().pluginRegisteredAt).toBeGreaterThan(0)
    expect(useEncryptionSettingsStore.getState().registrationError).toBeNull()
  })

  it('preserves a background registration error and surfaces it when that account becomes foreground', async () => {
    localStorage.setItem(buildScopedStorageKey('fluux-e2ee-openpgp-enabled', ALICE), '1')
    localStorage.setItem(buildScopedStorageKey('fluux-e2ee-openpgp-enabled', BOB), '1')
    setSecurityAccount(ALICE)
    rehydrateEncryptionSettings({ pluginRegistered: false })

    const bob = makeAccountClient(BOB, async () => {
      throw new E2EEPluginError('permanent', 'pep-unsupported', 'PEP unsupported')
    })
    await registerE2EEPlugins(bob.client)
    expect(useEncryptionSettingsStore.getState().registrationError).toBeNull()

    setSecurityAccount(BOB)
    rehydrateEncryptionSettings({ pluginRegistered: Boolean(bob.client.e2ee?.getPlugin('openpgp')) })
    expect(useEncryptionSettingsStore.getState().pluginRegisteredAt).toBe(0)
    expect(useEncryptionSettingsStore.getState().registrationError).toEqual({
      kind: 'permanent',
      code: 'pep-unsupported',
    })
  })

  it('binds trust view and registration state when first-login e2ee:manager-ready finishes before securityAccount is bound', async () => {
    localStorage.setItem(buildScopedStorageKey('fluux-e2ee-openpgp-enabled', ALICE), '1')
    setSecurityAccount(null)

    const alice = makeAccountClient(ALICE)
    await registerE2EEPlugins(alice.client)

    // Still on draft scope — trust view stays unbound until Alice is foreground.
    expect(getOpenPGPTrustView()).toBeNull()

    // Once foreground binds to Alice, re-invoking registerE2EEPlugins or rehydrating binds both.
    setSecurityAccount(ALICE)
    rehydrateEncryptionSettings({ pluginRegistered: Boolean(alice.client.e2ee?.getPlugin('openpgp')) })
    await registerE2EEPlugins(alice.client)
    expect(getOpenPGPTrustView()).toBe(alice.trustView)
    expect(useEncryptionSettingsStore.getState().pluginRegisteredAt).toBeGreaterThan(0)
  })

  it('binds trust view and registration state when securityAccount becomes foreground while registration is in flight', async () => {
    localStorage.setItem(buildScopedStorageKey('fluux-e2ee-openpgp-enabled', ALICE), '1')
    setSecurityAccount(null)

    let release!: () => void
    const alice = makeAccountClient(ALICE, () => new Promise<void>((resolve) => { release = resolve }))
    const pending = registerE2EEPlugins(alice.client)
    await vi.waitFor(() => expect(release).toBeDefined())

    setSecurityAccount(ALICE)
    rehydrateEncryptionSettings({ pluginRegistered: false })
    expect(useEncryptionSettingsStore.getState().pluginRegisteredAt).toBe(0)

    release()
    await pending

    expect(getOpenPGPTrustView()).toBe(alice.trustView)
    expect(useEncryptionSettingsStore.getState().pluginRegisteredAt).toBe(1)
  })
})
