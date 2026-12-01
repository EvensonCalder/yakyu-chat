import { beforeEach, describe, expect, it, vi } from 'vitest'

const { invoke } = vi.hoisted(() => ({ invoke: vi.fn() }))
vi.mock('@tauri-apps/api/core', () => ({ invoke }))

const pageGeneration = 42
const start = vi.fn()
const stop = vi.fn()
const generation = vi.fn()

describe('native proxy IPC contract (mocked native boundary)', () => {
  let adapterModule: typeof import('./tauriProxyAdapter')

  beforeEach(async () => {
    vi.resetModules()
    vi.resetAllMocks()
    adapterModule = await import('./tauriProxyAdapter')
    generation.mockResolvedValue(pageGeneration)
    stop.mockResolvedValue(undefined)
    invoke.mockImplementation((command, args) => {
      if (command === 'xmpp_proxy_page_generation') return generation()
      if (command === 'start_xmpp_proxy') return start(args)
      if (command === 'stop_xmpp_proxy') return stop(args)
      throw new Error(`Unexpected proxy command: ${command}`)
    })
  })

  it('preserves the endpoint and XMPP identity through the native boundary', async () => {
    const { tauriProxyAdapter } = adapterModule
    const url = 'ws://127.0.0.1:12345/session'
    start.mockResolvedValue({ url })
    const server = 'tls://chat.example.test:5223?domain=example.test'
    await expect(tauriProxyAdapter.startProxy(server)).resolves.toEqual({ url })
    expect(start).toHaveBeenCalledWith({ server, ownerId: tauriProxyAdapter.ownerId, pageGeneration })
  })

  it('propagates failure and permits a subsequent successful start', async () => {
    const { tauriProxyAdapter } = adapterModule
    const error = new Error('native startup failed')
    const url = 'ws://127.0.0.1:23456/session'
    start.mockRejectedValueOnce(error).mockResolvedValueOnce({ url })
    await expect(tauriProxyAdapter.startProxy('example.test')).rejects.toBe(error)
    await expect(tauriProxyAdapter.startProxy('example.test')).resolves.toEqual({ url })
    expect(generation).toHaveBeenCalledTimes(1)
  })

  it('awaits stop completion and surfaces stop failure', async () => {
    const { tauriProxyAdapter } = adapterModule
    let finish!: () => void
    stop.mockReturnValueOnce(new Promise<void>(resolve => { finish = resolve }))
    let stopped = false
    const pending = tauriProxyAdapter.stopProxy().then(() => { stopped = true })
    await vi.waitFor(() => {
      expect(stop).toHaveBeenCalledWith({ ownerId: tauriProxyAdapter.ownerId, pageGeneration })
    })
    expect(stopped).toBe(false)
    finish()
    await pending
    expect(stopped).toBe(true)
    stop.mockRejectedValueOnce(new Error('stop failed'))
    await expect(tauriProxyAdapter.stopProxy()).rejects.toThrow('stop failed')
  })

  it('gives two clients on the same server distinct owners and stops only the caller', async () => {
    const { createTauriProxyAdapter } = adapterModule
    const first = createTauriProxyAdapter()
    const second = createTauriProxyAdapter()
    const server = 'example.test'
    const firstUrl = 'ws://127.0.0.1:12345/first'
    const secondUrl = 'ws://127.0.0.1:23456/second'
    start.mockResolvedValueOnce({ url: firstUrl }).mockResolvedValueOnce({ url: secondUrl })

    expect(first.ownerId).not.toBe(second.ownerId)
    await expect(Promise.all([first.startProxy(server), second.startProxy(server)]))
      .resolves.toEqual([{ url: firstUrl }, { url: secondUrl }])
    expect(start).toHaveBeenCalledWith({ ownerId: first.ownerId, server, pageGeneration })
    expect(start).toHaveBeenCalledWith({ ownerId: second.ownerId, server, pageGeneration })
    await first.stopProxy()
    expect(stop).toHaveBeenCalledExactlyOnceWith({ ownerId: first.ownerId, pageGeneration })
    expect(generation).toHaveBeenCalledTimes(1)
  })

  it('fails without a page generation and never invokes an unscoped start or stop', async () => {
    const { tauriProxyAdapter } = adapterModule
    generation.mockRejectedValue(new Error('native generation unavailable'))
    await expect(tauriProxyAdapter.startProxy('example.test')).rejects.toThrow('generation unavailable')
    await expect(tauriProxyAdapter.stopProxy()).rejects.toThrow('generation unavailable')
    expect(start).not.toHaveBeenCalled()
    expect(stop).not.toHaveBeenCalled()
  })
})
