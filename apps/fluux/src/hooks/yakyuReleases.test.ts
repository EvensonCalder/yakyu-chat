import { afterEach, describe, expect, it, vi } from 'vitest'
import { checkYakyuRelease } from './yakyuReleases'

function mockRelease(tag: string, fields: Partial<{ draft: boolean; prerelease: boolean }> = {}) {
  const fetch = vi.fn().mockResolvedValue(Response.json({
    tag_name: tag,
    body: 'Yakyu release notes',
    draft: false,
    prerelease: false,
    html_url: 'https://example.test/untrusted',
    ...fields,
  }))
  vi.stubGlobal('fetch', fetch)
  return fetch
}

afterEach(() => vi.unstubAllGlobals())

describe('checkYakyuRelease', () => {
  it('compares fork versions numerically and builds the official release URL', async () => {
    const fetch = mockRelease('v0.19.0-yakyu.10')
    await expect(checkYakyuRelease('0.19.0-yakyu.9')).resolves.toEqual({
      status: 'available',
      version: '0.19.0-yakyu.10',
      releaseNotes: 'Yakyu release notes',
      releaseUrl: 'https://github.com/EvensonCalder/yakyu-chat/releases/tag/v0.19.0-yakyu.10',
    })
    expect(fetch).toHaveBeenCalledWith('https://api.github.com/repos/EvensonCalder/yakyu-chat/releases/latest',
      expect.objectContaining({ credentials: 'omit', signal: expect.any(AbortSignal) }))
  })

  it.each([
    ['0.19.0-yakyu.7', 'v0.19.0-yakyu.7'],
    ['0.19.0-yakyu.10', 'v0.19.0-yakyu.7'],
    ['0.20.0-yakyu.1', 'v0.19.0-yakyu.30'],
    ['0.19.0', 'v0.19.0-yakyu.7'],
  ])('never offers %s an older or equal release %s', async (installed, tag) => {
    mockRelease(tag)
    await expect(checkYakyuRelease(installed)).resolves.toEqual({ status: 'up-to-date' })
  })

  it('lets an official stable release supersede the same-base fork suffix', async () => {
    mockRelease('v0.19.0')
    await expect(checkYakyuRelease('0.19.0-yakyu.7')).resolves.toMatchObject({ status: 'available' })
  })

  it.each([
    ['v0.19.0-yakyu.07', {}],
    ['v0.19.0-yakyu.8', { draft: true }],
    ['v0.19.0-yakyu.8', { prerelease: true }],
  ] as const)('rejects an unsuitable release %s with metadata %j', async (tag, fields) => {
    mockRelease(tag, fields)
    await expect(checkYakyuRelease('0.19.0-yakyu.7')).rejects.toMatchObject({ messageKey: 'update.errorGeneric' })
  })

  it('distinguishes a missing public release from network failure and rate limiting', async () => {
    const fetch = vi.fn().mockResolvedValueOnce(new Response(null, { status: 404 }))
      .mockRejectedValueOnce(new TypeError('network timeout'))
      .mockResolvedValueOnce(new Response(null, { status: 429 }))
    vi.stubGlobal('fetch', fetch)
    await expect(checkYakyuRelease('0.19.0-yakyu.7')).resolves.toEqual({ status: 'no-releases' })
    await expect(checkYakyuRelease('0.19.0-yakyu.7')).rejects.toMatchObject({ messageKey: 'update.errorNetwork' })
    await expect(checkYakyuRelease('0.19.0-yakyu.7')).rejects.toMatchObject({ messageKey: 'update.errorGeneric' })
  })
})
