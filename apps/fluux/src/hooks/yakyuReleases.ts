// @scope.file app.hooks.yakyu_releases
// @hash sha256:41b529c881654067
// Parses and compares Yakyu semantic versions (including -yakyu.N pre-release suffixes where stable outranks suffixed builds) and queries GitHub's latest release API with strict draft/prerelease/tag validation and normalized ReleaseCheckError keys.

const REPOSITORY = 'EvensonCalder/yakyu-chat'
const RELEASE_API = `https://api.github.com/repos/${REPOSITORY}/releases/latest`
const RELEASE_PAGE = `https://github.com/${REPOSITORY}/releases/tag/`
const VERSION = /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-yakyu\.(0|[1-9]\d*))?$/

function versionParts(version: string): number[] | null {
  const match = VERSION.exec(version)
  if (!match || match[0] !== version) return null
  const parts = match.slice(1, 4).map(Number)
  if (match[4] !== undefined) parts.push(Number(match[4]))
  return parts.every(Number.isSafeInteger) ? parts : null
}

function isNewer(installed: number[], published: number[]): boolean {
  const difference = published.slice(0, 3).findIndex((part, index) => part !== installed[index])
  return difference === -1
    ? (published[3] ?? Infinity) > (installed[3] ?? Infinity)
    : published[difference] > installed[difference]
}

export function isNewerYakyuVersion(installedVersion: string, releaseVersion: string): boolean {
  const installed = versionParts(installedVersion)
  const published = versionParts(releaseVersion)
  return !!installed && !!published && isNewer(installed, published)
}

export class ReleaseCheckError extends Error {
  constructor(readonly messageKey: 'update.errorNetwork' | 'update.errorGeneric') {
    super(messageKey)
  }
}

export async function checkYakyuRelease(installedVersion: string) {
  let response: Response
  try {
    response = await fetch(RELEASE_API, {
      headers: { Accept: 'application/vnd.github+json' },
      credentials: 'omit',
      signal: AbortSignal.timeout(10_000),
    })
  } catch {
    throw new ReleaseCheckError('update.errorNetwork')
  }
  if (response.status === 404) return { status: 'no-releases' } as const
  if (!response.ok) throw new ReleaseCheckError('update.errorGeneric')
  const release = await response.json() as {
    tag_name?: unknown
    body?: unknown
    draft?: unknown
    prerelease?: unknown
  } | null
  const tag = release?.tag_name
  if (typeof tag !== 'string' || release?.draft !== false || release?.prerelease !== false) {
    throw new ReleaseCheckError('update.errorGeneric')
  }
  const installed = versionParts(installedVersion)
  const published = versionParts(tag)
  if (!installed || !published) throw new ReleaseCheckError('update.errorGeneric')
  if (!isNewer(installed, published)) {
    return { status: 'up-to-date' } as const
  }
  return {
    status: 'available',
    version: tag.replace(/^v/, ''),
    releaseNotes: typeof release.body === 'string' ? release.body : null,
    releaseUrl: `${RELEASE_PAGE}${encodeURIComponent(tag)}`,
  } as const
}
