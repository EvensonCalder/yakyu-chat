import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { changelog } from './changelog'

const appPackageJsonPath = resolve(__dirname, '../../package.json')
const rootChangelogPath = resolve(__dirname, '../../../../CHANGELOG.md')

describe('in-app changelog sync', () => {
  const pkg = JSON.parse(readFileSync(appPackageJsonPath, 'utf8')) as { version: string }

  it('has the current app version as the top entry in changelog.ts', () => {
    expect(changelog.length).toBeGreaterThan(0)
    expect(changelog[0].version).toBe(pkg.version)
    expect(changelog[0].date).toMatch(/^\d{4}-\d{2}-\d{2}$/)
    expect(changelog[0].sections.length).toBeGreaterThan(0)
    for (const section of changelog[0].sections) {
      expect(section.items.length).toBeGreaterThan(0)
    }
  })

  it('has a matching heading in root CHANGELOG.md', () => {
    const markdown = readFileSync(rootChangelogPath, 'utf8')
    expect(markdown).toContain(`## [${pkg.version}]`)
  })
})
