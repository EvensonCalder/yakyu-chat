import { describe, expect, it } from 'vitest'
import { readFileSync, readdirSync } from 'fs'
import { dirname, join, resolve } from 'path'
import { fileURLToPath } from 'url'

const src = resolve(dirname(fileURLToPath(import.meta.url)), '..')

function sourceFiles(directory: string): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name)
    if (entry.isDirectory()) return sourceFiles(path)
    return /\.(ts|tsx)$/.test(entry.name) && !/\.test\.(ts|tsx)$/.test(entry.name) ? [path] : []
  })
}

describe('theme-aware accent foregrounds', () => {
  it('never hard-codes white text on a theme accent fill', () => {
    const offenders: string[] = []
    for (const path of sourceFiles(src)) {
      const source = readFileSync(path, 'utf8')
      for (const match of source.matchAll(/(['"`])((?:\\.|(?!\1)[\s\S])*?)\1/g)) {
        const classList = match[2]
        if (/\bbg-fluux-brand\b/.test(classList) && /\btext-white\b/.test(classList)) {
          offenders.push(path.slice(src.length + 1))
        }
      }
    }
    expect(offenders).toEqual([])
  })

  it('restores semantic form colors over WebKit autofill', () => {
    const css = readFileSync(resolve(src, 'index.css'), 'utf8')
    const rule = css.match(/input:-webkit-autofill,[\s\S]*?\n\}/)?.[0] ?? ''
    expect(rule).toContain('-webkit-text-fill-color: var(--fluux-input-text)')
    expect(rule).toContain('0 0 0 1000px var(--fluux-input-bg) inset')
  })
})
