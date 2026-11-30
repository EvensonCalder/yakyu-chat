import { describe, it, expect } from 'vitest'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { render } from '@testing-library/react'
import { AppIconMark } from './AppIconMark'

const variants = resolve(process.cwd(), 'src-tauri/icons/icon-variants')

describe('AppIconMark', () => {
  it.each(['plain', 'hollow'])('matches the %s application icon geometry', (variant) => {
    const source = readFileSync(resolve(variants, variant, 'icon-source.svg'), 'utf8')
    const icon = new DOMParser().parseFromString(source, 'image/svg+xml')
    const { container } = render(<AppIconMark />)
    const geometry = (root: ParentNode) => [...root.querySelectorAll('rect, path')].map(element => [
      element.localName,
      Object.fromEntries([...element.attributes].map(({ name, value }) => [name, value])),
    ])

    expect(geometry(container)).toHaveLength(5)
    expect(geometry(container)).toEqual(geometry(icon))
  })
})
