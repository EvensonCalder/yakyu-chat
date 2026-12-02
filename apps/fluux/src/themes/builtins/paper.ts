// @scope.file app.themes.builtins.paper
// @hash sha256:ed99090254186af2
// Built-in Paper minimalist theme pairing high-contrast paper-and-ink light mode with neutral charcoal dark mode, crisp 1px structural borders, and monochrome accents. Sets `transparency: 'reduced'` to disable frosted glass surfaces and satisfy hairline contrast guards.
import type { ThemeDefinition } from '../types'

/**
 * Paper — minimalist high-contrast paper & ink (light) and neutral charcoal &
 * off-white (dark) theme with flat 1px structural dividers and zero glass blur.
 */
export const paperTheme: ThemeDefinition = {
  id: 'paper',
  name: 'Paper',
  author: 'Yakyu',
  version: '1.0.0',
  description: 'Minimalist high-contrast paper & charcoal theme with 1px dividers and zero glow',
  transparency: 'reduced',
  variables: {
    dark: {
      // Neutral charcoal ramp (surface hierarchy: bg-primary #141414 <= sidebar #181818 <= chat #1f1f1f)
      '--fluux-base-00': '#121212',
      '--fluux-base-05': '#141414',
      '--fluux-base-10': '#141414',
      '--fluux-base-20': '#181818',
      '--fluux-base-30': '#1f1f1f',
      '--fluux-base-40': '#272727',
      '--fluux-base-50': '#303030',
      '--fluux-base-60': '#525252',
      '--fluux-base-70': '#858585',
      '--fluux-base-80': '#a6a6a6',
      '--fluux-base-90': '#efefef',
      '--fluux-base-100': '#ffffff',

      // Monochrome ink accent (calm off-white pill with dark ink text, >11:1 AAA)
      '--fluux-accent-h': '0',
      '--fluux-accent-s': '0%',
      '--fluux-accent-l': '82%',

      // Neutral semantic text & encryption tokens (avoid Aurora periwinkle leakage)
      '--fluux-text-self': '#d4d4d8',
      '--fluux-text-faint': '#71717a',
      '--fluux-text-encryption': '#34d399',

      // Crisp 1px structural borders (clears hairline visibility contrast check)
      '--fluux-border-color': 'rgba(255, 255, 255, 0.16)',
      '--fluux-glass-border': 'rgba(255, 255, 255, 0.16)',

      // Explicit surfaces
      '--fluux-bg-primary': '#141414',
      '--fluux-bg-secondary': '#181818',
      '--fluux-sidebar-bg': '#181818',
      '--fluux-chat-bg': '#1f1f1f',
      '--fluux-bg-float': '#242424',
      '--fluux-input-bg': '#262626',
    },
    light: {
      // Crisp white canvas + soft #f7f7f7 sidebar + deep ink text
      '--fluux-base-00': '#ededed',
      '--fluux-base-05': '#f2f2f2',
      '--fluux-base-10': '#f2f2f2',
      '--fluux-base-20': '#f7f7f7',
      '--fluux-base-30': '#ffffff',
      '--fluux-base-40': '#efefef',
      '--fluux-base-50': '#e5e5e5',
      '--fluux-base-60': '#c2c2c2',
      '--fluux-base-70': '#757575',
      '--fluux-base-80': '#555555',
      '--fluux-base-90': '#161616',
      '--fluux-base-100': '#000000',

      // Monochrome black-ink accent (white text on dark button)
      '--fluux-accent-h': '0',
      '--fluux-accent-s': '0%',
      '--fluux-accent-l': '13%',

      // Neutral semantic text & encryption tokens (avoid Aurora periwinkle leakage)
      '--fluux-text-self': '#27272a',
      '--fluux-text-faint': '#71717a',
      '--fluux-text-encryption': '#059669',

      // Crisp 1px hairlines clearing light-mode contrast guard (>= 1.5:1)
      '--fluux-border-color': 'rgba(0, 0, 0, 0.22)',
      '--fluux-glass-border': 'rgba(0, 0, 0, 0.18)',

      // Explicit surfaces
      '--fluux-bg-primary': '#f2f2f2',
      '--fluux-bg-secondary': '#f7f7f7',
      '--fluux-sidebar-bg': '#f7f7f7',
      '--fluux-chat-bg': '#ffffff',
      '--fluux-bg-float': '#ffffff',
      '--fluux-input-bg': '#f7f7f7',
    },
  },
  swatches: {
    dark: ['#141414', '#181818', '#1f1f1f', '#d1d1d1'],
    light: ['#f2f2f2', '#f7f7f7', '#ffffff', '#212121'],
  },
}
