// @scope.file repo.packages.openpgp_plugin.vitest_config
// @hash sha256:438cc8548024bae1
// Vitest configuration for `@fluux/openpgp-plugin` running unit tests in `happy-dom` with `./src/test-setup.ts`.
// Aliases `@fluux/sdk` directly to workspace source so plugin tests run without a separate SDK build step.

import { defineConfig } from 'vitest/config'
import { resolve } from 'node:path'

const sdk = resolve(import.meta.dirname, '../fluux-sdk/src')
const sequoiaWasm = resolve(import.meta.dirname, '../sequoia-wasm/js/index.ts')

export default defineConfig({
  resolve: {
    // Resolve the SDK from source, like the app does, so the package tests need no SDK build.
    alias: [
      { find: /^@fluux\/sdk\/core$/, replacement: resolve(sdk, 'core/index.ts') },
      { find: /^@fluux\/sdk\/xmpp$/, replacement: resolve(sdk, 'xmpp/index.ts') },
      { find: /^@fluux\/sdk$/, replacement: sdk },
      { find: /^@fluux\/sequoia-wasm$/, replacement: sequoiaWasm },
    ],
  },
  test: {
    globals: true,
    environment: 'happy-dom',
    setupFiles: ['./src/test-setup.ts'],
    include: ['src/**/*.test.ts'],
    exclude: ['src/**/*.manual.test.ts', '**/node_modules/**'],
  },
})
