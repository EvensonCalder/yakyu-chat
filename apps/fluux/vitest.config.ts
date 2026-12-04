// @scope.file app_pkg.vitest_config
// @hash sha256:3fdb569f48ce2c3a
// @ref default app.anomaly.gate sha256:2ee313976c5d8146
// Run the app's tests with workspace source aliases, the shared build flags and bounded workers for DOM and crypto tests.
import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'
import { resolve } from 'node:path'
import { availableParallelism } from 'node:os'
import { resolveAnomalyGate } from './src/anomaly/gate.ts'

const appDir = import.meta.dirname

export default defineConfig({
  plugins: [react()],
  define: {
    // Same resolver as vite.config.ts, so the gate matrix has one definition.
    // Tests run as 'development', so the instrumentation is on unless a run
    // explicitly sets FLUUX_ANOMALY=0.
    __FLUUX_ANOMALY__: JSON.stringify(resolveAnomalyGate('development', process.env)),
    // Mirrors vite.config.ts. Any module reading a build-time constant is
    // untestable without these — the values themselves are irrelevant here.
    __APP_VERSION__: JSON.stringify('0.0.0-test'),
    __GIT_COMMIT__: JSON.stringify('testsha'),
  },
  resolve: {
    alias: {
      '@': resolve(appDir, 'src'),
      '@fluux/sdk': resolve(appDir, '../../packages/fluux-sdk/src'),
      '@fluux/omemo-plugin/devices': resolve(appDir, '../../packages/omemo-plugin/src/devices.ts'),
      '@fluux/omemo': resolve(appDir, '../../packages/omemo/src'),
      '@fluux/openpgp-plugin': resolve(appDir, '../../packages/openpgp-plugin/src'),
      '@fluux/sequoia-wasm': resolve(appDir, '../../packages/sequoia-wasm/js/index.ts'),
    },
  },
  test: {
    globals: true,
    // Default DOM environment. happy-dom is ~2x faster to construct than jsdom; tests that
    // need jsdom-specific behavior opt back in per-file with `// @vitest-environment jsdom`.
    environment: 'happy-dom',
    silent: true,
    // Leave CPU and memory headroom for crypto tests and concurrent development builds.
    maxWorkers: Math.min(2, Math.max(1, availableParallelism() - 1)),
    setupFiles: ['./src/test-setup.ts'],
    include: ['src/**/*.test.ts', 'src/**/*.test.tsx', 'scripts/**/*.test.ts'],
    exclude: ['src/**/*.manual.test.ts'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'html'],
      include: ['src/**/*.ts', 'src/**/*.tsx'],
      exclude: ['src/**/*.test.ts', 'src/**/*.test.tsx'],
    },
  },
})
