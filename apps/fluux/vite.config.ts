// @scope.file app_pkg.vite_config
// @hash sha256:2c661d81a83f278f
// @ref default app.anomaly.gate sha256:2ee313976c5d8146
// Vite build configuration wiring React Compiler, LightningCSS (preserving native `:dir()`), PWA `injectManifest` exclusions, source-aliased monorepo SDK/E2EE packages, SCRAM-SHA-1 polyfills, and manual vendor chunk splitting.
// Supports `FLUUX_E2E_BUILD=1` bundled demo builds while stripping demo assets and auditing anomaly gates in production.

import { defineConfig } from 'vite'
import { reactCompilerOptions } from './scripts/reactCompilerOptions.ts'
import react from '@vitejs/plugin-react'
import babel from '@rolldown/plugin-babel'
import { VitePWA } from 'vite-plugin-pwa'
import { execFileSync } from 'node:child_process'
import { readFileSync, rmSync } from 'node:fs'
import { resolve } from 'node:path'
import { createRequire } from 'node:module'
import { resolveAnomalyGate } from './src/anomaly/gate.ts'
import { anomalyBuildAudit } from './scripts/anomalyBuildAudit.ts'

// Resolve packages via Node's module resolution (walks up parent dirs) instead of
// a hardcoded ../../node_modules path. The latter assumes apps/fluux sits directly
// under the repo root and breaks in git worktrees (apps/fluux lives under
// .claude/worktrees/<name>/), where ../../node_modules does not exist.
const appDir = import.meta.dirname
const localRequire = createRequire(import.meta.url)
const viteRequire = createRequire(localRequire.resolve('vite/package.json'))
const { Features: cssFeatures } = viteRequire('lightningcss')

// Get git commit hash at build time
function getGitCommit(): string {
  try {
    return execFileSync('git', ['rev-parse', '--short', 'HEAD'], {
      cwd: appDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim()
  } catch {
    return 'unknown'
  }
}

// Get version from package.json
function getVersion(): string {
  try {
    const pkg = JSON.parse(readFileSync(resolve(appDir, 'package.json'), 'utf-8'))
    return pkg.version || '0.0.0'
  } catch {
    return '0.0.0'
  }
}

const gitCommit = getGitCommit()
const appVersion = getVersion()

/**
 * `npm run build:e2e` sets this. It produces a BUNDLED demo that keeps development
 * semantics — `import.meta.env.DEV` stays true, so the harness seams the Playwright
 * suites depend on (`__fluuxGetVirtOffset`, `__fluuxTriggerLoadOlder`,
 * `__fluuxScrollShadow`) are still installed. The dev server serves the same app as
 * hundreds of separate ES modules, which WebKitGTK re-parses in every fresh browser
 * context; a bundle is one request's worth of work instead.
 *
 * An env var rather than `--mode`, because reading the mode means wrapping the whole
 * config in a function and reindenting 150 lines of unrelated code.
 */
const isE2EBuild = process.env.FLUUX_E2E_BUILD === '1'

export default defineConfig(({ mode }) => ({
  base: './',
  css: {
    lightningcss: {
      // The language-based fallback cannot represent each message's dir="auto".
      // Preserve native direction matching in both production and E2E builds.
      exclude: cssFeatures.DirSelector,
    },
  },
  plugins: [
    react(),
    babel({
      plugins: [['babel-plugin-react-compiler', reactCompilerOptions]],
    }),
    // Remove demo assets (public/demo/, demo.html) from production builds. The e2e
    // build exists precisely to serve the demo, so it opts out.
    {
      name: 'strip-demo',
      apply: 'build',
      closeBundle() {
        if (isE2EBuild) return
        const dist = resolve(appDir, 'dist')
        rmSync(resolve(dist, 'demo'), { recursive: true, force: true })
        rmSync(resolve(dist, 'demo.html'), { force: true })
      },
    },
    VitePWA({
      registerType: 'autoUpdate',
      // Don't auto-inject registration - we'll do it manually to skip in Tauri
      injectRegister: false,
      // Use injectManifest strategy for custom service worker with push notification support
      strategies: 'injectManifest',
      srcDir: 'src',
      filename: 'sw.ts',
      includeAssets: ['favicon.ico', 'favicon.png', 'apple-touch-icon.png', 'logo.png'],
      manifest: {
        name: 'Yakyu Chat',
        short_name: 'Yakyu',
        description: 'Minimalist, standards-compliant XMPP chat client',
        theme_color: '#181818',
        background_color: '#141414',
        display: 'standalone',
        scope: './',
        start_url: './',
        orientation: 'portrait-primary',
        categories: ['communication', 'social'],
        icons: [
          {
            src: 'icon-192.png',
            sizes: '192x192',
            type: 'image/png',
          },
          {
            src: 'icon-512.png',
            sizes: '512x512',
            type: 'image/png',
          },
          {
            src: 'icon-192-maskable.png',
            sizes: '192x192',
            type: 'image/png',
            purpose: 'maskable',
          },
          {
            src: 'icon-512-maskable.png',
            sizes: '512x512',
            type: 'image/png',
            purpose: 'maskable',
          },
        ],
      },
      injectManifest: {
        buildPlugins: {
          vite: [{
            name: 'yakyu-single-file-service-worker',
            config(config) {
              const output = config.build?.rollupOptions?.output
              if (output && !Array.isArray(output) && output.inlineDynamicImports === true) {
                delete output.inlineDynamicImports
                output.codeSplitting = false
              }
            },
          }],
        },
        // Cache app shell and core assets — exclude demo files and large
        // lazy-loaded chunks (syntax grammars, extra locales, BIP39 wordlists)
        // so first-time SW installation & Web Push activation finish quickly.
        globPatterns: ['**/*.{js,css,html,ico,png,svg,woff,woff2}', 'assets/page-[0-9]-*.webp', 'assets/emotion-poster-*.webp'],
        maximumFileSizeToCacheInBytes: 2.5 * 1024 * 1024,
        globIgnores: [
          'demo/**',
          'demo.html',
          '**/emoji-search-*.json',
          'assets/bip39-*.js',
          'assets/{bash,c,cpp,css,elixir,erlang,go,haskell,html,java,javascript,json,jsx,kotlin,lua,markdown,php,python,ruby,rust,shell,shellscript,sql,swift,toml,tsx,typescript,wasm,xml,yaml,zig,engine-oniguruma}-*.js',
          'assets/{ar,be,bg,ca,cs,da,de,el,es,et,fi,fr,ga,he,hr,hu,is,it,ko,lt,lv,mt,nb,nl,pl,pt,ro,ru,sk,sl,sv,uk}-*.js',
        ],
      },
    }),
    // Asserts the anomaly tree is present exactly where the gate says it should be.
    anomalyBuildAudit(resolveAnomalyGate(mode, process.env)),
  ],
  resolve: {
    alias: {
      '@': '/src',
      // Alias SDK to source for chunk splitting (allows manualChunks to split core vs react)
      '@fluux/sdk': resolve(appDir, '../../packages/fluux-sdk/src'),
      // Resolved from source like the SDK; no build step.
      '@fluux/omemo-plugin/devices': resolve(appDir, '../../packages/omemo-plugin/src/devices.ts'),
      '@fluux/omemo': resolve(appDir, '../../packages/omemo/src'),
      '@fluux/openpgp-plugin': resolve(appDir, '../../packages/openpgp-plugin/src'),
      '@fluux/sequoia-wasm': resolve(appDir, '../../packages/sequoia-wasm/js/index.ts'),
      // Override @xmpp/client's browser field which excludes SCRAM-SHA-1 from browser builds.
      // The sasl-scram-sha-1 package uses create-hash/create-hmac (browserify-era crypto)
      // which need buffer and stream polyfills. Without this, servers that only offer
      // SCRAM-SHA-1 (no PLAIN) cannot authenticate.
      '@xmpp/sasl-scram-sha-1': localRequire.resolve('@xmpp/sasl-scram-sha-1'),
      // Node.js polyfills needed by SCRAM-SHA-1's crypto dependencies (cipher-base, safe-buffer)
      buffer: 'buffer/',
      stream: 'stream-browserify',
    },
    // Force single instance of @xmpp/xml to fix instanceof checks in iqCallee
    // See: https://github.com/xmppjs/xmpp.js/issues/1108
    dedupe: ['@xmpp/xml', 'ltx'],
  },
  define: {
    global: 'globalThis',
    'process.env': '{}',
    'process.version': '"v18.0.0"',
    // Shim process properties needed by SCRAM-SHA-1 crypto deps (stream-browserify, safe-buffer).
    // process.nextTick is shimmed via global injection in index.html since define only supports literals.
    'process.browser': 'true',
    'process.stdout': 'null',
    'process.stderr': 'null',
    // Inject version info at build time
    __APP_VERSION__: JSON.stringify(appVersion),
    __GIT_COMMIT__: JSON.stringify(gitCommit),
    // Anomaly instrumentation gate. A build-time literal, so the guarded tree is
    // dead-code eliminated in release. See src/anomaly/gate.ts for the matrix.
    __FLUUX_ANOMALY__: JSON.stringify(resolveAnomalyGate(mode, process.env)),
  },
  optimizeDeps: {
    exclude: ['@fluux/sdk', '@fluux/openpgp-plugin', '@fluux/omemo-plugin', '@fluux/sequoia-wasm'], // Don't pre-bundle local SDK so changes are picked up
  },
  worker: {
    // Module worker output is required so `src/core-bridge/worker.ts` can code-split
    // `import.meta.glob('./pkg/yakyu_core_wasm.js')` when `yakyu-core-wasm` is bundled.
    format: 'es',
  },
  build: {
    modulePreload: false,
    rolldownOptions: {
      input: isE2EBuild
        ? {
            main: resolve(appDir, 'index.html'),
            demo: resolve(appDir, 'demo.html'),
          }
        : {
            main: resolve(appDir, 'index.html'),
          },
      onwarn(warning, warn) {
        // Suppress warnings about Node.js modules being externalized for browser compatibility
        // These come from @xmpp/resolve (DNS for SRV lookups) and SCRAM-SHA-1 crypto deps
        if (warning.message?.includes('externalized for browser compatibility')) {
          return
        }
        warn(warning)
      },
      output: {
        // The demo's render-attribution probe identifies components by name.
        keepNames: isE2EBuild,
        codeSplitting: {
          groups: [
            // Vite's preload helper on its own: `src/boot.ts` uses it before
            // native storage is ready, so it must not load a chunk whose
            // modules read localStorage when evaluated.
            { name: 'vite-preload', test: /vite\/preload-helper/, priority: 30 },
            // SDK chunks (source paths only, not node_modules)
            // SDK Core first (higher priority) so react layer doesn't pull in core deps
            { name: 'sdk-core', test: /fluux-sdk\/src\/(core|stores|types|utils|bindings)\//, priority: 20 },
            // SDK React layer (provider, hooks - depends on React + stores)
            { name: 'sdk-react', test: /fluux-sdk\/src\/(provider|hooks|react)\//, priority: 15 },
            // Vendor chunks - all from node_modules
            // React core (very stable, good for long-term caching)
            { name: 'vendor-react', test: /node_modules\/(react|react-dom)\//, priority: 20 },
            // Zustand + use-sync-external-store (React state management)
            { name: 'vendor-zustand', test: /node_modules\/(zustand|use-sync-external-store)\//, priority: 18 },
            // XMPP protocol libraries
            { name: 'vendor-xmpp', test: /node_modules\/(@xmpp|ltx)\//, priority: 18 },
            // Date formatting
            { name: 'vendor-date-fns', test: /node_modules\/date-fns\//, priority: 18 },
            // Tauri plugins
            { name: 'vendor-tauri', test: /node_modules\/@tauri-apps\//, priority: 18 },
            // i18next core (no React dependency)
            { name: 'vendor-i18n', test: /node_modules\/(i18next|i18next-browser-languagedetector)\//, priority: 16 },
            // react-i18next (depends on React + i18next)
            { name: 'vendor-react-i18n', test: /node_modules\/react-i18next\//, priority: 16 },
            // XState (state machine library)
            { name: 'vendor-xstate', test: /node_modules\/xstate\//, priority: 16 },
            // Icons
            { name: 'vendor-icons', test: /node_modules\/lucide-react\//, priority: 16 },
            // Builtin themes (CSS variable definitions)
            { name: 'themes', test: /themes\/builtins\//, priority: 10 },
          ],
        },
      },
    },
  },
}))
