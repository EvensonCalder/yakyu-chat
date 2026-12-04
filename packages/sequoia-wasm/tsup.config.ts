import { defineConfig } from 'tsup'

export default defineConfig({
  entry: ['js/index.ts'],
  format: ['esm'],
  dts: true,
  clean: false,
  outDir: 'dist',
  external: [
    '../dist/wasm/sequoia_wasm.js',
    './wasm/sequoia_wasm.js',
    'node:fs/promises',
  ],
})
