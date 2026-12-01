import { defineConfig, devices } from '@playwright/test'
import { requireLockedInstall } from './harness/installGuard'

requireLockedInstall()

export default defineConfig({
  testDir: '.',
  testMatch: 'accounts.live.ts',
  timeout: 120_000,
  workers: 1,
  expect: { timeout: 15_000 },
  reporter: 'list',
  use: { actionTimeout: 15_000, navigationTimeout: 20_000, baseURL: process.env.FLUUX_LIVE_APP },
  projects: [
    { name: 'Chromium', use: { ...devices['Desktop Chrome'], viewport: { width: 1280, height: 800 } } },
    { name: 'WebKit', use: { ...devices['Desktop Safari'], viewport: { width: 1280, height: 800 } } },
  ],
})
