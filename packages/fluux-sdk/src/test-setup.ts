// @scope.file sdk.test_setup
// @hash sha256:e3eacb8dc19b9cc1
// @ref default sdk.utils.idb_connection sha256:ba47f2044ac1870f
// Configure global Vitest mocks for fluux-sdk tests: fail-closed global.fetch to block real network/XEP-0156 discovery calls, silenced console methods, and disabled IndexedDB blocked-open timeout under fake timers.

/**
 * Global test setup file for Vitest.
 *
 * This file is loaded before each test file and sets up global mocks.
 */

import { vi } from 'vitest'
import { _setBlockedOpenTimeoutForTesting } from './utils/idbConnection'

// Mock global fetch to prevent real network calls in tests
// This prevents XEP-0156 WebSocket discovery from making actual HTTP requests
const mockFetch = () =>
  Promise.reject(new Error('Test mock: Network request not allowed'))

global.fetch = mockFetch as typeof fetch

// Silence console output in tests to reduce noise
// This silences expected debug output like FLUUX debug utilities
// Individual tests can restore console methods if they need to test console output
vi.spyOn(console, 'log').mockImplementation(() => {})
vi.spyOn(console, 'warn').mockImplementation(() => {})
vi.spyOn(console, 'error').mockImplementation(() => {})

// A real IndexedDB open in flight while a test advances fake timers would trip
// the give-up deadline; tests that exercise it enable it themselves.
_setBlockedOpenTimeoutForTesting(null)
