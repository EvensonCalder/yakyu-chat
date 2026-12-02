// @scope.file app.accounts.account_runtime_context
// @hash sha256:3ce2ba3bf59c3347
// React context exposing the active AccountRuntime, signed-in runtime list, registry handle, and return-navigation state to account-aware UI.
// Returns null in single-account or test mounts rendered without an AccountRuntimeRoot.

import { createContext, useContext } from 'react'
import type { AccountRuntime, AccountRuntimeRegistry } from './AccountRuntimeRegistry'

export interface AccountViewContext {
  registry: AccountRuntimeRegistry
  runtime: AccountRuntime
  accounts: readonly AccountRuntime[]
  canReturn: boolean
}

export const AccountRuntimeContext = createContext<AccountViewContext | null>(null)

export function useAccountRuntime(): AccountViewContext | null {
  return useContext(AccountRuntimeContext)
}
