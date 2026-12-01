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
