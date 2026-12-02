// @scope.file app.accounts.account_directory_storage
// @hash sha256:5bf784a566313be8
// @ref default sdk.core.jid sha256:c00739073e04c890
// Persistent localStorage schema and validated codec for the native multi-account directory (`fluux:native-accounts:v1`).
// Normalizes and deduplicates saved records by bare JID and drops invalid entries or dangling activeJid pointers on read.

import { getBareJid, validateBareJid } from '@fluux/sdk'

export const ACCOUNT_DIRECTORY_KEY = 'fluux:native-accounts:v1'

export interface SavedAccount {
  jid: string
  server: string
  remember: boolean
  resource?: string
}

export interface SavedAccountDirectory {
  activeJid: string | null
  accounts: SavedAccount[]
}

export function accountJid(input: string): string {
  return getBareJid(input.trim())
}

export function readAccountDirectory(): SavedAccountDirectory | null {
  try {
    const raw = localStorage.getItem(ACCOUNT_DIRECTORY_KEY)
    if (raw === null) return null
    const data = JSON.parse(raw) as SavedAccountDirectory | null
    if (!data || !Array.isArray(data.accounts)) return { activeJid: null, accounts: [] }
    const accounts = new Map<string, SavedAccount>()
    for (const record of data.accounts) {
      if (!record || typeof record.jid !== 'string' || !validateBareJid(record.jid).valid ||
        typeof record.server !== 'string' || typeof record.remember !== 'boolean') continue
      const jid = accountJid(record.jid)
      accounts.set(jid, {
        jid,
        server: record.server,
        remember: record.remember,
        resource: typeof record.resource === 'string' ? record.resource : undefined,
      })
    }
    return {
      activeJid: data.activeJid && accounts.has(data.activeJid) ? data.activeJid : null,
      accounts: [...accounts.values()],
    }
  } catch {
    return { activeJid: null, accounts: [] }
  }
}

export function writeAccountDirectory(directory: SavedAccountDirectory): void {
  localStorage.setItem(ACCOUNT_DIRECTORY_KEY, JSON.stringify(directory))
}
