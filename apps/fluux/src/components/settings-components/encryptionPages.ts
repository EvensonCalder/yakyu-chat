// @scope.file app.components.settings_components.encryption_pages
// @hash sha256:1efc7d1f55f5e506
// Define the valid Settings > Encryption subpage routes (`openpgp`, `omemo`), their i18n label keys, and `resolveEncryptionSubPage` which maps unknown or missing route segments back to the overview (`null`).

/** The screens behind Settings > Encryption: `/settings/encryption/<page>`. The bare path is the overview. */
export const ENCRYPTION_SUB_PAGES = ['openpgp', 'omemo'] as const

export type EncryptionSubPage = (typeof ENCRYPTION_SUB_PAGES)[number]

/** An unknown or absent sub-page falls back to the overview (null). */
export function resolveEncryptionSubPage(requested: string | null | undefined): EncryptionSubPage | null {
  return ENCRYPTION_SUB_PAGES.find((page) => page === requested) ?? null
}

export const ENCRYPTION_SUB_PAGE_LABEL_KEYS: Record<EncryptionSubPage, string> = {
  openpgp: 'settings.encryption.openpgpName',
  omemo: 'settings.encryption.omemoName',
}
