// @scope.file app.i18n.index
// @hash sha256:7407c179704fca87
// Initializes `i18next` with lazy per-locale JSON imports, localStorage/navigator language detection, and automatic `documentElement` `dir`/`lang` updates for RTL locales (`ar`, `he`).
// Re-exports the side-effect-free locale registry from `./languages`.

import i18n from 'i18next'
import { initReactI18next } from 'react-i18next'
import LanguageDetector from 'i18next-browser-languagedetector'
import resourcesToBackend from 'i18next-resources-to-backend'
import { supportedLanguages } from './languages'

export { supportedLanguages, languageNames, type SupportedLanguage } from './languages'

const RTL_LANGUAGES = new Set(['ar', 'he'])

export function isRTL(lang: string): boolean {
  const base = lang.toLowerCase().split('-')[0]
  return RTL_LANGUAGES.has(base)
}

function applyDirection(lang: string) {
  if (typeof document === 'undefined') return
  const dir = isRTL(lang) ? 'rtl' : 'ltr'
  document.documentElement.dir = dir
  document.documentElement.lang = lang
}

void i18n
  .use(LanguageDetector)
  .use(initReactI18next)
  .use(resourcesToBackend((language: string) =>
    import(`./locales/${language}.json`)
  ))
  .init({
    supportedLngs: supportedLanguages,
    fallbackLng: 'en',
    debug: false,
    interpolation: {
      escapeValue: false, // React already escapes values
    },
    detection: {
      order: ['localStorage', 'navigator'],
      caches: ['localStorage'],
    },
  })

// Set direction on initial load and language changes
i18n.on('languageChanged', applyDirection)
if (i18n.language) {
  applyDirection(i18n.language)
}

export default i18n
