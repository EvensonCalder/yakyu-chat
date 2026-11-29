# SPEC-04: Native Paper Minimalist Theme & Automated Multi-Platform CI/CD

## 1. Native Paper Minimalist Theme
- Registered as built-in theme `id: 'paper'`, `name: 'Paper'`, `transparency: 'reduced'` in `apps/fluux/src/themes/builtins/paper.ts`.
- Set as `DEFAULT_THEME_ID = 'paper'` in `themeStore.ts` with one-time local & PEP (`useAppearanceSync.ts`) migration from legacy default IDs so Web, PWA, macOS, Windows, Linux, and Android all boot into Paper (Dark + Light) consistently without Nginx CSS injection.
- Structural CSS in `apps/fluux/src/styles/paper.css` is strictly scoped to `:root[data-theme="paper"]` (and initial unpainted `:root:not([data-theme])`) so users can switch cleanly to any other built-in theme (Aurora, Indigo, Nord, Pure, etc.) without CSS bleed.
- Must pass the full WCAG contrast (`themeContrast.test.ts`), surface hierarchy (`surfaceHierarchy.test.ts`), and glass (`glass.test.ts`) test suites.

## 2. GitHub Actions CI/CD
- **`.github/workflows/yakyu-ci.yml`**:
  - Triggered on push/PR to `yakyu` and `workflow_dispatch`.
  - Runs build (`@fluux/omemo`, `@fluux/sdk`, `@xmpp/fluux`), full workspace `typecheck`, SDK/OpenPGP/App unit test suites, uploads verified `dist` artifact, and deploys `dist` atomically to the self-hosted Web/PWA origin over `rrsync`-restricted SSH.
- **`.github/workflows/yakyu-release.yml`**:
  - Triggered on `v*-yakyu*` tags or `workflow_dispatch`.
  - Parallel unsigned/ad-hoc builds published to GitHub Releases:
    - Web/PWA (`.zip`)
    - macOS arm64 (`.dmg` + `.app.tar.gz`)
    - Windows x64 (NSIS `.exe` + `.msi`)
    - Linux x86_64 (`.deb` + `.tar.gz`)
    - Android arm64 (`.apk`)
