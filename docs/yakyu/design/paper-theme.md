# Paper theme

Paper is a built-in light and dark theme. Its ID is `paper` and its
transparency setting is `reduced`.

- [Theme definition](../../../apps/fluux/src/themes/builtins/paper.ts) defines the palette.
- [Theme store](../../../apps/fluux/src/stores/themeStore.ts) picks Paper as the initial default.
- [Appearance sync](../../../apps/fluux/src/hooks/useAppearanceSync.ts) migrates legacy defaults in local settings and Personal Eventing Protocol (PEP) state.
- [Paper stylesheet](../../../apps/fluux/src/styles/paper.css) scopes structural styles to `:root[data-theme="paper"]` and the initial unthemed root. Other built-in themes can be selected at runtime.

Changes to Paper must pass the contrast, surface hierarchy, and glass tests.
See [Writing themes](../../THEMES.md) for the shared theme schema.
