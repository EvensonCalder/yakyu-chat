# macOS ad-hoc signing

Yakyu's Apple Silicon release uses an ad-hoc signature to seal the `.app`
bundle without an Apple Developer ID certificate. A linker-only Mach-O
signature leaves the bundle without `_CodeSignature/CodeResources`, and
Gatekeeper can report that the app is damaged.

The [Tauri packaging configuration](../../../apps/fluux/src-tauri/tauri.yakyu-unsigned.conf.json)
sets `bundle.macOS.signingIdentity` to `"-"`, clears `bundle.macOS.entitlements`,
and sets `bundle.createUpdaterArtifacts` to `false`.

The [release workflow](../../../.github/workflows/yakyu-release.yml) runs
`codesign --verify --deep --strict --verbose=2` on the packaged bundle and the
copy inside the disk image. It records signature details with `codesign -dvv`
before staging release artifacts.
