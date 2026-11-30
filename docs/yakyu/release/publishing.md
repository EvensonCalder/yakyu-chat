# Release publishing

## Versioning

The version in `apps/fluux/package.json` includes the fork suffix. For
example, app version `0.19.0-yakyu.6` corresponds to tag `v0.19.0-yakyu.6`.
The SDK and native installer metadata use the numeric base version `0.19.0`.
Windows MSI requires the numeric version. The desktop updater endpoint is
configured for this fork in `apps/fluux/src-tauri/tauri.conf.json`.

## Signed tags

Run `npm run release:prepare "$version"` to prepare the fork version. After
reviewing and committing the changes, sign the commit with
`git tag -s "$tag" -m "Release $tag" "$commit"`. The signature must verify on
GitHub.

Push the tag to start the [Yakyu release workflow](../../../.github/workflows/yakyu-release.yml).
For manual dispatch, select the `yakyu` branch and supply the existing signed tag.
Both paths require an annotated `v*-yakyu*` tag that matches the app version.
All platform builds use the verified commit. The release job checks the full
asset set on a draft and verifies the tag again before publishing.

## Packages

| Platform | Artifacts |
| --- | --- |
| Web/PWA | `.zip` |
| macOS arm64 | [Ad-hoc signed](macos-signing.md) `.dmg` and `.app.tar.gz` |
| Windows x64 | NSIS `.exe` and `.msi` |
| Linux x86_64 | `.deb` and `.tar.gz` |
| Android arm64 | `.apk` |
