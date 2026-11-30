# Fork identity

The About dialog shows **Yakyu Chat**, the fork edition, the displayed
version, and a short commit SHA. Copy version info includes the product name,
version, and commit. About links to the fork repository and attributes Fluux
Messenger to ProcessOne under the GNU AGPLv3.

The app injects `apps/fluux/package.json`'s version as `__APP_VERSION__`.
About, Updates Settings, and diagnostics use that version.

- [Changelog](../../../CHANGELOG.md) and the app's changelog list Yakyu
  releases along with Fluux changes.
- The account menu and the native Help menu link to the fork repository and
  issue tracker.
- [Release versioning](../release/publishing.md#versioning) describes how the
  displayed version relates to the tag and installer version.
