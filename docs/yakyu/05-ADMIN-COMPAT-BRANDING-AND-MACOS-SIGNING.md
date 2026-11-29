# SPEC-05: XEP-0133 Admin Compatibility, Fork Identity & macOS Ad-Hoc Signing

## 1. XEP-0133 Server Administration Compatibility & Overview Loading

### 1.1 Problem Statement
1. **`ServerOverview` false-empty flash & slow sequential probes**:
   - `Admin.fetchServerStats()` previously executed 7 probes sequentially (`get-registered-users-num`, `get-online-users-num`, `get-online-users-list`, `api-commands/muc_online_rooms_count`, `api-commands/stats`, `jabber:iq:version`, `fetchVhosts`), including ejabberd-only `api-commands/*` commands even when `disco#items` on `http://jabber.org/protocol/commands` did not advertise them.
   - Both `AdminDashboard` and `ServerOverview` triggered `fetchServerStats()` simultaneously on mount without in-flight deduplication.
   - `ServerOverview` checked only `presentCards.length === 0` without checking `isLoadingStats` or initial fetch state, causing an immediate `"Server statistics are unavailable. [Retry]"` flash on every open.
   - Standard XEP-0012 (`jabber:iq:last`) domain uptime (used by Prosody `mod_uptime` and other standard servers) was not queried when ejabberd `api-commands/stats` was unavailable.
2. **Registered Users list on non-ejabberd servers & silent error swallowing**:
   - `Admin.fetchUserList()` queries `http://jabber.org/protocol/admin#get-registered-users-list`.
   - Standard servers such as stock Prosody implement `get-online-users-list` but not `get-registered-users-list`.
   - `AdminView` / `EntityListView` ignored `userList.error`, causing failed queries to render as `"No users found"`.

### 1.2 Specification
- **Discovery-gated, parallel, deduplicated `Admin.fetchServerStats()`**:
  1. Deduplicate concurrent calls per `Admin` instance (an in-flight promise is shared by callers until settled).
  2. When `admin` commands have already been discovered (`commands.length > 0`), only invoke optional XEP-0133 / `api-commands/*` probes that are actually present in the discovered command list. When commands have not yet been discovered (e.g., direct SDK call in tests), retain backward-compatible probing of all commands.
  3. Execute all independent stat probes in parallel via `Promise.allSettled`:
     - `get-registered-users-num`
     - `get-online-users-num`
     - `get-online-users-list` (skipped only if `onlineSessions === 0` or unadvertised)
     - `api-commands/muc_online_rooms_count` (only when advertised, or when commands list is empty)
     - Uptime: prefer `api-commands/stats` (`uptimeseconds`) when advertised; fall back to standard **XEP-0012 `jabber:iq:last`** (`<iq type='get' to='<domain>'><query xmlns='jabber:iq:last'/></iq>`) reading `@seconds`.
     - `jabber:iq:version` (XEP-0092)
     - `fetchVhosts()`
- **`ServerOverview` loading state**:
  - While `isLoadingStats` is `true` (or before the first fetch has resolved while `serverStats === null`) and no cards are present yet, render a loading spinner (`role="status"`) rather than `"Server statistics are unavailable."`.
  - Render the empty + Retry state only when `!isLoadingStats && serverStats !== null && presentCards.length === 0`.
- **Users list fallback & error surfacing**:
  - Add `userListFallback: 'none' | 'online-only'` state in `adminStore` (reset by `resetUserList()`).
  - In `useAdmin.fetchAllUsers()`:
    1. If commands are already discovered and `get-registered-users-list` is NOT advertised, and `get-online-users-list` IS advertised: skip the doomed `get-registered-users-list` IQ, fetch `client.admin.fetchOnlineUserJids(vhost)`, map each bare JID to `{ jid, username, isOnline: true }`, and set `userListFallback = 'online-only'`.
    2. If `get-registered-users-list` is attempted and rejects while `get-online-users-list` is available: fall back to `fetchOnlineUserJids(vhost)` with `userListFallback = 'online-only'`.
    3. Otherwise, record `userList.error` cleanly and clear `userListFallback`.
  - In `EntityListView` & `AdminView`:
    - Render an informational banner when `userListFallback === 'online-only'` explaining that the server does not expose the full registered user directory and only currently online users are shown.
    - When `userList.error` is non-null and `items.length === 0`, render the error state and a `Retry` button instead of `"No users found"`.

### 1.3 Server-Side Companion (Reference XEP-0133 Module)
- For Prosody deployments, an optional companion module implements standard admin-only XEP-0133 commands:
  - `http://jabber.org/protocol/admin#get-registered-users-list` (XEP-0133 §4.22 + XEP-0059 RSM `max`/`after` pagination, `registereduserjids` `jid-multi`)
  - `http://jabber.org/protocol/admin#get-registered-users-num` (XEP-0133 §4.24)
  - `http://jabber.org/protocol/admin#get-online-users-num` (XEP-0133 §4.25)

---

## 2. Fork Identity, Versioning, About & Changelog

### 2.1 Versioning Strategy
- `apps/fluux/package.json` carries the explicit fork version (e.g. `0.19.0-yakyu.2`), injected at build time into `__APP_VERSION__` (displayed in About, Updates Settings, diagnostics, and copy-version output).
- `apps/fluux/src-tauri/tauri.conf.json` keeps a strictly numeric 3-part semver (`0.19.0`) for native installer compatibility (Windows WiX MSI rejects prerelease suffixes in `Product/@Version`).
- Native desktop updater endpoints in `tauri.conf.json` point to `https://github.com/EvensonCalder/fluux-messenger/releases/latest/download/latest.json` so builds never fetch upstream ProcessOne binaries.

### 2.2 About, Changelog & Issue Links
- **About modal (`AboutModal.tsx`)**:
  - Identifies the build as **Yakyu Fork** (`about.edition` / fork badge) with `__APP_VERSION__` and short commit SHA.
  - `copyVersionInfo` includes fork identity (`Fluux Messenger (Yakyu Fork) <version>`).
  - Repository link points to `https://github.com/EvensonCalder/fluux-messenger`.
  - Retains clean AGPL-3.0 upstream attribution (`Based on Fluux Messenger by ProcessOne`) without upstream commercial sales links.
- **Changelog (`ChangelogModal.tsx`, `apps/fluux/src/data/changelog.ts`, `CHANGELOG.md`)**:
  - `FULL_CHANGELOG_URL` points to `https://github.com/EvensonCalder/fluux-messenger/blob/yakyu/CHANGELOG.md`.
  - Top entries in `apps/fluux/src/data/changelog.ts` and `CHANGELOG.md` document Yakyu fork releases (`0.19.0-yakyu.x`).
- **Issue links**:
  - `AccountMenu.tsx` and `apps/fluux/src-tauri/src/main.rs` Help menu point to `https://github.com/EvensonCalder/fluux-messenger` and `https://github.com/EvensonCalder/fluux-messenger/issues`.

---

## 3. macOS Apple Silicon Ad-Hoc Signing

- Without an Apple Developer ID certificate, leaving `bundle.macOS.signingIdentity: null` produces an Apple Silicon `.app` bundle with a linker-only Mach-O signature and no sealed `_CodeSignature/CodeResources`, which macOS Gatekeeper reports as **"is damaged and can't be opened"**.
- `apps/fluux/src-tauri/tauri.yakyu-unsigned.conf.json` MUST set:
  ```json
  {
    "bundle": {
      "createUpdaterArtifacts": false,
      "macOS": {
        "signingIdentity": "-",
        "entitlements": null
      }
    }
  }
  ```
- `.github/workflows/yakyu-release.yml` MUST verify the signed `.app` bundle with `codesign --verify --deep --strict --verbose=2` and `codesign -dvv` before uploading release artifacts so broken/unsealed bundles fail CI immediately.
