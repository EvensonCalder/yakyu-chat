// @scope.file yakyu_cli.config
// @hash sha256:afb86021d15dd616
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default yakyu_core.protocol sha256:a467ec020c72a94a
// @ref default yakyu_openpgp.storage sha256:bf583c644f8679cc
// @ref default yakyu_openpgp.crypto sha256:369aae0fe31def72
// @ref default yakyu_core.lib sha256:c36a23c847977692
// @ref default yakyu_cli.secret_input sha256:e067e6f242713d3f
// CLI data directory resolution, 0o600 account registry persistence (`cli-accounts.json`), per-account password file storage (`secrets/<sanitized_jid>.pass`), zero-echo interactive credential fallback, and runtime `AccountConfig` construction with CLI flag overrides.

use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use yakyu_core::{AccountConfig, AccountTransportMode};
use yakyu_openpgp::{atomic_write_0600, sanitize_jid, ZeroizingString};

use crate::secret_input::prompt_secret_no_echo;

/// Persisted CLI account connection entry stored inside `<data_dir>/cli-accounts.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedAccount {
    /// Canonical lowercase bare JID (e.g. `alice@example.com`).
    pub jid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_override: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_url: Option<String>,
    #[serde(default)]
    pub tls_insecure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default)]
    pub is_default: bool,
}

impl SavedAccount {
    /// Construct a minimal saved account entry for `jid`.
    pub fn new(jid: impl Into<String>) -> Self {
        Self {
            jid: canonical_bare_jid(&jid.into()),
            host_override: None,
            port_override: None,
            ws_url: None,
            tls_insecure: false,
            resource: None,
            is_default: false,
        }
    }
}

/// Persisted registry of configured CLI/TUI accounts (`<data_dir>/cli-accounts.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountRegistry {
    #[serde(default = "default_registry_version")]
    pub version: u32,
    #[serde(default)]
    pub accounts: Vec<SavedAccount>,
}

fn default_registry_version() -> u32 {
    1
}

/// Optional per-invocation CLI connection overrides layered over a [`SavedAccount`].
#[derive(Debug, Clone, Default)]
pub struct ConnectionOverrides {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub ws_url: Option<String>,
    pub tls_insecure: bool,
    pub password: Option<ZeroizingString>,
    pub resource: Option<String>,
}

/// Canonicalize a JID to lowercase bare form (`local@domain`).
pub use yakyu_core::canonical_bare_jid;

/// Resolve the active Yakyu Chat data directory:
/// 1. Explicit `--data-dir` / `YAKYU_DATA_DIR`
/// 2. `dirs::data_local_dir()/yakyu-chat`
/// 3. Fallback `./.yakyu-chat` if the OS data dir is unavailable.
pub fn resolve_data_dir(cli_data_dir: Option<&Path>) -> PathBuf {
    if let Some(dir) = cli_data_dir {
        return dir.to_path_buf();
    }
    if let Ok(env_dir) = std::env::var("YAKYU_DATA_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    dirs::data_local_dir()
        .map(|d| d.join("yakyu-chat"))
        .unwrap_or_else(|| PathBuf::from(".yakyu-chat"))
}

/// Path to the CLI account registry file (`<data_dir>/cli-accounts.json`).
pub fn registry_path(data_dir: &Path) -> PathBuf {
    data_dir.join("cli-accounts.json")
}

/// Path to the per-account secret password file (`<data_dir>/secrets/<sanitized_jid>.pass`).
pub fn password_file_path(data_dir: &Path, jid: &str) -> PathBuf {
    let bare = canonical_bare_jid(jid);
    data_dir
        .join("secrets")
        .join(format!("{}.pass", sanitize_jid(&bare)))
}

/// Ensure a private directory exists, creating missing directories atomically with Unix `0o700`
/// permissions. NEVER alters permissions on pre-existing directories (e.g. user-supplied paths).
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    if dir.exists() {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .with_context(|| format!("create directory {}", dir.display()))?;
    Ok(())
}

impl AccountRegistry {
    /// Load `<data_dir>/cli-accounts.json` (returning an empty registry if not yet created).
    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = registry_path(data_dir);
        match fs::read_to_string(&path) {
            Ok(raw) => {
                let mut reg: Self = serde_json::from_str(&raw)
                    .with_context(|| format!("parse {}", path.display()))?;
                for acc in &mut reg.accounts {
                    acc.jid = canonical_bare_jid(&acc.jid);
                }
                Ok(reg)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Self {
                version: default_registry_version(),
                accounts: Vec::new(),
            }),
            Err(err) => Err(err).with_context(|| format!("read {}", path.display())),
        }
    }

    /// Persist `<data_dir>/cli-accounts.json` atomically with Unix `0o600` permissions.
    pub fn save(&self, data_dir: &Path) -> Result<()> {
        ensure_private_dir(data_dir)?;
        let path = registry_path(data_dir);
        let bytes = serde_json::to_vec_pretty(self).context("serialize cli-accounts.json")?;
        atomic_write_0600(&path, &bytes)
            .with_context(|| format!("write {}", path.display()))?;
        Ok(())
    }

    /// Insert or update an account entry; if `set_default` is true, `entry.is_default` is true,
    /// or the registry was empty, mark this account as the sole default account.
    pub fn upsert(&mut self, mut entry: SavedAccount, set_default: bool) {
        entry.jid = canonical_bare_jid(&entry.jid);
        let make_default = set_default || entry.is_default || self.accounts.is_empty();
        if make_default {
            for acc in &mut self.accounts {
                acc.is_default = false;
            }
            entry.is_default = true;
        }
        if let Some(existing) = self.accounts.iter_mut().find(|a| a.jid == entry.jid) {
            let keep_default = existing.is_default || entry.is_default;
            *existing = entry;
            existing.is_default = keep_default;
        } else {
            self.accounts.push(entry);
        }
    }

    /// Remove an account by bare JID, returning `true` if it existed.
    /// If the removed account was default, promotes the first remaining account to default.
    pub fn remove(&mut self, jid: &str) -> bool {
        let bare = canonical_bare_jid(jid);
        let before = self.accounts.len();
        let mut was_default = false;
        self.accounts.retain(|a| {
            if a.jid == bare {
                was_default = a.is_default;
                false
            } else {
                true
            }
        });
        if was_default {
            if let Some(first) = self.accounts.first_mut() {
                first.is_default = true;
            }
        }
        self.accounts.len() != before
    }

    /// Look up an account by exact bare JID.
    pub fn find(&self, jid: &str) -> Option<&SavedAccount> {
        let bare = canonical_bare_jid(jid);
        self.accounts.iter().find(|a| a.jid == bare)
    }

    /// Return the default account (or the sole account if only one is configured).
    pub fn default_account(&self) -> Option<&SavedAccount> {
        self.accounts
            .iter()
            .find(|a| a.is_default)
            .or_else(|| self.accounts.first())
    }
}

/// Resolve the active account from an optional `--account <JID>` flag and the saved [`AccountRegistry`].
///
/// If `--account <JID>` is supplied and already registered, returns that saved entry.
/// If `--account <JID>` is supplied and NOT registered, synthesizes an ad-hoc [`SavedAccount`]
/// so one-shot scripted invocations (with `--host`/`--password`) work without prior `login`.
/// If `--account` is omitted, returns the default account or an actionable error.
pub fn resolve_account(
    cli_account: Option<&str>,
    registry: &AccountRegistry,
) -> Result<SavedAccount> {
    if let Some(raw) = cli_account {
        let bare = canonical_bare_jid(raw);
        if bare.is_empty() || !bare.contains('@') {
            bail!("invalid account JID '{raw}' (expected local@domain)");
        }
        if let Some(saved) = registry.find(&bare) {
            return Ok(saved.clone());
        }
        return Ok(SavedAccount::new(bare));
    }

    registry.default_account().cloned().ok_or_else(|| {
        anyhow!(
            "no account configured; run `yakyu login <JID>` first or pass `--account <JID>`"
        )
    })
}

/// Save an account's password to `<data_dir>/secrets/<sanitized_jid>.pass` with Unix `0o600` permissions.
pub fn save_account_password(data_dir: &Path, jid: &str, password: &str) -> Result<()> {
    let secrets_dir = data_dir.join("secrets");
    ensure_private_dir(&secrets_dir)?;
    let path = password_file_path(data_dir, jid);
    atomic_write_0600(&path, password.as_bytes())
        .with_context(|| format!("write password file {}", path.display()))?;
    Ok(())
}

/// Load a saved account password from `<data_dir>/secrets/<sanitized_jid>.pass`, if present.
pub fn load_account_password(data_dir: &Path, jid: &str) -> Result<Option<ZeroizingString>> {
    let path = password_file_path(data_dir, jid);
    match fs::read_to_string(&path) {
        Ok(mut contents) => {
            while contents.ends_with(['\r', '\n']) {
                contents.pop();
            }
            Ok(Some(ZeroizingString::from(contents)))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("read password file {}", path.display())),
    }
}

/// Remove a saved account password file if present.
pub fn delete_account_password(data_dir: &Path, jid: &str) -> Result<()> {
    let path = password_file_path(data_dir, jid);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("remove password file {}", path.display())),
    }
}

/// Resolve the password for `jid` from (1) CLI `--password-stdin` / hidden `--password` / `YAKYU_PASSWORD`,
/// (2) `<data_dir>/secrets/<sanitized_jid>.pass`, or (3) zero-echo interactive TTY prompt on stderr when `prompt_if_missing` is true and stdin is a TTY.
pub fn resolve_password(
    data_dir: &Path,
    jid: &str,
    cli_password: Option<&str>,
    prompt_if_missing: bool,
) -> Result<Option<ZeroizingString>> {
    if let Some(pass) = cli_password {
        return Ok(Some(ZeroizingString::from(pass.to_owned())));
    }
    if let Some(saved) = load_account_password(data_dir, jid)? {
        return Ok(Some(saved));
    }
    if prompt_if_missing && io::stdin().is_terminal() {
        let entered = prompt_secret_no_echo(&format!("Password for {jid}: "))?;
        if !entered.is_empty() {
            return Ok(Some(entered));
        }
    }
    Ok(None)
}

/// Convert a [`SavedAccount`] + [`ConnectionOverrides`] into a `yakyu_core::AccountConfig`.
pub fn build_account_config(
    saved: &SavedAccount,
    overrides: &ConnectionOverrides,
    data_dir: &Path,
    resolved_password: Option<ZeroizingString>,
) -> AccountConfig {
    let host_override = overrides
        .host
        .clone()
        .or_else(|| saved.host_override.clone());
    let port_override = overrides.port.or(saved.port_override);
    let ws_url = overrides.ws_url.clone().or_else(|| saved.ws_url.clone());
    let tls_insecure = overrides.tls_insecure || saved.tls_insecure;
    let resource = overrides.resource.clone().or_else(|| saved.resource.clone());

    let transport_mode = match port_override {
        Some(5223) => AccountTransportMode::DirectTls,
        Some(5222) => AccountTransportMode::StartTls,
        _ => AccountTransportMode::Auto,
    };

    AccountConfig {
        jid: saved.jid.clone(),
        password: resolved_password.map(|pw| pw.as_str().to_owned()),
        host_override,
        port_override,
        ws_url,
        resource,
        transport_mode,
        tls_insecure,
        auto_connect: false,
        data_dir: Some(data_dir.display().to_string()),
        passphrase: None,
        fast_token: None,
        fast_token_expiry: None,
        user_agent_id: None,
        min_security_level: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "yakyu-cli-config-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn registry_roundtrip_and_unix_0600_permissions() {
        let dir = unique_temp_dir("reg");
        let mut reg = AccountRegistry::default();
        let mut alice = SavedAccount::new("Alice@Example.COM/phone");
        alice.host_override = Some("127.0.0.1".into());
        alice.port_override = Some(5222);
        alice.tls_insecure = true;
        reg.upsert(alice, true);

        let bob = SavedAccount::new("bob@example.com");
        reg.upsert(bob, false);
        reg.save(&dir).expect("save registry");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(registry_path(&dir)).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        let loaded = AccountRegistry::load(&dir).expect("load registry");
        assert_eq!(loaded.accounts.len(), 2);
        assert_eq!(loaded.default_account().unwrap().jid, "alice@example.com");

        let resolved_default = resolve_account(None, &loaded).unwrap();
        assert_eq!(resolved_default.jid, "alice@example.com");
        assert_eq!(resolved_default.host_override.as_deref(), Some("127.0.0.1"));
        assert!(resolved_default.tls_insecure);

        let resolved_bob = resolve_account(Some("BOB@example.com"), &loaded).unwrap();
        assert_eq!(resolved_bob.jid, "bob@example.com");

        // Ad-hoc JID not in registry still resolves cleanly.
        let resolved_adhoc = resolve_account(Some("charlie@example.com"), &loaded).unwrap();
        assert_eq!(resolved_adhoc.jid, "charlie@example.com");

        // Password file storage with 0o600 permissions.
        save_account_password(&dir, "alice@example.com", "s3cr3t!").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let pmeta = fs::metadata(password_file_path(&dir, "alice@example.com")).unwrap();
            assert_eq!(pmeta.permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(
            load_account_password(&dir, "alice@example.com").unwrap().as_deref(),
            Some("s3cr3t!")
        );
        delete_account_password(&dir, "alice@example.com").unwrap();
        assert_eq!(load_account_password(&dir, "alice@example.com").unwrap(), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_private_dir_never_chmods_existing_and_upsert_enforces_single_default() {
        let dir = unique_temp_dir("perms-default");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
            ensure_private_dir(&dir).unwrap();
            let existing_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(existing_mode, 0o755, "must not chmod pre-existing dir");

            let created = dir.join("nested-private");
            ensure_private_dir(&created).unwrap();
            let created_mode = fs::metadata(&created).unwrap().permissions().mode() & 0o777;
            assert_eq!(created_mode, 0o700, "newly created dir must be 0700");
        }

        let mut reg = AccountRegistry::default();
        reg.upsert(SavedAccount::new("alice@example.com"), true);
        let mut bob = SavedAccount::new("bob@example.com");
        bob.is_default = true;
        reg.upsert(bob, false);
        let default_count = reg.accounts.iter().filter(|a| a.is_default).count();
        assert_eq!(default_count, 1, "at most one account may be default");
        assert_eq!(reg.default_account().unwrap().jid, "bob@example.com");

        let _ = fs::remove_dir_all(&dir);
    }
}
