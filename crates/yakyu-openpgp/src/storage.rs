// @scope.file yakyu_openpgp.storage
// @hash sha256:bf583c644f8679cc
// @ref default yakyu_openpgp.crypto sha256:369aae0fe31def72
// @ref.ignore tauri.openpgp_storage : local KeyStorage::new shares a type name with the legacy Tauri module
// Native on-disk OpenPGP key storage (`<dir>/<sanitized_jid>.key` and `<dir>/<sanitized_jid>.secondary.keys`) with pluggable SecretStore passphrase backing, FileFallbackSecretStore (`0o600` `.pass`), Argon2id + AES-256-OCB at-rest secret wrapping, and atomic `0o600` file writes.

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::{rngs::OsRng, RngCore};
use sequoia_openpgp as openpgp;
use sequoia_openpgp::{
    cert::{Cert, CertParser},
    crypto::{Password, S2K},
    packet::{key, Key, Packet},
    parse::Parse,
    serialize::SerializeInto,
    types::{AEADAlgorithm, SymmetricAlgorithm},
};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::crypto::{bundle_from_cert, KeyBundle, ZeroizingBytes};

const PASSPHRASE_KEY_PREFIX: &str = "openpgp_passphrase:";

/// Argon2id parameters used to protect v6 secret packets on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub t: u8,
    pub p: u8,
    pub m: u8,
}

impl Argon2Params {
    /// RFC 9106 §4 "second recommended option": 64 MiB (`m=16`), `t=3`, `p=4`.
    pub const RFC9106_SECOND_OPTION: Self = Self { t: 3, p: 4, m: 16 };

    /// Serial fallback when `p > 1` is unsupported: 64 MiB (`m=16`), `t=4`, `p=1`.
    pub const SERIAL_FALLBACK: Self = Self { t: 4, p: 1, m: 16 };

    /// Minimal cost for fast unit tests: 1 MiB (`m=10`), `t=1`, `p=1`.
    #[cfg(test)]
    pub const CHEAP_FOR_TESTS: Self = Self { t: 1, p: 1, m: 10 };
}

/// Pluggable storage backend for per-account at-rest key passphrases
/// (e.g. OS keychain on desktop/mobile, or [`FileFallbackSecretStore`] for
/// CLI / headless Linux / tests).
pub trait SecretStore: Send + Sync {
    fn get(&self, key: &str) -> Result<Option<String>>;
    fn set(&self, key: &str, value: &str) -> Result<()>;
    fn delete(&self, key: &str) -> Result<()>;

    /// Atomically insert `value` only if `key` does not already exist, returning
    /// the effective stored value (either pre-existing or newly persisted).
    fn set_if_absent(&self, key: &str, value: &str) -> Result<String> {
        if let Some(existing) = self.get(key)? {
            return Ok(existing);
        }
        self.set(key, value)?;
        Ok(value.to_owned())
    }

    /// True when secrets are backed by an OS keychain rather than a colocated
    /// filesystem `.pass` file.
    fn is_keychain_backed(&self) -> bool {
        false
    }
}

/// Pluggable native OpenPGP key vault backend abstracting primary and
/// decrypt-only secondary TSK persistence (e.g. [`KeyStorage`] for CLI/tests or
/// the Tauri OS-keychain + `<app_data>/openpgp/<jid>.tsk.asc` storage adapter).
pub trait KeyVaultBackend: Send + Sync {
    /// Load and unlock the persisted primary TSK for `jid`, returning `Ok(None)`
    /// when no key is persisted.
    fn load_primary(&self, jid: &str) -> Result<Option<KeyBundle>>;

    /// Persist `secret_armored` as the primary TSK for `jid`.
    /// Returns `true` when backed by an OS keychain.
    fn save_primary(&self, jid: &str, secret_armored: &str) -> Result<bool>;

    /// Load and unlock all persisted decrypt-only secondary keys for `jid`.
    fn load_secondary(&self, jid: &str) -> Result<Vec<KeyBundle>>;

    /// Persist decrypt-only secondary secret keys for `jid`.
    fn save_secondary(&self, jid: &str, secret_armoreds: &[&str]) -> Result<()>;

    /// Delete every persisted key file and secret-store entry for `jid`.
    fn forget(&self, jid: &str) -> Result<()>;

    /// True when persisted passphrases are stored in an OS keychain rather than
    /// a colocated filesystem fallback.
    fn is_keychain_backed(&self) -> bool;

    /// True when persisted passphrases for `jid` are backed by an OS keychain rather
    /// than a colocated filesystem fallback. Defaults to [`Self::is_keychain_backed`].
    fn is_account_keychain_backed(&self, _jid: &str) -> bool {
        self.is_keychain_backed()
    }

    /// Clear any cached OS keychain access refusal for `jid` so a subsequent
    /// [`Self::load_primary`] can retry reading the protected keychain item on
    /// explicit user action. Returns `Ok(true)` if the OS yielded the refused items,
    /// `Ok(false)` if no refusal was held, or `Err` if access was refused again.
    fn retry_refused_access(&self, _jid: &str) -> Result<bool> {
        Ok(false)
    }
}

/// Filesystem-backed [`SecretStore`] storing each secret in a `0o600` `.pass`
/// file under `dir`. Intended for CLI, headless Linux, and automated tests.
#[derive(Debug, Clone)]
pub struct FileFallbackSecretStore {
    dir: PathBuf,
}

impl FileFallbackSecretStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn pass_path(&self, key: &str) -> PathBuf {
        let stripped = key.strip_prefix(PASSPHRASE_KEY_PREFIX).unwrap_or(key);
        self.dir.join(format!("{}.pass", sanitize_jid(stripped)))
    }

    fn create_new_passphrase_file(&self, key: &str, path: &Path, value: &str) -> Result<String> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(path) {
            Ok(mut file) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
                        drop(file);
                        let _ = fs::remove_file(path);
                        return Err(anyhow!(err).context(format!("chmod 0600 {}", path.display())));
                    }
                }
                if let Err(err) = file
                    .write_all(value.as_bytes())
                    .and_then(|()| file.sync_all())
                {
                    drop(file);
                    let _ = fs::remove_file(path);
                    return Err(anyhow!(err).context(format!("write & sync {}", path.display())));
                }
                drop(file);
                sync_parent(path)?;
                Ok(value.to_owned())
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => self
                .get(key)?
                .ok_or_else(|| {
                    anyhow!("passphrase file {} disappeared concurrently", path.display())
                }),
            Err(err) => Err(anyhow!(err).context(format!("create_new {}", path.display()))),
        }
    }
}

fn is_hard_link_unsupported(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::Unsupported {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        // EPERM (1) and EXDEV (18) are identical across Linux, macOS, and BSDs.
        // EOPNOTSUPP / ENOSYS differ by Unix family (Linux/Android: 95/38; Darwin/BSD: 45/78).
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if matches!(code, 1 | 18 | 38 | 95) {
            return true;
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        if matches!(code, 1 | 18 | 45 | 78) {
            return true;
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )))]
        if matches!(code, 1 | 18) {
            return true;
        }
    }
    #[cfg(windows)]
    if let Some(code) = err.raw_os_error() {
        // ERROR_INVALID_FUNCTION (1) / ERROR_NOT_SUPPORTED (50) on FAT32/exFAT/network shares.
        if matches!(code, 1 | 50) {
            return true;
        }
    }
    false
}

impl SecretStore for FileFallbackSecretStore {
    fn get(&self, key: &str) -> Result<Option<String>> {
        let path = self.pass_path(key);
        match fs::read_to_string(&path) {
            Ok(content) => Ok(Some(content.trim().to_owned())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(anyhow!(err).context(format!("read {}", path.display()))),
        }
    }

    fn set(&self, key: &str, value: &str) -> Result<()> {
        ensure_dir_0700(&self.dir)?;
        let path = self.pass_path(key);
        atomic_write_0600(&path, value.as_bytes())
    }

    fn set_if_absent(&self, key: &str, value: &str) -> Result<String> {
        if let Some(existing) = self.get(key)? {
            return Ok(existing);
        }
        ensure_dir_0700(&self.dir)?;
        let path = self.pass_path(key);
        let tmp = write_temp_file_0600(&path, value.as_bytes())?;
        let link_res = fs::hard_link(&tmp, &path);
        let _ = fs::remove_file(&tmp);
        match link_res {
            Ok(()) => {
                sync_parent(&path)?;
                Ok(value.to_owned())
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => self
                .get(key)?
                .ok_or_else(|| anyhow!("passphrase file {} disappeared concurrently", path.display())),
            Err(err) if is_hard_link_unsupported(&err) => {
                if let Some(existing) = self.get(key)? {
                    return Ok(existing);
                }
                self.create_new_passphrase_file(key, &path, value)
            }
            Err(err) => Err(anyhow!(err).context(format!(
                "link {} -> {}",
                tmp.display(),
                path.display()
            ))),
        }
    }

    fn delete(&self, key: &str) -> Result<()> {
        let path = self.pass_path(key);
        remove_durably(&path)
    }

    fn is_keychain_backed(&self) -> bool {
        false
    }
}

/// Native on-disk OpenPGP key storage persisting encrypted primary and
/// decrypt-only secondary TSKs under `<dir>/<sanitized_jid>.key` and
/// `<dir>/<sanitized_jid>.secondary.keys`.
pub struct KeyStorage {
    dir: PathBuf,
    secret_store: Arc<dyn SecretStore>,
    argon2_override: Option<Argon2Params>,
    #[cfg(test)]
    fast_s2k_for_tests: bool,
    write_lock: Mutex<()>,
}

impl KeyStorage {
    /// Construct a [`KeyStorage`] backed by `secret_store` (e.g. an OS
    /// keychain adapter or [`FileFallbackSecretStore`]).
    pub fn new(dir: PathBuf, secret_store: Arc<dyn SecretStore>) -> Self {
        Self {
            dir,
            secret_store,
            argon2_override: None,
            #[cfg(test)]
            fast_s2k_for_tests: false,
            write_lock: Mutex::new(()),
        }
    }

    /// Convenience constructor using [`FileFallbackSecretStore`] in `dir`.
    pub fn with_file_fallback(dir: PathBuf) -> Self {
        let store = Arc::new(FileFallbackSecretStore::new(dir.clone()));
        Self::new(dir, store)
    }

    /// Override the Argon2id parameters used when encrypting v6 secrets at rest.
    pub fn with_argon2_params(mut self, params: Argon2Params) -> Self {
        self.argon2_override = Some(params);
        self
    }

    /// Test-only helper enabling fast KDF parameters for both v6 (Argon2id) and
    /// v4 (iterated S2K) keys. Never compiled into production builds.
    #[cfg(test)]
    pub fn with_fast_kdf_for_tests(mut self) -> Self {
        self.argon2_override = Some(Argon2Params::CHEAP_FOR_TESTS);
        self.fast_s2k_for_tests = true;
        self
    }

    /// Path to the account's primary encrypted TSK (`<dir>/<sanitized_jid>.key`).
    pub fn primary_key_path(&self, jid: &str) -> PathBuf {
        self.dir.join(format!("{}.key", sanitize_jid(jid)))
    }

    /// Path to the account's decrypt-only secondary keys
    /// (`<dir>/<sanitized_jid>.secondary.keys`).
    pub fn secondary_keys_path(&self, jid: &str) -> PathBuf {
        self.dir
            .join(format!("{}.secondary.keys", sanitize_jid(jid)))
    }

    /// Cheap filesystem presence check for a persisted primary key.
    pub fn has_persisted_key(&self, jid: &str) -> bool {
        self.primary_key_path(jid).exists()
    }

    /// Persist `secret_armored` as the encrypted primary TSK for `jid`, reusing
    /// any existing passphrase or minting a fresh 32-byte CSPRNG passphrase.
    /// Returns `true` if backed by an OS keychain.
    pub fn save_primary(&self, jid: &str, secret_armored: &str) -> Result<bool> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| anyhow!("key storage write lock poisoned"))?;
        let cert =
            Cert::from_bytes(secret_armored.as_bytes()).context("parse primary TSK to save")?;
        if !cert.is_tsk() {
            return Err(anyhow!("cannot persist public-only cert as primary key"));
        }
        ensure_dir_0700(&self.dir)?;
        let passphrase = self.get_or_mint_passphrase(jid)?;
        let password = Password::from(passphrase.as_slice());
        let encrypted = encrypt_cert_secrets(
            cert,
            &password,
            self.argon2_override,
            #[cfg(test)]
            self.fast_s2k_for_tests,
        )?;
        let armored = encrypted
            .as_tsk()
            .armored()
            .to_vec()
            .context("armor encrypted primary TSK")?;
        let path = self.primary_key_path(jid);
        atomic_write_0600(&path, &armored)?;
        Ok(self.secret_store.is_keychain_backed())
    }

    /// Load and unlock the persisted primary TSK for `jid`, returning `Ok(None)`
    /// when no key file exists on disk.
    pub fn load_primary(&self, jid: &str) -> Result<Option<KeyBundle>> {
        let path = self.primary_key_path(jid);
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
        let passphrase = self
            .read_passphrase(jid)?
            .ok_or_else(|| anyhow!("missing passphrase for persisted key '{jid}'"))?;
        let cert = Cert::from_bytes(&raw)
            .with_context(|| format!("parse persisted TSK at {}", path.display()))?;
        let password = Password::from(passphrase.as_slice());
        let unlocked = decrypt_cert_secrets(cert, &password)?;
        let bundle = bundle_from_cert(&unlocked, self.secret_store.is_keychain_backed())?;
        Ok(Some(bundle))
    }

    /// Persist decrypt-only secondary secret keys for `jid` encrypted under the
    /// account's passphrase. Removes `.secondary.keys` when `secret_armoreds`
    /// is empty.
    pub fn save_secondary<S: AsRef<str>>(&self, jid: &str, secret_armoreds: &[S]) -> Result<()> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| anyhow!("key storage write lock poisoned"))?;
        let path = self.secondary_keys_path(jid);
        if secret_armoreds.is_empty() {
            return remove_durably(&path);
        }
        ensure_dir_0700(&self.dir)?;
        let passphrase = self.get_or_mint_passphrase(jid)?;
        let password = Password::from(passphrase.as_slice());
        let mut combined = Vec::new();
        for (idx, armored_in) in secret_armoreds.iter().enumerate() {
            let cert = Cert::from_bytes(armored_in.as_ref().as_bytes())
                .with_context(|| format!("parse secondary TSK #{idx}"))?;
            if !cert.is_tsk() {
                return Err(anyhow!("secondary key #{idx} contains no secret material"));
            }
            let encrypted = encrypt_cert_secrets(
                cert,
                &password,
                self.argon2_override,
                #[cfg(test)]
                self.fast_s2k_for_tests,
            )?;
            let armored = encrypted
                .as_tsk()
                .armored()
                .to_vec()
                .context("armor encrypted secondary TSK")?;
            combined.extend_from_slice(&armored);
            if !combined.ends_with(b"\n") {
                combined.push(b'\n');
            }
        }
        atomic_write_0600(&path, &combined)
    }

    /// Load and unlock all persisted decrypt-only secondary keys for `jid`.
    /// Returns an empty `Vec` when no `.secondary.keys` file exists.
    pub fn load_secondary(&self, jid: &str) -> Result<Vec<KeyBundle>> {
        let path = self.secondary_keys_path(jid);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
        let passphrase = self
            .read_passphrase(jid)?
            .ok_or_else(|| anyhow!("missing passphrase for persisted secondary keys '{jid}'"))?;
        let password = Password::from(passphrase.as_slice());
        let keychain_backed = self.secret_store.is_keychain_backed();
        let mut bundles = Vec::new();
        for chunk in crate::backup::split_armored_blocks_or_raw(&raw) {
            let parser = match CertParser::from_bytes(chunk) {
                Ok(p) => p,
                Err(err) => {
                    tracing::warn!(
                        "openpgp: skipping corrupted secondary key block for {jid}: {err:#}"
                    );
                    continue;
                }
            };
            for cert in parser.flatten() {
                if cert.is_tsk() {
                    match decrypt_cert_secrets(cert, &password) {
                        Ok(dec) => match bundle_from_cert(&dec, keychain_backed) {
                            Ok(bundle) => bundles.push(bundle),
                            Err(err) => {
                                tracing::warn!(
                                    "openpgp: skipping invalid secondary key bundle for {jid}: {err:#}"
                                );
                            }
                        },
                        Err(err) => {
                            tracing::warn!(
                                "openpgp: skipping undecryptable secondary key for {jid}: {err:#}"
                            );
                        }
                    }
                }
            }
        }
        Ok(bundles)
    }

    /// Delete every persisted key file and secret-store entry for `jid`.
    pub fn forget(&self, jid: &str) -> Result<()> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| anyhow!("key storage write lock poisoned"))?;
        remove_durably(&self.primary_key_path(jid))?;
        remove_durably(&self.secondary_keys_path(jid))?;
        self.secret_store.delete(&secret_store_key(jid))
    }

    /// True when this storage's underlying [`SecretStore`] is backed by an OS keychain.
    pub fn is_keychain_backed(&self) -> bool {
        self.secret_store.is_keychain_backed()
    }

    fn read_passphrase(&self, jid: &str) -> Result<Option<ZeroizingBytes>> {
        let Some(encoded) = self.secret_store.get(&secret_store_key(jid))? else {
            return Ok(None);
        };
        let bytes = B64
            .decode(encoded.trim())
            .context("stored passphrase is not valid base64")?;
        if bytes.is_empty() {
            return Err(anyhow!("stored passphrase is empty"));
        }
        Ok(Some(ZeroizingBytes::new(bytes)))
    }

    fn get_or_mint_passphrase(&self, jid: &str) -> Result<ZeroizingBytes> {
        if let Some(existing) = self.read_passphrase(jid)? {
            return Ok(existing);
        }
        let mut buf = vec![0u8; 32];
        openpgp::crypto::random(&mut buf).context("generate random 256-bit passphrase")?;
        let candidate = ZeroizingBytes::new(buf);
        let stored_encoded = self
            .secret_store
            .set_if_absent(&secret_store_key(jid), &B64.encode(candidate.as_slice()))?;
        let stored_bytes = B64
            .decode(stored_encoded.trim())
            .context("stored passphrase is not valid base64")?;
        if stored_bytes.is_empty() {
            return Err(anyhow!("stored passphrase is empty"));
        }
        Ok(ZeroizingBytes::new(stored_bytes))
    }
}

impl KeyVaultBackend for KeyStorage {
    fn load_primary(&self, jid: &str) -> Result<Option<KeyBundle>> {
        KeyStorage::load_primary(self, jid)
    }

    fn save_primary(&self, jid: &str, secret_armored: &str) -> Result<bool> {
        KeyStorage::save_primary(self, jid, secret_armored)
    }

    fn load_secondary(&self, jid: &str) -> Result<Vec<KeyBundle>> {
        KeyStorage::load_secondary(self, jid)
    }

    fn save_secondary(&self, jid: &str, secret_armoreds: &[&str]) -> Result<()> {
        KeyStorage::save_secondary(self, jid, secret_armoreds)
    }

    fn forget(&self, jid: &str) -> Result<()> {
        KeyStorage::forget(self, jid)
    }

    fn is_keychain_backed(&self) -> bool {
        KeyStorage::is_keychain_backed(self)
    }
}

fn secret_store_key(jid: &str) -> String {
    format!("{PASSPHRASE_KEY_PREFIX}{jid}")
}

/// Turn a JID into a filesystem-safe filename stem.
pub fn sanitize_jid(jid: &str) -> String {
    jid.chars()
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() => c,
            '.' | '-' | '_' | '@' | '+' => c,
            _ => '_',
        })
        .collect()
}

fn write_temp_file_0600(path: &Path, data: &[u8]) -> Result<PathBuf> {
    let pid = std::process::id();
    let mut last_err = None;
    let mut created: Option<(PathBuf, fs::File)> = None;

    for _ in 0..8 {
        let mut nonce = [0u8; 8];
        OsRng.fill_bytes(&mut nonce);
        let mut tmp = path.as_os_str().to_os_string();
        tmp.push(format!(".tmp.{pid}.{}", hex::encode(nonce)));
        let tmp = PathBuf::from(tmp);

        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(&tmp) {
            Ok(file) => {
                created = Some((tmp, file));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
                continue;
            }
            Err(err) => {
                return Err(anyhow!(err).context(format!("open {}", tmp.display())));
            }
        }
    }

    let (tmp, mut file) = created.ok_or_else(|| {
        anyhow!(
            "failed to allocate unique temp file for {}: {:?}",
            path.display(),
            last_err
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(anyhow!(err).context(format!("chmod 0600 {}", tmp.display())));
        }
    }

    if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(anyhow!(err).context(format!("write & sync {}", tmp.display())));
    }
    drop(file);
    Ok(tmp)
}

/// Atomically write `data` to `path` with Unix `0o600` permissions on both the
/// unique sibling temp file (`create_new(true)` + `mode(0o600)`) and the
/// destination, flushing both file and parent directory. Never alters
/// permissions on pre-existing parent directories.
pub fn atomic_write_0600(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        create_missing_dirs_0700(parent)?;
    }

    let tmp = write_temp_file_0600(path, data)?;
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(anyhow!(err).context(format!("rename {} -> {}", tmp.display(), path.display())));
    }
    sync_parent(path)
}

fn create_missing_dirs_0700(dir: &Path) -> Result<()> {
    if dir.as_os_str().is_empty() || dir.exists() {
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut cur = dir;
    while !cur.as_os_str().is_empty() && !cur.exists() {
        missing.push(cur.to_path_buf());
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => break,
        }
    }
    for sub in missing.into_iter().rev() {
        match fs::create_dir(&sub) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&sub, fs::Permissions::from_mode(0o700))
                        .with_context(|| format!("chmod 0700 {}", sub.display()))?;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(anyhow!(err).context(format!("create directory {}", sub.display())));
            }
        }
    }
    Ok(())
}

fn ensure_dir_0700(dir: &Path) -> Result<()> {
    create_missing_dirs_0700(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod 0700 {}", dir.display()))?;
    }
    Ok(())
}

fn sync_parent(path: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .with_context(|| format!("sync parent dir {}", dir.display()))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn remove_durably(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => sync_parent(path),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(anyhow!(err).context(format!("remove {}", path.display()))),
    }
}

fn encrypt_cert_secrets(
    cert: Cert,
    password: &Password,
    override_params: Option<Argon2Params>,
    #[cfg(test)] fast_v4_s2k: bool,
) -> Result<Cert> {
    let mut packets: Vec<Packet> = Vec::new();
    for packet in cert.into_tsk().into_packets() {
        match packet {
            Packet::SecretKey(key) => {
                packets.push(Packet::SecretKey(encrypt_key_secret(
                    key,
                    password,
                    override_params,
                    #[cfg(test)]
                    fast_v4_s2k,
                )?));
            }
            Packet::SecretSubkey(key) => {
                packets.push(Packet::SecretSubkey(encrypt_key_secret(
                    key,
                    password,
                    override_params,
                    #[cfg(test)]
                    fast_v4_s2k,
                )?));
            }
            other => packets.push(other),
        }
    }
    Cert::from_packets(packets.into_iter()).context("rebuild cert after encrypting secrets")
}

fn encrypt_key_secret<R: key::KeyRole>(
    key: Key<key::SecretParts, R>,
    password: &Password,
    override_params: Option<Argon2Params>,
    #[cfg(test)] fast_v4_s2k: bool,
) -> Result<Key<key::SecretParts, R>> {
    if key.version() >= 6 {
        if let Some(params) = override_params {
            return attempt_argon2_encrypt(key, password, params);
        }
        match attempt_argon2_encrypt(key.clone(), password, Argon2Params::RFC9106_SECOND_OPTION) {
            Ok(out) => Ok(out),
            Err(primary_err) => {
                let msg = format!("{primary_err:#}").to_lowercase();
                if msg.contains("parallel") || msg.contains("lane") {
                    attempt_argon2_encrypt(key, password, Argon2Params::SERIAL_FALLBACK)
                        .context("Argon2id serial-fallback encryption failed")
                } else {
                    Err(primary_err)
                }
            }
        }
    } else {
        #[cfg(test)]
        if fast_v4_s2k {
            let s2k = S2K::new_iterated(openpgp::types::HashAlgorithm::SHA256, 1024)
                .context("build fast v4 S2K")?;
            let (pub_key, mut secret) = key.take_secret();
            secret
                .encrypt_in_place_with(&pub_key, s2k, SymmetricAlgorithm::AES256, None, password)
                .context("encrypt v4 secret key")?;
            let (out, _) = pub_key.add_secret(secret);
            return Ok(out);
        }
        key.encrypt_secret(password)
            .context("encrypt v4 secret key with default S2K")
    }
}

fn attempt_argon2_encrypt<R: key::KeyRole>(
    key: Key<key::SecretParts, R>,
    password: &Password,
    params: Argon2Params,
) -> Result<Key<key::SecretParts, R>> {
    let mut salt = [0u8; 16];
    openpgp::crypto::random(&mut salt).context("generate Argon2 salt")?;
    let s2k = S2K::Argon2 {
        salt,
        t: params.t,
        p: params.p,
        m: params.m,
    };
    let (pub_key, mut secret) = key.take_secret();
    secret
        .encrypt_in_place_with(
            &pub_key,
            s2k,
            SymmetricAlgorithm::AES256,
            Some(AEADAlgorithm::OCB),
            password,
        )
        .context("encrypt v6 secret key with Argon2id+OCB")?;
    let (out, _) = pub_key.add_secret(secret);
    Ok(out)
}

fn decrypt_cert_secrets(cert: Cert, password: &Password) -> Result<Cert> {
    let mut packets: Vec<Packet> = Vec::new();
    for packet in cert.into_tsk().into_packets() {
        match packet {
            Packet::SecretKey(key) if !key.has_unencrypted_secret() => {
                let decrypted = key
                    .decrypt_secret(password)
                    .context("decrypt primary secret key")?;
                packets.push(Packet::SecretKey(decrypted));
            }
            Packet::SecretSubkey(key) if !key.has_unencrypted_secret() => {
                let decrypted = key
                    .decrypt_secret(password)
                    .context("decrypt secret subkey")?;
                packets.push(Packet::SecretSubkey(decrypted));
            }
            other => packets.push(other),
        }
    }
    Cert::from_packets(packets.into_iter()).context("rebuild cert after decrypting secrets")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_key, KeyProfile};
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct MemoryKeychainStore(Mutex<HashMap<String, String>>);

    impl SecretStore for MemoryKeychainStore {
        fn get(&self, key: &str) -> Result<Option<String>> {
            Ok(self.0.lock().unwrap().get(key).cloned())
        }
        fn set(&self, key: &str, value: &str) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .insert(key.to_string(), value.to_string());
            Ok(())
        }
        fn delete(&self, key: &str) -> Result<()> {
            self.0.lock().unwrap().remove(key);
            Ok(())
        }
        fn is_keychain_backed(&self) -> bool {
            true
        }
    }

    #[test]
    fn primary_and_secondary_save_load_roundtrip_and_0600_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let storage = KeyStorage::with_file_fallback(dir.path().to_path_buf())
            .with_fast_kdf_for_tests();

        let jid = "alice@example.com";
        let primary = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let legacy = generate_key("xmpp:alice@example.com", KeyProfile::V4Cv25519).unwrap();

        assert!(!storage.has_persisted_key(jid));
        assert!(storage.load_primary(jid).unwrap().is_none());

        // Pre-create a world-readable stale .tmp file to prove atomic_write_0600 tightens mode.
        let key_path = storage.primary_key_path(jid);
        let mut stale_tmp = key_path.as_os_str().to_os_string();
        stale_tmp.push(".tmp");
        let stale_tmp = PathBuf::from(stale_tmp);
        fs::write(&stale_tmp, b"stale").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&stale_tmp, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let backed = storage
            .save_primary(jid, primary.secret_armored.as_str())
            .unwrap();
        assert!(!backed);
        assert!(storage.has_persisted_key(jid));

        storage
            .save_secondary(jid, &[legacy.secret_armored.as_str()])
            .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key_mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(key_mode, 0o600, "primary .key must be 0600");

            let sec_mode = fs::metadata(storage.secondary_keys_path(jid))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(sec_mode, 0o600, ".secondary.keys must be 0600");

            let pass_path = dir.path().join(format!("{}.pass", sanitize_jid(jid)));
            let pass_mode = fs::metadata(&pass_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(pass_mode, 0o600, ".pass file must be 0600");
        }

        let loaded = storage.load_primary(jid).unwrap().unwrap();
        assert_eq!(loaded.fingerprint, primary.fingerprint);
        assert!(loaded.is_post_quantum);
        assert!(!loaded.keychain_backed);

        let loaded_sec = storage.load_secondary(jid).unwrap();
        assert_eq!(loaded_sec.len(), 1);
        assert_eq!(loaded_sec[0].fingerprint, legacy.fingerprint);

        // Saving empty secondary slice removes the file.
        storage.save_secondary::<&str>(jid, &[]).unwrap();
        assert!(!storage.secondary_keys_path(jid).exists());

        storage.forget(jid).unwrap();
        assert!(!storage.has_persisted_key(jid));
        assert!(storage.load_primary(jid).unwrap().is_none());
    }

    #[test]
    fn pluggable_keychain_secret_store_sets_keychain_backed_true() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemoryKeychainStore(Mutex::new(HashMap::new())));
        let storage = KeyStorage::new(dir.path().to_path_buf(), store)
            .with_fast_kdf_for_tests();

        let key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
        let backed = storage
            .save_primary("bob@example.com", key.secret_armored.as_str())
            .unwrap();
        assert!(backed);

        let loaded = storage.load_primary("bob@example.com").unwrap().unwrap();
        assert_eq!(loaded.fingerprint, key.fingerprint);
        assert!(loaded.keychain_backed);
    }

    #[test]
    fn atomic_write_0600_does_not_chmod_preexisting_parent_and_supports_concurrency() {
        let dir = tempfile::tempdir().unwrap();
        let existing_parent = dir.path().join("user-downloads");
        fs::create_dir(&existing_parent).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&existing_parent, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let target = existing_parent.join("exported.asc");
        atomic_write_0600(&target, b"secret-export").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let parent_mode = fs::metadata(&existing_parent).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                parent_mode, 0o755,
                "pre-existing parent directory permissions must not be modified"
            );
            let file_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600);
        }

        // Newly created missing parent directory gets 0o700.
        let nested_parent = existing_parent.join("new-sub");
        let nested_file = nested_parent.join("key.asc");
        atomic_write_0600(&nested_file, b"nested").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let nested_mode = fs::metadata(&nested_parent).unwrap().permissions().mode() & 0o777;
            assert_eq!(nested_mode, 0o700);
        }

        // Concurrent writes to the same destination must not collide on temp file names.
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let path = target.clone();
                std::thread::spawn(move || {
                    for j in 0..10 {
                        let payload = format!("writer-{i}-iter-{j}");
                        atomic_write_0600(&path, payload.as_bytes()).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let final_content = fs::read_to_string(&target).unwrap();
        assert!(final_content.starts_with("writer-"));
    }

    #[test]
    fn load_secondary_reloads_all_three_persisted_secondary_keys() {
        let dir = tempfile::tempdir().unwrap();
        let storage = KeyStorage::with_file_fallback(dir.path().to_path_buf())
            .with_fast_kdf_for_tests();
        let jid = "multi@example.com";

        let k1 = generate_key("xmpp:multi@example.com", KeyProfile::V6Pqc).unwrap();
        let k2 = generate_key("xmpp:multi@example.com", KeyProfile::V4Cv25519).unwrap();
        let k3 = generate_key("xmpp:multi@example.com", KeyProfile::V6Pqc).unwrap();

        storage
            .save_secondary(
                jid,
                &[
                    k1.secret_armored.as_str(),
                    k2.secret_armored.as_str(),
                    k3.secret_armored.as_str(),
                ],
            )
            .unwrap();

        let reloaded = storage.load_secondary(jid).unwrap();
        let fps: Vec<String> = reloaded.into_iter().map(|b| b.fingerprint).collect();
        assert_eq!(fps, vec![k1.fingerprint, k2.fingerprint, k3.fingerprint]);
    }

    #[test]
    fn load_secondary_skips_corrupted_armored_block_and_loads_intact_keys() {
        let dir = tempfile::tempdir().unwrap();
        let storage = KeyStorage::with_file_fallback(dir.path().to_path_buf())
            .with_fast_kdf_for_tests();
        let jid = "corrupt-sec@example.com";

        let primary = generate_key("xmpp:corrupt-sec@example.com", KeyProfile::V6Pqc).unwrap();
        let s1 = generate_key("xmpp:corrupt-sec@example.com", KeyProfile::V6Pqc).unwrap();
        let s2 = generate_key("xmpp:corrupt-sec@example.com", KeyProfile::V4Cv25519).unwrap();

        storage
            .save_primary(jid, primary.secret_armored.as_str())
            .unwrap();
        storage
            .save_secondary(jid, &[s1.secret_armored.as_str(), s2.secret_armored.as_str()])
            .unwrap();

        // Inject a corrupted armored block between the two valid encrypted secondary blocks.
        let sec_path = storage.secondary_keys_path(jid);
        let original = fs::read_to_string(&sec_path).unwrap();
        let marker = "-----END PGP PRIVATE KEY BLOCK-----";
        let split_pos = original
            .find(marker)
            .expect("first block end marker present")
            + marker.len();
        let corrupted = format!(
            "{}\n\n-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n!!!not-valid-base64-corrupted!!!\n-----END PGP PRIVATE KEY BLOCK-----\n{}",
            &original[..split_pos],
            &original[split_pos..]
        );
        fs::write(&sec_path, corrupted).unwrap();

        let reloaded_primary = storage.load_primary(jid).unwrap().unwrap();
        assert_eq!(reloaded_primary.fingerprint, primary.fingerprint);

        let reloaded_sec = storage.load_secondary(jid).unwrap();
        let fps: Vec<String> = reloaded_sec.into_iter().map(|b| b.fingerprint).collect();
        assert_eq!(fps, vec![s1.fingerprint, s2.fingerprint]);
    }

    #[test]
    fn file_fallback_set_if_absent_is_atomic_under_concurrency_and_never_exposes_empty_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FileFallbackSecretStore::new(dir.path().to_path_buf()));
        let key = "openpgp_passphrase:race@example.com";

        let handles: Vec<_> = (0..12)
            .map(|i| {
                let s = Arc::clone(&store);
                std::thread::spawn(move || {
                    let candidate = format!("passphrase-candidate-{i:02}-{}", "x".repeat(32));
                    let effective = s.set_if_absent(key, &candidate).unwrap();
                    assert!(
                        !effective.is_empty(),
                        "set_if_absent must never return empty"
                    );
                    effective
                })
            })
            .collect();

        let results: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winner = &results[0];
        for r in &results {
            assert_eq!(
                r, winner,
                "every concurrent caller must observe the same winning secret"
            );
        }
        assert_eq!(store.get(key).unwrap().as_deref(), Some(winner.as_str()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.pass_path(key))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn empty_stored_passphrase_is_rejected_on_read_and_mint() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FileFallbackSecretStore::new(dir.path().to_path_buf()));
        let jid = "empty-pass@example.com";
        let secret_store: Arc<dyn SecretStore> = store.clone();
        let storage = KeyStorage::new(dir.path().to_path_buf(), secret_store)
            .with_fast_kdf_for_tests();

        // Simulate a pre-existing 0-byte .pass file on disk.
        let pass_path = store.pass_path(&secret_store_key(jid));
        fs::write(&pass_path, b"").unwrap();

        let err = storage
            .read_passphrase(jid)
            .expect_err("read_passphrase must reject empty decoded passphrase");
        assert!(format!("{err:#}").contains("empty"));

        let err = storage
            .get_or_mint_passphrase(jid)
            .expect_err("get_or_mint_passphrase must reject empty stored passphrase");
        assert!(format!("{err:#}").contains("empty"));

        // Also test a SecretStore whose set_if_absent returns an empty value concurrently.
        struct EmptyReturningStore;
        impl SecretStore for EmptyReturningStore {
            fn get(&self, _key: &str) -> Result<Option<String>> {
                Ok(None)
            }
            fn set(&self, _key: &str, _value: &str) -> Result<()> {
                Ok(())
            }
            fn delete(&self, _key: &str) -> Result<()> {
                Ok(())
            }
            fn set_if_absent(&self, _key: &str, _value: &str) -> Result<String> {
                Ok("   ".to_string())
            }
        }
        let empty_storage =
            KeyStorage::new(dir.path().to_path_buf(), Arc::new(EmptyReturningStore))
                .with_fast_kdf_for_tests();
        let err = empty_storage
            .get_or_mint_passphrase(jid)
            .expect_err("get_or_mint_passphrase must reject empty value from set_if_absent");
        assert!(format!("{err:#}").contains("empty"));
    }

    #[test]
    fn file_fallback_set_if_absent_is_idempotent_cleans_temp_files_and_supports_create_new_fallback()
    {
        let dir = tempfile::tempdir().unwrap();
        let store = FileFallbackSecretStore::new(dir.path().to_path_buf());
        let key = "openpgp_passphrase:idempotent@example.com";

        let first = store.set_if_absent(key, "initial-secret-value").unwrap();
        assert_eq!(first, "initial-secret-value");

        // Second call must return existing value without overwriting and leave zero temp files.
        let second = store.set_if_absent(key, "replacement-must-not-win").unwrap();
        assert_eq!(second, "initial-secret-value");
        assert_eq!(
            store.get(key).unwrap().as_deref(),
            Some("initial-secret-value")
        );

        let entries: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries.len(), 1, "no leftover temp files expected: {entries:?}");
        assert!(
            entries[0].ends_with(".pass"),
            "only .pass file should remain: {entries:?}"
        );

        // Verify hard-link unsupported classifier and create_new fallback path directly.
        assert!(is_hard_link_unsupported(&std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "hard links unsupported",
        )));
        #[cfg(unix)]
        {
            assert!(is_hard_link_unsupported(&std::io::Error::from_raw_os_error(1)));
            assert!(is_hard_link_unsupported(&std::io::Error::from_raw_os_error(18)));
        }
        assert!(!is_hard_link_unsupported(&std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "exists",
        )));

        let fallback_key = "openpgp_passphrase:no-hardlink@example.com";
        let fallback_path = store.pass_path(fallback_key);
        let created = store
            .create_new_passphrase_file(fallback_key, &fallback_path, "fallback-secret")
            .unwrap();
        assert_eq!(created, "fallback-secret");
        let existing = store
            .create_new_passphrase_file(fallback_key, &fallback_path, "must-not-overwrite")
            .unwrap();
        assert_eq!(existing, "fallback-secret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&fallback_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
