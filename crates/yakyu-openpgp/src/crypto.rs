// @scope.file yakyu_openpgp.crypto
// @hash sha256:369aae0fe31def72
// Unified Sequoia-PGP cryptographic engine shared across Native and WebAssembly targets supporting RFC 4880 v4, RFC 9580 v6, and RFC 9980 post-quantum (ML-DSA + ML-KEM) keys. Enforces 8 MiB plaintext bounds, strict Sign-then-Encrypt layer ordering, PKESK KeyHandle-first matching excluding signing keys, +1h clock-skew parity, volatile memory zeroization, and XEP-0373 base64/armor conversion.

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use sequoia_openpgp as openpgp;
use sequoia_openpgp::{
    cert::{
        amalgamation::{ValidAmalgamation, ValidateAmalgamation},
        Cert, CertBuilder, CipherSuite, KeyBuilder, SubkeyRevocationBuilder,
    },
    crypto::{Password, S2K, SessionKey},
    packet::{
        key::{self, Key},
        signature::SignatureBuilder,
        Packet, UserID, PKESK, SKESK,
    },
    parse::{
        stream::{
            DecryptionHelper, DecryptorBuilder, MessageLayer, MessageStructure,
            VerificationError, VerificationHelper,
        },
        Parse,
    },
    policy::StandardPolicy,
    serialize::{
        stream::{Armorer, Encryptor, LiteralWriter, Message, Recipient, Signer},
        SerializeInto,
    },
    types::{
        AEADAlgorithm, HashAlgorithm, KeyFlags, PublicKeyAlgorithm, ReasonForRevocation,
        RevocationStatus, SignatureType, SymmetricAlgorithm,
    },
    Fingerprint, KeyHandle, Profile,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{Read as _, Write as _};
use std::ops::Deref;
use std::str::FromStr;
use std::sync::{atomic::Ordering, Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CERT_CACHE_CAPACITY: usize = 256;

struct CertCache {
    map: HashMap<(usize, [u8; 32]), (u64, Arc<Cert>)>,
    tick: u64,
}

static CERT_CACHE: OnceLock<Mutex<CertCache>> = OnceLock::new();

fn cert_cache() -> &'static Mutex<CertCache> {
    CERT_CACHE.get_or_init(|| {
        Mutex::new(CertCache {
            map: HashMap::with_capacity(64),
            tick: 0,
        })
    })
}

fn cert_cache_key(bytes: &[u8]) -> (usize, [u8; 32]) {
    use sha2::{Digest as _, Sha256};
    let digest = Sha256::digest(bytes);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&digest);
    (bytes.len(), hash)
}

fn parse_cert_cached(bytes: &[u8]) -> openpgp::Result<Arc<Cert>> {
    let key = cert_cache_key(bytes);
    if let Ok(mut guard) = cert_cache().lock() {
        let state = &mut *guard;
        if let Some((last_used, cert)) = state.map.get_mut(&key) {
            state.tick = state.tick.wrapping_add(1);
            *last_used = state.tick;
            return Ok(Arc::clone(cert));
        }
    }
    let cert = Arc::new(Cert::from_bytes(bytes)?);
    // Never cache TSKs (secret-key certificates) in the global process-wide cache.
    if !cert.is_tsk() {
        if let Ok(mut guard) = cert_cache().lock() {
            let state = &mut *guard;
            if state.map.len() >= CERT_CACHE_CAPACITY && !state.map.contains_key(&key) {
                if let Some(evict_key) = state
                    .map
                    .iter()
                    .min_by_key(|(_, (tick, _))| *tick)
                    .map(|(k, _)| *k)
                {
                    state.map.remove(&evict_key);
                }
            }
            state.tick = state.tick.wrapping_add(1);
            let tick = state.tick;
            state.map.insert(key, (tick, Arc::clone(&cert)));
        }
    }
    Ok(cert)
}

/// Clear all cached parsed OpenPGP public certificates from memory.
pub fn clear_cert_cache() {
    if let Ok(mut guard) = cert_cache().lock() {
        guard.map.clear();
    }
}

/// Upper bound on decrypted message plaintext size (8 MiB).
/// Generous enough for any XEP-0373 signcrypt stanza while defending against
/// OpenPGP compressed-data decompression bombs exhausting process memory.
pub const MAX_MESSAGE_PLAINTEXT_BYTES: u64 = 8 * 1024 * 1024;

/// Clock-skew tolerance (+1 hour) applied when verifying message signatures,
/// matching the Web WASM backend's `clockSkewMs = 3_600_000` so native and
/// Web clients agree identically on future-dated signatures.
pub const SIGNATURE_CLOCK_SKEW_TOLERANCE_SECS: u64 = 3600;

/// Portable wall-clock time helper that works on both native targets and
/// `wasm32-unknown-unknown` (where `SystemTime::now()` panics).
pub fn now_system_time() -> SystemTime {
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    {
        let ms = js_sys::Date::now();
        UNIX_EPOCH + Duration::from_millis(if ms.is_finite() && ms > 0.0 { ms as u64 } else { 0 })
    }
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    {
        SystemTime::now()
    }
}

/// Heap-allocated string whose underlying buffer is overwritten with zeros
/// using volatile writes + a `SeqCst` compiler fence when dropped. `Debug` is
/// redacted so secret-key armor never leaks into logs or panic messages.
#[derive(Clone, PartialEq, Eq)]
pub struct ZeroizingString(String);

impl ZeroizingString {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for ZeroizingString {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for ZeroizingString {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl Deref for ZeroizingString {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for ZeroizingString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl AsRef<[u8]> for ZeroizingString {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for ZeroizingString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"<redacted>\"")
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        // SAFETY: We own the String's underlying Vec<u8> and clear it right
        // after overwriting every initialized byte AND spare capacity byte, so
        // UTF-8 invariants remain intact and no shrunk/reallocated tail leaks.
        unsafe {
            let vec = self.0.as_mut_vec();
            for b in vec.iter_mut() {
                std::ptr::write_volatile(b, 0);
            }
            for slot in vec.spare_capacity_mut() {
                std::ptr::write_volatile(slot.as_mut_ptr(), 0);
            }
            std::sync::atomic::compiler_fence(Ordering::SeqCst);
            vec.clear();
        }
    }
}

/// Heap-allocated byte buffer whose contents are overwritten with zeros using
/// volatile writes + a `SeqCst` compiler fence when dropped. `Debug` is
/// redacted so raw TSK bytes or passphrases never leak into logs.
#[derive(Clone, PartialEq, Eq)]
pub struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

impl From<Vec<u8>> for ZeroizingBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl Deref for ZeroizingBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for ZeroizingBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for ZeroizingBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"<redacted bytes>\"")
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        for b in self.0.iter_mut() {
            // SAFETY: `b` is a valid mutable reference to an owned byte.
            unsafe {
                std::ptr::write_volatile(b, 0);
            }
        }
        for slot in self.0.spare_capacity_mut() {
            // SAFETY: `slot` points to owned spare allocation inside `self.0`.
            unsafe {
                std::ptr::write_volatile(slot.as_mut_ptr(), 0);
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
        self.0.clear();
    }
}

/// Supported OpenPGP key generation profiles across RFC 4880, RFC 9580, and
/// RFC 9980 post-quantum cryptography.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyProfile {
    /// RFC 4880 v4 Ed25519/Cv25519 legacy-interoperable key (40-hex fingerprint).
    V4Cv25519,
    /// RFC 9580 v6 Ed25519/X25519 classical key (64-hex fingerprint).
    V6Cv25519,
    /// RFC 9980 v6 hybrid post-quantum key: ML-DSA-65+Ed25519 + ML-KEM-768+X25519.
    #[default]
    V6Pqc,
    /// RFC 9980 v6 high-security hybrid post-quantum key: ML-DSA-87+Ed448 + ML-KEM-1024+X448.
    V6PqcHigh,
}

impl KeyProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::V4Cv25519 => "v4-cv25519",
            Self::V6Cv25519 => "v6-cv25519",
            Self::V6Pqc => "v6-pqc",
            Self::V6PqcHigh => "v6-pqc-high",
        }
    }

    fn to_sequoia(self) -> (Profile, CipherSuite) {
        match self {
            Self::V4Cv25519 => (Profile::RFC4880, CipherSuite::Cv25519),
            Self::V6Cv25519 => (Profile::RFC9580, CipherSuite::Cv25519),
            Self::V6Pqc => (Profile::RFC9580, CipherSuite::MLDSA65_Ed25519),
            Self::V6PqcHigh => (Profile::RFC9580, CipherSuite::MLDSA87_Ed448),
        }
    }
}

impl FromStr for KeyProfile {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "v4-cv25519" | "v4" => Ok(Self::V4Cv25519),
            "v6-cv25519" | "v6" => Ok(Self::V6Cv25519),
            "v6-pqc" | "pqc" | "mldsa65-ed25519" => Ok(Self::V6Pqc),
            "v6-pqc-high" | "mldsa87-ed448" => Ok(Self::V6PqcHigh),
            other => Err(anyhow!("unsupported key profile: {other}")),
        }
    }
}

/// Precise classification of signature verification on a decrypted OpenPGP message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureStatus {
    /// An inner signature (inside the encryption layer) verified against a supplied sender cert.
    Verified,
    /// A supplied sender cert matched the inner signature's issuer, or verification failed permanently.
    Bad,
    /// An inner signature is present, but no supplied sender cert matched its issuer.
    MissingKey,
    /// A signature appeared OUTSIDE the encryption layer (Encrypt-then-Sign) with no inner signature.
    OuterSignature,
    /// The message carried no signature.
    None,
}

impl SignatureStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Bad => "bad",
            Self::MissingKey => "missing-key",
            Self::OuterSignature => "outer-signature",
            Self::None => "none",
        }
    }
}

/// Internal bundle holding both public metadata and zeroizing secret-key armor.
/// Intentionally does NOT implement `Serialize` or `Deserialize` so secret
/// material cannot accidentally cross IPC or JSON boundaries.
#[derive(Debug, Clone)]
pub struct KeyBundle {
    /// Upper-case hex fingerprint (40 chars for v4, 64 for v6), no separators.
    pub fingerprint: String,
    /// ASCII-armored public key block with retired encryption subkeys stripped.
    pub public_armored: String,
    /// ASCII-armored full secret key block (retired subkeys retained for history).
    pub secret_armored: ZeroizingString,
    /// Whether the at-rest passphrase backing this key lives in an OS keychain.
    pub keychain_backed: bool,
    /// ISO 8601 UTC primary-key creation time.
    pub created_at: String,
    /// Upper-case hex fingerprints of the primary key and EVERY subkey, retired included.
    pub component_fingerprints: Vec<String>,
    /// OpenPGP primary key packet version (4 = RFC 4880, 6 = RFC 9580).
    pub version: u8,
    /// Human-readable primary key algorithm label (e.g. `"ML-DSA-65+Ed25519"`).
    pub primary_algorithm: String,
    /// Human-readable labels for active transport-encryption subkeys.
    pub encryption_algorithms: Vec<String>,
    /// True iff both primary and at least one active encryption subkey use RFC 9980 PQC.
    pub is_post_quantum: bool,
    /// True iff at least one active transport-encryption subkey is present.
    pub has_encryption_subkey: bool,
}

/// Public-only projection of [`KeyBundle`] safe to serialize across IPC / UI boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyInfo {
    pub fingerprint: String,
    pub public_armored: String,
    pub keychain_backed: bool,
    pub created_at: String,
    pub component_fingerprints: Vec<String>,
    pub version: u8,
    pub primary_algorithm: String,
    pub encryption_algorithms: Vec<String>,
    pub is_post_quantum: bool,
    pub has_encryption_subkey: bool,
}

impl From<&KeyBundle> for PublicKeyInfo {
    fn from(bundle: &KeyBundle) -> Self {
        Self {
            fingerprint: bundle.fingerprint.clone(),
            public_armored: bundle.public_armored.clone(),
            keychain_backed: bundle.keychain_backed,
            created_at: bundle.created_at.clone(),
            component_fingerprints: bundle.component_fingerprints.clone(),
            version: bundle.version,
            primary_algorithm: bundle.primary_algorithm.clone(),
            encryption_algorithms: bundle.encryption_algorithms.clone(),
            is_post_quantum: bundle.is_post_quantum,
            has_encryption_subkey: bundle.has_encryption_subkey,
        }
    }
}

/// Public metadata describing an archived decrypt-only secondary secret key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecondaryKeyInfo {
    pub fingerprint: String,
    pub created_at: String,
    pub version: u8,
    pub primary_algorithm: String,
    pub encryption_algorithms: Vec<String>,
    pub is_post_quantum: bool,
}

impl From<&KeyBundle> for SecondaryKeyInfo {
    fn from(bundle: &KeyBundle) -> Self {
        Self {
            fingerprint: bundle.fingerprint.clone(),
            created_at: bundle.created_at.clone(),
            version: bundle.version,
            primary_algorithm: bundle.primary_algorithm.clone(),
            encryption_algorithms: bundle.encryption_algorithms.clone(),
            is_post_quantum: bundle.is_post_quantum,
        }
    }
}

/// Structural validation metrics returned by [`validate_cert`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertValidation {
    pub fingerprint: String,
    pub created_at: String,
    pub encryption_subkey_count: usize,
    pub has_encryption_subkey: bool,
    pub user_ids: Vec<String>,
    pub subkey_fingerprints: Vec<String>,
    pub version: u8,
    pub primary_algorithm: String,
    pub encryption_algorithms: Vec<String>,
    pub is_post_quantum: bool,
    pub has_expiration: bool,
}

/// Output of [`decrypt_and_verify`] / [`decrypt_and_verify_with_limit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptOutput {
    pub plaintext: String,
    pub signature_verified: bool,
    pub signer_fingerprint: Option<String>,
    pub signature_present: bool,
    pub signature_status: SignatureStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_not_yet_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decrypted_by_fingerprint: Option<String>,
    pub decrypted_with_pqc: bool,
}

/// ASCII armor block kinds for XEP-0373 base64 <-> armor conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenPgpBlockKind {
    Message,
    PublicKey,
    SecretKey,
    Signature,
}

impl OpenPgpBlockKind {
    fn header_label(self) -> &'static str {
        match self {
            Self::Message => "PGP MESSAGE",
            Self::PublicKey => "PGP PUBLIC KEY BLOCK",
            Self::SecretKey => "PGP PRIVATE KEY BLOCK",
            Self::Signature => "PGP SIGNATURE",
        }
    }
}

/// Strip whitespace and lowercase a fingerprint for comparison.
pub fn normalize_fingerprint(fingerprint: &str) -> String {
    fingerprint
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// Canonical XEP-0373 uppercase hex fingerprint with whitespace removed.
pub fn to_xep0373_fingerprint(fingerprint: &str) -> String {
    fingerprint
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(|c| c.to_uppercase())
        .collect()
}

/// Case- and whitespace-insensitive fingerprint equality check.
pub fn fingerprints_equal(a: &str, b: &str) -> bool {
    normalize_fingerprint(a) == normalize_fingerprint(b)
}

/// Classify whether an OpenPGP public-key algorithm is RFC 9980 post-quantum.
pub fn is_pqc_algorithm(algo: PublicKeyAlgorithm) -> bool {
    matches!(
        algo,
        PublicKeyAlgorithm::MLDSA65_Ed25519
            | PublicKeyAlgorithm::MLDSA87_Ed448
            | PublicKeyAlgorithm::MLKEM768_X25519
            | PublicKeyAlgorithm::MLKEM1024_X448
            | PublicKeyAlgorithm::SLHDSA128s
            | PublicKeyAlgorithm::SLHDSA128f
            | PublicKeyAlgorithm::SLHDSA256s
    )
}

/// Human-readable label for an OpenPGP public-key algorithm.
pub fn algo_label(algo: PublicKeyAlgorithm) -> String {
    match algo {
        PublicKeyAlgorithm::MLDSA65_Ed25519 => "ML-DSA-65+Ed25519".to_string(),
        PublicKeyAlgorithm::MLDSA87_Ed448 => "ML-DSA-87+Ed448".to_string(),
        PublicKeyAlgorithm::MLKEM768_X25519 => "ML-KEM-768+X25519".to_string(),
        PublicKeyAlgorithm::MLKEM1024_X448 => "ML-KEM-1024+X448".to_string(),
        PublicKeyAlgorithm::SLHDSA128s => "SLH-DSA-128s".to_string(),
        PublicKeyAlgorithm::SLHDSA128f => "SLH-DSA-128f".to_string(),
        PublicKeyAlgorithm::SLHDSA256s => "SLH-DSA-256s".to_string(),
        PublicKeyAlgorithm::Ed25519 => "Ed25519".to_string(),
        PublicKeyAlgorithm::X25519 => "X25519".to_string(),
        PublicKeyAlgorithm::Ed448 => "Ed448".to_string(),
        PublicKeyAlgorithm::X448 => "X448".to_string(),
        PublicKeyAlgorithm::EdDSA => "EdDSA (legacy)".to_string(),
        PublicKeyAlgorithm::ECDH => "ECDH (legacy)".to_string(),
        PublicKeyAlgorithm::ECDSA => "ECDSA".to_string(),
        #[allow(deprecated)]
        PublicKeyAlgorithm::RSAEncryptSign
        | PublicKeyAlgorithm::RSAEncrypt
        | PublicKeyAlgorithm::RSASign => "RSA".to_string(),
        other => format!("{other}"),
    }
}

#[allow(deprecated)]
fn is_encryption_capable_algo(algo: PublicKeyAlgorithm) -> bool {
    matches!(
        algo,
        PublicKeyAlgorithm::RSAEncryptSign
            | PublicKeyAlgorithm::RSAEncrypt
            | PublicKeyAlgorithm::ElGamalEncrypt
            | PublicKeyAlgorithm::ElGamalEncryptSign
            | PublicKeyAlgorithm::ECDH
            | PublicKeyAlgorithm::X25519
            | PublicKeyAlgorithm::X448
            | PublicKeyAlgorithm::MLKEM768_X25519
            | PublicKeyAlgorithm::MLKEM1024_X448
    )
}

pub(crate) fn key_allows_encryption<'a, 'p, P, R, R2, C>(
    ka: &openpgp::cert::amalgamation::key::KeyAmalgamation<'a, P, R, R2>,
    policy: &'a StandardPolicy<'p>,
    now: SystemTime,
) -> bool
where
    'p: 'a,
    C: 'a,
    P: openpgp::packet::key::KeyParts,
    R: openpgp::packet::key::KeyRole,
    openpgp::cert::amalgamation::key::KeyAmalgamation<'a, P, R, R2>:
        Clone + ValidateAmalgamation<'a, C>,
    <openpgp::cert::amalgamation::key::KeyAmalgamation<'a, P, R, R2> as ValidateAmalgamation<
        'a,
        C,
    >>::V: ValidAmalgamation<'a, C>,
{
    if !is_encryption_capable_algo(ka.key().pk_algo()) {
        return false;
    }
    // Evaluate only this single amalgamation at `now` first (falling back to `None` = latest
    // valid self-signature across timestamps so delayed binding signatures are still inspected),
    // and fail closed (`false`) whenever no explicit encryption KeyFlags exist (never defaulting
    // signing-only RSA subkeys to encryption-capable).
    let flags = ka
        .clone()
        .with_policy(policy, now)
        .ok()
        .and_then(|vka| ValidAmalgamation::binding_signature(&vka).key_flags())
        .or_else(|| {
            ka.clone()
                .with_policy(policy, None)
                .ok()
                .and_then(|vka| ValidAmalgamation::binding_signature(&vka).key_flags())
        });
    flags
        .map(|f| f.for_transport_encryption() || f.for_storage_encryption())
        .unwrap_or(false)
}

fn key_handle_is_wildcard(kh: &KeyHandle) -> bool {
    matches!(kh, KeyHandle::KeyID(id) if id.is_wildcard())
}

fn pkesk_is_wildcard(pkesk: &PKESK) -> bool {
    match pkesk.recipient() {
        None => true,
        Some(kh) => key_handle_is_wildcard(&kh),
    }
}

fn pkesk_matches_key<P, R>(pkesk: &PKESK, key: &openpgp::packet::Key<P, R>) -> bool
where
    P: openpgp::packet::key::KeyParts,
    R: openpgp::packet::key::KeyRole,
{
    match pkesk.recipient() {
        Some(recipient) if !key_handle_is_wildcard(&recipient) => {
            recipient.aliases(key.key_handle())
        }
        _ => false,
    }
}

fn cert_is_active_and_unrevoked(cert: &Cert, policy: &StandardPolicy, now: SystemTime) -> bool {
    if matches!(cert.revocation_status(policy, now), RevocationStatus::Revoked(_)) {
        return false;
    }
    cert.with_policy(policy, now)
        .map(|vc| vc.alive().is_ok())
        .unwrap_or(false)
}

fn cert_is_post_quantum(cert: &Cert, policy: &StandardPolicy, now: SystemTime) -> bool {
    if !cert_is_active_and_unrevoked(cert, policy, now) {
        return false;
    }
    let primary_pqc = is_pqc_algorithm(cert.primary_key().key().pk_algo());
    let has_pqc_enc = cert
        .keys()
        .with_policy(policy, now)
        .supported()
        .alive()
        .revoked(false)
        .for_transport_encryption()
        .any(|ka| is_pqc_algorithm(ka.key().pk_algo()));
    primary_pqc && has_pqc_enc
}

fn key_creation_iso(cert: &Cert) -> Result<String> {
    let seconds = cert
        .primary_key()
        .key()
        .creation_time()
        .duration_since(UNIX_EPOCH)
        .context("primary key creation time predates Unix epoch")?
        .as_secs();
    Ok(format_iso8601(seconds))
}

fn format_iso8601(epoch_secs: u64) -> String {
    let s = epoch_secs;
    let days = s / 86400;
    let time_of_day = s % 86400;
    let h = time_of_day / 3600;
    let m = (time_of_day % 3600) / 60;
    let sec = time_of_day % 60;

    let z = days as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mon = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mon <= 2 { y + 1 } else { y };
    format!("{y:04}-{mon:02}-{d:02}T{h:02}:{m:02}:{sec:02}Z")
}

/// Strip expired/retired encryption subkeys from `cert` for public PEP export
/// while preserving active encryption subkeys and signing subkeys.
pub(crate) fn published_cert(cert: &Cert, now: SystemTime) -> Cert {
    let policy = StandardPolicy::new();
    let retired_enc_fps: HashSet<Fingerprint> = cert
        .keys()
        .with_policy(&policy, now)
        .subkeys()
        .filter(|ka| {
            let is_enc = ka
                .key_flags()
                .map(|f| f.for_transport_encryption() || f.for_storage_encryption())
                .unwrap_or(false);
            is_enc
                && (ka.alive().is_err()
                    || matches!(ka.revocation_status(), RevocationStatus::Revoked(_)))
        })
        .map(|ka| ka.key().fingerprint())
        .collect();
    if retired_enc_fps.is_empty() {
        return cert.clone();
    }
    cert.clone()
        .retain_subkeys(|sk| !retired_enc_fps.contains(&sk.key().fingerprint()))
}

fn armored_public(cert: &Cert, now: SystemTime) -> Result<String> {
    let bytes = published_cert(cert, now)
        .armored()
        .to_vec()
        .context("serialize public key to armor")?;
    String::from_utf8(bytes).context("armored public key is not UTF-8")
}

fn armored_secret(cert: &Cert) -> Result<ZeroizingString> {
    let bytes = cert
        .as_tsk()
        .armored()
        .to_vec()
        .context("serialize secret key to armor")?;
    let s = String::from_utf8(bytes).context("armored secret key is not UTF-8")?;
    Ok(ZeroizingString::from(s))
}

fn component_fingerprints(cert: &Cert) -> Vec<String> {
    std::iter::once(cert.fingerprint().to_hex())
        .chain(cert.keys().subkeys().map(|ka| ka.key().fingerprint().to_hex()))
        .collect()
}

/// Construct a [`KeyBundle`] from a Sequoia [`Cert`], stripping retired
/// encryption subkeys from `public_armored` while keeping all subkeys in
/// `secret_armored`.
pub fn bundle_from_cert(cert: &Cert, keychain_backed: bool) -> Result<KeyBundle> {
    bundle_from_cert_at(cert, keychain_backed, now_system_time())
}

pub(crate) fn bundle_from_cert_at(
    cert: &Cert,
    keychain_backed: bool,
    now: SystemTime,
) -> Result<KeyBundle> {
    let policy = StandardPolicy::new();
    let enc_algos: Vec<String> = if cert_is_active_and_unrevoked(cert, &policy, now) {
        cert.keys()
            .with_policy(&policy, now)
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption()
            .map(|ka| algo_label(ka.key().pk_algo()))
            .collect()
    } else {
        Vec::new()
    };
    let has_encryption_subkey = !enc_algos.is_empty();
    let primary_algo = cert.primary_key().key().pk_algo();
    Ok(KeyBundle {
        fingerprint: cert.fingerprint().to_hex(),
        public_armored: armored_public(cert, now)?,
        secret_armored: armored_secret(cert)?,
        keychain_backed,
        created_at: key_creation_iso(cert)?,
        component_fingerprints: component_fingerprints(cert),
        version: cert.primary_key().key().version(),
        primary_algorithm: algo_label(primary_algo),
        encryption_algorithms: enc_algos,
        is_post_quantum: cert_is_post_quantum(cert, &policy, now),
        has_encryption_subkey,
    })
}

/// Generate a fresh OpenPGP certificate with no expiration under `profile`.
pub fn generate_key(user_id: &str, profile: KeyProfile) -> Result<KeyBundle> {
    let (pg_profile, cipher_suite) = profile.to_sequoia();
    let now = now_system_time();
    let (cert, _revocation) = CertBuilder::general_purpose(Some(user_id))
        .set_profile(pg_profile)
        .context("select OpenPGP key profile")?
        .set_cipher_suite(cipher_suite)
        .set_creation_time(now)
        .set_validity_period(None)
        .generate()
        .context("generate OpenPGP cert")?;
    bundle_from_cert_at(&cert, false, now)
}

fn encrypt_with_optional_signer(
    own_secret_armored: Option<&str>,
    recipient_public_armored: &[String],
    plaintext: &str,
    sign_time: SystemTime,
) -> Result<String> {
    let now = now_system_time();
    let policy = StandardPolicy::new();
    let sender_cert = match own_secret_armored {
        Some(armored) => {
            Some(parse_cert_cached(armored.as_bytes()).context("parse sender secret key")?)
        }
        None => None,
    };

    // Malformed recipient certs are a hard error — silently dropping a recipient
    // would prevent them from reading the message.
    let mut recipient_certs: Vec<Arc<Cert>> = Vec::with_capacity(recipient_public_armored.len());
    for armored in recipient_public_armored {
        let cert = parse_cert_cached(armored.as_bytes())
            .context("parse recipient public key (multi-recipient encrypt)")?;
        recipient_certs.push(cert);
    }

    let mut seen_fps = HashSet::new();
    let mut recipients: Vec<Recipient> = Vec::new();
    for cert in &recipient_certs {
        if !cert_is_active_and_unrevoked(cert, &policy, now) {
            return Err(anyhow!(
                "recipient certificate {} is revoked or expired",
                cert.fingerprint()
            ));
        }
        let mut added_for_cert = false;
        for ka in cert
            .keys()
            .with_policy(&policy, now)
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption()
        {
            added_for_cert = true;
            if seen_fps.insert(ka.key().fingerprint()) {
                recipients.push(Recipient::from(ka));
            }
        }
        if !added_for_cert {
            return Err(anyhow!(
                "recipient certificate {} has no usable encryption subkey",
                cert.fingerprint()
            ));
        }
    }
    if let Some(ref sc) = sender_cert {
        if !cert_is_active_and_unrevoked(sc, &policy, now) {
            return Err(anyhow!(
                "sender certificate {} is revoked or expired",
                sc.fingerprint()
            ));
        }
        for ka in sc
            .keys()
            .with_policy(&policy, now)
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption()
        {
            if seen_fps.insert(ka.key().fingerprint()) {
                recipients.push(Recipient::from(ka));
            }
        }
    }

    if recipients.is_empty() {
        return Err(anyhow!("no usable encryption-capable recipient key"));
    }

    let mut sink: Vec<u8> = Vec::new();
    {
        let message = Message::new(&mut sink);
        let message = Armorer::new(message).build().context("build armorer")?;
        let message = Encryptor::for_recipients(message, recipients)
            .build()
            .context("build encryptor")?;
        let message = if let Some(ref sc) = sender_cert {
            let signer_keypair = sc
                .keys()
                .with_policy(&policy, now)
                .supported()
                .alive()
                .revoked(false)
                .for_signing()
                .secret()
                .next()
                .ok_or_else(|| anyhow!("sender certificate has no usable signing key"))?
                .key()
                .clone()
                .into_keypair()
                .context("unlock sender signing key")?;
            // Sign INSIDE the encryption layer (Sign-then-Encrypt per XEP-0373).
            Signer::new(message, signer_keypair)
                .context("build signer")?
                .creation_time(sign_time)
                .build()
                .context("finalize signer")?
        } else {
            message
        };
        let mut message = LiteralWriter::new(message)
            .build()
            .context("build literal writer")?;
        message
            .write_all(plaintext.as_bytes())
            .context("write plaintext")?;
        message.finalize().context("finalize encryption")?;
    }

    String::from_utf8(sink).context("armored ciphertext is not UTF-8")
}

/// Encrypt `plaintext` to `recipient_public_armored` (plus encrypt-to-self)
/// and sign inside the encryption layer using `own_secret_armored`.
pub fn encrypt_and_sign(
    own_secret_armored: &str,
    recipient_public_armored: &[String],
    plaintext: &str,
) -> Result<String> {
    encrypt_and_sign_at(
        own_secret_armored,
        recipient_public_armored,
        plaintext,
        now_system_time(),
    )
}

/// Like [`encrypt_and_sign`], stamping the inner signature with `sign_time`.
pub fn encrypt_and_sign_at(
    own_secret_armored: &str,
    recipient_public_armored: &[String],
    plaintext: &str,
    sign_time: SystemTime,
) -> Result<String> {
    encrypt_with_optional_signer(
        Some(own_secret_armored),
        recipient_public_armored,
        plaintext,
        sign_time,
    )
}

/// Encrypt `plaintext` to `recipient_public_armored` without signing.
pub fn encrypt_unsigned(recipient_public_armored: &[String], plaintext: &str) -> Result<String> {
    encrypt_with_optional_signer(None, recipient_public_armored, plaintext, now_system_time())
}

struct DecryptHelper<'a> {
    secrets: &'a [Arc<Cert>],
    senders: Vec<Arc<Cert>>,
    policy: &'a StandardPolicy<'a>,
    verify_time: SystemTime,
    verified_fingerprint: Option<Fingerprint>,
    signature_status: SignatureStatus,
    signature_not_yet_valid: bool,
    decrypted_by: Option<(Fingerprint, bool)>,
}

impl VerificationHelper for DecryptHelper<'_> {
    fn get_certs(&mut self, _ids: &[KeyHandle]) -> openpgp::Result<Vec<Cert>> {
        Ok(self.senders.iter().map(|c| (**c).clone()).collect())
    }

    fn check(&mut self, structure: MessageStructure) -> openpgp::Result<()> {
        // Walk outermost-to-innermost layers. Only signatures placed INSIDE
        // `MessageLayer::Encryption` (Sign-then-Encrypt) authenticate the
        // sender. An outer signature (Encrypt-then-Sign) is NEVER accepted as
        // `Verified`; instead we report `OuterSignature` when no inner
        // signature is present so callers surface an untrusted danger warning.
        let mut saw_encryption = false;
        let mut saw_inner_sig = false;
        let mut saw_outer_sig = false;

        for layer in structure.iter() {
            match layer {
                MessageLayer::Encryption { .. } => {
                    saw_encryption = true;
                }
                MessageLayer::SignatureGroup { results } => {
                    if !saw_encryption {
                        if !results.is_empty() {
                            saw_outer_sig = true;
                        }
                        continue;
                    }
                    for result in results {
                        saw_inner_sig = true;
                        match result {
                            Ok(verification) => {
                                let fp = verification.ka.cert().fingerprint();
                                self.verified_fingerprint = Some(fp);
                                self.signature_status = SignatureStatus::Verified;
                                self.signature_not_yet_valid = false;
                                return Ok(());
                            }
                            Err(VerificationError::MissingKey { .. }) => {
                                if self.signature_status == SignatureStatus::None {
                                    self.signature_status = SignatureStatus::MissingKey;
                                }
                            }
                            Err(err) => {
                                let msg = format!("{err:#}").to_lowercase();
                                if msg.contains("not live")
                                    || msg.contains("in the future")
                                    || msg.contains("not yet valid")
                                {
                                    self.signature_not_yet_valid = true;
                                }
                                self.signature_status = SignatureStatus::Bad;
                            }
                        }
                    }
                }
                MessageLayer::Compression { .. } => {}
            }
        }

        if !saw_encryption {
            return Err(anyhow!("OpenPGP message is not encrypted"));
        }

        if !saw_inner_sig && saw_outer_sig {
            self.signature_status = SignatureStatus::OuterSignature;
        }
        Ok(())
    }
}

impl DecryptionHelper for DecryptHelper<'_> {
    fn decrypt(
        &mut self,
        pkesks: &[PKESK],
        _skesks: &[SKESK],
        sym_algo: Option<SymmetricAlgorithm>,
        decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
    ) -> openpgp::Result<Option<Cert>> {
        if self.secrets.is_empty() {
            return Ok(None);
        }

        let try_pkesk = |cert: &Cert,
                         key: &openpgp::packet::Key<
            openpgp::packet::key::SecretParts,
            openpgp::packet::key::UnspecifiedRole,
        >,
                         pkesk: &PKESK,
                         decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
                         decrypted_by: &mut Option<(Fingerprint, bool)>|
         -> bool {
            let algo = key.pk_algo();
            if let Ok(mut pair) = key.clone().into_keypair() {
                if pkesk
                    .decrypt(&mut pair, sym_algo)
                    .map(|(a, sk)| decrypt(a, &sk))
                    .unwrap_or(false)
                {
                    *decrypted_by = Some((cert.fingerprint(), is_pqc_algorithm(algo)));
                    return true;
                }
            }
            false
        };

        // Pass 1 (targeted): policy-valid transport-encryption subkeys matching
        // an explicit non-wildcard PKESK recipient KeyHandle.
        for cert in self.secrets {
            for ka in cert
                .keys()
                .with_policy(self.policy, self.verify_time)
                .for_transport_encryption()
                .secret()
            {
                for pkesk in pkesks {
                    if pkesk_matches_key(pkesk, ka.key())
                        && try_pkesk(
                            cert.as_ref(),
                            ka.key(),
                            pkesk,
                            decrypt,
                            &mut self.decrypted_by,
                        )
                    {
                        return Ok(Some((**cert).clone()));
                    }
                }
            }
        }

        // Pass 2 (targeted historical): encryption-capable secret keys
        // regardless of expiry/rotation (covers retired subkeys and archived
        // secondary keys for MAM history) matching a non-wildcard PKESK.
        // Signing-only keys are excluded to prevent cross-purpose key misuse.
        for cert in self.secrets {
            for ka in cert.keys().secret() {
                if !key_allows_encryption(&ka, self.policy, self.verify_time) {
                    continue;
                }
                for pkesk in pkesks {
                    if pkesk_matches_key(pkesk, ka.key())
                        && try_pkesk(
                            cert.as_ref(),
                            ka.key(),
                            pkesk,
                            decrypt,
                            &mut self.decrypted_by,
                        )
                    {
                        return Ok(Some((**cert).clone()));
                    }
                }
            }
        }

        // Pass 3 (wildcard/anonymous PKESK fallback): only iterate remaining
        // encryption-capable keys when a PKESK uses a wildcard/anonymous recipient.
        let wildcard_pkesks: Vec<&PKESK> = pkesks
            .iter()
            .filter(|pkesk| pkesk_is_wildcard(pkesk))
            .collect();
        if !wildcard_pkesks.is_empty() {
            for cert in self.secrets {
                for ka in cert
                    .keys()
                    .with_policy(self.policy, self.verify_time)
                    .for_transport_encryption()
                    .secret()
                {
                    for pkesk in &wildcard_pkesks {
                        if try_pkesk(
                            cert.as_ref(),
                            ka.key(),
                            pkesk,
                            decrypt,
                            &mut self.decrypted_by,
                        ) {
                            return Ok(Some((**cert).clone()));
                        }
                    }
                }
            }
            for cert in self.secrets {
                for ka in cert.keys().secret() {
                    if !key_allows_encryption(&ka, self.policy, self.verify_time) {
                        continue;
                    }
                    for pkesk in &wildcard_pkesks {
                        if try_pkesk(
                            cert.as_ref(),
                            ka.key(),
                            pkesk,
                            decrypt,
                            &mut self.decrypted_by,
                        ) {
                            return Ok(Some((**cert).clone()));
                        }
                    }
                }
            }
        }

        Ok(None)
    }
}

/// Decrypt `ciphertext` using one or more local secret keys (primary first,
/// followed by any decrypt-only secondary keys) and verify any inner signature
/// against `sender_public_armored`, enforcing the default 8 MiB plaintext bound
/// and +1 hour clock-skew tolerance.
pub fn decrypt_and_verify(
    ciphertext: &[u8],
    secret_armoreds: &[&str],
    sender_public_armored: &[String],
) -> Result<DecryptOutput> {
    decrypt_and_verify_with_limit(
        ciphertext,
        secret_armoreds,
        sender_public_armored,
        Duration::from_secs(SIGNATURE_CLOCK_SKEW_TOLERANCE_SECS),
        MAX_MESSAGE_PLAINTEXT_BYTES,
    )
}

/// Like [`decrypt_and_verify`], with configurable clock-skew tolerance and
/// maximum decrypted plaintext byte bound.
pub fn decrypt_and_verify_with_limit(
    ciphertext: &[u8],
    secret_armoreds: &[&str],
    sender_public_armored: &[String],
    clock_skew: Duration,
    max_plaintext_bytes: u64,
) -> Result<DecryptOutput> {
    if secret_armoreds.is_empty() {
        return Err(anyhow!("no secret key available for decryption"));
    }
    let mut secret_certs: Vec<Arc<Cert>> = Vec::with_capacity(secret_armoreds.len());
    for (idx, armored) in secret_armoreds.iter().enumerate() {
        let cert = parse_cert_cached(armored.as_bytes())
            .with_context(|| format!("parse secret key #{idx}"))?;
        secret_certs.push(cert);
    }

    // Malformed sender certs are logged and skipped so one bad peer cert cannot
    // prevent verifying against the remaining candidate certs.
    let mut senders: Vec<Arc<Cert>> = Vec::with_capacity(sender_public_armored.len());
    for armored in sender_public_armored {
        match parse_cert_cached(armored.as_bytes()) {
            Ok(cert) => senders.push(cert),
            Err(e) => {
                tracing::warn!("skipping malformed sender cert during decrypt: {e}");
            }
        }
    }

    let policy = StandardPolicy::new();
    let verify_time = now_system_time()
        .checked_add(clock_skew)
        .unwrap_or_else(now_system_time);

    let helper = DecryptHelper {
        secrets: &secret_certs,
        senders,
        policy: &policy,
        verify_time,
        verified_fingerprint: None,
        signature_status: SignatureStatus::None,
        signature_not_yet_valid: false,
        decrypted_by: None,
    };

    let buf_size = (max_plaintext_bytes.min(usize::MAX as u64) as usize)
        .saturating_add(1)
        .min(openpgp::parse::stream::DEFAULT_BUFFER_SIZE);
    let mut decryptor = DecryptorBuilder::from_bytes(ciphertext)
        .context("parse ciphertext")?
        .buffer_size(buf_size)
        .with_policy(&policy, verify_time, helper)
        .context("open decryptor")?;

    let mut plaintext = Vec::new();
    {
        let mut limited = decryptor
            .by_ref()
            .take(max_plaintext_bytes.saturating_add(1));
        std::io::copy(&mut limited, &mut plaintext).context("read decrypted stream")?;
    }
    if plaintext.len() as u64 > max_plaintext_bytes {
        return Err(anyhow!(
            "decrypted message exceeds maximum allowed size ({max_plaintext_bytes} bytes)"
        ));
    }
    let plaintext = String::from_utf8(plaintext).context("decrypted payload is not UTF-8")?;

    let helper = decryptor.into_helper();
    let status = helper.signature_status;

    Ok(DecryptOutput {
        plaintext,
        signature_verified: status == SignatureStatus::Verified,
        signer_fingerprint: helper.verified_fingerprint.map(|fp| fp.to_hex()),
        signature_present: status != SignatureStatus::None,
        signature_status: status,
        signature_not_yet_valid: if helper.signature_not_yet_valid {
            Some(true)
        } else {
            None
        },
        decrypted_by_fingerprint: helper.decrypted_by.as_ref().map(|(fp, _)| fp.to_hex()),
        decrypted_with_pqc: helper.decrypted_by.map(|(_, pqc)| pqc).unwrap_or(false),
    })
}

fn validate_parsed_cert(cert: &Cert) -> Result<CertValidation> {
    let policy = StandardPolicy::new();
    let now = now_system_time();

    if matches!(cert.revocation_status(&policy, now), RevocationStatus::Revoked(_)) {
        return Err(anyhow!("certificate has been revoked"));
    }
    let vc = cert
        .with_policy(&policy, now)
        .context("certificate invalid under policy")?;
    if vc.alive().is_err() {
        return Err(anyhow!("certificate is expired or not yet valid"));
    }

    let encryption_algorithms: Vec<String> = vc
        .keys()
        .supported()
        .alive()
        .revoked(false)
        .for_transport_encryption()
        .map(|ka| algo_label(ka.key().pk_algo()))
        .collect();

    // Only accept policy-valid, self-signed, unrevoked UserIDs (never unvalidated raw packets).
    let user_ids: Vec<String> = vc
        .userids()
        .revoked(false)
        .map(|u| String::from_utf8_lossy(u.userid().value()).into_owned())
        .collect();

    let subkey_fingerprints: Vec<String> = cert
        .keys()
        .subkeys()
        .map(|ka| ka.key().fingerprint().to_hex())
        .collect();

    let primary_expires = vc.primary_key().key_expiration_time().is_some();
    let subkey_expires = vc
        .keys()
        .subkeys()
        .any(|ka| ka.alive().is_ok() && ka.key_expiration_time().is_some());

    Ok(CertValidation {
        fingerprint: cert.fingerprint().to_hex(),
        created_at: key_creation_iso(cert)?,
        encryption_subkey_count: encryption_algorithms.len(),
        has_encryption_subkey: !encryption_algorithms.is_empty(),
        user_ids,
        subkey_fingerprints,
        version: cert.primary_key().key().version(),
        primary_algorithm: algo_label(cert.primary_key().key().pk_algo()),
        encryption_algorithms,
        is_post_quantum: cert_is_post_quantum(cert, &policy, now),
        has_expiration: primary_expires || subkey_expires,
    })
}

/// Validate a public OpenPGP certificate and return structural metrics.
pub fn validate_cert(public_armored: &str) -> Result<CertValidation> {
    let cert = parse_cert_cached(public_armored.as_bytes())
        .context("not a recognizable OpenPGP public key")?;
    validate_parsed_cert(&cert)
}

/// Extract the uppercase hex primary fingerprint from any armored/binary OpenPGP key.
pub fn inspect_key_fingerprint(armored: &str) -> Result<String> {
    let cert = parse_cert_cached(armored.as_bytes())
        .context("not a recognizable OpenPGP certificate")?;
    Ok(cert.fingerprint().to_hex())
}

/// Cryptographically verify that `armored` contains exactly one armored OpenPGP private key
/// (TSK with primary secret key material) whose sole policy-valid, unrevoked, self-certified
/// User ID matches `expected_uid` (case-insensitively), without requiring the passphrase.
pub fn verify_exclusive_tsk_uid(armored: &str, expected_uid: &str) -> bool {
    const HEADER: &str = "-----BEGIN PGP PRIVATE KEY BLOCK-----";
    const FOOTER: &str = "-----END PGP PRIVATE KEY BLOCK-----";
    let trimmed = armored.trim();
    if !trimmed.starts_with(HEADER)
        || !trimmed.ends_with(FOOTER)
        || trimmed.split("-----BEGIN PGP ").count() != 2
    {
        return false;
    }
    let Ok(parser) = openpgp::cert::CertParser::from_bytes(trimmed.as_bytes()) else {
        return false;
    };
    let mut certs = Vec::new();
    for item in parser {
        match item {
            Ok(c) => certs.push(c),
            Err(_) => return false,
        }
    }
    if certs.len() != 1 {
        return false;
    }
    let cert = &certs[0];
    if !cert.primary_key().key().has_secret() {
        return false;
    }
    let Ok(validation) = validate_parsed_cert(cert) else {
        return false;
    };
    validation.user_ids.len() == 1
        && validation.user_ids[0].eq_ignore_ascii_case(expected_uid)
}

fn encrypt_packet_secret<R: key::KeyRole>(
    k: Key<key::SecretParts, R>,
    password: &Password,
) -> Result<Key<key::SecretParts, R>> {
    let (pub_key, mut secret) = k.take_secret();
    if pub_key.version() >= 6 {
        let mut salt = [0u8; 16];
        openpgp::crypto::random(&mut salt).context("generate Argon2 salt")?;
        // 32 MiB (m=15 = 2^15 KiB), t=3, p=1 Argon2id + AES-256-OCB.
        let s2k = S2K::Argon2 {
            salt,
            t: 3,
            p: 1,
            m: 15,
        };
        secret
            .encrypt_in_place_with(
                &pub_key,
                s2k,
                SymmetricAlgorithm::AES256,
                Some(AEADAlgorithm::OCB),
                password,
            )
            .context("encrypt v6 secret key with Argon2id+OCB")?;
    } else {
        // 8 MiB iterated-salted SHA-256 S2K + AES-256-CFB for v4 keys.
        let s2k = S2K::new_iterated(HashAlgorithm::SHA256, 8_388_608)
            .context("build iterated S2K")?;
        secret
            .encrypt_in_place_with(&pub_key, s2k, SymmetricAlgorithm::AES256, None, password)
            .context("encrypt v4 secret key with iterated S2K")?;
    }
    let (out, _) = pub_key.add_secret(secret);
    Ok(out)
}

/// Encrypt all secret-key packets in `secret_armored` under `passphrase`.
/// Uses Argon2id (`m=15, t=3, p=1`) + AES-256-OCB for v6 keys and 8 MiB
/// iterated-salted SHA-256 + AES-256-CFB for v4 keys.
pub fn lock_secret_key(secret_armored: &str, passphrase: &str) -> Result<String> {
    let cert = Cert::from_bytes(secret_armored.as_bytes()).context("parse secret key to lock")?;
    if !cert.is_tsk() {
        return Err(anyhow!("cannot lock public-only certificate"));
    }
    let password = Password::from(passphrase);
    let mut packets: Vec<Packet> = Vec::new();
    for packet in cert.into_tsk().into_packets() {
        let out = match packet {
            Packet::SecretKey(k) => Packet::SecretKey(encrypt_packet_secret(k, &password)?),
            Packet::SecretSubkey(k) => Packet::SecretSubkey(encrypt_packet_secret(k, &password)?),
            other => other,
        };
        packets.push(out);
    }
    let locked_cert = Cert::from_packets(packets.into_iter()).context("reassemble locked cert")?;
    let bytes = locked_cert
        .as_tsk()
        .armored()
        .to_vec()
        .context("armor locked secret key")?;
    String::from_utf8(bytes).context("locked secret key armor is not UTF-8")
}

/// Decrypt all encrypted secret packets inside `cert` using `passphrase`,
/// passing through already-unencrypted packets untouched.
pub(crate) fn decrypt_cert_packets(cert: Cert, passphrase: &str) -> Result<Cert> {
    let needs_unlock = cert
        .keys()
        .secret()
        .any(|ka| ka.key().secret().is_encrypted());
    if !needs_unlock {
        return Ok(cert);
    }
    let password = Password::from(passphrase);
    let mut packets: Vec<Packet> = Vec::new();
    for packet in cert.into_tsk().into_packets() {
        let out = match packet {
            Packet::SecretKey(k) if !k.has_unencrypted_secret() => {
                let decrypted = k
                    .decrypt_secret(&password)
                    .context("wrong passphrase: could not decrypt primary secret key")?;
                Packet::SecretKey(decrypted)
            }
            Packet::SecretSubkey(k) if !k.has_unencrypted_secret() => {
                let decrypted = k
                    .decrypt_secret(&password)
                    .context("wrong passphrase: could not decrypt secret subkey")?;
                Packet::SecretSubkey(decrypted)
            }
            other => other,
        };
        packets.push(out);
    }
    Cert::from_packets(packets.into_iter()).context("reassemble unlocked cert")
}

/// Unlock an encrypted (or already unlocked) TSK using `passphrase`, compatible
/// with Argon2id v6, iterated SHA-256 v4, and legacy KDF-wrapped keys.
pub fn unlock_secret_key(locked_armored: &str, passphrase: &str) -> Result<KeyBundle> {
    let cert = Cert::from_bytes(locked_armored.as_bytes()).context("parse locked secret key")?;
    if !cert.is_tsk() {
        return Err(anyhow!("certificate contains no secret key material"));
    }
    let unlocked = decrypt_cert_packets(cert, passphrase)?;
    bundle_from_cert(&unlocked, false)
}

/// Canonicalize the certificate's User ID to `expected_user_id` (e.g.
/// `"xmpp:alice@example.com"`) while preserving primary UID KeyFlags/preferences,
/// and strip key expiration from the primary key and currently-alive subkeys
/// (leaving retired subkeys expired so past rotations stay retired).
pub fn ensure_uid_and_clear_expiry(
    secret_armored: &str,
    expected_user_id: &str,
) -> Result<KeyBundle> {
    let mut cert = Cert::from_bytes(secret_armored.as_bytes()).context("parse secret key")?;
    let policy = StandardPolicy::new();
    let now = now_system_time();

    // 1. Canonicalize UID to `expected_user_id` against policy-validated, unrevoked UserIDs
    // (never trusting raw unsigned/revoked UID packets), preserving existing primary UID
    // KeyFlags and algorithm preferences.
    let valid_uids: Vec<String> = cert
        .with_policy(&policy, now)
        .ok()
        .map(|vc| {
            vc.userids()
                .revoked(false)
                .map(|u| String::from_utf8_lossy(u.userid().value()).into_owned())
                .collect()
        })
        .unwrap_or_default();
    let raw_uid_count = cert.userids().count();
    let needs_uid = !(raw_uid_count == 1
        && valid_uids.len() == 1
        && valid_uids[0].eq_ignore_ascii_case(expected_user_id));
    if needs_uid {
        let existing_sig_template = cert
            .with_policy(&policy, now)
            .ok()
            .and_then(|vc| vc.primary_userid().ok())
            .map(|ua| ua.binding_signature().clone());
        let mut signer = cert
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()
            .context("primary key has no secret material")?
            .into_keypair()
            .context("unlock primary key for UID self-signature")?;
        let new_uid = UserID::from(expected_user_id);
        let builder = match existing_sig_template {
            Some(prev) => SignatureBuilder::from(prev)
                .set_signature_creation_time(now)?
                .set_primary_userid(true)?
                .set_key_validity_period(None)?,
            None => {
                let mut builder = SignatureBuilder::new(SignatureType::PositiveCertification)
                    .set_signature_creation_time(now)?
                    .set_primary_userid(true)?;
                if cert.primary_key().key().version() < 6 {
                    builder = builder
                        .set_key_flags(KeyFlags::empty().set_certification().set_signing())?;
                }
                builder
            }
        };
        let sig = new_uid
            .bind(&mut signer, &cert, builder)
            .context("sign canonical xmpp UID")?;
        let stripped = cert.retain_userids(|_| false);
        let (updated, _) = stripped
            .insert_packets([Packet::from(new_uid), Packet::from(sig)])
            .context("insert canonical xmpp UID")?;
        cert = updated;
    }

    let replace_signatures = |cert: Cert,
                              new_packets: Vec<Packet>,
                              replaced_sigs: &[Vec<u8>]|
     -> Result<Cert> {
        let (merged, _) = cert
            .insert_packets(new_packets)
            .context("insert expiration-free signatures into cert")?;
        let kept_packets: Vec<Packet> = merged
            .into_tsk()
            .into_packets()
            .filter(|packet| {
                if matches!(packet, Packet::Signature(_)) {
                    if let Ok(bytes) = packet.to_vec() {
                        if replaced_sigs.contains(&bytes) {
                            return false;
                        }
                    }
                }
                true
            })
            .collect();
        Cert::from_packets(kept_packets.into_iter())
            .context("rebuild cert after clearing expiration")
    };

    // 2a. Clear primary key expiration FIRST so subkey liveness checks evaluate against an
    // un-expired primary key (preventing an expired primary from masking live/expired subkeys).
    let primary_expires = cert
        .primary_key()
        .with_policy(&policy, now)
        .ok()
        .and_then(|p| p.key_expiration_time())
        .is_some();
    if primary_expires {
        let mut signer = cert
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()
            .context("primary key has no secret material")?
            .into_keypair()
            .context("unlock primary key to clear primary expiry")?;
        let mut replaced_sigs: Vec<Vec<u8>> = Vec::new();
        let mut new_packets: Vec<Packet> = Vec::new();

        if let Ok(vc) = cert.with_policy(&policy, now) {
            if let Ok(dks) = vc.direct_key_signature() {
                if dks.key_validity_period().is_some() {
                    if let Ok(bytes) = Packet::from(dks.clone()).to_vec() {
                        replaced_sigs.push(bytes);
                    }
                    let builder = SignatureBuilder::from(dks.clone())
                        .set_signature_creation_time(now)?
                        .set_key_validity_period(None)?;
                    let direct_sig = builder
                        .sign_direct_key(&mut signer, cert.primary_key().key())
                        .context("re-sign direct key signature without expiration")?;
                    new_packets.push(Packet::from(direct_sig));
                }
            }
            if let Ok(ua) = vc.primary_userid() {
                let uid_sig = ua.binding_signature();
                if uid_sig.key_validity_period().is_some() {
                    if let Ok(bytes) = Packet::from(uid_sig.clone()).to_vec() {
                        replaced_sigs.push(bytes);
                    }
                    let builder = SignatureBuilder::from(uid_sig.clone())
                        .set_signature_creation_time(now)?
                        .set_key_validity_period(None)?;
                    let bound = ua
                        .userid()
                        .bind(&mut signer, &cert, builder)
                        .context("re-sign primary UID without expiration")?;
                    new_packets.push(Packet::from(bound));
                }
            }
        }
        if !new_packets.is_empty() {
            cert = replace_signatures(cert, new_packets, &replaced_sigs)?;
        }
    }

    // 2b. Now clear expiration on currently-alive unrevoked subkeys (and, if no live encryption
    // subkey exists at all because an imported expired cert expired its sole encryption subkey
    // alongside the primary, un-expire that unrevoked encryption subkey too without resurrecting
    // retired/revoked subkeys from prior rotations).
    let has_alive_enc_subkey = cert
        .keys()
        .with_policy(&policy, now)
        .subkeys()
        .revoked(false)
        .alive()
        .for_transport_encryption()
        .next()
        .is_some();
    let expiring_subkeys: Vec<_> = cert
        .keys()
        .with_policy(&policy, now)
        .subkeys()
        .revoked(false)
        .filter(|ka| {
            ka.key_expiration_time().is_some()
                && (ka.alive().is_ok()
                    || (!has_alive_enc_subkey
                        && ka.key_flags().is_some_and(|f| {
                            f.for_transport_encryption() || f.for_storage_encryption()
                        })))
        })
        .map(|ka| (ka.key().clone(), ka.binding_signature().clone()))
        .collect();

    if !expiring_subkeys.is_empty() {
        let mut signer = cert
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()
            .context("primary key has no secret material")?
            .into_keypair()
            .context("unlock primary key to clear subkey expiry")?;
        let mut replaced_sigs: Vec<Vec<u8>> = Vec::new();
        let mut new_packets: Vec<Packet> = Vec::new();

        for (subkey, old_binding) in expiring_subkeys {
            if let Ok(bytes) = Packet::from(old_binding.clone()).to_vec() {
                replaced_sigs.push(bytes);
            }
            let builder = SignatureBuilder::from(old_binding)
                .set_signature_creation_time(now)?
                .set_key_validity_period(None)?;
            let sig = subkey
                .bind(&mut signer, &cert, builder)
                .context("re-sign subkey without expiration")?;
            new_packets.push(sig.into());
        }

        cert = replace_signatures(cert, new_packets, &replaced_sigs)?;
    }

    bundle_from_cert_at(&cert, false, now)
}

/// Rotate the encryption subkey on `secret_armored`: retire all currently-alive
/// encryption subkeys (preserving them in the secret cert for historical MAM
/// decryption while stripping them from `public_armored`) and bind a fresh
/// expiration-free encryption subkey matching the primary key's algorithm tier.
pub fn rotate_encryption_subkey(secret_armored: &str) -> Result<KeyBundle> {
    let cert = Cert::from_bytes(secret_armored.as_bytes()).context("parse secret key to rotate")?;
    let policy = StandardPolicy::new();
    let now = now_system_time();

    let mut primary_signer = cert
        .primary_key()
        .key()
        .clone()
        .parts_into_secret()
        .context("primary key lacks secret material")?
        .into_keypair()
        .context("unlock primary key for rotation")?;

    let mut rotation_packets: Vec<Packet> = Vec::new();
    for subkey_ka in cert.keys().with_policy(&policy, now).subkeys() {
        let is_enc = subkey_ka
            .key_flags()
            .map(|f| f.for_transport_encryption() || f.for_storage_encryption())
            .unwrap_or(false);
        let already_revoked = matches!(subkey_ka.revocation_status(), RevocationStatus::Revoked(_));
        if !is_enc || subkey_ka.alive().is_err() || already_revoked {
            continue;
        }
        // Soft-revoke the retired encryption subkey with `KeyRetired` at `now` so it is
        // immediately stripped from `published_cert` / `public_armored` even when rotation
        // occurs within the same second (< 1s) of subkey creation, while remaining in
        // `secret_armored` for historical MAM decryption.
        let revocation = SubkeyRevocationBuilder::new()
            .set_reason_for_revocation(
                ReasonForRevocation::KeyRetired,
                b"encryption subkey rotated",
            )?
            .set_signature_creation_time(now)?
            .build(&mut primary_signer, &cert, subkey_ka.key(), None)
            .context("sign KeyRetired revocation for retired encryption subkey")?;
        rotation_packets.push(revocation.into());
    }

    let (cert_with_expired, _) = if rotation_packets.is_empty() {
        (cert, false)
    } else {
        cert.insert_packets(rotation_packets)
            .context("apply retired encryption subkey bindings")?
    };

    let primary_key = cert_with_expired.primary_key().key();
    let suite = match primary_key.pk_algo() {
        PublicKeyAlgorithm::MLDSA65_Ed25519 => CipherSuite::MLDSA65_Ed25519,
        PublicKeyAlgorithm::MLDSA87_Ed448 => CipherSuite::MLDSA87_Ed448,
        _ => CipherSuite::Cv25519,
    };

    let vc = cert_with_expired
        .with_policy(&policy, now)
        .context("validate cert for subkey rotation")?;
    let rotated = KeyBuilder::new(KeyFlags::empty().set_transport_encryption())
        .set_cipher_suite(suite)
        .set_creation_time(now)
        .subkey(vc)
        .context("generate new encryption subkey")?
        .set_key_expiration_time(None)
        .context("clear expiration on rotated subkey")?
        .attach_cert()
        .context("attach rotated encryption subkey to cert")?;

    bundle_from_cert_at(&rotated, false, now)
}

/// Strip ASCII armor headers/footers/CRC24 from an OpenPGP block and return
/// canonical single-line Base64 of the raw OpenPGP binary packets for XEP-0373
/// `<openpgp/>` / PEP `<data/>` wire elements.
pub fn base64_encode_openpgp_block(armored: &str) -> Result<String> {
    let normalized = armored.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    let begin_idx = lines
        .iter()
        .position(|line| {
            let t = line.trim();
            t.starts_with("-----BEGIN PGP ") && t.ends_with("-----")
        })
        .ok_or_else(|| anyhow!("missing OpenPGP armor BEGIN header"))?;
    let end_idx = lines
        .iter()
        .enumerate()
        .skip(begin_idx + 1)
        .find(|(_, line)| {
            let t = line.trim();
            t.starts_with("-----END PGP ") && t.ends_with("-----")
        })
        .map(|(i, _)| i)
        .ok_or_else(|| anyhow!("missing OpenPGP armor END footer"))?;

    let mut body = String::new();
    let mut after_headers = false;
    for line in &lines[begin_idx + 1..end_idx] {
        let trimmed = line.trim();
        if !after_headers {
            if trimmed.is_empty() {
                after_headers = true;
            }
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('=') {
            break;
        }
        body.push_str(trimmed);
    }

    if body.is_empty() {
        return Err(anyhow!("OpenPGP armor block contains no base64 body"));
    }
    let raw = B64
        .decode(&body)
        .context("OpenPGP armor body is not valid base64")?;
    Ok(B64.encode(&raw))
}

/// Convert raw XEP-0373 Base64 OpenPGP packet bytes back into an ASCII-armored
/// OpenPGP block with 64-character wrapped lines and an RFC 4880 CRC24 checksum.
pub fn base64_decode_openpgp_block(
    base64_payload: &str,
    kind: OpenPgpBlockKind,
) -> Result<String> {
    let clean: String = base64_payload
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if clean.is_empty() {
        return Err(anyhow!("base64 OpenPGP payload is empty"));
    }
    let raw = B64
        .decode(&clean)
        .context("invalid base64 OpenPGP payload")?;
    let canonical = B64.encode(&raw);
    let mut wrapped = String::with_capacity(canonical.len() + canonical.len() / 64 + 8);
    for (idx, chunk) in canonical.as_bytes().chunks(64).enumerate() {
        if idx > 0 {
            wrapped.push('\n');
        }
        wrapped.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
    }
    let crc = crc24(&raw);
    let crc_bytes = [
        ((crc >> 16) & 0xff) as u8,
        ((crc >> 8) & 0xff) as u8,
        (crc & 0xff) as u8,
    ];
    let crc_b64 = B64.encode(crc_bytes);
    let label = kind.header_label();
    Ok(format!(
        "-----BEGIN {label}-----\n\n{wrapped}\n={crc_b64}\n-----END {label}-----\n"
    ))
}

fn crc24(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xb704ce;
    for &byte in bytes {
        crc ^= (byte as u32) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= 0x0186_4cfb;
            }
        }
    }
    crc & 0x00ff_ffff
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroizing_string_redacts_debug_and_matches_content() {
        let secret = ZeroizingString::from("super-secret-tsk-material".to_string());
        assert_eq!(secret.as_str(), "super-secret-tsk-material");
        let dbg = format!("{secret:?}");
        assert_eq!(dbg, "\"<redacted>\"");
        assert!(!dbg.contains("super-secret"));

        let bytes = ZeroizingBytes::new(b"secret-bytes".to_vec());
        let bdbg = format!("{bytes:?}");
        assert_eq!(bdbg, "\"<redacted bytes>\"");
        assert!(!bdbg.contains("secret"));
    }

    #[test]
    fn pqc_roundtrip_and_subkey_rotation_preserves_mlkem() {
        let alice = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let bob = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();

        assert_eq!(alice.version, 6);
        assert_eq!(alice.fingerprint.len(), 64);
        assert!(alice.is_post_quantum);
        assert!(alice.has_encryption_subkey);
        assert_eq!(alice.primary_algorithm, "ML-DSA-65+Ed25519");
        assert_eq!(alice.encryption_algorithms, vec!["ML-KEM-768+X25519"]);

        let ct = encrypt_and_sign(
            &alice.secret_armored,
            std::slice::from_ref(&bob.public_armored),
            "hello post-quantum world",
        )
        .unwrap();

        let dec = decrypt_and_verify(
            ct.as_bytes(),
            &[bob.secret_armored.as_str()],
            std::slice::from_ref(&alice.public_armored),
        )
        .unwrap();
        assert_eq!(dec.plaintext, "hello post-quantum world");
        assert!(dec.signature_verified);
        assert_eq!(dec.signature_status, SignatureStatus::Verified);
        assert!(dec.decrypted_with_pqc);
        assert_eq!(
            dec.signer_fingerprint.as_deref(),
            Some(alice.fingerprint.as_str())
        );

        // OpenPGP timestamps have 1-second resolution; wait >1s so the retired
        // subkey's 1s validity period is strictly in the past at rotation time.
        std::thread::sleep(Duration::from_millis(1100));

        let bob_rotated = rotate_encryption_subkey(&bob.secret_armored).unwrap();
        assert_eq!(bob_rotated.fingerprint, bob.fingerprint);
        assert!(bob_rotated.is_post_quantum);
        assert_eq!(bob_rotated.encryption_algorithms, vec!["ML-KEM-768+X25519"]);
        assert!(bob_rotated.component_fingerprints.len() > bob.component_fingerprints.len());

        // Public armor strips the retired encryption subkey, while secret armor keeps it.
        let val = validate_cert(&bob_rotated.public_armored).unwrap();
        assert_eq!(val.encryption_subkey_count, 1);

        let dec_old = decrypt_and_verify(
            ct.as_bytes(),
            &[bob_rotated.secret_armored.as_str()],
            std::slice::from_ref(&alice.public_armored),
        )
        .unwrap();
        assert_eq!(dec_old.plaintext, "hello post-quantum world");
        assert!(dec_old.signature_verified);
    }

    #[test]
    fn mixed_v6_pqc_and_v4_classical_multi_key_decrypt() {
        let alice_pqc = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let bob_v4 = generate_key("xmpp:bob@example.com", KeyProfile::V4Cv25519).unwrap();
        let bob_pqc = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();

        assert_eq!(bob_v4.version, 4);
        assert_eq!(bob_v4.fingerprint.len(), 40);
        assert!(!bob_v4.is_post_quantum);

        let ct = encrypt_and_sign(
            &alice_pqc.secret_armored,
            std::slice::from_ref(&bob_v4.public_armored),
            "mixed v6 PQC + v4 peer message",
        )
        .unwrap();

        let dec_bob = decrypt_and_verify(
            ct.as_bytes(),
            &[bob_pqc.secret_armored.as_str(), bob_v4.secret_armored.as_str()],
            std::slice::from_ref(&alice_pqc.public_armored),
        )
        .unwrap();
        assert_eq!(dec_bob.plaintext, "mixed v6 PQC + v4 peer message");
        assert!(dec_bob.signature_verified);
        assert_eq!(
            dec_bob.decrypted_by_fingerprint.as_deref(),
            Some(bob_v4.fingerprint.as_str())
        );
        assert!(!dec_bob.decrypted_with_pqc);

        // Encrypt-to-self allows Alice to decrypt via her v6 PQC key.
        let dec_alice = decrypt_and_verify(
            ct.as_bytes(),
            &[alice_pqc.secret_armored.as_str()],
            std::slice::from_ref(&alice_pqc.public_armored),
        )
        .unwrap();
        assert_eq!(dec_alice.plaintext, "mixed v6 PQC + v4 peer message");
        assert!(dec_alice.decrypted_with_pqc);
    }

    #[test]
    fn outer_signature_is_classified_as_outer_signature_and_never_verified() {
        let alice = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let bob = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
        let policy = StandardPolicy::new();
        let now = now_system_time();
        let alice_cert = Cert::from_bytes(alice.secret_armored.as_bytes()).unwrap();
        let bob_cert = Cert::from_bytes(bob.public_armored.as_bytes()).unwrap();

        let mut inner_encrypted = Vec::new();
        {
            let recipients: Vec<Recipient> = bob_cert
                .keys()
                .with_policy(&policy, now)
                .supported()
                .alive()
                .revoked(false)
                .for_transport_encryption()
                .map(Recipient::from)
                .collect();
            let msg = Message::new(&mut inner_encrypted);
            let msg = Encryptor::for_recipients(msg, recipients).build().unwrap();
            let mut literal = LiteralWriter::new(msg).build().unwrap();
            literal.write_all(b"outer-signed-body").unwrap();
            literal.finalize().unwrap();
        }
        let mut outer_signed = Vec::new();
        {
            let signer_kp = alice_cert
                .keys()
                .with_policy(&policy, now)
                .supported()
                .alive()
                .revoked(false)
                .for_signing()
                .secret()
                .next()
                .unwrap()
                .key()
                .clone()
                .into_keypair()
                .unwrap();
            let msg = Message::new(&mut outer_signed);
            let msg = Armorer::new(msg).build().unwrap();
            let mut signer = Signer::new(msg, signer_kp)
                .unwrap()
                .creation_time(now)
                .build()
                .unwrap();
            signer.write_all(&inner_encrypted).unwrap();
            signer.finalize().unwrap();
        }

        let dec = decrypt_and_verify(
            &outer_signed,
            &[bob.secret_armored.as_str()],
            std::slice::from_ref(&alice.public_armored),
        )
        .unwrap();
        assert_eq!(dec.plaintext, "outer-signed-body");
        assert_eq!(dec.signature_status, SignatureStatus::OuterSignature);
        assert!(!dec.signature_verified);
        assert!(dec.signer_fingerprint.is_none());
        assert!(dec.signature_present);
    }

    #[test]
    fn rejects_oversized_message_plaintext() {
        assert_eq!(MAX_MESSAGE_PLAINTEXT_BYTES, 8 * 1024 * 1024);
        let alice = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let bob = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
        let ct = encrypt_and_sign(
            &alice.secret_armored,
            std::slice::from_ref(&bob.public_armored),
            &"A".repeat(256),
        )
        .unwrap();

        let err = decrypt_and_verify_with_limit(
            ct.as_bytes(),
            &[bob.secret_armored.as_str()],
            std::slice::from_ref(&alice.public_armored),
            Duration::from_secs(SIGNATURE_CLOCK_SKEW_TOLERANCE_SECS),
            128,
        )
        .expect_err("message over byte limit must fail");
        assert!(format!("{err:#}").contains("exceeds maximum allowed size"));
    }

    #[test]
    fn clock_skew_tolerance_accepts_within_1h_and_flags_not_yet_valid_beyond_1h() {
        let alice = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let bob = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
        let now = now_system_time();

        // +30 minutes in the future: within +1h skew tolerance -> Verified.
        let ct_30m = encrypt_and_sign_at(
            &alice.secret_armored,
            std::slice::from_ref(&bob.public_armored),
            "slightly future message",
            now + Duration::from_secs(30 * 60),
        )
        .unwrap();
        let dec_30m = decrypt_and_verify(
            ct_30m.as_bytes(),
            &[bob.secret_armored.as_str()],
            std::slice::from_ref(&alice.public_armored),
        )
        .unwrap();
        assert!(dec_30m.signature_verified);
        assert_eq!(dec_30m.signature_status, SignatureStatus::Verified);
        assert_eq!(dec_30m.signature_not_yet_valid, None);

        // +2 hours in the future: beyond +1h skew tolerance -> Bad + signature_not_yet_valid = Some(true).
        let ct_2h = encrypt_and_sign_at(
            &alice.secret_armored,
            std::slice::from_ref(&bob.public_armored),
            "far future message",
            now + Duration::from_secs(2 * 3600),
        )
        .unwrap();
        let dec_2h = decrypt_and_verify(
            ct_2h.as_bytes(),
            &[bob.secret_armored.as_str()],
            std::slice::from_ref(&alice.public_armored),
        )
        .unwrap();
        assert!(!dec_2h.signature_verified);
        assert_eq!(dec_2h.signature_status, SignatureStatus::Bad);
        assert_eq!(dec_2h.signature_not_yet_valid, Some(true));
    }

    #[test]
    fn wildcard_pkesk_decrypts_and_signing_keys_are_excluded() {
        let alice = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let bob = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
        let policy = StandardPolicy::new();
        let now = now_system_time();
        let bob_cert = Cert::from_bytes(bob.secret_armored.as_bytes()).unwrap();
        let alice_cert = Cert::from_bytes(alice.secret_armored.as_bytes()).unwrap();

        // Primary signing/certification key must never be treated as encryption-capable.
        assert!(!key_allows_encryption(&bob_cert.primary_key(), &policy, now));

        let enc_ka = bob_cert
            .keys()
            .with_policy(&policy, now)
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption()
            .next()
            .unwrap();
        let signer_kp = alice_cert
            .keys()
            .with_policy(&policy, now)
            .supported()
            .alive()
            .revoked(false)
            .for_signing()
            .secret()
            .next()
            .unwrap()
            .key()
            .clone()
            .into_keypair()
            .unwrap();

        let anon_recipient = Recipient::new(None, None, enc_ka.key());
        let mut sink = Vec::new();
        {
            let msg = Message::new(&mut sink);
            let msg = Armorer::new(msg).build().unwrap();
            let msg = Encryptor::for_recipients(msg, vec![anon_recipient])
                .build()
                .unwrap();
            let msg = Signer::new(msg, signer_kp)
                .unwrap()
                .creation_time(now)
                .build()
                .unwrap();
            let mut literal = LiteralWriter::new(msg).build().unwrap();
            literal.write_all(b"anonymous-pkesk-secret").unwrap();
            literal.finalize().unwrap();
        }

        let dec = decrypt_and_verify(
            &sink,
            &[bob.secret_armored.as_str()],
            std::slice::from_ref(&alice.public_armored),
        )
        .unwrap();
        assert_eq!(dec.plaintext, "anonymous-pkesk-secret");
        assert!(dec.signature_verified);
        assert!(dec.decrypted_with_pqc);
    }

    #[test]
    fn lock_unlock_and_base64_armor_roundtrip() {
        let key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();

        let locked = lock_secret_key(&key.secret_armored, "pass-123").unwrap();
        assert!(unlock_secret_key(&locked, "wrong-pass").is_err());
        let unlocked = unlock_secret_key(&locked, "pass-123").unwrap();
        assert_eq!(unlocked.fingerprint, key.fingerprint);

        let b64 = base64_encode_openpgp_block(&key.public_armored).unwrap();
        assert!(!b64.contains("BEGIN PGP"));
        let rearmored = base64_decode_openpgp_block(&b64, OpenPgpBlockKind::PublicKey).unwrap();
        assert!(rearmored.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
        assert_eq!(
            inspect_key_fingerprint(&rearmored).unwrap(),
            key.fingerprint
        );
    }

    #[test]
    fn ensure_uid_canonicalizes_and_clears_expiry() {
        let now = now_system_time();
        let (cert, _) = CertBuilder::general_purpose(Some("Foreign User <foreign@example.com>"))
            .set_profile(Profile::RFC9580)
            .unwrap()
            .set_cipher_suite(CipherSuite::MLDSA65_Ed25519)
            .set_creation_time(now)
            .set_validity_period(Duration::from_secs(365 * 86400))
            .generate()
            .unwrap();
        let armored = String::from_utf8(cert.as_tsk().armored().to_vec().unwrap()).unwrap();
        let before = validate_cert(&armored).unwrap();
        assert!(before.has_expiration);

        let healed = ensure_uid_and_clear_expiry(&armored, "xmpp:alice@example.com").unwrap();
        assert_eq!(healed.fingerprint, before.fingerprint);
        let after = validate_cert(&healed.public_armored).unwrap();
        assert_eq!(after.user_ids, vec!["xmpp:alice@example.com"]);
        assert!(!after.has_expiration);
    }

    #[test]
    fn decrypt_and_verify_rejects_unencrypted_literal_data() {
        let alice = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let bob = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
        let mut sink = Vec::new();
        {
            let msg = Message::new(&mut sink);
            let msg = Armorer::new(msg).build().unwrap();
            let mut literal = LiteralWriter::new(msg).build().unwrap();
            literal.write_all(b"forged plaintext").unwrap();
            literal.finalize().unwrap();
        }
        let err = decrypt_and_verify(
            &sink,
            &[bob.secret_armored.as_str()],
            std::slice::from_ref(&alice.public_armored),
        )
        .expect_err("unencrypted LiteralData must fail closed");
        assert!(format!("{err:#}").contains("not encrypted"));
    }

    #[test]
    fn validate_cert_ignores_unsigned_appended_userid() {
        let alice = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let cert = Cert::from_bytes(alice.public_armored.as_bytes()).unwrap();
        // Append an unsigned UserID packet claiming to belong to victim@example.com.
        let forged_uid = Packet::from(UserID::from("xmpp:victim@example.com"));
        let (forged_cert, _) = cert.insert_packets([forged_uid]).unwrap();
        let forged_armored = String::from_utf8(forged_cert.armored().to_vec().unwrap()).unwrap();

        let validated = validate_cert(&forged_armored).unwrap();
        assert_eq!(validated.user_ids, vec!["xmpp:alice@example.com"]);
    }

    #[test]
    fn revoked_primary_cert_rejected_by_validate_and_encrypt() {
        let now = now_system_time();
        let (cert, rev_sig) = CertBuilder::general_purpose(Some("xmpp:bob@example.com"))
            .set_profile(Profile::RFC9580)
            .unwrap()
            .set_cipher_suite(CipherSuite::MLDSA65_Ed25519)
            .set_creation_time(now)
            .set_validity_period(None)
            .generate()
            .unwrap();
        let (revoked_cert, _) = cert.insert_packets([Packet::from(rev_sig)]).unwrap();
        let revoked_pub = String::from_utf8(revoked_cert.armored().to_vec().unwrap()).unwrap();

        assert!(
            validate_cert(&revoked_pub).is_err(),
            "revoked primary cert must fail validate_cert"
        );

        let alice = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        assert!(
            encrypt_and_sign(&alice.secret_armored, &[revoked_pub], "secret").is_err(),
            "revoked primary cert must fail encrypt_and_sign"
        );
    }

    #[test]
    fn signing_only_rsa_subkey_with_delayed_binding_fails_closed_in_key_allows_encryption() {
        let now = now_system_time();
        let past = now - Duration::from_secs(120);
        let binding_time = past + Duration::from_secs(60);

        let (base_cert, _) = CertBuilder::new()
            .set_profile(Profile::RFC4880)
            .unwrap()
            .set_cipher_suite(CipherSuite::RSA2k)
            .set_creation_time(past)
            .set_validity_period(None)
            .add_userid("xmpp:rsa@example.com")
            .add_signing_subkey()
            .generate()
            .unwrap();

        let signing_sub_ka = base_cert.keys().subkeys().secret().next().unwrap();
        let signing_fp = signing_sub_ka.key().fingerprint();
        let signing_sub = signing_sub_ka.key().clone();
        let old_binding_bytes: Vec<Vec<u8>> = signing_sub_ka
            .self_signatures()
            .filter_map(|s| Packet::from(s.clone()).to_vec().ok())
            .collect();

        let mut primary_signer = base_cert
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()
            .unwrap()
            .into_keypair()
            .unwrap();
        let mut sub_signer = signing_sub.clone().into_keypair().unwrap();
        let backsig = SignatureBuilder::new(SignatureType::PrimaryKeyBinding)
            .set_signature_creation_time(binding_time)
            .unwrap()
            .sign_primary_key_binding(&mut sub_signer, base_cert.primary_key().key(), &signing_sub)
            .unwrap();
        let delayed_binding = SignatureBuilder::new(SignatureType::SubkeyBinding)
            .set_signature_creation_time(binding_time)
            .unwrap()
            .set_key_flags(KeyFlags::empty().set_signing())
            .unwrap()
            .set_embedded_signature(backsig)
            .unwrap();
        let delayed_sig = signing_sub
            .bind(&mut primary_signer, &base_cert, delayed_binding)
            .unwrap();

        let (merged, _) = base_cert
            .insert_packets([Packet::from(delayed_sig)])
            .unwrap();
        let kept_packets: Vec<Packet> = merged
            .into_tsk()
            .into_packets()
            .filter(|p| {
                p.to_vec()
                    .map(|b| !old_binding_bytes.contains(&b))
                    .unwrap_or(true)
            })
            .collect();
        let delayed_cert = Cert::from_packets(kept_packets.into_iter()).unwrap();

        let policy = StandardPolicy::new();
        let ka = delayed_cert
            .keys()
            .subkeys()
            .find(|k| k.key().fingerprint() == signing_fp)
            .unwrap();
        assert!(
            !key_allows_encryption(&ka, &policy, now),
            "signing-only RSA subkey with delayed binding signature must fail closed"
        );
    }

    #[test]
    fn same_second_rotate_encryption_subkey_strips_retired_subkey_from_public_armored() {
        // Generate and IMMEDIATELY rotate within the same wall-clock second (NO sleep!).
        let policy = StandardPolicy::new();
        let now = now_system_time();
        let original = generate_key("xmpp:rotator@example.com", KeyProfile::V6Pqc).unwrap();
        let orig_pub_cert = Cert::from_bytes(original.public_armored.as_bytes()).unwrap();
        let orig_enc_fps: HashSet<Fingerprint> = orig_pub_cert
            .keys()
            .subkeys()
            .filter(|ka| key_allows_encryption(ka, &policy, now))
            .map(|ka| ka.key().fingerprint())
            .collect();
        assert_eq!(orig_enc_fps.len(), 1);

        // Encrypt a historical message to the original subkey before rotation.
        let alice = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let historical_ct = encrypt_and_sign(
            &alice.secret_armored,
            std::slice::from_ref(&original.public_armored),
            "historical-before-rotation",
        )
        .unwrap();

        let rotated = rotate_encryption_subkey(&original.secret_armored).unwrap();
        let rotated_pub_cert = Cert::from_bytes(rotated.public_armored.as_bytes()).unwrap();
        let rotated_pub_sub_fps: HashSet<Fingerprint> = rotated_pub_cert
            .keys()
            .subkeys()
            .filter(|ka| key_allows_encryption(ka, &policy, now))
            .map(|ka| ka.key().fingerprint())
            .collect();
        assert_eq!(
            rotated_pub_sub_fps.len(),
            1,
            "public_armored must publish ONLY the new encryption subkey immediately"
        );
        assert!(
            rotated_pub_sub_fps.is_disjoint(&orig_enc_fps),
            "retired encryption subkey must be stripped from public_armored even within < 1s"
        );
        assert_eq!(
            rotated.encryption_algorithms.len(),
            1,
            "only the newly rotated encryption subkey should be reported as active"
        );

        // Secret cert must STILL retain the retired subkey so historical messages decrypt cleanly.
        let dec = decrypt_and_verify(
            historical_ct.as_bytes(),
            &[rotated.secret_armored.as_str()],
            std::slice::from_ref(&alice.public_armored),
        )
        .unwrap();
        assert_eq!(dec.plaintext, "historical-before-rotation");
    }

    #[test]
    fn ensure_uid_and_clear_expiry_heals_expired_cert_and_replaces_unsigned_uid() {
        let now = now_system_time();
        let past = now - Duration::from_secs(7_200);
        // Build an already-expired cert (created 2h ago, valid for 1h -> expired 1h ago)
        // with a different UID, then strip its signed UID and inject an unsigned matching UID.
        let (cert, _) = CertBuilder::general_purpose(Some("xmpp:old@example.com"))
            .set_profile(Profile::RFC9580)
            .unwrap()
            .set_cipher_suite(CipherSuite::MLDSA65_Ed25519)
            .set_creation_time(past)
            .set_validity_period(Duration::from_secs(3_600))
            .generate()
            .unwrap();
        let (with_unsigned_uid, _) = cert
            .retain_userids(|_| false)
            .insert_packets([Packet::from(UserID::from("xmpp:target@example.com"))])
            .unwrap();
        let armored = String::from_utf8(with_unsigned_uid.as_tsk().armored().to_vec().unwrap()).unwrap();

        let healed = ensure_uid_and_clear_expiry(&armored, "xmpp:target@example.com").unwrap();
        assert!(
            healed.has_encryption_subkey,
            "encryption subkey under expired primary must be healed and active"
        );
        let validated = validate_cert(&healed.public_armored).unwrap();
        assert_eq!(validated.user_ids, vec!["xmpp:target@example.com"]);
        assert!(!validated.has_expiration);
    }

    #[test]
    fn cert_cache_never_inserts_secret_key_certs() {
        let key = generate_key("xmpp:cache-test@example.com", KeyProfile::V6Pqc).unwrap();
        let sec_key = cert_cache_key(key.secret_armored.as_bytes());
        let pub_key = cert_cache_key(key.public_armored.as_bytes());

        // Parsing the TSK via parse_cert_cached, inspect_key_fingerprint, or
        // verify_exclusive_tsk_uid must never insert secret material into CERT_CACHE.
        let parsed_sec = parse_cert_cached(key.secret_armored.as_bytes()).unwrap();
        assert!(parsed_sec.is_tsk());
        assert!(verify_exclusive_tsk_uid(
            key.secret_armored.as_str(),
            "xmpp:cache-test@example.com"
        ));
        assert_eq!(
            inspect_key_fingerprint(key.secret_armored.as_str()).unwrap(),
            key.fingerprint
        );
        {
            let guard = cert_cache().lock().unwrap();
            assert!(
                !guard.map.contains_key(&sec_key),
                "TSK must never be cached in CERT_CACHE"
            );
            assert!(
                guard.map.values().all(|(_, c)| !c.is_tsk()),
                "CERT_CACHE must never retain any TSK"
            );
        }

        // Public certs ARE cached.
        let parsed_pub = parse_cert_cached(key.public_armored.as_bytes()).unwrap();
        assert!(!parsed_pub.is_tsk());
        {
            let guard = cert_cache().lock().unwrap();
            assert!(guard.map.contains_key(&pub_key));
            assert!(!guard.map.contains_key(&sec_key));
        }
    }
}
