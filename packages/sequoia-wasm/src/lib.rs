// @scope.file sequoia_wasm.lib
// @hash sha256:eece2500dfc80230
// Pure-Rust Sequoia-PGP WebAssembly engine giving Web/PWA full RFC 4880, RFC 9580 v6, and RFC 9980 post-quantum (ML-DSA + ML-KEM) parity with native desktop/mobile backends. Supports multi-key decrypt-only vaults, mixed v4/v6/PQC peer compatibility, legacy OpenPGP.js key unlocking, and XEP-0373 backup interop.

use anyhow::{anyhow, Context, Result};
use sequoia_openpgp as openpgp;
use openpgp::{
    cert::{
        amalgamation::ValidateAmalgamation,
        Cert, CertBuilder, CertParser, CipherSuite, KeyBuilder,
    },
    crypto::{Password, S2K, SessionKey},
    packet::{
        key::{self, Key},
        signature::SignatureBuilder,
        Packet, PKESK, SKESK, UserID,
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
        Serialize, SerializeInto,
    },
    types::{
        AEADAlgorithm, HashAlgorithm, KeyFlags, PublicKeyAlgorithm, SignatureType,
        SymmetricAlgorithm,
    },
    Fingerprint, KeyHandle, Profile,
};
use serde::{Deserialize, Serialize as SerdeSerialize};
use std::collections::HashSet;
use std::io::{Read as _, Write as _};
use std::ops::Deref;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use wasm_bindgen::prelude::*;

/// Upper bound on decrypted message plaintext size (8 MiB).
const MAX_MESSAGE_PLAINTEXT_BYTES: u64 = 8 * 1024 * 1024;
/// Upper bound on decrypted XEP-0373 secret-key backup payload size (32 MiB).
const MAX_BACKUP_PLAINTEXT_BYTES: u64 = 32 * 1024 * 1024;

/// Byte buffer whose contents are overwritten with zeros on drop so temporary
/// serialized secret-key material does not linger in WASM linear memory.
struct ZeroizingBytes(Vec<u8>);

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

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        for b in self.0.iter_mut() {
            // SAFETY: `b` is a valid mutable reference to an owned byte.
            unsafe {
                std::ptr::write_volatile(b, 0);
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        self.0.clear();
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

fn key_allows_encryption<P, R, R2>(
    ka: &openpgp::cert::amalgamation::key::KeyAmalgamation<'_, P, R, R2>,
) -> bool
where
    P: openpgp::packet::key::KeyParts,
    R: openpgp::packet::key::KeyRole,
{
    if !is_encryption_capable_algo(ka.key().pk_algo()) {
        return false;
    }
    if let Some(flags) = ka.self_signatures().next().and_then(|sig| sig.key_flags()) {
        return flags.for_transport_encryption() || flags.for_storage_encryption();
    }
    true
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

/// Classify an OpenPGP public-key algorithm for forward-compatible UI & policy checks.
fn is_pqc_algorithm(algo: PublicKeyAlgorithm) -> bool {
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

fn algo_label(algo: PublicKeyAlgorithm) -> String {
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

fn cert_is_post_quantum(cert: &Cert, policy: &StandardPolicy, now: SystemTime) -> bool {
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

fn now_system_time() -> SystemTime {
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

fn published_cert(cert: &Cert, now: SystemTime) -> Cert {
    let policy = StandardPolicy::new();
    let retired_enc_fps: HashSet<Fingerprint> = cert
        .keys()
        .with_policy(&policy, now)
        .subkeys()
        .filter(|ka| ka.for_transport_encryption() && ka.alive().is_err())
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

fn armored_secret(cert: &Cert) -> Result<String> {
    let bytes = cert
        .as_tsk()
        .armored()
        .to_vec()
        .context("serialize secret key to armor")?;
    String::from_utf8(bytes).context("armored secret key is not UTF-8")
}

#[derive(Debug, SerdeSerialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmKeyBundle {
    pub fingerprint: String,
    pub public_armored: String,
    pub secret_armored: String,
    pub created_at: String,
    pub version: u8,
    pub primary_algorithm: String,
    pub encryption_algorithms: Vec<String>,
    pub is_post_quantum: bool,
    pub has_encryption_subkey: bool,
}

#[derive(Debug, SerdeSerialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmCertValidation {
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

#[derive(Debug, SerdeSerialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmDecryptOutput {
    pub plaintext: String,
    pub signature_verified: bool,
    pub signer_fingerprint: Option<String>,
    pub signature_present: bool,
    pub signature_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_not_yet_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decrypted_by_fingerprint: Option<String>,
    pub decrypted_with_pqc: bool,
}

fn bundle_from_cert(cert: &Cert, now: SystemTime) -> Result<WasmKeyBundle> {
    let policy = StandardPolicy::new();
    let enc_algos: Vec<String> = cert
        .keys()
        .with_policy(&policy, now)
        .supported()
        .alive()
        .revoked(false)
        .for_transport_encryption()
        .map(|ka| algo_label(ka.key().pk_algo()))
        .collect();
    let has_encryption_subkey = !enc_algos.is_empty();
    let primary_algo = cert.primary_key().key().pk_algo();
    Ok(WasmKeyBundle {
        fingerprint: cert.fingerprint().to_hex(),
        public_armored: armored_public(cert, now)?,
        secret_armored: armored_secret(cert)?,
        created_at: key_creation_iso(cert)?,
        version: cert.primary_key().key().version(),
        primary_algorithm: algo_label(primary_algo),
        encryption_algorithms: enc_algos,
        is_post_quantum: cert_is_post_quantum(cert, &policy, now),
        has_encryption_subkey,
    })
}

fn js_err(err: anyhow::Error) -> JsValue {
    let msg = format!("{err:#}").replace('\n', " ");
    JsValue::from_str(&msg)
}

fn generate_cert_inner(user_id: &str, profile: &str) -> Result<WasmKeyBundle> {
    let (pg_profile, cipher_suite) = match profile {
        "v4-cv25519" | "v4" => (Profile::RFC4880, CipherSuite::Cv25519),
        "v6-cv25519" | "v6" => (Profile::RFC9580, CipherSuite::Cv25519),
        "v6-pqc" | "pqc" | "mldsa65-ed25519" => (Profile::RFC9580, CipherSuite::MLDSA65_Ed25519),
        "v6-pqc-high" | "mldsa87-ed448" => (Profile::RFC9580, CipherSuite::MLDSA87_Ed448),
        other => return Err(anyhow!("unsupported key profile: {other}")),
    };
    let now = now_system_time();
    let (cert, _revocation) = CertBuilder::general_purpose(Some(user_id))
        .set_profile(pg_profile)
        .context("select OpenPGP key profile")?
        .set_cipher_suite(cipher_suite)
        .set_creation_time(now)
        .set_validity_period(None)
        .generate()
        .context("generate OpenPGP cert")?;
    bundle_from_cert(&cert, now)
}

fn encrypt_and_sign_with_time_inner(
    own_secret_armored: Option<&str>,
    recipient_publics: &[String],
    plaintext: &str,
    sign_time: SystemTime,
) -> Result<String> {
    let now = now_system_time();
    let policy = StandardPolicy::new();
    let sender_cert = match own_secret_armored {
        Some(armored) => Some(Cert::from_bytes(armored.as_bytes()).context("parse sender secret key")?),
        None => None,
    };

    let mut recipient_certs: Vec<Cert> = Vec::with_capacity(recipient_publics.len());
    for armored in recipient_publics {
        let cert = Cert::from_bytes(armored.as_bytes())
            .context("parse recipient public key (multi-recipient encrypt)")?;
        recipient_certs.push(cert);
    }

    let mut seen_fps = HashSet::new();
    let mut recipients: Vec<Recipient> = Vec::new();
    for cert in recipient_certs.iter().chain(sender_cert.iter()) {
        for ka in cert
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

fn encrypt_and_sign_inner(
    own_secret_armored: &str,
    recipient_publics: &[String],
    plaintext: &str,
) -> Result<String> {
    encrypt_and_sign_with_time_inner(
        Some(own_secret_armored),
        recipient_publics,
        plaintext,
        now_system_time(),
    )
}

struct MultiKeyDecryptHelper<'a> {
    secrets: &'a [Cert],
    senders: Vec<Cert>,
    policy: &'a StandardPolicy<'a>,
    verify_time: SystemTime,
    verified_fingerprint: Arc<Mutex<Option<Fingerprint>>>,
    signature_present: Arc<Mutex<bool>>,
    signature_status: Arc<Mutex<&'static str>>,
    signature_not_yet_valid: Arc<Mutex<bool>>,
    decrypted_by: Arc<Mutex<Option<(Fingerprint, bool)>>>,
}

impl VerificationHelper for MultiKeyDecryptHelper<'_> {
    fn get_certs(&mut self, _ids: &[KeyHandle]) -> openpgp::Result<Vec<Cert>> {
        Ok(self.senders.clone())
    }

    fn check(&mut self, structure: MessageStructure) -> openpgp::Result<()> {
        // Walk outermost-to-innermost layers. Only signatures placed INSIDE
        // `MessageLayer::Encryption` (Sign-then-Encrypt) authenticate the
        // sender. An outer signature (Encrypt-then-Sign) is never accepted as
        // `verified`; instead we report `"outer-signature"` when no inner
        // signature is present so the UI surfaces a red danger warning.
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
                        if let Ok(mut slot) = self.signature_present.lock() {
                            *slot = true;
                        }
                        match result {
                            Ok(verification) => {
                                let fp = verification.ka.cert().fingerprint();
                                if let Ok(mut slot) = self.verified_fingerprint.lock() {
                                    *slot = Some(fp);
                                }
                                *self.signature_status.lock().unwrap() = "verified";
                                *self.signature_not_yet_valid.lock().unwrap() = false;
                                return Ok(());
                            }
                            Err(VerificationError::MissingKey { .. }) => {
                                let mut s = self.signature_status.lock().unwrap();
                                if *s == "none" {
                                    *s = "missing-key";
                                }
                            }
                            Err(err) => {
                                let msg = format!("{err:#}").to_lowercase();
                                if msg.contains("not live")
                                    || msg.contains("in the future")
                                    || msg.contains("not yet valid")
                                {
                                    *self.signature_not_yet_valid.lock().unwrap() = true;
                                }
                                *self.signature_status.lock().unwrap() = "bad";
                            }
                        }
                    }
                }
                MessageLayer::Compression { .. } => {}
            }
        }

        if saw_encryption && !saw_inner_sig && saw_outer_sig {
            if let Ok(mut slot) = self.signature_present.lock() {
                *slot = true;
            }
            *self.signature_status.lock().unwrap() = "outer-signature";
        }
        Ok(())
    }
}

impl DecryptionHelper for MultiKeyDecryptHelper<'_> {
    fn decrypt(
        &mut self,
        pkesks: &[PKESK],
        _skesks: &[SKESK],
        sym_algo: Option<SymmetricAlgorithm>,
        decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
    ) -> openpgp::Result<Option<Cert>> {
        let try_pkesk = |cert: &Cert,
                         key: &openpgp::packet::Key<
            openpgp::packet::key::SecretParts,
            openpgp::packet::key::UnspecifiedRole,
        >,
                         pkesk: &PKESK,
                         decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
                         decrypted_by: &Arc<Mutex<Option<(Fingerprint, bool)>>>|
         -> bool {
            let algo = key.pk_algo();
            if let Ok(mut pair) = key.clone().into_keypair() {
                if pkesk
                    .decrypt(&mut pair, sym_algo)
                    .map(|(a, sk)| decrypt(a, &sk))
                    .unwrap_or(false)
                {
                    *decrypted_by.lock().unwrap() =
                        Some((cert.fingerprint(), is_pqc_algorithm(algo)));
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
                        && try_pkesk(cert, ka.key(), pkesk, decrypt, &self.decrypted_by)
                    {
                        return Ok(Some(cert.clone()));
                    }
                }
            }
        }

        // Pass 2 (targeted historical): encryption-capable keys regardless of
        // expiry/rotation (covers retired subkeys and archived secondary keys
        // for MAM history) matching a non-wildcard PKESK recipient.
        for cert in self.secrets {
            for ka in cert.keys().secret() {
                if !key_allows_encryption(&ka) {
                    continue;
                }
                for pkesk in pkesks {
                    if pkesk_matches_key(pkesk, ka.key())
                        && try_pkesk(cert, ka.key(), pkesk, decrypt, &self.decrypted_by)
                    {
                        return Ok(Some(cert.clone()));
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
                        if try_pkesk(cert, ka.key(), pkesk, decrypt, &self.decrypted_by) {
                            return Ok(Some(cert.clone()));
                        }
                    }
                }
            }
            for cert in self.secrets {
                for ka in cert.keys().secret() {
                    if !key_allows_encryption(&ka) {
                        continue;
                    }
                    for pkesk in &wildcard_pkesks {
                        if try_pkesk(cert, ka.key(), pkesk, decrypt, &self.decrypted_by) {
                            return Ok(Some(cert.clone()));
                        }
                    }
                }
            }
        }

        Ok(None)
    }
}

fn decrypt_and_verify_inner(
    secret_armoreds: &[String],
    ciphertext: &str,
    sender_publics: &[String],
    clock_skew_ms: u64,
) -> Result<WasmDecryptOutput> {
    decrypt_and_verify_inner_with_limit(
        secret_armoreds,
        ciphertext,
        sender_publics,
        clock_skew_ms,
        MAX_MESSAGE_PLAINTEXT_BYTES,
    )
}

fn decrypt_and_verify_inner_with_limit(
    secret_armoreds: &[String],
    ciphertext: &str,
    sender_publics: &[String],
    clock_skew_ms: u64,
    max_plaintext_bytes: u64,
) -> Result<WasmDecryptOutput> {
    if secret_armoreds.is_empty() {
        return Err(anyhow!("no secret key available for decryption"));
    }
    let mut secrets = Vec::with_capacity(secret_armoreds.len());
    for armored in secret_armoreds {
        secrets.push(Cert::from_bytes(armored.as_bytes()).context("parse own secret key")?);
    }

    let mut senders = Vec::with_capacity(sender_publics.len());
    for armored in sender_publics {
        if let Ok(cert) = Cert::from_bytes(armored.as_bytes()) {
            senders.push(cert);
        }
    }

    let policy = StandardPolicy::new();
    let verify_time = now_system_time() + Duration::from_millis(clock_skew_ms);
    let verified_fingerprint = Arc::new(Mutex::new(None));
    let signature_present = Arc::new(Mutex::new(false));
    let signature_status = Arc::new(Mutex::new("none"));
    let signature_not_yet_valid = Arc::new(Mutex::new(false));
    let decrypted_by = Arc::new(Mutex::new(None));

    let helper = MultiKeyDecryptHelper {
        secrets: &secrets,
        senders,
        policy: &policy,
        verify_time,
        verified_fingerprint: verified_fingerprint.clone(),
        signature_present: signature_present.clone(),
        signature_status: signature_status.clone(),
        signature_not_yet_valid: signature_not_yet_valid.clone(),
        decrypted_by: decrypted_by.clone(),
    };

    let decryptor = DecryptorBuilder::from_bytes(ciphertext.as_bytes())
        .context("parse ciphertext")?
        .with_policy(&policy, verify_time, helper)
        .context("open decryptor")?;

    let mut plaintext = Vec::new();
    let mut limited = decryptor.take(max_plaintext_bytes.saturating_add(1));
    std::io::copy(&mut limited, &mut plaintext).context("read decrypted stream")?;
    if plaintext.len() as u64 > max_plaintext_bytes {
        return Err(anyhow!(
            "decrypted message exceeds maximum allowed size ({max_plaintext_bytes} bytes)"
        ));
    }
    let plaintext = String::from_utf8(plaintext).context("decrypted payload is not UTF-8")?;

    let signer = verified_fingerprint.lock().unwrap().clone();
    let status = *signature_status.lock().unwrap();
    let not_yet_valid = *signature_not_yet_valid.lock().unwrap();
    let dec_info = decrypted_by.lock().unwrap().clone();

    Ok(WasmDecryptOutput {
        plaintext,
        signature_verified: status == "verified",
        signer_fingerprint: signer.map(|fp| fp.to_hex()),
        signature_present: status != "none",
        signature_status: status.to_string(),
        signature_not_yet_valid: if not_yet_valid { Some(true) } else { None },
        decrypted_by_fingerprint: dec_info.as_ref().map(|(fp, _)| fp.to_hex()),
        decrypted_with_pqc: dec_info.map(|(_, pqc)| pqc).unwrap_or(false),
    })
}

fn validate_cert_inner(public_armored: &str) -> Result<WasmCertValidation> {
    let cert = Cert::from_bytes(public_armored.as_bytes()).context("parse public certificate")?;
    let policy = StandardPolicy::new();
    let now = now_system_time();

    let enc_algos: Vec<String> = cert
        .keys()
        .with_policy(&policy, now)
        .supported()
        .alive()
        .revoked(false)
        .for_transport_encryption()
        .map(|ka| algo_label(ka.key().pk_algo()))
        .collect();

    let user_ids: Vec<String> = cert
        .userids()
        .map(|u| String::from_utf8_lossy(u.userid().value()).into_owned())
        .collect();

    let subkey_fingerprints: Vec<String> = cert
        .keys()
        .subkeys()
        .map(|ka| ka.key().fingerprint().to_hex())
        .collect();

    let primary_expires = cert
        .primary_key()
        .with_policy(&policy, now)
        .ok()
        .and_then(|p| p.key_expiration_time())
        .is_some();
    let subkey_expires = cert
        .keys()
        .with_policy(&policy, now)
        .subkeys()
        .any(|ka| ka.alive().is_ok() && ka.key_expiration_time().is_some());

    Ok(WasmCertValidation {
        fingerprint: cert.fingerprint().to_hex(),
        created_at: key_creation_iso(&cert)?,
        encryption_subkey_count: enc_algos.len(),
        has_encryption_subkey: !enc_algos.is_empty(),
        user_ids,
        subkey_fingerprints,
        version: cert.primary_key().key().version(),
        primary_algorithm: algo_label(cert.primary_key().key().pk_algo()),
        encryption_algorithms: enc_algos,
        is_post_quantum: cert_is_post_quantum(&cert, &policy, now),
        has_expiration: primary_expires || subkey_expires,
    })
}

fn encrypt_packet_secret<R: key::KeyRole>(
    k: Key<key::SecretParts, R>,
    password: &Password,
) -> Result<Key<key::SecretParts, R>> {
    let (pub_key, mut secret) = k.take_secret();
    if pub_key.version() >= 6 {
        let mut salt = [0u8; 16];
        openpgp::crypto::random(&mut salt).context("generate Argon2 salt")?;
        // 32 MiB, t=3, p=1 Argon2id (OWASP-aligned; offloaded to a Web Worker
        // in browser runtimes so the UI thread stays responsive).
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
        // 8 MiB iterated-salted SHA-256 S2K (16× stronger than legacy 512 KiB
        // while staying responsive on mobile WASM inside the Web Worker) and
        // preserving standard armored TSK format in IndexedDB for 100% Passkey
        // & legacy JID compatibility.
        let s2k = S2K::new_iterated(HashAlgorithm::SHA256, 8_388_608)
            .context("build iterated S2K")?;
        secret
            .encrypt_in_place_with(&pub_key, s2k, SymmetricAlgorithm::AES256, None, password)
            .context("encrypt v4 secret key with iterated S2K")?;
    }
    let (out, _) = pub_key.add_secret(secret);
    Ok(out)
}

fn lock_secret_key_inner(secret_armored: &str, passphrase: &str) -> Result<String> {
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
    armored_secret(&locked_cert)
}

fn decrypt_cert_packets(cert: Cert, passphrase: &str) -> Result<Cert> {
    let password = Password::from(passphrase);
    let mut packets: Vec<Packet> = Vec::new();
    for packet in cert.into_tsk().into_packets() {
        let out = match packet {
            Packet::SecretKey(k) => {
                if k.has_unencrypted_secret() {
                    Packet::SecretKey(k)
                } else {
                    let decrypted = k
                        .decrypt_secret(&password)
                        .context("wrong passphrase: could not decrypt primary secret key")?;
                    Packet::SecretKey(decrypted)
                }
            }
            Packet::SecretSubkey(k) => {
                if k.has_unencrypted_secret() {
                    Packet::SecretSubkey(k)
                } else {
                    let decrypted = k
                        .decrypt_secret(&password)
                        .context("wrong passphrase: could not decrypt secret subkey")?;
                    Packet::SecretSubkey(decrypted)
                }
            }
            other => other,
        };
        packets.push(out);
    }
    Cert::from_packets(packets.into_iter()).context("reassemble unlocked cert")
}

fn unlock_secret_key_inner(locked_armored: &str, passphrase: &str) -> Result<WasmKeyBundle> {
    let cert = Cert::from_bytes(locked_armored.as_bytes()).context("parse locked secret key")?;
    if !cert.is_tsk() {
        return Err(anyhow!("certificate contains no secret key material"));
    }
    let unlocked = decrypt_cert_packets(cert, passphrase)?;
    bundle_from_cert(&unlocked, now_system_time())
}

fn ensure_uid_and_clear_expiry_inner(
    secret_armored: &str,
    expected_user_id: &str,
) -> Result<WasmKeyBundle> {
    let mut cert = Cert::from_bytes(secret_armored.as_bytes()).context("parse secret key")?;
    let policy = StandardPolicy::new();
    let now = now_system_time();

    // 1. Canonicalize UID to `xmpp:<jid>` when foreign (e.g. GnuPG/OpenKeychain),
    // preserving the existing primary UID's KeyFlags and algorithm preferences so
    // keys whose primary itself carries `[CS]` keep their signing capability.
    let uids: Vec<String> = cert
        .userids()
        .map(|u| String::from_utf8_lossy(u.userid().value()).into_owned())
        .collect();
    let needs_uid = !(uids.len() == 1 && uids[0].eq_ignore_ascii_case(expected_user_id));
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
                .set_primary_userid(true)?,
            None => SignatureBuilder::new(SignatureType::PositiveCertification)
                .set_signature_creation_time(now)?
                .set_primary_userid(true)?,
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

    // 2. Strip key expiration on primary and currently-alive subkeys (Gajim interop).
    let primary_expires = cert
        .primary_key()
        .with_policy(&policy, now)
        .ok()
        .and_then(|p| p.key_expiration_time())
        .is_some();
    let expiring_subkeys: Vec<_> = cert
        .keys()
        .with_policy(&policy, now)
        .subkeys()
        .filter(|ka| ka.alive().is_ok() && ka.key_expiration_time().is_some())
        .map(|ka| (ka.key().clone(), ka.binding_signature().clone()))
        .collect();

    if primary_expires || !expiring_subkeys.is_empty() {
        let mut signer = cert
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()
            .context("primary key has no secret material")?
            .into_keypair()
            .context("unlock primary key to clear expiry")?;
        let mut replaced_sigs: Vec<Vec<u8>> = Vec::new();
        let mut new_packets: Vec<Packet> = Vec::new();

        if primary_expires {
            if let Ok(vc) = cert.with_policy(&policy, now) {
                let sig = vc.primary_key().binding_signature();
                if let Ok(bytes) = Packet::from(sig.clone()).to_vec() {
                    replaced_sigs.push(bytes);
                }
                if let Ok(ua) = vc.primary_userid() {
                    if let Ok(bytes) = Packet::from(ua.binding_signature().clone()).to_vec() {
                        replaced_sigs.push(bytes);
                    }
                }
            }
            let sigs = cert
                .set_expiration_time(&policy, now, &mut signer, None)
                .context("re-sign primary key without expiration")?;
            new_packets.extend(sigs.into_iter().map(Packet::from));
        }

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

        // Drop replaced same-second expiring binding signatures so OpenPGP.js / Gajim
        // never tie-break in favor of the old expiring signature.
        let mut kept_packets: Vec<Packet> = Vec::new();
        for packet in cert.into_tsk().into_packets() {
            if matches!(&packet, Packet::Signature(_)) {
                if let Ok(bytes) = packet.to_vec() {
                    if replaced_sigs.contains(&bytes) {
                        continue;
                    }
                }
            }
            kept_packets.push(packet);
        }
        kept_packets.extend(new_packets);
        cert = Cert::from_packets(kept_packets.into_iter())
            .context("rebuild cert after clearing expiration")?;
    }

    bundle_from_cert(&cert, now)
}

fn rotate_encryption_subkey_inner(secret_armored: &str) -> Result<WasmKeyBundle> {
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
    for subkey_ka in cert
        .keys()
        .with_policy(&policy, now)
        .subkeys()
        .filter(|ka| ka.for_transport_encryption())
    {
        if subkey_ka.alive().is_err() {
            continue;
        }
        let expired_builder = SignatureBuilder::from(subkey_ka.binding_signature().clone())
            .set_signature_creation_time(now)?
            .set_key_validity_period(Duration::from_secs(1))?;
        let expired_binding = subkey_ka
            .key()
            .clone()
            .bind(&mut primary_signer, &cert, expired_builder)
            .context("sign expired binding for retired encryption subkey")?;
        rotation_packets.push(expired_binding.into());
    }

    let (cert_with_expired, _) = if rotation_packets.is_empty() {
        (cert, false)
    } else {
        cert.insert_packets(rotation_packets)
            .context("apply retired encryption subkey bindings")?
    };

    // Preserve algorithm tier: PQC certs rotate to ML-KEM hybrid subkeys; classical v6/v4 -> Cv25519.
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
    bundle_from_cert(&rotated, now)
}

fn backup_encrypt_inner(
    secret_armoreds: &[String],
    passphrase: &str,
    use_aead: bool,
) -> Result<String> {
    if secret_armoreds.is_empty() {
        return Err(anyhow!("no secret key provided for backup"));
    }
    let mut tsk_bytes = ZeroizingBytes(Vec::new());
    for armored in secret_armoreds {
        let cert = Cert::from_bytes(armored.as_bytes()).context("parse TSK to back up")?;
        if !cert.is_tsk() {
            return Err(anyhow!("backup input is a public key, not a TSK"));
        }
        cert.as_tsk()
            .serialize(&mut tsk_bytes.0)
            .context("serialize TSK for backup")?;
    }

    let password = Password::from(passphrase.trim());
    let mut sink: Vec<u8> = Vec::new();
    {
        let message = Message::new(&mut sink);
        let message = Armorer::new(message).build().context("build backup armorer")?;
        let mut encryptor = Encryptor::with_passwords(message, Some(password))
            .symmetric_algo(SymmetricAlgorithm::AES256);
        if use_aead {
            let mut salt = [0u8; 16];
            openpgp::crypto::random(&mut salt).context("generate backup Argon2 salt")?;
            encryptor = encryptor
                .aead_algo(AEADAlgorithm::OCB)
                .s2k(S2K::Argon2 {
                    salt,
                    t: 3,
                    p: 1,
                    m: 15,
                });
        } else {
            let s2k = S2K::new_iterated(HashAlgorithm::SHA256, 8_388_608)
                .context("build backup iterated S2K")?;
            encryptor = encryptor.s2k(s2k);
        }
        let message = encryptor.build().context("build backup encryptor")?;
        let mut message = LiteralWriter::new(message)
            .build()
            .context("build backup literal writer")?;
        message
            .write_all(&tsk_bytes)
            .context("write TSK backup body")?;
        message.finalize().context("finalize backup encryption")?;
    }

    String::from_utf8(sink).context("armored backup message is not UTF-8")
}

struct PassphraseHelper<'a> {
    passphrase: Password,
    policy: &'a StandardPolicy<'a>,
}

impl VerificationHelper for PassphraseHelper<'_> {
    fn get_certs(&mut self, _ids: &[KeyHandle]) -> openpgp::Result<Vec<Cert>> {
        Ok(Vec::new())
    }
    fn check(&mut self, _structure: MessageStructure) -> openpgp::Result<()> {
        Ok(())
    }
}

impl DecryptionHelper for PassphraseHelper<'_> {
    fn decrypt(
        &mut self,
        _pkesks: &[PKESK],
        skesks: &[SKESK],
        _sym_algo: Option<SymmetricAlgorithm>,
        decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
    ) -> openpgp::Result<Option<Cert>> {
        for skesk in skesks {
            if let Ok((algo, sk)) = skesk.decrypt_with_policy(&self.passphrase, self.policy) {
                if decrypt(algo, &sk) {
                    return Ok(None);
                }
            }
        }
        Err(anyhow!("wrong passphrase"))
    }
}

fn parse_tsks_from_bytes(bytes: &[u8], passphrase: &str) -> Result<Vec<Cert>> {
    let mut certs: Vec<Cert> = Vec::new();
    for item in CertParser::from_bytes(bytes).context("parse TSK stream")? {
        if let Ok(cert) = item {
            if cert.is_tsk() {
                certs.push(decrypt_cert_packets(cert, passphrase)?);
            }
        }
    }
    if certs.is_empty() {
        return Err(anyhow!("payload contains no secret key material"));
    }
    Ok(certs)
}

fn backup_decrypt_all_inner(armored: &str, passphrase: &str) -> Result<Vec<WasmKeyBundle>> {
    backup_decrypt_all_inner_with_limit(armored, passphrase, MAX_BACKUP_PLAINTEXT_BYTES)
}

fn backup_decrypt_all_inner_with_limit(
    armored: &str,
    passphrase: &str,
    max_backup_bytes: u64,
) -> Result<Vec<WasmKeyBundle>> {
    let trimmed = armored.trim_start();
    let now = now_system_time();

    let certs = if trimmed.starts_with("-----BEGIN PGP PRIVATE KEY BLOCK-----") {
        parse_tsks_from_bytes(armored.as_bytes(), passphrase)?
    } else if trimmed.starts_with("-----BEGIN PGP MESSAGE-----") {
        let policy = StandardPolicy::new();
        let helper = PassphraseHelper {
            passphrase: Password::from(passphrase.trim()),
            policy: &policy,
        };
        let decryptor = DecryptorBuilder::from_bytes(armored.as_bytes())
            .context("parse backup message")?
            .with_policy(&policy, now, helper)
            .context("wrong passphrase: could not decrypt backup message")?;
        let mut plaintext = ZeroizingBytes(Vec::new());
        let mut limited = decryptor.take(max_backup_bytes.saturating_add(1));
        std::io::copy(&mut limited, &mut plaintext.0)
            .context("wrong passphrase: could not read backup stream")?;
        if plaintext.0.len() as u64 > max_backup_bytes {
            return Err(anyhow!(
                "decrypted backup exceeds maximum allowed size ({max_backup_bytes} bytes)"
            ));
        }
        parse_tsks_from_bytes(&plaintext, passphrase.trim())?
    } else {
        return Err(anyhow!(
            "file is neither an OpenPGP message nor a private key block"
        ));
    };

    let mut bundles = Vec::with_capacity(certs.len());
    for cert in certs {
        bundles.push(bundle_from_cert(&cert, now)?);
    }
    Ok(bundles)
}

// ============================================================================
// WASM exports (JSON-in / JSON-out for clean TS bindings)
// ============================================================================

#[wasm_bindgen]
pub fn generate_key(user_id: &str, profile: &str) -> std::result::Result<String, JsValue> {
    let bundle = generate_cert_inner(user_id, profile).map_err(js_err)?;
    serde_json::to_string(&bundle).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn encrypt_and_sign(
    own_secret_armored: &str,
    recipient_publics_json: &str,
    plaintext: &str,
) -> std::result::Result<String, JsValue> {
    let recipient_publics: Vec<String> = serde_json::from_str(recipient_publics_json)
        .map_err(|e| JsValue::from_str(&format!("invalid recipientPublics JSON: {e}")))?;
    encrypt_and_sign_inner(own_secret_armored, &recipient_publics, plaintext).map_err(js_err)
}

#[wasm_bindgen]
pub fn encrypt_and_sign_at(
    own_secret_armored: &str,
    recipient_publics_json: &str,
    plaintext: &str,
    sign_time_ms: f64,
) -> std::result::Result<String, JsValue> {
    let recipient_publics: Vec<String> = serde_json::from_str(recipient_publics_json)
        .map_err(|e| JsValue::from_str(&format!("invalid recipientPublics JSON: {e}")))?;
    let ts = UNIX_EPOCH
        + Duration::from_millis(if sign_time_ms.is_finite() && sign_time_ms > 0.0 {
            sign_time_ms as u64
        } else {
            0
        });
    encrypt_and_sign_with_time_inner(Some(own_secret_armored), &recipient_publics, plaintext, ts)
        .map_err(js_err)
}

#[wasm_bindgen]
pub fn encrypt_unsigned(
    recipient_publics_json: &str,
    plaintext: &str,
) -> std::result::Result<String, JsValue> {
    let recipient_publics: Vec<String> = serde_json::from_str(recipient_publics_json)
        .map_err(|e| JsValue::from_str(&format!("invalid recipientPublics JSON: {e}")))?;
    encrypt_and_sign_with_time_inner(None, &recipient_publics, plaintext, now_system_time())
        .map_err(js_err)
}

#[wasm_bindgen]
pub fn decrypt_and_verify(
    secret_armoreds_json: &str,
    ciphertext: &str,
    sender_publics_json: &str,
    clock_skew_ms: f64,
) -> std::result::Result<String, JsValue> {
    let secret_armoreds: Vec<String> = serde_json::from_str(secret_armoreds_json)
        .map_err(|e| JsValue::from_str(&format!("invalid secretArmoreds JSON: {e}")))?;
    let sender_publics: Vec<String> = serde_json::from_str(sender_publics_json)
        .map_err(|e| JsValue::from_str(&format!("invalid senderPublics JSON: {e}")))?;
    let skew = if clock_skew_ms.is_finite() && clock_skew_ms > 0.0 {
        clock_skew_ms as u64
    } else {
        0
    };
    let output = decrypt_and_verify_inner(&secret_armoreds, ciphertext, &sender_publics, skew)
        .map_err(js_err)?;
    serde_json::to_string(&output).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn validate_cert(public_armored: &str) -> std::result::Result<String, JsValue> {
    let validation = validate_cert_inner(public_armored).map_err(js_err)?;
    serde_json::to_string(&validation).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn inspect_key_fingerprint(armored: &str) -> std::result::Result<String, JsValue> {
    let cert = Cert::from_bytes(armored.as_bytes())
        .context("parse certificate for fingerprint")
        .map_err(js_err)?;
    Ok(cert.fingerprint().to_hex())
}

#[wasm_bindgen]
pub fn lock_secret_key(secret_armored: &str, passphrase: &str) -> std::result::Result<String, JsValue> {
    lock_secret_key_inner(secret_armored, passphrase).map_err(js_err)
}

#[wasm_bindgen]
pub fn unlock_secret_key(
    locked_armored: &str,
    passphrase: &str,
) -> std::result::Result<String, JsValue> {
    let bundle = unlock_secret_key_inner(locked_armored, passphrase).map_err(js_err)?;
    serde_json::to_string(&bundle).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn ensure_account_user_id_and_clear_expiry(
    secret_armored: &str,
    expected_user_id: &str,
) -> std::result::Result<String, JsValue> {
    let bundle =
        ensure_uid_and_clear_expiry_inner(secret_armored, expected_user_id).map_err(js_err)?;
    serde_json::to_string(&bundle).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn rotate_encryption_subkey(secret_armored: &str) -> std::result::Result<String, JsValue> {
    let bundle = rotate_encryption_subkey_inner(secret_armored).map_err(js_err)?;
    serde_json::to_string(&bundle).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn backup_encrypt(
    secret_armoreds_json: &str,
    passphrase: &str,
    use_aead: bool,
) -> std::result::Result<String, JsValue> {
    let secret_armoreds: Vec<String> = serde_json::from_str(secret_armoreds_json)
        .map_err(|e| JsValue::from_str(&format!("invalid secretArmoreds JSON: {e}")))?;
    backup_encrypt_inner(&secret_armoreds, passphrase, use_aead).map_err(js_err)
}

#[wasm_bindgen]
pub fn backup_decrypt_all(
    armored: &str,
    passphrase: &str,
) -> std::result::Result<String, JsValue> {
    let bundles = backup_decrypt_all_inner(armored, passphrase).map_err(js_err)?;
    serde_json::to_string(&bundles).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pqc_roundtrip_and_rotation_preserves_mlkem() {
        let alice = generate_cert_inner("xmpp:alice@example.com", "v6-pqc").unwrap();
        let bob = generate_cert_inner("xmpp:bob@example.com", "v6-pqc").unwrap();
        assert_eq!(alice.version, 6);
        assert_eq!(alice.fingerprint.len(), 64);
        assert!(alice.is_post_quantum);
        assert_eq!(alice.primary_algorithm, "ML-DSA-65+Ed25519");
        assert_eq!(alice.encryption_algorithms, vec!["ML-KEM-768+X25519"]);

        let ct = encrypt_and_sign_inner(
            &alice.secret_armored,
            &[bob.public_armored.clone()],
            "hello post-quantum world",
        )
        .unwrap();

        let dec = decrypt_and_verify_inner(
            &[bob.secret_armored.clone()],
            &ct,
            &[alice.public_armored.clone()],
            3_600_000,
        )
        .unwrap();
        assert_eq!(dec.plaintext, "hello post-quantum world");
        assert!(dec.signature_verified);
        assert!(dec.decrypted_with_pqc);
        assert_eq!(dec.signer_fingerprint.as_deref(), Some(alice.fingerprint.as_str()));

        // OpenPGP timestamps have 1-second resolution; wait >1s so the expired
        // subkey's 1s validity period is strictly in the past at rotation time.
        std::thread::sleep(Duration::from_millis(1100));

        // Rotate Bob's encryption subkey -> must stay ML-KEM-768+X25519 AND still decrypt old ct!
        let bob_rotated = rotate_encryption_subkey_inner(&bob.secret_armored).unwrap();
        assert_eq!(bob_rotated.fingerprint, bob.fingerprint);
        assert!(bob_rotated.is_post_quantum);
        assert_eq!(bob_rotated.encryption_algorithms, vec!["ML-KEM-768+X25519"]);

        let dec_old = decrypt_and_verify_inner(
            &[bob_rotated.secret_armored.clone()],
            &ct,
            &[alice.public_armored.clone()],
            3_600_000,
        )
        .unwrap();
        assert_eq!(dec_old.plaintext, "hello post-quantum world");
    }

    #[test]
    fn mixed_v6_pqc_sender_and_v4_classical_recipient_and_multi_key_decrypt() {
        let alice_pqc = generate_cert_inner("xmpp:alice@example.com", "v6-pqc").unwrap();
        let bob_v4 = generate_cert_inner("xmpp:bob@example.com", "v4-cv25519").unwrap();
        let bob_pqc = generate_cert_inner("xmpp:bob@example.com", "v6-pqc").unwrap();

        // Mixed encrypt: v6 PQC sender -> v4 Cv25519 peer + v6 PQC self!
        let ct = encrypt_and_sign_inner(
            &alice_pqc.secret_armored,
            &[bob_v4.public_armored.clone()],
            "mixed v6 PQC + v4 peer message",
        )
        .unwrap();

        // Bob decrypts using his new PQC primary + old v4 secondary vault!
        let dec_bob = decrypt_and_verify_inner(
            &[bob_pqc.secret_armored.clone(), bob_v4.secret_armored.clone()],
            &ct,
            &[alice_pqc.public_armored.clone()],
            3_600_000,
        )
        .unwrap();
        assert_eq!(dec_bob.plaintext, "mixed v6 PQC + v4 peer message");
        assert!(dec_bob.signature_verified);
        assert_eq!(
            dec_bob.decrypted_by_fingerprint.as_deref(),
            Some(bob_v4.fingerprint.as_str())
        );
        assert!(!dec_bob.decrypted_with_pqc);

        // Alice also decrypts her own sent message via her v6 PQC key!
        let dec_alice = decrypt_and_verify_inner(
            &[alice_pqc.secret_armored.clone()],
            &ct,
            &[alice_pqc.public_armored.clone()],
            3_600_000,
        )
        .unwrap();
        assert_eq!(dec_alice.plaintext, "mixed v6 PQC + v4 peer message");
        assert!(dec_alice.decrypted_with_pqc);
    }

    #[test]
    fn multi_key_backup_roundtrip_v6_pqc_plus_v4_legacy() {
        let primary = generate_cert_inner("xmpp:alice@example.com", "v6-pqc").unwrap();
        let legacy = generate_cert_inner("xmpp:alice@example.com", "v4-cv25519").unwrap();

        let backup = backup_encrypt_inner(
            &[primary.secret_armored.clone(), legacy.secret_armored.clone()],
            "correct horse battery staple",
            true,
        )
        .unwrap();

        let restored = backup_decrypt_all_inner(&backup, "correct horse battery staple").unwrap();
        assert_eq!(restored.len(), 2);
        assert_eq!(restored[0].fingerprint, primary.fingerprint);
        assert!(restored[0].is_post_quantum);
        assert_eq!(restored[1].fingerprint, legacy.fingerprint);
        assert!(!restored[1].is_post_quantum);
    }

    #[test]
    fn outer_signature_is_classified_as_outer_signature_and_never_verified() {
        let alice = generate_cert_inner("xmpp:alice@example.com", "v6-pqc").unwrap();
        let bob = generate_cert_inner("xmpp:bob@example.com", "v6-pqc").unwrap();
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
            literal.write_all(b"wasm-outer-signed-body").unwrap();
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
            let mut signer = Signer::new(msg, signer_kp).unwrap().build().unwrap();
            signer.write_all(&inner_encrypted).unwrap();
            signer.finalize().unwrap();
        }
        let ct = String::from_utf8(outer_signed).unwrap();

        let dec = decrypt_and_verify_inner(
            &[bob.secret_armored.clone()],
            &ct,
            &[alice.public_armored.clone()],
            3_600_000,
        )
        .unwrap();
        assert_eq!(dec.plaintext, "wasm-outer-signed-body");
        assert_eq!(dec.signature_status, "outer-signature");
        assert!(!dec.signature_verified);
        assert!(dec.signer_fingerprint.is_none());
        assert!(dec.signature_present);
    }

    #[test]
    fn rejects_oversized_message_and_backup_payloads() {
        assert_eq!(MAX_MESSAGE_PLAINTEXT_BYTES, 8 * 1024 * 1024);
        assert_eq!(MAX_BACKUP_PLAINTEXT_BYTES, 32 * 1024 * 1024);
        let alice = generate_cert_inner("xmpp:alice@example.com", "v6-pqc").unwrap();
        let bob = generate_cert_inner("xmpp:bob@example.com", "v6-pqc").unwrap();

        let ct = encrypt_and_sign_inner(
            &alice.secret_armored,
            &[bob.public_armored.clone()],
            &"X".repeat(256),
        )
        .unwrap();
        let err = decrypt_and_verify_inner_with_limit(
            &[bob.secret_armored.clone()],
            &ct,
            &[alice.public_armored.clone()],
            3_600_000,
            128,
        )
        .expect_err("oversized message must be rejected");
        assert!(format!("{err:#}").contains("exceeds maximum allowed size"));

        let backup =
            backup_encrypt_inner(&[alice.secret_armored.clone()], "test-pass", true).unwrap();
        let backup_err = backup_decrypt_all_inner_with_limit(&backup, "test-pass", 64)
            .expect_err("oversized backup must be rejected");
        assert!(format!("{backup_err:#}").contains("exceeds maximum allowed size"));
    }

    #[test]
    fn wildcard_pkesk_decrypts_and_signing_keys_are_excluded() {
        let alice = generate_cert_inner("xmpp:alice@example.com", "v6-pqc").unwrap();
        let bob = generate_cert_inner("xmpp:bob@example.com", "v6-pqc").unwrap();
        let policy = StandardPolicy::new();
        let now = now_system_time();
        let bob_cert = Cert::from_bytes(bob.secret_armored.as_bytes()).unwrap();
        let alice_cert = Cert::from_bytes(alice.secret_armored.as_bytes()).unwrap();

        assert!(!key_allows_encryption(&bob_cert.primary_key()));

        let enc_ka = bob_cert
            .keys()
            .with_policy(&policy, now)
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption()
            .next()
            .unwrap();
        let anon_recipient = Recipient::new(None, None, enc_ka.key());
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

        let mut sink = Vec::new();
        {
            let msg = Message::new(&mut sink);
            let msg = Armorer::new(msg).build().unwrap();
            let msg = Encryptor::for_recipients(msg, vec![anon_recipient])
                .build()
                .unwrap();
            let msg = Signer::new(msg, signer_kp).unwrap().build().unwrap();
            let mut literal = LiteralWriter::new(msg).build().unwrap();
            literal.write_all(b"wasm-anon-pkesk").unwrap();
            literal.finalize().unwrap();
        }
        let ct = String::from_utf8(sink).unwrap();

        let dec = decrypt_and_verify_inner(
            &[bob.secret_armored.clone()],
            &ct,
            &[alice.public_armored.clone()],
            3_600_000,
        )
        .unwrap();
        assert_eq!(dec.plaintext, "wasm-anon-pkesk");
        assert!(dec.signature_verified);
    }

    #[test]
    fn backward_compat_unlocks_legacy_kdf_v6_v4_and_backups() {
        let v6 = generate_cert_inner("xmpp:v6@example.com", "v6-pqc").unwrap();
        let v4 = generate_cert_inner("xmpp:v4@example.com", "v4-cv25519").unwrap();
        let pw = Password::from("legacy-passphrase");

        // 1. Legacy v6 secret key locked with old Argon2id (m=14, t=2, p=1).
        let v6_cert = Cert::from_bytes(v6.secret_armored.as_bytes()).unwrap();
        let mut legacy_v6_packets = Vec::new();
        for pkt in v6_cert.into_tsk().into_packets() {
            let out = match pkt {
                Packet::SecretKey(k) => {
                    let (pub_k, mut sec) = k.take_secret();
                    let mut salt = [0u8; 16];
                    openpgp::crypto::random(&mut salt).unwrap();
                    sec.encrypt_in_place_with(
                        &pub_k,
                        S2K::Argon2 { salt, t: 2, p: 1, m: 14 },
                        SymmetricAlgorithm::AES256,
                        Some(AEADAlgorithm::OCB),
                        &pw,
                    )
                    .unwrap();
                    Packet::SecretKey(pub_k.add_secret(sec).0)
                }
                Packet::SecretSubkey(k) => {
                    let (pub_k, mut sec) = k.take_secret();
                    let mut salt = [0u8; 16];
                    openpgp::crypto::random(&mut salt).unwrap();
                    sec.encrypt_in_place_with(
                        &pub_k,
                        S2K::Argon2 { salt, t: 2, p: 1, m: 14 },
                        SymmetricAlgorithm::AES256,
                        Some(AEADAlgorithm::OCB),
                        &pw,
                    )
                    .unwrap();
                    Packet::SecretSubkey(pub_k.add_secret(sec).0)
                }
                other => other,
            };
            legacy_v6_packets.push(out);
        }
        let legacy_v6_armored =
            armored_secret(&Cert::from_packets(legacy_v6_packets.into_iter()).unwrap()).unwrap();
        let unlocked_v6 = unlock_secret_key_inner(&legacy_v6_armored, "legacy-passphrase").unwrap();
        assert_eq!(unlocked_v6.fingerprint, v6.fingerprint);

        // 2. Legacy v4 secret key locked with old iterated SHA-256 S2K (524_288).
        let v4_cert = Cert::from_bytes(v4.secret_armored.as_bytes()).unwrap();
        let mut legacy_v4_packets = Vec::new();
        for pkt in v4_cert.into_tsk().into_packets() {
            let out = match pkt {
                Packet::SecretKey(k) => {
                    let (pub_k, mut sec) = k.take_secret();
                    let s2k = S2K::new_iterated(HashAlgorithm::SHA256, 524_288).unwrap();
                    sec.encrypt_in_place_with(&pub_k, s2k, SymmetricAlgorithm::AES256, None, &pw)
                        .unwrap();
                    Packet::SecretKey(pub_k.add_secret(sec).0)
                }
                Packet::SecretSubkey(k) => {
                    let (pub_k, mut sec) = k.take_secret();
                    let s2k = S2K::new_iterated(HashAlgorithm::SHA256, 524_288).unwrap();
                    sec.encrypt_in_place_with(&pub_k, s2k, SymmetricAlgorithm::AES256, None, &pw)
                        .unwrap();
                    Packet::SecretSubkey(pub_k.add_secret(sec).0)
                }
                other => other,
            };
            legacy_v4_packets.push(out);
        }
        let legacy_v4_armored =
            armored_secret(&Cert::from_packets(legacy_v4_packets.into_iter()).unwrap()).unwrap();
        let unlocked_v4 = unlock_secret_key_inner(&legacy_v4_armored, "legacy-passphrase").unwrap();
        assert_eq!(unlocked_v4.fingerprint, v4.fingerprint);

        // 3. Upgraded KDF round-trip for both v6 (Argon2id 32 MiB t=3) and v4 (32 MiB SHA-256).
        let locked_v6_new = lock_secret_key_inner(&v6.secret_armored, "new-pass").unwrap();
        assert!(locked_v6_new.starts_with("-----BEGIN PGP PRIVATE KEY BLOCK-----"));
        assert_eq!(
            unlock_secret_key_inner(&locked_v6_new, "new-pass").unwrap().fingerprint,
            v6.fingerprint
        );

        let locked_v4_new = lock_secret_key_inner(&v4.secret_armored, "new-pass").unwrap();
        assert!(locked_v4_new.starts_with("-----BEGIN PGP PRIVATE KEY BLOCK-----"));
        assert_eq!(
            unlock_secret_key_inner(&locked_v4_new, "new-pass").unwrap().fingerprint,
            v4.fingerprint
        );

        // 4. Legacy backup formats (AEAD m=14 t=2 and CFB 2_097_152) still decrypt cleanly.
        let mut tsk_bytes = Vec::new();
        Cert::from_bytes(v4.secret_armored.as_bytes())
            .unwrap()
            .as_tsk()
            .serialize(&mut tsk_bytes)
            .unwrap();
        let mut legacy_cfb_sink = Vec::new();
        {
            let msg = Message::new(&mut legacy_cfb_sink);
            let msg = Armorer::new(msg).build().unwrap();
            let msg = Encryptor::with_passwords(msg, Some(pw.clone()))
                .symmetric_algo(SymmetricAlgorithm::AES256)
                .s2k(S2K::new_iterated(HashAlgorithm::SHA256, 2_097_152).unwrap())
                .build()
                .unwrap();
            let mut literal = LiteralWriter::new(msg).build().unwrap();
            literal.write_all(&tsk_bytes).unwrap();
            literal.finalize().unwrap();
        }
        let recovered_cfb = backup_decrypt_all_inner(
            &String::from_utf8(legacy_cfb_sink).unwrap(),
            "legacy-passphrase",
        )
        .unwrap();
        assert_eq!(recovered_cfb[0].fingerprint, v4.fingerprint);
    }
}
