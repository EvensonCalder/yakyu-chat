// @scope.file yakyu_openpgp.backup
// @hash sha256:aa1948a5e2febb01
// @ref default yakyu_openpgp.crypto sha256:369aae0fe31def72
// @ref.ignore tls_trust_policy.certificate_pin : OpenPGP fingerprint method shares name with certificate_pin::fingerprint
// XEP-0373 §5 passphrase-encrypted TSK backup encryption, decryption, and multi-format key import. Uses verbatim trimmed passphrases with Argon2id (m=15, t=3, p=1) AES-256-OCB or 8 MiB SHA-256 CFB, enforces a 32 MiB decrypted payload bound, and provides legacy pre-0.17.2 NFKD normalization strictly for restore fallback.

use anyhow::{anyhow, Context, Result};
use sequoia_openpgp as openpgp;
use sequoia_openpgp::{
    cert::{Cert, CertParser},
    crypto::{Password, S2K, SessionKey},
    packet::{PKESK, SKESK},
    parse::{
        stream::{
            DecryptionHelper, DecryptorBuilder, MessageLayer, MessageStructure, VerificationHelper,
        },
        Parse,
    },
    policy::{Policy, StandardPolicy},
    serialize::{
        stream::{Armorer, Encryptor, LiteralWriter, Message},
        Serialize, SerializeInto,
    },
    types::{AEADAlgorithm, HashAlgorithm, SymmetricAlgorithm},
    KeyHandle,
};
use std::io::{Read as _, Write as _};
use unicode_normalization::UnicodeNormalization;

use crate::crypto::{
    bundle_from_cert_at, decrypt_cert_packets, now_system_time, KeyBundle, ZeroizingBytes,
};

/// Upper bound on decrypted XEP-0373 secret-key backup payload size (32 MiB).
/// Generous enough for dozens of PQC/classical certificates with photo UIDs,
/// while bounding decompression-bomb memory usage on untrusted PEP payloads.
pub const MAX_BACKUP_PLAINTEXT_BYTES: u64 = 32 * 1024 * 1024;

/// Classification of an ASCII-armored OpenPGP import blob by its preamble header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmorKind {
    Message,
    PrivateKey,
    Unknown,
}

/// Detect whether an armored OpenPGP string begins with a `PGP MESSAGE` or
/// `PGP PRIVATE KEY BLOCK` header, tolerating leading BOM and whitespace.
pub fn detect_armor_kind(armored: &str) -> ArmorKind {
    let trimmed = armored.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}');
    if trimmed.starts_with("-----BEGIN PGP MESSAGE-----") {
        ArmorKind::Message
    } else if trimmed.starts_with("-----BEGIN PGP PRIVATE KEY BLOCK-----") {
        ArmorKind::PrivateKey
    } else {
        ArmorKind::Unknown
    }
}

/// Canonical XEP-0373 §5 backup passphrase preparation: verbatim, minus outer
/// whitespace (paste artifacts). Byte-identical to `prepareBackupPassphrase`.
pub fn prepare_passphrase(raw: &str) -> &str {
    raw.trim()
}

/// Pre-0.17.2 Fluux normalization (`NFKD` -> lowercase -> collapse Unicode
/// whitespace runs to a single ASCII space). Used EXCLUSIVELY as a decrypt
/// fallback for legacy backups so they can be healed on restore; never used
/// to encrypt new backups.
pub fn legacy_normalize_passphrase(raw: &str) -> String {
    raw.nfkd()
        .collect::<String>()
        .to_lowercase()
        .split(|c: char| c.is_whitespace() || c == '\u{FEFF}')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Encrypt a single armored TSK under `passphrase` into a XEP-0373 §5 armored
/// OpenPGP message.
pub fn encrypt_tsk_with_passphrase(
    tsk_armored: &str,
    passphrase: &str,
    use_aead: bool,
) -> Result<String> {
    encrypt_tsks_with_passphrase(&[tsk_armored], passphrase, use_aead)
}

/// Encrypt one or more armored TSKs (primary first, followed by any archived
/// decrypt-only secondary keys) into a single OpenPGP binary TSK stream
/// protected by `passphrase`.
///
/// - When `use_aead` is `true`, uses RFC 9580 SEIPD v2 (AES-256-OCB) with
///   Argon2id S2K (`m=15 [32 MiB], t=3, p=1`).
/// - When `use_aead` is `false`, uses RFC 4880 SEIPD v1 (AES-256-CFB) with
///   8 MiB iterated-salted SHA-256 S2K for cross-client compatibility.
pub fn encrypt_tsks_with_passphrase<S: AsRef<str>>(
    tsk_armoreds: &[S],
    passphrase: &str,
    use_aead: bool,
) -> Result<String> {
    if tsk_armoreds.is_empty() {
        return Err(anyhow!("no TSK provided for backup"));
    }

    let mut tsk_bytes = ZeroizingBytes::new(Vec::new());
    for tsk_armored in tsk_armoreds {
        let cert =
            Cert::from_bytes(tsk_armored.as_ref().as_bytes()).context("parse TSK to back up")?;
        if !cert.is_tsk() {
            return Err(anyhow!(
                "backup input is a public key, not a TSK — refusing to publish"
            ));
        }
        cert.as_tsk()
            .serialize(tsk_bytes.as_mut_vec())
            .context("serialize TSK to binary")?;
    }

    let prepared = prepare_passphrase(passphrase);
    if prepared.is_empty() {
        return Err(anyhow!("backup passphrase is empty"));
    }
    let password = Password::from(prepared);
    let mut sink: Vec<u8> = Vec::new();
    {
        let message = Message::new(&mut sink);
        let message = Armorer::new(message)
            .kind(openpgp::armor::Kind::Message)
            .build()
            .context("build backup armorer")?;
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
        let mut literal = LiteralWriter::new(message)
            .build()
            .context("build backup literal writer")?;
        literal
            .write_all(&tsk_bytes)
            .context("write TSK backup body")?;
        literal.finalize().context("finalize encrypted backup")?;
    }

    String::from_utf8(sink).context("armored OpenPGP backup is not UTF-8")
}

/// Decrypt a passphrase-protected backup and return the first embedded TSK in
/// ASCII-armored form.
pub fn decrypt_tsk_with_passphrase(message_armored: &str, passphrase: &str) -> Result<String> {
    let all = decrypt_all_tsks_with_passphrase(message_armored, passphrase)?;
    all.into_iter()
        .next()
        .ok_or_else(|| anyhow!("recovered payload does not contain secret key packets"))
}

/// Split concatenated ASCII-armored OpenPGP blocks (e.g. OpenKeychain multi-key
/// backups) so `CertParser::from_bytes` inspects every block instead of stopping
/// after the first `-----END PGP ...-----` armor footer. Falls back to the raw
/// byte slice for binary OpenPGP packet streams.
pub(crate) fn split_armored_blocks_or_raw(bytes: &[u8]) -> Vec<&[u8]> {
    const MARKER: &str = "-----BEGIN PGP ";
    if let Ok(text) = std::str::from_utf8(bytes) {
        let starts: Vec<usize> = text.match_indices(MARKER).map(|(idx, _)| idx).collect();
        if starts.len() > 1 {
            let mut slices = Vec::with_capacity(starts.len());
            for (i, &start) in starts.iter().enumerate() {
                let end = starts.get(i + 1).copied().unwrap_or(text.len());
                let chunk = text[start..end].trim();
                if !chunk.is_empty() {
                    slices.push(chunk.as_bytes());
                }
            }
            if !slices.is_empty() {
                return slices;
            }
        }
    }
    vec![bytes]
}

/// Decrypt a passphrase-protected backup and return **all** TSKs found inside
/// as ASCII-armored strings (skipping any public-only certs in the stream).
pub fn decrypt_all_tsks_with_passphrase(
    message_armored: &str,
    passphrase: &str,
) -> Result<Vec<String>> {
    let policy = StandardPolicy::new();
    let tsk_bytes = decrypt_backup_with_limit(
        message_armored,
        passphrase,
        &policy,
        MAX_BACKUP_PLAINTEXT_BYTES,
    )?;

    let mut tsks: Vec<String> = Vec::new();
    for chunk in split_armored_blocks_or_raw(&tsk_bytes) {
        for cert_result in CertParser::from_bytes(chunk)? {
            let cert = cert_result.context("parse cert from backup")?;
            if !cert.is_tsk() {
                continue;
            }
            let armored = cert
                .as_tsk()
                .armored()
                .to_vec()
                .context("re-armor recovered TSK")?;
            tsks.push(String::from_utf8(armored).context("recovered TSK armor is not UTF-8")?);
        }
    }

    if tsks.is_empty() {
        return Err(anyhow!(
            "recovered payload does not contain any secret key packets"
        ));
    }
    Ok(tsks)
}

/// Canonicalize a 24-character XEP-0373 §5.4 recovery code (tolerating lowercase,
/// missing dashes, or whitespace) into `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`.
/// Returns `None` if `raw` does not look like a 24-character XEP-0373 recovery code.
pub fn canonicalize_xep0373_backup_code(raw: &str) -> Option<String> {
    const ALPHABET: &str = "123456789ABCDEFGHIJKLMNPQRSTUVWXYZ";
    let mut clean = String::with_capacity(24);
    for ch in raw.chars() {
        if ch.is_whitespace() || ch == '-' || ch == '\u{FEFF}' {
            continue;
        }
        let upper = ch.to_ascii_uppercase();
        if !ALPHABET.contains(upper) {
            return None;
        }
        clean.push(upper);
    }
    if clean.len() != 24 {
        return None;
    }
    let mut formatted = String::with_capacity(29);
    for (idx, chunk) in clean.as_bytes().chunks(4).enumerate() {
        if idx > 0 {
            formatted.push('-');
        }
        formatted.push_str(std::str::from_utf8(chunk).ok()?);
    }
    Some(formatted)
}

/// Attempt verbatim passphrase decryption first; if that fails, retry with:
/// 1. Canonical XEP-0373 §5.4 recovery code formatting (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`)
///    when the input is a 24-character recovery code (matching Fluux UI auto-formatting),
/// 2. Legacy pre-0.17.2 NFKD lowercase normalization (`legacy_normalize_passphrase`).
///
/// Returns `(armored_tsks, used_legacy_normalization)` so callers can heal-on-restore
/// by re-publishing under the verbatim code.
pub fn decrypt_all_tsks_with_legacy_fallback(
    message_armored: &str,
    passphrase: &str,
) -> Result<(Vec<String>, bool)> {
    let trimmed = prepare_passphrase(passphrase);
    match decrypt_all_tsks_with_passphrase(message_armored, passphrase) {
        Ok(tsks) => Ok((tsks, false)),
        Err(primary_err) => {
            if let Some(canon_code) = canonicalize_xep0373_backup_code(passphrase) {
                if canon_code != trimmed {
                    if let Ok(tsks) = decrypt_all_tsks_with_passphrase(message_armored, &canon_code)
                    {
                        return Ok((tsks, false));
                    }
                }
            }
            let legacy = legacy_normalize_passphrase(passphrase);
            if legacy.is_empty() || legacy == trimmed {
                return Err(primary_err);
            }
            match decrypt_all_tsks_with_passphrase(message_armored, &legacy) {
                Ok(tsks) => Ok((tsks, true)),
                Err(_) => Err(primary_err),
            }
        }
    }
}

/// Decrypt a symmetrically-encrypted XEP-0373 §5 backup payload into a
/// zeroizing byte buffer while enforcing `policy` and `max_bytes`.
pub fn decrypt_backup_with_limit(
    message_armored: &str,
    passphrase: &str,
    policy: &dyn Policy,
    max_bytes: u64,
) -> Result<ZeroizingBytes> {
    let password = Password::from(prepare_passphrase(passphrase));
    let helper = BackupHelper {
        password: &password,
        policy,
        decrypted_via_skesk: false,
    };
    let buf_size = (max_bytes.min(usize::MAX as u64) as usize)
        .saturating_add(1)
        .min(openpgp::parse::stream::DEFAULT_BUFFER_SIZE);
    let decryptor = DecryptorBuilder::from_bytes(message_armored.as_bytes())
        .context("parse backup ciphertext")?
        .buffer_size(buf_size)
        .with_policy(policy, now_system_time(), helper)
        .context("open backup decryptor (wrong passphrase?)")?;

    let mut tsk_bytes = ZeroizingBytes::new(Vec::new());
    let mut limited = decryptor.take(max_bytes.saturating_add(1));
    std::io::copy(&mut limited, tsk_bytes.as_mut_vec()).context("read decrypted backup")?;
    if tsk_bytes.len() as u64 > max_bytes {
        return Err(anyhow!(
            "decrypted backup exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }
    Ok(tsk_bytes)
}

/// Parse one or more unlocked Sequoia [`Cert`] TSKs from either a XEP-0373 §5
/// `PGP MESSAGE` backup (with canonical recovery-code & legacy pre-0.17.2 NFKD
/// passphrase fallback) or a raw/armored `PGP PRIVATE KEY BLOCK`.
pub fn parse_tsk_certs_from_input(armored_or_backup: &str, passphrase: &str) -> Result<Vec<Cert>> {
    let trimmed = armored_or_backup.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}');
    let decrypt_backup_payload = |payload: &str| -> Result<Vec<Cert>> {
        let (armored_tsks, _) = decrypt_all_tsks_with_legacy_fallback(payload, passphrase)?;
        let mut certs = Vec::new();
        let trimmed_pw = prepare_passphrase(passphrase);
        for tsk in armored_tsks {
            let mut parsed = match extract_unlocked_tsks(tsk.as_bytes(), trimmed_pw) {
                Ok(c) => c,
                Err(first_err) if trimmed_pw != passphrase => {
                    extract_unlocked_tsks(tsk.as_bytes(), passphrase).map_err(|_| first_err)?
                }
                Err(first_err) => return Err(first_err),
            };
            certs.append(&mut parsed);
        }
        if certs.is_empty() {
            return Err(anyhow!("payload contains no OpenPGP secret keys"));
        }
        Ok(certs)
    };
    match detect_armor_kind(trimmed) {
        ArmorKind::Message => decrypt_backup_payload(trimmed),
        ArmorKind::PrivateKey => extract_unlocked_tsks(trimmed.as_bytes(), passphrase),
        ArmorKind::Unknown => {
            if trimmed.contains("BEGIN PGP MESSAGE") {
                decrypt_backup_payload(trimmed)
            } else {
                Err(anyhow!(
                    "input is neither an OpenPGP message nor a private key block"
                ))
            }
        }
    }
}

/// Parse one or more unlocked [`KeyBundle`]s from either a `PGP PRIVATE KEY BLOCK`
/// or a passphrase-encrypted `PGP MESSAGE` backup.
pub fn parse_tsks_from_input(armored_or_backup: &str, passphrase: &str) -> Result<Vec<KeyBundle>> {
    let now = now_system_time();
    let certs = parse_tsk_certs_from_input(armored_or_backup, passphrase)?;
    let mut bundles = Vec::with_capacity(certs.len());
    for cert in certs {
        bundles.push(bundle_from_cert_at(&cert, false, now)?);
    }
    Ok(bundles)
}

fn extract_unlocked_tsks(bytes: &[u8], passphrase: &str) -> Result<Vec<Cert>> {
    let mut certs = Vec::new();
    for chunk in split_armored_blocks_or_raw(bytes) {
        for item in CertParser::from_bytes(chunk).context("parse OpenPGP TSK stream")? {
            let cert = item.context("parse OpenPGP certificate packet")?;
            if !cert.is_tsk() {
                continue;
            }
            let unlocked = decrypt_cert_packets(cert, passphrase)?;
            certs.push(unlocked);
        }
    }
    if certs.is_empty() {
        return Err(anyhow!("payload contains no OpenPGP secret keys"));
    }
    Ok(certs)
}

struct BackupHelper<'a> {
    password: &'a Password,
    policy: &'a dyn Policy,
    decrypted_via_skesk: bool,
}

impl VerificationHelper for BackupHelper<'_> {
    fn get_certs(&mut self, _ids: &[KeyHandle]) -> openpgp::Result<Vec<Cert>> {
        Ok(Vec::new())
    }

    fn check(&mut self, structure: MessageStructure) -> openpgp::Result<()> {
        let saw_encryption = structure
            .iter()
            .any(|layer| matches!(layer, MessageLayer::Encryption { .. }));
        if !self.decrypted_via_skesk || !saw_encryption {
            return Err(anyhow!("backup is not passphrase-encrypted"));
        }
        Ok(())
    }
}

impl DecryptionHelper for BackupHelper<'_> {
    fn decrypt(
        &mut self,
        _pkesks: &[PKESK],
        skesks: &[SKESK],
        _sym_algo: Option<SymmetricAlgorithm>,
        decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
    ) -> openpgp::Result<Option<Cert>> {
        for skesk in skesks {
            if let Ok((algo, sk)) = skesk.decrypt_with_policy(self.password, self.policy) {
                if decrypt(algo, &sk) {
                    self.decrypted_via_skesk = true;
                    return Ok(None);
                }
            }
        }
        Err(anyhow!("no SKESK matched the supplied passphrase"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_key, lock_secret_key, KeyProfile};

    #[test]
    fn multi_tsk_aead_and_cfb_backup_roundtrip() {
        let pqc = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let v4 = generate_key("xmpp:alice@example.com", KeyProfile::V4Cv25519).unwrap();

        let backup_aead = encrypt_tsks_with_passphrase(
            &[pqc.secret_armored.as_str(), v4.secret_armored.as_str()],
            "TWNK-KD5Y-MT3T-E1GS",
            true,
        )
        .unwrap();
        assert!(backup_aead.contains("BEGIN PGP MESSAGE"));

        let restored =
            decrypt_all_tsks_with_passphrase(&backup_aead, "  TWNK-KD5Y-MT3T-E1GS\n").unwrap();
        assert_eq!(restored.len(), 2);

        let bundles = parse_tsks_from_input(&backup_aead, "TWNK-KD5Y-MT3T-E1GS").unwrap();
        assert_eq!(bundles.len(), 2);
        assert_eq!(bundles[0].fingerprint, pqc.fingerprint);
        assert!(bundles[0].is_post_quantum);
        assert_eq!(bundles[1].fingerprint, v4.fingerprint);
        assert!(!bundles[1].is_post_quantum);

        // Case sensitivity: verbatim passphrase must NOT unlock with lowercased code.
        assert!(decrypt_all_tsks_with_passphrase(&backup_aead, "twnk-kd5y-mt3t-e1gs").is_err());

        // CFB non-AEAD interoperability path.
        let backup_cfb =
            encrypt_tsk_with_passphrase(&pqc.secret_armored, "v4-interop-pass", false).unwrap();
        let recovered = decrypt_tsk_with_passphrase(&backup_cfb, "v4-interop-pass").unwrap();
        assert_eq!(
            Cert::from_bytes(recovered.as_bytes())
                .unwrap()
                .fingerprint()
                .to_hex(),
            pqc.fingerprint
        );
    }

    #[test]
    fn legacy_normalization_and_fallback_heal() {
        assert_eq!(
            legacy_normalize_passphrase("  Café\t  SOLEIL\n "),
            "cafe\u{0301} soleil"
        );
        let key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let legacy_code = legacy_normalize_passphrase("  ABCD   EFGH  ");
        assert_eq!(legacy_code, "abcd efgh");

        // Simulate a pre-0.17.2 backup encrypted under the legacy normalized form.
        let old_backup = encrypt_tsk_with_passphrase(&key.secret_armored, &legacy_code, true).unwrap();
        assert!(decrypt_all_tsks_with_passphrase(&old_backup, "ABCD   EFGH").is_err());

        let (recovered, used_legacy) =
            decrypt_all_tsks_with_legacy_fallback(&old_backup, "ABCD   EFGH").unwrap();
        assert!(used_legacy);
        assert_eq!(recovered.len(), 1);
    }

    #[test]
    fn rejects_oversized_backup_payload() {
        assert_eq!(MAX_BACKUP_PLAINTEXT_BYTES, 32 * 1024 * 1024);
        let key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let backup = encrypt_tsk_with_passphrase(&key.secret_armored, "limit-test", true).unwrap();
        let err = decrypt_backup_with_limit(&backup, "limit-test", &StandardPolicy::new(), 64)
            .expect_err("payload larger than limit must fail");
        assert!(format!("{err:#}").contains("exceeds maximum allowed size"));
    }

    #[test]
    fn parse_tsks_handles_locked_private_key_block_and_bom() {
        let key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let locked = lock_secret_key(&key.secret_armored, "secret-key-pw").unwrap();
        let with_bom = format!("\u{FEFF}\n  {locked}");

        assert_eq!(detect_armor_kind(&with_bom), ArmorKind::PrivateKey);
        let bundles = parse_tsks_from_input(&with_bom, "secret-key-pw").unwrap();
        assert_eq!(bundles.len(), 1);
        assert_eq!(bundles[0].fingerprint, key.fingerprint);

        assert!(parse_tsks_from_input(&with_bom, "wrong-pw").is_err());
    }

    #[test]
    fn rejects_unencrypted_literal_data_backup() {
        let key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        // Build an unencrypted armored LiteralData OpenPGP message containing a TSK.
        let mut sink = Vec::new();
        {
            let msg = Message::new(&mut sink);
            let msg = Armorer::new(msg).build().unwrap();
            let mut literal = LiteralWriter::new(msg).build().unwrap();
            literal.write_all(key.secret_armored.as_bytes()).unwrap();
            literal.finalize().unwrap();
        }
        let forged_backup = String::from_utf8(sink).unwrap();
        let err = decrypt_all_tsks_with_passphrase(&forged_backup, "any-passphrase")
            .expect_err("unencrypted LiteralData backup must be rejected");
        assert!(format!("{err:#}").contains("not passphrase-encrypted"));
    }

    #[test]
    fn recovers_concatenated_multi_block_armored_openkeychain_tsks() {
        let k1 = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let k2 = generate_key("xmpp:alice@example.com", KeyProfile::V4Cv25519).unwrap();
        // Concatenate two separate ASCII-armored PRIVATE KEY BLOCKs (OpenKeychain export style).
        let multi_armored = format!("{}\n{}\n", k1.secret_armored.as_str(), k2.secret_armored.as_str());

        let bundles = parse_tsks_from_input(&multi_armored, "").unwrap();
        assert_eq!(bundles.len(), 2);
        assert_eq!(bundles[0].fingerprint, k1.fingerprint);
        assert_eq!(bundles[1].fingerprint, k2.fingerprint);

        // Also verify encrypted backup wrapping two concatenated ASCII-armored blocks (OpenKeychain style).
        let mut sink = Vec::new();
        {
            let msg = Message::new(&mut sink);
            let msg = Armorer::new(msg).build().unwrap();
            let msg = Encryptor::with_passwords(msg, Some(Password::from("MULTI-KEY-PASS")))
                .build()
                .unwrap();
            let mut literal = LiteralWriter::new(msg).build().unwrap();
            literal.write_all(multi_armored.as_bytes()).unwrap();
            literal.finalize().unwrap();
        }
        let enc_backup = String::from_utf8(sink).unwrap();
        let recovered = decrypt_all_tsks_with_passphrase(&enc_backup, "MULTI-KEY-PASS").unwrap();
        assert_eq!(recovered.len(), 2);
    }
}
