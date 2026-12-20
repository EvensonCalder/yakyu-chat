// @scope.file tls_trust_policy.certificate_pin
// @hash sha256:44d8472c1ecb1d87
// Implement SPKI and exact-leaf SHA-256 certificate pinning verifiers (`CapturingVerifier`, `PinnedVerifier`), X.509 validity parsing, canonical fingerprint normalization, and subject-name/date/signature enforcement for native XMPP TLS connections.

//! Native XMPP pins compare the leaf's DER SubjectPublicKeyInfo, or the exact leaf for legacy trust.
//!
//! The verifier still checks the certificate's name, dates and handshake signature. It builds no chain
//! with the pin as a root: rustls-webpki refuses a self-signed authority certificate
//! as the server's own (`CaUsedAsEndEntity`), which is exactly what a self-signed
//! server sends.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

/// Canonical TLS identity after IDNA conversion; routing hosts and JID storage are separate.
pub fn certificate_name(encoded: &str) -> Option<&str> {
    if encoded.parse::<std::net::IpAddr>().is_ok() {
        return Some(encoded);
    }
    let host = encoded.strip_suffix('.').unwrap_or(encoded);
    (!host.is_empty()
        && host.split('.').all(|label| !label.is_empty())
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_')))
    .then_some(host)
}

/// SHA-256 of the complete leaf (legacy pins and exact-leaf approval retries).
pub fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A pasted fingerprint ignores case, colons and spaces and must be exactly 64 hex digits.
pub fn normalize_fingerprint(input: &str) -> Option<String> {
    let digits: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    (digits.len() == 64 && digits.bytes().all(|b| b.is_ascii_hexdigit())).then_some(digits)
}

/// Hash the complete DER SPKI, including its algorithm identifier, not just the key bits.
pub fn spki_fingerprint(leaf: &CertificateDer<'_>) -> Result<String, Error> {
    let cert = webpki::EndEntityCert::try_from(leaf)
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    Ok(fingerprint(cert.subject_public_key_info().as_ref()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pin {
    Leaf(String),
    Spki(String),
}

impl Pin {
    pub fn parse_legacy(value: &str) -> Option<Self> {
        canonical(value).then(|| Self::Leaf(value.to_owned()))
    }

    pub fn parse_tagged(value: &str) -> Option<Self> {
        let (kind, digest) = value.split_once(':')?;
        match kind {
            "leaf-sha256" => Self::parse_legacy(digest),
            "spki-sha256" if canonical(digest) => Some(Self::Spki(digest.to_owned())),
            _ => None,
        }
    }

    pub fn parse_preview(value: &str) -> Option<Self> {
        Self::parse_legacy(value).or_else(|| match Self::parse_tagged(value)? {
            pin @ Self::Spki(_) => Some(pin),
            Self::Leaf(_) => None,
        })
    }

    pub fn digest(&self) -> &str {
        match self {
            Self::Leaf(digest) | Self::Spki(digest) => digest,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Leaf(_) => "leaf-sha256",
            Self::Spki(_) => "spki-sha256",
        }
    }

    pub fn tagged(&self) -> String {
        format!("{}:{}", self.kind(), self.digest())
    }

    pub fn preview_value(&self) -> String {
        match self {
            Self::Leaf(digest) => digest.clone(),
            Self::Spki(_) => self.tagged(),
        }
    }
}

fn canonical(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validity of a certificate as unix seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Validity {
    pub not_before: i64,
    pub not_after: i64,
}

fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let length = rest[..count]
            .iter()
            .fold(0usize, |acc, byte| (acc << 8) | *byte as usize);
        (length, &rest[count..])
    };
    (rest.len() >= length).then(|| (tag, &rest[..length], &rest[length..]))
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn parse_time(tag: u8, content: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(content).ok()?;
    let (year, rest) = match tag {
        // RFC 5280 4.1.2.5.1: two-digit years 50-99 are 19xx, 00-49 are 20xx.
        0x17 => {
            let two: i64 = text.get(..2)?.parse().ok()?;
            (
                if two >= 50 { 1900 + two } else { 2000 + two },
                text.get(2..)?,
            )
        }
        0x18 => (text.get(..4)?.parse().ok()?, text.get(4..)?),
        _ => return None,
    };
    let rest = rest.strip_suffix('Z')?;
    if rest.len() != 10 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let field = |start: usize| rest[start..start + 2].parse::<i64>().ok();
    let (month, day, hour, minute, second) =
        (field(0)?, field(2)?, field(4)?, field(6)?, field(8)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

/// Reads notBefore and notAfter from an X.509 certificate, or None when it is malformed.
pub fn validity(der: &[u8]) -> Option<Validity> {
    let (_, certificate, _) = read_tlv(der)?;
    let (_, tbs, _) = read_tlv(certificate)?;
    let mut rest = tbs;
    let (tag, _, after) = read_tlv(rest)?;
    // The optional [0] version comes before the serial number.
    rest = if tag == 0xa0 { after } else { rest };
    let (_, _, rest) = read_tlv(rest)?; // serial
    let (_, _, rest) = read_tlv(rest)?; // signature algorithm
    let (_, _, rest) = read_tlv(rest)?; // issuer
    let (_, validity, _) = read_tlv(rest)?;
    let (not_before_tag, not_before, rest) = read_tlv(validity)?;
    let (not_after_tag, not_after, _) = read_tlv(rest)?;
    Some(Validity {
        not_before: parse_time(not_before_tag, not_before)?,
        not_after: parse_time(not_after_tag, not_after)?,
    })
}

/// The name and date checks every trusted certificate must still pass.
pub fn name_and_dates_ok(
    leaf: &CertificateDer<'_>,
    name: &ServerName<'_>,
    now: UnixTime,
) -> Result<Validity, Error> {
    let end_entity = webpki::EndEntityCert::try_from(leaf)
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    end_entity
        .verify_is_valid_for_subject_name(name)
        .map_err(|_| Error::InvalidCertificate(CertificateError::NotValidForName))?;
    let dates = validity(leaf).ok_or(Error::InvalidCertificate(CertificateError::BadEncoding))?;
    if now.as_secs() as i64 > dates.not_after {
        return Err(Error::InvalidCertificate(CertificateError::Expired));
    }
    if (now.as_secs() as i64) < dates.not_before {
        return Err(Error::InvalidCertificate(CertificateError::NotValidYet));
    }
    Ok(dates)
}

/// The refused certificate a person may review: an unknown issuer whose name and dates are fine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Presented {
    pub fingerprint: String,
    pub leaf_fingerprint: String,
    /// Present only when the name and the dates are fine, which is what makes it reviewable.
    pub validity: Option<Validity>,
}

pub type PresentedSlot = Arc<Mutex<Option<Presented>>>;

/// A self-signed certificate that also says it is an authority (the usual output of
/// `openssl req -x509`) reaches webpki as an authority used as the server's own, before
/// any issuer is looked up. For the person it is the same case as an unknown issuer.
fn is_unknown_issuer(error: &Error) -> bool {
    match error {
        Error::InvalidCertificate(CertificateError::UnknownIssuer) => true,
        Error::InvalidCertificate(CertificateError::Other(other)) => {
            format!("{other:?}").contains("CaUsedAsEndEntity")
        }
        _ => false,
    }
}

type IssuerCheck = fn(
    &Error,
    &CertificateDer<'_>,
    &[CertificateDer<'_>],
    &ServerName<'_>,
    &[u8],
    UnixTime,
) -> bool;

/// Wraps the normal verifier. The refusal is returned unchanged; only an unknown issuer
/// with a matching name and valid dates is remembered, so name mismatch, expiry and bad
/// signatures never reach a Review step.
#[derive(Debug)]
pub struct CapturingVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    slot: PresentedSlot,
    issuer_check: IssuerCheck,
}

impl CapturingVerifier {
    pub fn new(inner: Arc<dyn ServerCertVerifier>, slot: PresentedSlot) -> Self {
        Self {
            inner,
            slot,
            issuer_check: |error, _, _, _, _, _| is_unknown_issuer(error),
        }
    }

    pub fn with_issuer_check(mut self, check: IssuerCheck) -> Self {
        self.issuer_check = check;
        self
    }
}

impl ServerCertVerifier for CapturingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let result = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        if result.as_ref().is_err_and(|error| {
            (self.issuer_check)(
                error,
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            )
        }) {
            if let (Ok(validity), Ok(spki)) = (
                name_and_dates_ok(end_entity, server_name, now),
                spki_fingerprint(end_entity),
            ) {
                *self.slot.lock().unwrap() = Some(Presented {
                    fingerprint: spki,
                    leaf_fingerprint: fingerprint(end_entity),
                    validity: Some(validity),
                });
            }
        }
        result
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Stable error marker for native clients; presentation uses the saved pin's kind.
pub const CHANGED_MARKER: &str = "certificate changed";

/// Accepts only the saved key (or exact leaf). `changed` receives what the server sent instead.
#[derive(Debug)]
pub struct PinnedVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    pin: Pin,
    changed: PresentedSlot,
}

impl PinnedVerifier {
    pub fn new(
        provider: Arc<rustls::crypto::CryptoProvider>,
        pin: Pin,
        changed: PresentedSlot,
    ) -> Self {
        Self {
            provider,
            pin,
            changed,
        }
    }
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let spki = spki_fingerprint(end_entity)?;
        let leaf = fingerprint(end_entity);
        let presented = match &self.pin {
            Pin::Leaf(_) => &leaf,
            Pin::Spki(_) => &spki,
        };
        if presented != self.pin.digest() {
            *self.changed.lock().unwrap() = Some(Presented {
                fingerprint: spki,
                leaf_fingerprint: leaf,
                validity: name_and_dates_ok(end_entity, server_name, now).ok(),
            });
            return Err(Error::General(CHANGED_MARKER.to_owned()));
        }
        name_and_dates_ok(end_entity, server_name, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::PrivateKeyDer;

    const NAME: &str = "chat.fixture.test";
    const SELF_SPKI: &str = "17596809a6250e4953dd25deaea73b75714fc09c7fa1e17b3602c61030f2eeb9";
    const SELF_LEAF: &str = "5fac0a301a572ee320089b63b405d3ee34fe1e55f9958a8424a44461ccfc5b2a";
    const SECOND_SPKI: &str = "777b9c94e709e92fd79a380430f95c2ee2166d7dd298ca36b98dc4d13172284a";

    const SELF_CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBizCCATKgAwIBAgIUaJAPBNK5LE4VnG4RWM9hFYtN72kwCgYIKoZIzj0EAwIw\nHDEaMBgGA1UEAwwRY2hhdC5maXh0dXJlLnRlc3QwIBcNMjAwMTAxMDAwMDAwWhgP\nMjEyMDAxMDEwMDAwMDBaMBwxGjAYBgNVBAMMEWNoYXQuZml4dHVyZS50ZXN0MFkw\nEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEQqqvf+u+rYy01aajpoyf0aZLjbnjDXxz\nC74wVwY1dEOl651KEUmpIC23Z+7mMtOkMxniv/PlVMz6LWGKCQ49MaNQME4wHQYD\nVR0OBBYEFE+iSWLs1N3y0g/RiuZSf/zN4rJkMA8GA1UdEwEB/wQFMAMBAf8wHAYD\nVR0RBBUwE4IRY2hhdC5maXh0dXJlLnRlc3QwCgYIKoZIzj0EAwIDRwAwRAIgfW4Z\nojM2ulLebZRAfuVtLaEB9aOt9U1ITigFq3S8mKgCIHAJpg7A0rGpbZSSNPtKqN4y\n7qwwB5qdxv83YHqhxHSJ\n-----END CERTIFICATE-----\n";
    const SELF_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcnpwGkSrBLwkBDW0\nboOyj/MfKVxfOyKqyc3ofkYe5xGhRANCAARCqq9/676tjLTVpqOmjJ/RpkuNueMN\nfHMLvjBXBjV0Q6XrnUoRSakgLbdn7uYy06QzGeK/8+VUzPotYYoJDj0x\n-----END PRIVATE KEY-----\n";

    const RENEWED_CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBSTCB76ADAgECAgEBMAoGCCqGSM49BAMCMBwxGjAYBgNVBAMMEWNoYXQuZml4\ndHVyZS50ZXN0MCAXDTIxMDEwMTAwMDAwMFoYDzIxMjEwMTAxMDAwMDAwWjAcMRow\nGAYDVQQDDBFjaGF0LmZpeHR1cmUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEH\nA0IABEKqr3/rvq2MtNWmo6aMn9GmS4254w18cwu+MFcGNXRDpeudShFJqSAtt2fu\n5jLTpDMZ4r/z5VTM+i1higkOPTGjIDAeMBwGA1UdEQQVMBOCEWNoYXQuZml4dHVy\nZS50ZXN0MAoGCCqGSM49BAMCA0kAMEYCIQCtEIeOlSRBw75xT0N6eWUT7MFE+Gyn\nZNul4oV8pTetZAIhAIECsCQQVLMeqatWdPrA1gxgLxItXm71bKu5D30nD5kw\n-----END CERTIFICATE-----\n";

    const SECOND_CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBjDCCATKgAwIBAgIUF37rgIKJrbQRcNR+qM2uqgIfWzowCgYIKoZIzj0EAwIw\nHDEaMBgGA1UEAwwRY2hhdC5maXh0dXJlLnRlc3QwIBcNMjAwMTAxMDAwMDAwWhgP\nMjEyMDAxMDEwMDAwMDBaMBwxGjAYBgNVBAMMEWNoYXQuZml4dHVyZS50ZXN0MFkw\nEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAED3Jom2Gw1TmlIMWApwHs2W3qi7QMlNdL\nxCVzKxL5pPeuyu8AjPOOWkJSl1ShVLa8DhHKn3lIQMqCbh2+zuLNUKNQME4wHQYD\nVR0OBBYEFIVPwiDR4fCSk59nRtXo+aEGrklyMA8GA1UdEwEB/wQFMAMBAf8wHAYD\nVR0RBBUwE4IRY2hhdC5maXh0dXJlLnRlc3QwCgYIKoZIzj0EAwIDSAAwRQIhAJ3T\nYoTiyjfx51nZK8Dtly1Ta79IBRMz+SEYfE+nT8bwAiAj4K78kT9tRkkuvThTTi1a\nGEZY6A2AY4fCn7LVTQQBxA==\n-----END CERTIFICATE-----\n";
    const SECOND_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgneKnqDqIxd/jwf4b\npS+kj6bkfwf3EFs+5uigCtV3eb6hRANCAAQPcmibYbDVOaUgxYCnAezZbeqLtAyU\n10vEJXMrEvmk967K7wCM845aQlKXVKFUtrwOEcqfeUhAyoJuHb7O4s1Q\n-----END PRIVATE KEY-----\n";

    const OTHER_CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBjzCCATWgAwIBAgIUdPfKBinLSO0X9Qb5EdLPHoJSae0wCgYIKoZIzj0EAwIw\nHTEbMBkGA1UEAwwSb3RoZXIuZml4dHVyZS50ZXN0MCAXDTIwMDEwMTAwMDAwMFoY\nDzIxMjAwMTAxMDAwMDAwWjAdMRswGQYDVQQDDBJvdGhlci5maXh0dXJlLnRlc3Qw\nWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAT7gRMqwCOfzTG+aNHibx5g2m7hvQ20\nixG5rzXMNmvtzFQQVJecRUj11hZCASIl/Cwa0bwi7v62lnsgQX7Ty18Zo1EwTzAd\nBgNVHQ4EFgQUOYJyFw0nLInywXBnhwCPHmRN568wDwYDVR0TAQH/BAUwAwEB/zAd\nBgNVHREEFjAUghJvdGhlci5maXh0dXJlLnRlc3QwCgYIKoZIzj0EAwIDSAAwRQIg\nIzYTYyzKKS8UVdz9elml+Qjt3wvi/BFjb4ja/Wo4d1wCIQDoWiLIk8dQ8gOD7R54\n0j3UmAklpCCPi5PN1lID5b7j6Q==\n-----END CERTIFICATE-----\n";

    const EXPIRED_CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBizCCATCgAwIBAgIUM9lkcXm7wHrQoq/qaXvZEAUk0A8wCgYIKoZIzj0EAwIw\nHDEaMBgGA1UEAwwRY2hhdC5maXh0dXJlLnRlc3QwHhcNMDAwMTAxMDAwMDAwWhcN\nMDEwMTAxMDAwMDAwWjAcMRowGAYDVQQDDBFjaGF0LmZpeHR1cmUudGVzdDBZMBMG\nByqGSM49AgEGCCqGSM49AwEHA0IABIbZz7xC0NgRHeQ0UobQbhoVPBbefmDMecXJ\nsNoMNAKCJHpiA0FOTE0qO3pc3KWCY/7mz/CbPaKB1pDnBhf5Z6ejUDBOMB0GA1Ud\nDgQWBBSbEydugNr1f3qispZei7xHF2u3QjAPBgNVHRMBAf8EBTADAQH/MBwGA1Ud\nEQQVMBOCEWNoYXQuZml4dHVyZS50ZXN0MAoGCCqGSM49BAMCA0kAMEYCIQCyY58L\nuXLqgMeEUD06zr47xZiNl6tpVGsJDS10cMaiwQIhALOePglNqaBjm/O3eCt9C3SU\nhuzL0rK+30uW0eYa0oIS\n-----END CERTIFICATE-----\n";
    const EXPIRED_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgnyW+KX5bFmv8w4P5\n28+u+a7cmQ+3+pFSpj60RsdV/D2hRANCAASG2c+8QtDYER3kNFKG0G4aFTwW3n5g\nzHnFybDaDDQCgiR6YgNBTkxNKjt6XNylgmP+5s/wmz2igdaQ5wYX+Wen\n-----END PRIVATE KEY-----\n";

    const WRONG_NAME_SAME_KEY: &str = "-----BEGIN CERTIFICATE-----\nMIIBSDCB8KADAgECAgECMAoGCCqGSM49BAMCMBwxGjAYBgNVBAMMEWNoYXQuZml4\ndHVyZS50ZXN0MCAXDTIxMDEwMTAwMDAwMFoYDzIxMjEwMTAxMDAwMDAwWjAcMRow\nGAYDVQQDDBFjaGF0LmZpeHR1cmUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEH\nA0IABEKqr3/rvq2MtNWmo6aMn9GmS4254w18cwu+MFcGNXRDpeudShFJqSAtt2fu\n5jLTpDMZ4r/z5VTM+i1higkOPTGjITAfMB0GA1UdEQQWMBSCEm90aGVyLmZpeHR1\ncmUudGVzdDAKBggqhkjOPQQDAgNHADBEAiB5i232rEPb9vzKSS7wkIuZ9FUsCDAl\nNobzvZ4BVD40jQIgApgfhJwAgHmeAn1KrjnDoXaG9Kzr3UCbiM1bQ6tvFkQ=\n-----END CERTIFICATE-----\n";

    const WRONG_DATES_SAME_KEY: &str = "-----BEGIN CERTIFICATE-----\nMIIBRzCB7aADAgECAgEDMAoGCCqGSM49BAMCMBwxGjAYBgNVBAMMEWNoYXQuZml4\ndHVyZS50ZXN0MB4XDTAwMDEwMTAwMDAwMFoXDTAxMDEwMTAwMDAwMFowHDEaMBgG\nA1UEAwwRY2hhdC5maXh0dXJlLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC\nAARCqq9/676tjLTVpqOmjJ/RpkuNueMNfHMLvjBXBjV0Q6XrnUoRSakgLbdn7uYy\n06QzGeK/8+VUzPotYYoJDj0xoyAwHjAcBgNVHREEFTATghFjaGF0LmZpeHR1cmUu\ndGVzdDAKBggqhkjOPQQDAgNJADBGAiEA0XHkF6HenDvHChP+UaNGL6pDC5HySMyc\nvC8enZ+hF0ICIQCSBLHexMWjN9jYONV0HTpc3mqw7t7jWxhczTFxEDY5rw==\n-----END CERTIFICATE-----\n";

    fn der(pem: &str) -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()
    }

    fn key(pem: &str) -> PrivateKeyDer<'static> {
        PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap()
    }

    fn provider() -> Arc<rustls::crypto::CryptoProvider> {
        #[allow(deprecated)]
        Arc::new(rustls::crypto::ring::default_provider())
    }

    #[derive(Debug)]
    struct FixedCertResolver(Arc<rustls::sign::CertifiedKey>);

    impl rustls::server::ResolvesServerCert for FixedCertResolver {
        fn resolve(
            &self,
            _client_hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    fn handshake(
        verifier: Arc<dyn ServerCertVerifier>,
        cert_pem: &str,
        key_pem: &str,
        version: &'static rustls::SupportedProtocolVersion,
    ) -> Result<(), Error> {
        let prov = provider();
        let signing_key = prov.key_provider.load_private_key(key(key_pem)).unwrap();
        let certified = Arc::new(rustls::sign::CertifiedKey::new(
            vec![der(cert_pem)],
            signing_key,
        ));
        let server_cfg = rustls::ServerConfig::builder_with_provider(prov.clone())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedCertResolver(certified)));
        let client_cfg = rustls::ClientConfig::builder_with_provider(prov)
            .with_protocol_versions(&[version])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let mut server = rustls::ServerConnection::new(Arc::new(server_cfg)).unwrap();
        let mut client = rustls::ClientConnection::new(
            Arc::new(client_cfg),
            ServerName::try_from(NAME.to_owned()).unwrap(),
        )
        .unwrap();

        let mut buf = Vec::new();
        for _ in 0..16 {
            buf.clear();
            let _ = client.write_tls(&mut buf);
            if !buf.is_empty() {
                let _ = server.read_tls(&mut buf.as_slice());
                server.process_new_packets()?;
            }
            buf.clear();
            let _ = server.write_tls(&mut buf);
            if !buf.is_empty() {
                let _ = client.read_tls(&mut buf.as_slice());
                client.process_new_packets()?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
        }
        panic!("handshake did not converge");
    }

    #[test]
    fn spki_and_leaf_fingerprints_and_pin_parsing() {
        let self_der = der(SELF_CERT);
        let renewed_der = der(RENEWED_CERT);
        assert_eq!(fingerprint(&self_der), SELF_LEAF);
        assert_eq!(spki_fingerprint(&self_der).unwrap(), SELF_SPKI);
        // Renewed cert with same key has a different leaf digest but the exact same SPKI digest.
        assert_ne!(fingerprint(&renewed_der), SELF_LEAF);
        assert_eq!(spki_fingerprint(&renewed_der).unwrap(), SELF_SPKI);

        let spki_pin = Pin::parse_tagged(&format!("spki-sha256:{SELF_SPKI}")).unwrap();
        assert_eq!(spki_pin, Pin::Spki(SELF_SPKI.into()));
        assert_eq!(spki_pin.kind(), "spki-sha256");
        assert_eq!(spki_pin.tagged(), format!("spki-sha256:{SELF_SPKI}"));
        assert_eq!(
            Pin::parse_legacy(SELF_LEAF),
            Some(Pin::Leaf(SELF_LEAF.into()))
        );
        assert_eq!(Pin::parse_tagged(SELF_LEAF), None);
        assert_eq!(Pin::parse_tagged("spki-sha256:short"), None);
    }

    #[test]
    fn normalize_fingerprint_accepts_colons_spaces_uppercase() {
        let colons = SELF_SPKI
            .to_uppercase()
            .as_bytes()
            .chunks(2)
            .map(|pair| std::str::from_utf8(pair).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(normalize_fingerprint(&colons), Some(SELF_SPKI.into()));
        assert_eq!(
            normalize_fingerprint(&format!("  {SELF_SPKI}  ")),
            Some(SELF_SPKI.into())
        );
        assert_eq!(normalize_fingerprint(&SELF_SPKI[..63]), None);
        assert_eq!(normalize_fingerprint(&format!("{SELF_SPKI}0")), None);
        assert_eq!(normalize_fingerprint(&format!("z{}", &SELF_SPKI[1..])), None);
    }

    #[test]
    fn validity_parses_certificate_dates_and_rejects_garbage() {
        assert_eq!(
            validity(&der(SELF_CERT)),
            Some(Validity {
                not_before: 1_577_836_800,
                not_after: 4_733_510_400
            })
        );
        assert_eq!(
            validity(&der(EXPIRED_CERT)),
            Some(Validity {
                not_before: 946_684_800,
                not_after: 978_307_200
            })
        );
        assert_eq!(validity(b"not a certificate"), None);
    }

    #[test]
    fn certificate_name_validates_dns_and_ip() {
        assert_eq!(certificate_name("chat.example.com."), Some("chat.example.com"));
        assert_eq!(certificate_name("127.0.0.1"), Some("127.0.0.1"));
        assert_eq!(certificate_name("::1"), Some("::1"));
        assert_eq!(certificate_name(""), None);
        assert_eq!(certificate_name("bad..host"), None);
        assert_eq!(certificate_name("bad host"), None);
    }

    #[test]
    fn pinned_verifier_accepts_renewed_same_key_and_rejects_mismatch_name_dates_and_bad_sig() {
        // SPKI pin accepts both original and renewed leaf sharing the same public key.
        for cert in [SELF_CERT, RENEWED_CERT] {
            let changed = PresentedSlot::default();
            let verifier = Arc::new(PinnedVerifier::new(
                provider(),
                Pin::Spki(SELF_SPKI.into()),
                changed.clone(),
            ));
            handshake(verifier, cert, SELF_KEY, &rustls::version::TLS13).unwrap();
            assert!(changed.lock().unwrap().is_none());
        }

        // Exact leaf pin rejects renewed cert even with same key.
        let changed = PresentedSlot::default();
        let verifier = Arc::new(PinnedVerifier::new(
            provider(),
            Pin::Leaf(SELF_LEAF.into()),
            changed.clone(),
        ));
        let err = handshake(verifier, RENEWED_CERT, SELF_KEY, &rustls::version::TLS13).unwrap_err();
        assert!(err.to_string().contains(CHANGED_MARKER), "{err}");
        assert_eq!(
            changed.lock().unwrap().as_ref().unwrap().fingerprint,
            SELF_SPKI
        );

        // Rotated key triggers CHANGED_MARKER and records the new SPKI in `changed`.
        let changed = PresentedSlot::default();
        let verifier = Arc::new(PinnedVerifier::new(
            provider(),
            Pin::Spki(SELF_SPKI.into()),
            changed.clone(),
        ));
        let err = handshake(verifier, SECOND_CERT, SECOND_KEY, &rustls::version::TLS13).unwrap_err();
        assert!(err.to_string().contains(CHANGED_MARKER), "{err}");
        let presented = changed.lock().unwrap().clone().unwrap();
        assert_eq!(presented.fingerprint, SECOND_SPKI);
        assert!(presented.validity.is_some());

        // Same SPKI with wrong SAN or expired dates is still rejected.
        for (cert, expected_sub) in [
            (WRONG_NAME_SAME_KEY, "NotValidForName"),
            (WRONG_DATES_SAME_KEY, "Expired"),
        ] {
            let verifier = Arc::new(PinnedVerifier::new(
                provider(),
                Pin::Spki(SELF_SPKI.into()),
                PresentedSlot::default(),
            ));
            let err = handshake(verifier, cert, SELF_KEY, &rustls::version::TLS13).unwrap_err();
            assert!(
                err.to_string().contains(expected_sub),
                "expected {expected_sub}, got {err}"
            );
        }

        // Wrong private key (signature mismatch) fails on both TLS 1.2 and TLS 1.3.
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let verifier = Arc::new(PinnedVerifier::new(
                provider(),
                Pin::Spki(SELF_SPKI.into()),
                PresentedSlot::default(),
            ));
            let err = handshake(verifier, SELF_CERT, SECOND_KEY, version).unwrap_err();
            assert!(
                err.to_string().to_lowercase().contains("signature"),
                "{version:?}: {err}"
            );
        }
    }

    #[test]
    fn capturing_verifier_captures_only_unknown_issuer_with_valid_name_and_dates() {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der(OTHER_CERT)).unwrap();
        let inner =
            rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
                .build()
                .unwrap();

        let slot = PresentedSlot::default();
        let verifier = Arc::new(CapturingVerifier::new(inner.clone(), slot.clone()));
        let err = handshake(verifier, SELF_CERT, SELF_KEY, &rustls::version::TLS13).unwrap_err();
        assert!(
            matches!(
                err,
                Error::InvalidCertificate(CertificateError::UnknownIssuer)
                    | Error::InvalidCertificate(CertificateError::Other(_))
            ),
            "{err:?}"
        );
        let seen = slot.lock().unwrap().clone().unwrap();
        assert_eq!(seen.fingerprint, SELF_SPKI);
        assert_eq!(seen.leaf_fingerprint, SELF_LEAF);
        assert!(seen.validity.is_some());

        // Expired or wrong-name certs must NOT be captured for review.
        for (cert, key_pem) in [(EXPIRED_CERT, EXPIRED_KEY), (WRONG_NAME_SAME_KEY, SELF_KEY)] {
            let slot = PresentedSlot::default();
            let verifier = Arc::new(CapturingVerifier::new(inner.clone(), slot.clone()));
            let _ = handshake(verifier, cert, key_pem, &rustls::version::TLS13).unwrap_err();
            assert!(slot.lock().unwrap().is_none());
        }
    }
}
