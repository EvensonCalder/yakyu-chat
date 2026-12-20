// @scope.file yakyu_xmpp.trust
// @hash sha256:3e6bd00ed7f66e06
// @ref default tls_trust_policy.certificate_pin sha256:44d8472c1ecb1d87
// @ref.ignore tauri.credentials : local TrustedStore::save method shares name with tauri.credentials::save
// @ref.ignore tauri.mcp.bridge : local PendingReviews::new shares name with tauri.mcp.bridge
// Manage per-account native SPKI SHA-256 server certificate pinning, atomic fail-closed JSON v2 persistence with legacy v1 leaf CAS promotion, single-use window-bound review/approval challenges with 120s TTL, and per-endpoint `TrustPlan` enforcement for Direct TLS and STARTTLS handshakes.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use tls_trust_policy::certificate_pin::{
    fingerprint, normalize_fingerprint, spki_fingerprint, CapturingVerifier, Pin, PinnedVerifier,
    Presented, PresentedSlot,
};
use tracing::warn;

/// Filename stored inside the application data directory for persisted SPKI server pins.
pub const TRUSTED_CERTIFICATES_FILE_NAME: &str = "trusted-certificates.json";

/// Maximum lifetime of an explicit user approval before it expires and must be reviewed again.
pub const APPROVAL_TTL: Duration = Duration::from_secs(120);

/// How the endpoint that presented the certificate was reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Route {
    DirectTls,
    Starttls,
}

/// Persisted server certificate/SPKI pin record for one account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustedCertificate<P = Pin> {
    pub domain: String,
    pub fingerprint: P,
    pub host: String,
    pub port: u16,
    pub route: Route,
    pub saved_at: u64,
}

impl<P> TrustedCertificate<P> {
    pub fn with_pin<Q>(self, fingerprint: Q) -> TrustedCertificate<Q> {
        TrustedCertificate {
            domain: self.domain,
            fingerprint,
            host: self.host,
            port: self.port,
            route: self.route,
            saved_at: self.saved_at,
        }
    }
}

/// Classification of a refused server certificate presented for interactive user review.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReviewKind {
    UnknownIssuer,
    Changed,
    KeyChanged,
}

/// JSON-serializable summary of a refused server certificate returned to the frontend review UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewSummary {
    pub challenge: String,
    pub kind: ReviewKind,
    pub account: String,
    pub domain: String,
    pub host: String,
    pub port: u16,
    pub route: Route,
    pub fingerprint: String,
    pub saved_fingerprint: Option<String>,
    pub presented_leaf_fingerprint: String,
    pub not_before: i64,
    pub not_after: i64,
    pub reviewable: bool,
}

/// JSON-serializable summary of a persisted trusted certificate returned to Account settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedSummary {
    pub domain: String,
    pub fingerprint: String,
    pub pin_kind: String,
    pub host: String,
    pub port: u16,
    pub route: Route,
    pub saved_at: u64,
}

/// Canonical bare lowercase account key (`local@domain`, stripped of `/resource` and whitespace).
pub fn account_key(account: &str) -> String {
    account
        .split('/')
        .next()
        .unwrap_or(account)
        .trim()
        .to_lowercase()
}

/// Convert a Unicode/IDN hostname to ASCII A-label form for TLS SNI and domain comparisons.
pub fn to_ascii_host(host: &str) -> std::result::Result<String, String> {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed.parse::<std::net::IpAddr>().is_ok() {
        return Ok(unbracketed.to_owned());
    }
    idna::domain_to_ascii(unbracketed)
        .map_err(|e| format!("Invalid internationalized domain name '{host}': {e}"))
}

/// Case- and IDNA-insensitive domain comparison.
pub fn same_domain(a: &str, b: &str) -> bool {
    match (to_ascii_host(a), to_ascii_host(b)) {
        (Ok(a), Ok(b)) => a.eq_ignore_ascii_case(&b),
        _ => a.eq_ignore_ascii_case(b),
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordFile {
    version: u32,
    #[serde(deserialize_with = "unique_records")]
    entries: BTreeMap<String, TrustedCertificate<String>>,
}

fn unique_records<'de, D: serde::Deserializer<'de>>(
    reader: D,
) -> std::result::Result<BTreeMap<String, TrustedCertificate<String>>, D::Error> {
    struct Entries;
    impl<'de> serde::de::Visitor<'de> for Entries {
        type Value = BTreeMap<String, TrustedCertificate<String>>;

        fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            out.write_str("one trust record per account")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut source: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut entries = BTreeMap::new();
            while let Some((account, record)) = source.next_entry()? {
                if entries.insert(account, record).is_some() {
                    return Err(serde::de::Error::custom("duplicate account trust record"));
                }
            }
            Ok(entries)
        }
    }
    reader.deserialize_map(Entries)
}

struct Records {
    path: PathBuf,
    entries: Mutex<BTreeMap<String, TrustedCertificate>>,
}

impl Records {
    fn open(path: PathBuf) -> std::result::Result<Self, String> {
        let entries = match std::fs::read(&path) {
            Ok(bytes) => {
                let file: RecordFile = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("Trusted certificate records are unreadable: {e}"))?;
                let parse = match file.version {
                    1 => Pin::parse_legacy,
                    2 => Pin::parse_tagged,
                    _ => {
                        return Err(
                            "Trusted certificate records have an unsupported version".into()
                        );
                    }
                };
                file.entries
                    .into_iter()
                    .map(|(key, entry)| {
                        let pin = parse(&entry.fingerprint)
                            .ok_or("Trusted certificate records contain an invalid pin")?;
                        Ok((key, entry.with_pin(pin)))
                    })
                    .collect::<std::result::Result<BTreeMap<_, _>, String>>()?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(format!("Trusted certificate records cannot be read: {e}")),
        };
        Ok(Self {
            path,
            entries: Mutex::new(entries),
        })
    }

    /// Persist the full v2 map atomically (`write` + `sync_all` + `rename`); in-memory state
    /// advances only after the atomic rename succeeds.
    fn change(
        &self,
        edit: impl FnOnce(&mut BTreeMap<String, TrustedCertificate>) -> std::result::Result<(), String>,
    ) -> std::result::Result<(), String> {
        use std::io::Write;
        let mut entries = self.entries.lock().unwrap();
        let mut next = entries.clone();
        edit(&mut next)?;
        let bytes = serde_json::to_vec(&RecordFile {
            version: 2,
            entries: next
                .iter()
                .map(|(account, entry)| {
                    (
                        account.clone(),
                        entry.clone().with_pin(entry.fingerprint.tagged()),
                    )
                })
                .collect(),
        })
        .map_err(|e| e.to_string())?;
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("create dir: {e}"))?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let mut file = std::fs::File::create(&tmp).map_err(|e| format!("create: {e}"))?;
        file.write_all(&bytes).map_err(|e| format!("write: {e}"))?;
        file.sync_all().map_err(|e| format!("sync: {e}"))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("rename: {e}"))?;
        *entries = next;
        Ok(())
    }
}

/// Fail-closed atomic store of per-account SPKI/leaf pins (`trusted-certificates.json`).
///
/// If the file on disk is corrupt, unreadable, has an unknown version, duplicate keys, or
/// malformed pins, the store captures the error and refuses all lookups/writes rather than
/// silently downgrading the account to unpinned WebPKI checks.
pub struct TrustedStore {
    inner: std::result::Result<Records, String>,
}

impl std::fmt::Debug for TrustedStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.inner {
            Ok(records) => f
                .debug_struct("TrustedStore")
                .field("path", &records.path)
                .finish(),
            Err(err) => f
                .debug_struct("TrustedStore")
                .field("error", err)
                .finish(),
        }
    }
}

impl TrustedStore {
    /// Open `path`, capturing any corruption/I/O error so all operations fail closed.
    pub fn open(path: PathBuf) -> Self {
        Self {
            inner: Records::open(path),
        }
    }

    /// Construct a fail-closed store representing an unrecoverable initialization error.
    pub fn from_error(error: impl Into<String>) -> Self {
        Self {
            inner: Err(error.into()),
        }
    }

    /// Fallibly open `path`, returning `Err` immediately when the file is invalid or unreadable.
    pub fn try_open(path: PathBuf) -> std::result::Result<Self, String> {
        Records::open(path).map(|records| Self { inner: Ok(records) })
    }

    fn records(&self) -> std::result::Result<&Records, String> {
        self.inner.as_ref().map_err(Clone::clone)
    }

    /// Return the account's saved pin, or `Err` if the store could not be opened safely.
    pub fn get(&self, account: &str) -> std::result::Result<Option<TrustedCertificate>, String> {
        Ok(self
            .records()?
            .entries
            .lock()
            .unwrap()
            .get(&account_key(account))
            .cloned())
    }

    /// Return the frontend-facing summary of the account's saved pin, if any.
    pub fn get_summary(
        &self,
        account: &str,
    ) -> std::result::Result<Option<TrustedSummary>, String> {
        Ok(self.get(account)?.map(|saved| TrustedSummary {
            domain: saved.domain,
            fingerprint: saved.fingerprint.digest().to_owned(),
            pin_kind: saved.fingerprint.kind().to_owned(),
            host: saved.host,
            port: saved.port,
            route: saved.route,
            saved_at: saved.saved_at,
        }))
    }

    /// Compare-and-swap under the write lock so a concurrent `forget` or newer approval
    /// cannot be overwritten by an older handshake or legacy v1 -> v2 migration.
    pub fn replace(
        &self,
        account: &str,
        expected: Option<&TrustedCertificate>,
        certificate: TrustedCertificate,
    ) -> std::result::Result<(), String> {
        let key = account_key(account);
        self.records()?.change(|entries| {
            if entries.get(&key) != expected {
                return Err("The server trust record changed during sign-in".into());
            }
            entries.insert(key, certificate);
            Ok(())
        })
    }

    /// Remove the account's saved pin and clear any in-memory refusals/approvals.
    pub fn forget(
        &self,
        account: &str,
        reviews: &PendingReviews,
    ) -> std::result::Result<(), String> {
        reviews.withdraw_all(account);
        self.forget_record_only(account)
    }

    /// Remove only the persisted pin record for `account`.
    pub fn forget_record_only(&self, account: &str) -> std::result::Result<(), String> {
        let key = account_key(account);
        self.records()?.change(|entries| {
            entries.remove(&key);
            Ok(())
        })
    }
}

/// Everything a refused TLS handshake binds an interactive user approval to.
#[derive(Clone, Debug)]
pub struct Refusal {
    pub challenge: String,
    pub kind: ReviewKind,
    pub window: String,
    pub domain: String,
    pub host: String,
    pub port: u16,
    pub route: Route,
    pub fingerprint: String,
    pub leaf_fingerprint: String,
    pub saved: Option<TrustedCertificate>,
    pub not_before: i64,
    pub not_after: i64,
    /// A changed certificate with a wrong name or expired dates is shown but never approved.
    pub reviewable: bool,
}

/// Single-use, window-bound, TTL-bounded approval for one exact refused leaf certificate.
#[derive(Clone, Debug)]
pub struct Approval {
    pub challenge: String,
    claimed: bool,
    window: String,
    domain: String,
    host: String,
    port: u16,
    route: Route,
    pub fingerprint: String,
    pub leaf_fingerprint: String,
    pub saved: Option<TrustedCertificate>,
    created: Instant,
}

impl Approval {
    pub fn current(&self) -> bool {
        self.created.elapsed() <= APPROVAL_TTL
    }

    pub fn names_endpoint(&self, domain: &str, host: &str, port: u16, route: Route) -> bool {
        same_domain(&self.domain, domain)
            && self.host.eq_ignore_ascii_case(host)
            && self.port == port
            && self.route == route
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn route(&self) -> Route {
        self.route
    }
}

#[derive(Default)]
struct ReviewState {
    refusals: HashMap<String, Refusal>,
    approvals: HashMap<String, Approval>,
}

/// Process-local in-memory state machine for refused TLS certificates and single-use approvals.
#[derive(Default)]
pub struct PendingReviews {
    state: Mutex<ReviewState>,
}

impl std::fmt::Debug for PendingReviews {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingReviews").finish_non_exhaustive()
    }
}

impl PendingReviews {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a new refusal with a fresh UUID v4 challenge, superseding any earlier challenge or approval.
    pub fn record_refusal(&self, account: &str, mut refusal: Refusal) -> Refusal {
        refusal.challenge = uuid::Uuid::new_v4().to_string();
        let mut state = self.state.lock().unwrap();
        let key = account_key(account);
        state.approvals.remove(&key);
        state.refusals.insert(key, refusal.clone());
        refusal
    }

    /// Retrieve the latest refusal for `account` bound to `window`.
    pub fn refusal_for(&self, account: &str, window: &str) -> Option<Refusal> {
        self.state
            .lock()
            .unwrap()
            .refusals
            .get(&account_key(account))
            .filter(|refusal| refusal.window == window)
            .cloned()
    }

    /// Retrieve the frontend-facing summary of the latest refusal for `account` bound to `window`.
    pub fn review_summary_for(&self, account: &str, window: &str) -> Option<ReviewSummary> {
        self.refusal_for(account, window).map(|refusal| ReviewSummary {
            challenge: refusal.challenge,
            kind: refusal.kind,
            account: account_key(account),
            domain: refusal.domain,
            host: refusal.host,
            port: refusal.port,
            route: refusal.route,
            fingerprint: refusal.fingerprint,
            saved_fingerprint: refusal
                .saved
                .map(|record| record.fingerprint.digest().to_owned()),
            presented_leaf_fingerprint: refusal.leaf_fingerprint,
            not_before: refusal.not_before,
            not_after: refusal.not_after,
            reviewable: refusal.reviewable,
        })
    }

    /// Withdraw a specific challenge (and its matching approval, if any).
    pub fn withdraw(&self, account: &str, challenge: &str) {
        let mut state = self.state.lock().unwrap();
        let key = account_key(account);
        if state
            .refusals
            .get(&key)
            .is_some_and(|refusal| refusal.challenge == challenge)
        {
            state.refusals.remove(&key);
            state.approvals.remove(&key);
        }
        if state
            .approvals
            .get(&key)
            .is_some_and(|approval| approval.challenge == challenge)
        {
            state.approvals.remove(&key);
        }
    }

    /// Withdraw every pending refusal and approval for `account`.
    pub fn withdraw_all(&self, account: &str) {
        let mut state = self.state.lock().unwrap();
        let key = account_key(account);
        state.refusals.remove(&key);
        state.approvals.remove(&key);
    }

    /// Convert an active, reviewable refusal into a single-use approval bound to `window` and `challenge`.
    /// Nothing is persisted to disk here; the fresh retry handshake must prove the exact leaf first.
    pub fn approve(
        &self,
        account: &str,
        window: &str,
        challenge: &str,
        typed_fingerprint: &str,
    ) -> std::result::Result<(), String> {
        let typed = normalize_fingerprint(typed_fingerprint)
            .ok_or("Enter all 64 digits of the fingerprint")?;
        let mut state = self.state.lock().unwrap();
        let key = account_key(account);
        let refusal = state
            .refusals
            .get(&key)
            .filter(|refusal| refusal.challenge == challenge && refusal.window == window)
            .cloned()
            .ok_or("This certificate review is no longer current; sign in again")?;
        if !refusal.reviewable {
            return Err("This certificate cannot be trusted".to_owned());
        }
        if typed != refusal.fingerprint {
            return Err("The fingerprint does not match the server key".to_owned());
        }
        // Single use: the challenge cannot approve twice.
        state.refusals.remove(&key);
        state.approvals.insert(
            key,
            Approval {
                challenge: refusal.challenge,
                claimed: false,
                window: refusal.window,
                domain: refusal.domain,
                host: refusal.host,
                port: refusal.port,
                route: refusal.route,
                fingerprint: refusal.fingerprint,
                leaf_fingerprint: refusal.leaf_fingerprint,
                saved: refusal.saved,
                created: Instant::now(),
            },
        );
        Ok(())
    }

    /// Claim a single-use approval for an explicit retry attempt from `window`.
    pub fn claim_approval(
        &self,
        account: &str,
        window: &str,
        challenge: &str,
    ) -> std::result::Result<Approval, String> {
        let mut state = self.state.lock().unwrap();
        let key = account_key(account);
        let approval = state
            .approvals
            .get(&key)
            .filter(|approval| {
                !approval.claimed && approval.challenge == challenge && approval.window == window
            })
            .ok_or("Certificate approval is no longer current; review it again")?;
        if !approval.current() {
            state.approvals.remove(&key);
            return Err("Certificate approval expired; review it again".into());
        }
        let approval = state.approvals.get_mut(&key).unwrap();
        approval.claimed = true;
        Ok(approval.clone())
    }

    /// Atomically consume a claimed approval and run `save` under the review lock so a
    /// concurrent withdrawal cannot race with persisting the trusted SPKI pin.
    pub fn finish_approval(
        &self,
        account: &str,
        approval: &Approval,
        save: impl FnOnce() -> std::result::Result<(), String>,
    ) -> std::result::Result<(), String> {
        let mut state = self.state.lock().unwrap();
        let key = account_key(account);
        if !state.approvals.get(&key).is_some_and(|active| {
            active.claimed && active.challenge == approval.challenge && active.current()
        }) {
            return Err("Certificate approval is no longer current; review it again".into());
        }
        state.approvals.remove(&key);
        save()
    }
}

/// Per-connection native TLS certificate-pinning context supplied via `NativeTransportConfig`.
#[derive(Clone, Debug)]
pub struct NativeTlsTrustContext {
    pub account_jid: String,
    pub domain: String,
    pub window_label: String,
    pub approval_challenge: Option<String>,
    pub store: Arc<TrustedStore>,
    pub reviews: Arc<PendingReviews>,
}

/// Active certificate-pinning strategy chosen for one concrete `(domain, host, port, route)` endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustDecision {
    Disabled,
    Normal,
    Pinned,
    Enrolling,
}

/// Detailed internal plan variant carrying any saved pin or claimed enrollment approval.
#[derive(Clone, Debug)]
pub enum TrustKind {
    /// No trust context or explicit `tls_insecure` developer bypass.
    Disabled,
    /// Standard WebPKI verification; unknown issuers with valid name and dates are captured for review.
    Normal,
    /// Only the account's saved SPKI or unmigrated legacy leaf pin is accepted.
    Pinned(TrustedCertificate),
    /// The user approved one exact reviewed leaf; a fresh handshake must prove that exact leaf.
    Enrolling(Approval),
}

/// Per-endpoint TLS verification & persistence state machine driving Direct TLS and STARTTLS.
#[derive(Debug)]
pub struct TrustPlan {
    kind: TrustKind,
    context: Option<NativeTlsTrustContext>,
    domain: String,
    host: String,
    port: u16,
    route: Route,
    presented: PresentedSlot,
}

impl TrustPlan {
    /// Construct a no-op plan (used when no `NativeTlsTrustContext` is configured or `tls_insecure` is true).
    pub fn disabled() -> Self {
        Self {
            kind: TrustKind::Disabled,
            context: None,
            domain: String::new(),
            host: String::new(),
            port: 0,
            route: Route::DirectTls,
            presented: Arc::new(Mutex::new(None)),
        }
    }

    /// Decide the verification plan for one concrete endpoint.
    /// An unreadable/corrupt trust store fails closed rather than falling back to unpinned checks.
    pub fn for_endpoint(
        context: &NativeTlsTrustContext,
        claimed_approval: Option<&Approval>,
        domain: &str,
        host: &str,
        port: u16,
        route: Route,
        tls_insecure: bool,
    ) -> std::result::Result<Self, String> {
        if tls_insecure {
            return Ok(Self::disabled());
        }
        let kind = if let Some(approval) = claimed_approval {
            if !approval.current() || !approval.names_endpoint(domain, host, port, route) {
                return Err(
                    "The endpoint does not match a current approved certificate review".to_owned(),
                );
            }
            TrustKind::Enrolling(approval.clone())
        } else {
            match context.store.get(&context.account_jid)? {
                Some(saved) if same_domain(&saved.domain, domain) => TrustKind::Pinned(saved),
                Some(_) => {
                    return Err("The server pin belongs to a different XMPP domain".into());
                }
                None => TrustKind::Normal,
            }
        };
        Ok(Self {
            kind,
            context: Some(context.clone()),
            domain: domain.to_owned(),
            host: host.to_owned(),
            port,
            route,
            presented: Arc::new(Mutex::new(None)),
        })
    }

    pub fn decision(&self) -> TrustDecision {
        match self.kind {
            TrustKind::Disabled => TrustDecision::Disabled,
            TrustKind::Normal => TrustDecision::Normal,
            TrustKind::Pinned(_) => TrustDecision::Pinned,
            TrustKind::Enrolling(_) => TrustDecision::Enrolling,
        }
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    pub fn is_active(&self) -> bool {
        !matches!(self.kind, TrustKind::Disabled)
    }

    /// True when the handshake authenticates via `PinnedVerifier` (`Identity::Pinned`).
    pub fn pinned(&self) -> bool {
        matches!(self.kind, TrustKind::Pinned(_) | TrustKind::Enrolling(_))
    }

    /// Build the `PinnedVerifier` for pinned or enrolling handshakes; `None` means use normal WebPKI.
    pub fn pinned_verifier(
        &self,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Option<Arc<dyn ServerCertVerifier>> {
        let pin = match &self.kind {
            TrustKind::Pinned(saved) => saved.fingerprint.clone(),
            TrustKind::Enrolling(approval) => Pin::Leaf(approval.leaf_fingerprint.clone()),
            TrustKind::Disabled | TrustKind::Normal => return None,
        };
        Some(Arc::new(PinnedVerifier::new(
            provider,
            pin,
            self.presented.clone(),
        )))
    }

    /// Wrap the normal WebPKI verifier in `CapturingVerifier` when the account's JID domain
    /// matches `self.domain`, so unknown-issuer certificates with valid name/dates can be reviewed.
    pub fn capturing(
        &self,
        inner: Arc<dyn ServerCertVerifier>,
    ) -> Option<Arc<dyn ServerCertVerifier>> {
        let ctx = self.context.as_ref()?;
        if !ctx
            .account_jid
            .rsplit_once('@')
            .is_some_and(|(_, jid_domain)| same_domain(jid_domain, &self.domain))
        {
            return None;
        }
        matches!(self.kind, TrustKind::Normal)
            .then(|| Arc::new(CapturingVerifier::new(inner, self.presented.clone())) as _)
    }

    /// Record any captured refusal in `PendingReviews` and return an optional transport error
    /// class override (e.g. `"certificate-retry-leaf"` when an enrolling retry saw the saved pin
    /// instead of the newly reviewed leaf).
    pub fn refused(&self) -> Option<&'static str> {
        let ctx = self.context.as_ref()?;
        let presented: Presented = self.presented.lock().unwrap().take()?;
        let saved = match &self.kind {
            TrustKind::Normal => None,
            TrustKind::Pinned(saved) => Some(saved.clone()),
            TrustKind::Enrolling(approval) => {
                let saved = approval.saved.as_ref();
                if saved.is_some_and(|record| match &record.fingerprint {
                    Pin::Leaf(digest) => *digest == presented.leaf_fingerprint,
                    Pin::Spki(digest) => *digest == presented.fingerprint,
                }) {
                    // The saved pin still matches, but the reviewed leaf did not return.
                    ctx.reviews.withdraw(&ctx.account_jid, &approval.challenge);
                    return Some("certificate-retry-leaf");
                }
                saved.cloned()
            }
            TrustKind::Disabled => return None,
        };
        let kind = match saved.as_ref().map(|record| &record.fingerprint) {
            Some(Pin::Spki(_)) => ReviewKind::KeyChanged,
            Some(Pin::Leaf(_)) => ReviewKind::Changed,
            None => ReviewKind::UnknownIssuer,
        };
        let validity = presented.validity;
        ctx.reviews.record_refusal(
            &ctx.account_jid,
            Refusal {
                challenge: String::new(),
                kind,
                window: ctx.window_label.clone(),
                domain: self.domain.clone(),
                host: self.host.clone(),
                port: self.port,
                route: self.route,
                fingerprint: presented.fingerprint,
                leaf_fingerprint: presented.leaf_fingerprint,
                saved,
                not_before: validity.map_or(0, |v| v.not_before),
                not_after: validity.map_or(0, |v| v.not_after),
                reviewable: validity.is_some(),
            },
        );
        None
    }

    /// Persist a newly approved SPKI pin (or promote a legacy v1 leaf pin to v2 SPKI via CAS)
    /// ONLY after the TLS handshake AND minimum-security-level floor have passed, and BEFORE
    /// any SASL/FAST credentials are transmitted.
    pub fn succeeded(&self, leaf: Option<&CertificateDer<'_>>) -> std::result::Result<(), String> {
        let Some(ctx) = self.context.as_ref() else {
            return Ok(());
        };
        let account = ctx.account_jid.as_str();
        let (expected, approval, exact_leaf) = match &self.kind {
            TrustKind::Enrolling(approval) => (
                approval.saved.as_ref(),
                Some(approval),
                approval.leaf_fingerprint.as_str(),
            ),
            TrustKind::Pinned(saved) => match &saved.fingerprint {
                Pin::Leaf(digest) => (Some(saved), None, digest.as_str()),
                Pin::Spki(_) => {
                    if ctx.store.get(account)?.as_ref() != Some(saved) {
                        return Err("The server trust record changed during sign-in".into());
                    }
                    return Ok(());
                }
            },
            TrustKind::Normal => {
                if ctx.store.get(account)?.is_some() {
                    return Err("The server trust record changed during sign-in".into());
                }
                return Ok(());
            }
            TrustKind::Disabled => return Ok(()),
        };
        let leaf = leaf.ok_or("The server presented no certificate")?;
        if fingerprint(leaf) != exact_leaf {
            return Err("The exact leaf changed before the server pin could be saved".into());
        }
        let spki = spki_fingerprint(leaf).map_err(|error| error.to_string())?;
        if approval.is_some_and(|approved| approved.fingerprint != spki || !approved.current()) {
            return Err("The server key approval is no longer current; review it again".into());
        }
        let certificate = TrustedCertificate {
            domain: self.domain.clone(),
            fingerprint: Pin::Spki(spki),
            host: self.host.clone(),
            port: self.port,
            route: self.route,
            saved_at: now_secs(),
        };
        let replace = || ctx.store.replace(account, expected, certificate);
        let result = match approval {
            Some(approval) => ctx.reviews.finish_approval(account, approval, replace),
            None => replace(),
        };
        result.inspect_err(|error| warn!(error, "Could not save the trusted server key"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;

    const SELF_SPKI: &str = "17596809a6250e4953dd25deaea73b75714fc09c7fa1e17b3602c61030f2eeb9";
    const SECOND_SPKI: &str = "777b9c94e709e92fd79a380430f95c2ee2166d7dd298ca36b98dc4d13172284a";
    const SELF_LEAF: &str = "5fac0a301a572ee320089b63b405d3ee34fe1e55f9958a8424a44461ccfc5b2a";
    const SECOND_LEAF: &str = "1a8d2c7c1e72a296b4d808f22a5c89db884ee45286e3443abd1d457342d4b3bb";

    const SELF_CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBizCCATKgAwIBAgIUaJAPBNK5LE4VnG4RWM9hFYtN72kwCgYIKoZIzj0EAwIw\nHDEaMBgGA1UEAwwRY2hhdC5maXh0dXJlLnRlc3QwIBcNMjAwMTAxMDAwMDAwWhgP\nMjEyMDAxMDEwMDAwMDBaMBwxGjAYBgNVBAMMEWNoYXQuZml4dHVyZS50ZXN0MFkw\nEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEQqqvf+u+rYy01aajpoyf0aZLjbnjDXxz\nC74wVwY1dEOl651KEUmpIC23Z+7mMtOkMxniv/PlVMz6LWGKCQ49MaNQME4wHQYD\nVR0OBBYEFE+iSWLs1N3y0g/RiuZSf/zN4rJkMA8GA1UdEwEB/wQFMAMBAf8wHAYD\nVR0RBBUwE4IRY2hhdC5maXh0dXJlLnRlc3QwCgYIKoZIzj0EAwIDRwAwRAIgfW4Z\nojM2ulLebZRAfuVtLaEB9aOt9U1ITigFq3S8mKgCIHAJpg7A0rGpbZSSNPtKqN4y\n7qwwB5qdxv83YHqhxHSJ\n-----END CERTIFICATE-----\n";

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("yakyu-trust-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn store_path(&self) -> PathBuf {
            self.0.join(TRUSTED_CERTIFICATES_FILE_NAME)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn sample_refusal(window: &str, fp: &str) -> Refusal {
        Refusal {
            challenge: String::new(),
            kind: ReviewKind::UnknownIssuer,
            window: window.to_owned(),
            domain: "chat.fixture.test".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: 5223,
            route: Route::DirectTls,
            fingerprint: fp.to_owned(),
            leaf_fingerprint: SELF_LEAF.to_owned(),
            saved: None,
            not_before: 0,
            not_after: i64::MAX,
            reviewable: true,
        }
    }

    #[test]
    fn v2_atomic_persistence_and_forget_roundtrip() {
        let dir = TempDir::new();
        let store = TrustedStore::open(dir.store_path());
        let reviews = PendingReviews::new();
        let rec = TrustedCertificate {
            domain: "chat.fixture.test".into(),
            fingerprint: Pin::Spki(SELF_SPKI.into()),
            host: "127.0.0.1".into(),
            port: 5223,
            route: Route::DirectTls,
            saved_at: 42,
        };
        store
            .replace("Me@Chat.Fixture.Test/laptop", None, rec.clone())
            .unwrap();
        assert_eq!(store.get("me@chat.fixture.test").unwrap(), Some(rec.clone()));
        assert_eq!(store.get("other@chat.fixture.test").unwrap(), None);

        // Reopen from disk and verify v2 tagged persistence.
        let raw = std::fs::read_to_string(dir.store_path()).unwrap();
        assert!(raw.contains("\"version\":2"));
        assert!(raw.contains(&format!("spki-sha256:{SELF_SPKI}")));
        let reopened = TrustedStore::open(dir.store_path());
        assert_eq!(reopened.get("me@chat.fixture.test").unwrap(), Some(rec));

        reopened.forget("me@chat.fixture.test", &reviews).unwrap();
        assert_eq!(reopened.get("me@chat.fixture.test").unwrap(), None);
        let after_forget = TrustedStore::open(dir.store_path());
        assert_eq!(after_forget.get("me@chat.fixture.test").unwrap(), None);
    }

    #[test]
    fn invalid_corrupt_unknown_version_and_duplicate_keys_fail_closed() {
        let dir = TempDir::new();
        let path = dir.store_path();
        let tagged = format!("spki-sha256:{SELF_SPKI}");
        for (version, digest) in [
            (3, SELF_LEAF),
            (1, tagged.as_str()),
            (2, SELF_LEAF),
            (2, "spki-sha256:invalid"),
        ] {
            let records = serde_json::json!({
                "version": version,
                "entries": {
                    "me@chat.fixture.test": {
                        "domain": "chat.fixture.test",
                        "fingerprint": digest,
                        "host": "127.0.0.1",
                        "port": 5223,
                        "route": "direct-tls",
                        "savedAt": 1
                    }
                }
            });
            std::fs::write(&path, serde_json::to_vec(&records).unwrap()).unwrap();
            let store = TrustedStore::open(path.clone());
            assert!(
                store.get("me@chat.fixture.test").is_err(),
                "accepted version {version} with {digest}"
            );
        }

        // Duplicate JSON keys must fail closed.
        let entry = |digest| {
            serde_json::json!({
                "domain": "chat.fixture.test",
                "fingerprint": digest,
                "host": "127.0.0.1",
                "port": 5223,
                "route": "direct-tls",
                "savedAt": 1
            })
        };
        let dup_json = format!(
            r#"{{"version":1,"entries":{{"me@chat.fixture.test":{},"me@chat.fixture.test":{}}}}}"#,
            entry(SELF_LEAF),
            entry(SECOND_LEAF)
        );
        std::fs::write(&path, dup_json).unwrap();
        let err = TrustedStore::try_open(path.clone()).unwrap_err();
        assert!(err.contains("duplicate account trust record"), "{err}");

        // Unknown fields must fail closed (`deny_unknown_fields`).
        let extra = serde_json::json!({"version": 2, "entries": {}, "extra": true});
        std::fs::write(&path, serde_json::to_vec(&extra).unwrap()).unwrap();
        assert!(TrustedStore::try_open(path).is_err());
    }

    #[test]
    fn legacy_v1_leaf_promotes_to_v2_spki_via_cas_and_detects_concurrent_forget() {
        let dir = TempDir::new();
        let path = dir.store_path();
        let v1 = serde_json::json!({
            "version": 1,
            "entries": {
                "me@chat.fixture.test": {
                    "domain": "chat.fixture.test",
                    "fingerprint": SELF_LEAF,
                    "host": "127.0.0.1",
                    "port": 5223,
                    "route": "direct-tls",
                    "savedAt": 1
                }
            }
        });
        std::fs::write(&path, serde_json::to_vec(&v1).unwrap()).unwrap();

        let store = Arc::new(TrustedStore::open(path.clone()));
        let reviews = Arc::new(PendingReviews::new());
        let saved = store.get("me@chat.fixture.test").unwrap().unwrap();
        assert_eq!(saved.fingerprint, Pin::Leaf(SELF_LEAF.into()));

        let ctx = NativeTlsTrustContext {
            account_jid: "me@chat.fixture.test".into(),
            domain: "chat.fixture.test".into(),
            window_label: "main".into(),
            approval_challenge: None,
            store: Arc::clone(&store),
            reviews: Arc::clone(&reviews),
        };
        let plan = TrustPlan::for_endpoint(
            &ctx,
            None,
            "chat.fixture.test",
            "127.0.0.1",
            5223,
            Route::DirectTls,
            false,
        )
        .unwrap();
        assert!(plan.pinned());

        // Promote v1 leaf to v2 SPKI on qualifying handshake.
        let leaf = CertificateDer::from_pem_slice(SELF_CERT.as_bytes()).unwrap();
        plan.succeeded(Some(&leaf)).unwrap();
        let promoted = store.get("me@chat.fixture.test").unwrap().unwrap();
        assert_eq!(promoted.fingerprint, Pin::Spki(SELF_SPKI.into()));

        // A stale CAS migration cannot overwrite a subsequent forget or replacement.
        store.forget("me@chat.fixture.test", &reviews).unwrap();
        assert!(plan.succeeded(Some(&leaf)).is_err());
        assert!(store.get("me@chat.fixture.test").unwrap().is_none());

        let newer = TrustedCertificate {
            domain: "chat.fixture.test".into(),
            fingerprint: Pin::Spki(SECOND_SPKI.into()),
            host: "127.0.0.1".into(),
            port: 5223,
            route: Route::DirectTls,
            saved_at: 2,
        };
        store
            .replace("me@chat.fixture.test", None, newer.clone())
            .unwrap();
        assert!(store
            .replace(
                "me@chat.fixture.test",
                Some(&saved),
                saved.clone().with_pin(Pin::Spki(SELF_SPKI.into()))
            )
            .is_err());
        assert_eq!(store.get("me@chat.fixture.test").unwrap(), Some(newer));
    }

    #[test]
    fn single_use_window_bound_ttl_and_retry_leaf_vs_changed_semantics() {
        let dir = TempDir::new();
        let store = Arc::new(TrustedStore::open(dir.store_path()));
        let reviews = Arc::new(PendingReviews::new());
        let account = "me@chat.fixture.test";

        // 1. Single-use, window-bound, fingerprint-bound approval.
        let refusal = reviews.record_refusal(account, sample_refusal("main", SELF_SPKI));
        assert!(reviews.refusal_for(account, "other").is_none());
        assert!(reviews
            .approve(account, "other", &refusal.challenge, SELF_SPKI)
            .is_err());
        assert!(reviews
            .approve(account, "main", &refusal.challenge, SECOND_SPKI)
            .is_err());
        assert!(reviews
            .approve(account, "main", "forged", SELF_SPKI)
            .is_err());

        // Colon-separated uppercase fingerprint works.
        let colon_fp = SELF_SPKI
            .to_uppercase()
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        reviews
            .approve(account, "main", &refusal.challenge, &colon_fp)
            .unwrap();
        // Second approve on same challenge fails.
        assert!(reviews
            .approve(account, "main", &refusal.challenge, SELF_SPKI)
            .is_err());

        // Claiming from wrong window fails; claiming once from right window succeeds; second claim fails.
        assert!(reviews
            .claim_approval(account, "other", &refusal.challenge)
            .is_err());
        let approval = reviews
            .claim_approval(account, "main", &refusal.challenge)
            .unwrap();
        assert!(reviews
            .claim_approval(account, "main", &refusal.challenge)
            .is_err());

        // Endpoint mismatch rejected.
        let ctx = NativeTlsTrustContext {
            account_jid: account.into(),
            domain: "chat.fixture.test".into(),
            window_label: "main".into(),
            approval_challenge: Some(refusal.challenge.clone()),
            store: Arc::clone(&store),
            reviews: Arc::clone(&reviews),
        };
        assert!(TrustPlan::for_endpoint(
            &ctx,
            Some(&approval),
            "chat.fixture.test",
            "127.0.0.1",
            5222,
            Route::Starttls,
            false,
        )
        .is_err());

        // TTL expiry prevents claiming.
        let refusal2 = reviews.record_refusal(account, sample_refusal("main", SELF_SPKI));
        reviews
            .approve(account, "main", &refusal2.challenge, SELF_SPKI)
            .unwrap();
        reviews
            .state
            .lock()
            .unwrap()
            .approvals
            .get_mut(&account_key(account))
            .unwrap()
            .created -= APPROVAL_TTL + Duration::from_secs(1);
        assert!(reviews
            .claim_approval(account, "main", &refusal2.challenge)
            .is_err());

        // 2. `certificate-retry-leaf` when enrolling a replacement cert but server presents the old saved pin.
        let saved = TrustedCertificate {
            domain: "chat.fixture.test".into(),
            fingerprint: Pin::Spki(SELF_SPKI.into()),
            host: "127.0.0.1".into(),
            port: 5223,
            route: Route::DirectTls,
            saved_at: 1,
        };
        store.replace(account, None, saved.clone()).unwrap();
        let mut key_changed = sample_refusal("main", SECOND_SPKI);
        key_changed.kind = ReviewKind::KeyChanged;
        key_changed.leaf_fingerprint = SECOND_LEAF.into();
        key_changed.saved = Some(saved);
        let r_chg = reviews.record_refusal(account, key_changed);
        reviews
            .approve(account, "main", &r_chg.challenge, SECOND_SPKI)
            .unwrap();
        let app_chg = reviews
            .claim_approval(account, "main", &r_chg.challenge)
            .unwrap();
        let plan = TrustPlan::for_endpoint(
            &ctx,
            Some(&app_chg),
            "chat.fixture.test",
            "127.0.0.1",
            5223,
            Route::DirectTls,
            false,
        )
        .unwrap();
        // Simulate server returning the old saved pin (SELF_SPKI) instead of SECOND_LEAF.
        *plan.presented.lock().unwrap() = Some(Presented {
            fingerprint: SELF_SPKI.into(),
            leaf_fingerprint: SELF_LEAF.into(),
            validity: None,
        });
        assert_eq!(plan.refused(), Some("certificate-retry-leaf"));
        // Approval was withdrawn.
        assert!(reviews
            .finish_approval(account, &app_chg, || Ok(()))
            .is_err());
    }
}
