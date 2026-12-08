// @scope.file yakyu_openpgp.trust
// @hash sha256:8e75554f8817aafa
// @ref default yakyu_openpgp.crypto sha256:f153c2e29e9a381e
// Wire-compatible TrustRecords v1, TrustStateSeal v2 (with backward-compatible optional pqcPeers), and VerificationSync v1 (`urn:xmpp:fluux:verifications:1`) JSON codecs, canonical JSON serializer, key-standing derivation, verified-set reconciliation planner, and own-key seal/verify helpers.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

use crate::crypto::{
    decrypt_and_verify, encrypt_and_sign, fingerprints_equal, to_xep0373_fingerprint,
};

/// Storage key for the serialized [`TrustRecordsData`] JSON blob.
pub const TRUST_RECORDS_STORAGE_KEY: &str = "trust-records";

/// Storage key for the armored encrypt-and-sign-to-self trust-state seal.
pub const TRUST_SEAL_STORAGE_KEY: &str = "trust-seal";

/// Storage key for the flag indicating a seal was written for this account.
pub const TRUST_SEAL_WRITTEN_STORAGE_KEY: &str = "trust-seal-written";

/// Legacy verification PEP node (`v0`, one fingerprint per contact).
pub const LEGACY_VERIFICATIONS_NODE: &str = "urn:xmpp:fluux:verifications:0";

/// Current verification-sets PEP node (`v1`, sets + account holds + PQC pins).
pub const VERIFICATION_SETS_NODE: &str = "urn:xmpp:fluux:verifications:1";

/// User decision about one OpenPGP key of a contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyDecision {
    Verified,
    Tofu,
    Untrusted,
    Held,
}

/// Machine-readable reason why a peer certificate failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertRejectionCode {
    ValidationFailed,
    FingerprintMismatch,
    UidMismatch,
    NoEncryptionSubkey,
}

/// Persisted record of a rejected peer certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertRejection {
    pub fingerprint: String,
    pub code: CertRejectionCode,
    pub detail: String,
    pub observed_at: String,
}

/// Per-key trust decision with its ISO-8601 decision timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyTrustRecord {
    pub decision: KeyDecision,
    pub decided_at: String,
}

/// Wire-compatible trust-records JSON blob (`v: 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustRecordsData {
    pub v: u32,
    pub peers: BTreeMap<String, BTreeMap<String, KeyTrustRecord>>,
    pub rejections: BTreeMap<String, Vec<CertRejection>>,
    pub sync_version: i64,
    pub sets_adopted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_holds: Option<BTreeMap<String, Vec<String>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_peers: Option<BTreeMap<String, String>>,
}

impl TrustRecordsData {
    /// Extract the decision-only map covered by the trust-state seal.
    pub fn decisions(&self) -> BTreeMap<String, BTreeMap<String, KeyDecision>> {
        let mut out = BTreeMap::new();
        for (peer, keys) in &self.peers {
            let mut inner = BTreeMap::new();
            for (fp, rec) in keys {
                inner.insert(fp.clone(), rec.decision);
            }
            if !inner.is_empty() {
                out.insert(peer.clone(), inner);
            }
        }
        out
    }

    /// Whether any key of `peer` carries a `Verified` decision.
    pub fn has_verified(&self, peer: &str) -> bool {
        self.peers
            .get(peer)
            .map(|keys| keys.values().any(|r| r.decision == KeyDecision::Verified))
            .unwrap_or(false)
    }

    /// Every contact's sorted verified fingerprints; contacts with none omitted.
    pub fn verified_sets(&self) -> BTreeMap<String, Vec<String>> {
        let mut out = BTreeMap::new();
        for (peer, keys) in &self.peers {
            let fps: Vec<String> = keys
                .iter()
                .filter(|(_, r)| r.decision == KeyDecision::Verified)
                .map(|(fp, _)| fp.clone())
                .collect();
            if !fps.is_empty() {
                out.insert(peer.clone(), fps);
            }
        }
        out
    }

    /// Every key locally held by contact, in canonical sorted form.
    pub fn held_keys(&self) -> BTreeMap<String, Vec<String>> {
        let mut out = BTreeMap::new();
        for (peer, keys) in &self.peers {
            let fps: Vec<String> = keys
                .iter()
                .filter(|(_, r)| r.decision == KeyDecision::Held)
                .map(|(fp, _)| fp.clone())
                .collect();
            if !fps.is_empty() {
                out.insert(peer.clone(), fps);
            }
        }
        out
    }

    /// Canonicalized account-held keys map (empty when absent).
    pub fn account_holds_map(&self) -> BTreeMap<String, Vec<String>> {
        match &self.account_holds {
            Some(map) => normalize_key_lists_map(map),
            None => BTreeMap::new(),
        }
    }

    /// Canonicalized PQC anti-downgrade pin map (empty when absent).
    pub fn pqc_peers_map(&self) -> BTreeMap<String, String> {
        match &self.pqc_peers {
            Some(map) => normalize_pqc_peers_map(map),
            None => BTreeMap::new(),
        }
    }
}

/// Create an empty v1 [`TrustRecordsData`].
pub fn empty_trust_records() -> TrustRecordsData {
    TrustRecordsData {
        v: 1,
        peers: BTreeMap::new(),
        rejections: BTreeMap::new(),
        sync_version: -1,
        sets_adopted: false,
        account_holds: None,
        pqc_peers: None,
    }
}

/// Canonical uppercase hex fingerprint (40 hex chars for v4, 64 for v6), or
/// `None` if malformed.
pub fn canonical_fingerprint(fingerprint: &str) -> Option<String> {
    let fp = to_xep0373_fingerprint(fingerprint);
    if (fp.len() == 40 || fp.len() == 64)
        && fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'))
    {
        Some(fp)
    } else {
        None
    }
}

/// Tolerant parser for untrusted [`TrustRecordsData`] JSON bytes. Drops
/// malformed entries rather than throwing; returns `None` only when the blob
/// itself is unreadable or not `v: 1`.
pub fn parse_trust_records(bytes: &[u8]) -> Option<TrustRecordsData> {
    let parsed: Value = serde_json::from_slice(bytes).ok()?;
    let obj = parsed.as_object()?;
    if obj.get("v").and_then(Value::as_u64) != Some(1) {
        return None;
    }

    let mut data = empty_trust_records();

    if let Some(peers_obj) = obj.get("peers").and_then(Value::as_object) {
        for (peer, keys_val) in peers_obj {
            let Some(keys_obj) = keys_val.as_object() else {
                continue;
            };
            let mut out_keys = BTreeMap::new();
            for (fp, rec_val) in keys_obj {
                let Some(canonical) = canonical_fingerprint(fp) else {
                    continue;
                };
                let Some(rec_obj) = rec_val.as_object() else {
                    continue;
                };
                let Some(decision_str) = rec_obj.get("decision").and_then(Value::as_str) else {
                    continue;
                };
                let Ok(decision) =
                    serde_json::from_value::<KeyDecision>(Value::String(decision_str.to_owned()))
                else {
                    continue;
                };
                let Some(decided_at) = rec_obj.get("decidedAt").and_then(Value::as_str) else {
                    continue;
                };
                out_keys.insert(
                    canonical,
                    KeyTrustRecord {
                        decision,
                        decided_at: decided_at.to_owned(),
                    },
                );
            }
            if !out_keys.is_empty() {
                data.peers.insert(peer.clone(), out_keys);
            }
        }
    }

    if let Some(rej_obj) = obj.get("rejections").and_then(Value::as_object) {
        for (peer, list_val) in rej_obj {
            let Some(list) = list_val.as_array() else {
                continue;
            };
            let mut kept = Vec::new();
            for item in list {
                if let Ok(rej) = serde_json::from_value::<CertRejection>(item.clone()) {
                    kept.push(rej);
                }
            }
            if !kept.is_empty() {
                data.rejections.insert(peer.clone(), kept);
            }
        }
    }

    if let Some(sv) = obj.get("syncVersion").and_then(Value::as_i64) {
        if sv >= -1 {
            data.sync_version = sv;
        }
    }
    data.sets_adopted = obj.get("setsAdopted").and_then(Value::as_bool) == Some(true);

    if let Some(ah_val) = obj.get("accountHolds") {
        let holds = parse_key_lists(ah_val);
        if !holds.is_empty() {
            data.account_holds = Some(holds);
        }
    }
    if let Some(pqc_val) = obj.get("pqcPeers") {
        let pins = parse_pqc_peers(pqc_val);
        if !pins.is_empty() {
            data.pqc_peers = Some(pins);
        }
    }

    Some(data)
}

/// Serialize [`TrustRecordsData`] to UTF-8 JSON bytes.
pub fn serialize_trust_records(data: &TrustRecordsData) -> Result<Vec<u8>> {
    serde_json::to_vec(data).context("serialize trust records")
}

/// Parse a peer -> sorted unique canonical fingerprints map from untrusted JSON.
pub fn parse_key_lists(value: &Value) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    let Some(obj) = value.as_object() else {
        return out;
    };
    for (peer, list_val) in obj {
        let Some(list) = list_val.as_array() else {
            continue;
        };
        let mut fps = BTreeSet::new();
        for item in list {
            if let Some(fp_str) = item.as_str() {
                if let Some(canonical) = canonical_fingerprint(fp_str) {
                    fps.insert(canonical);
                }
            }
        }
        if !fps.is_empty() {
            out.insert(peer.clone(), fps.into_iter().collect());
        }
    }
    out
}

/// Parse a peer -> non-empty ISO timestamp PQC anti-downgrade pin map from
/// untrusted JSON.
pub fn parse_pqc_peers(value: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(obj) = value.as_object() else {
        return out;
    };
    for (peer, seen_val) in obj {
        if let Some(seen_at) = seen_val.as_str() {
            if !seen_at.is_empty() {
                out.insert(peer.clone(), seen_at.to_owned());
            }
        }
    }
    out
}

fn normalize_key_lists_map(map: &BTreeMap<String, Vec<String>>) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for (peer, list) in map {
        let mut fps = BTreeSet::new();
        for fp in list {
            if let Some(canonical) = canonical_fingerprint(fp) {
                fps.insert(canonical);
            }
        }
        if !fps.is_empty() {
            out.insert(peer.clone(), fps.into_iter().collect());
        }
    }
    out
}

fn normalize_pqc_peers_map(map: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (peer, seen_at) in map {
        if !seen_at.is_empty() {
            out.insert(peer.clone(), seen_at.clone());
        }
    }
    out
}

/// Union two peer -> fingerprint list maps into canonical sorted form.
pub fn union_key_lists(
    a: &BTreeMap<String, Vec<String>>,
    b: &BTreeMap<String, Vec<String>>,
) -> BTreeMap<String, Vec<String>> {
    let mut merged: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for map in [a, b] {
        for (peer, fps) in map {
            let entry = merged.entry(peer.clone()).or_default();
            for fp in fps {
                if let Some(canonical) = canonical_fingerprint(fp) {
                    entry.insert(canonical);
                }
            }
        }
    }
    merged
        .into_iter()
        .filter(|(_, set)| !set.is_empty())
        .map(|(peer, set)| (peer, set.into_iter().collect()))
        .collect()
}

/// Trust level reported for an announced key by [`key_standing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyTrustLevel {
    Verified,
    Tofu,
    Untrusted,
    Unknown,
}

/// Reason a key is excluded from outbound encryption in [`key_standing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NotUsedReason {
    AwaitingDecision,
    TrustPending,
    Distrusted,
}

/// Derived standing of an announced key and the decisions the user may take.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyStanding {
    pub trust: KeyTrustLevel,
    pub used: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_used_reason: Option<NotUsedReason>,
    pub allowed_decisions: Vec<KeyDecision>,
}

/// Derive how an announced key stands given its recorded `decision`, whether
/// the contact holds new keys (a verified contact other than self), and
/// whether trust sync/migration is still pending.
pub fn key_standing(
    decision: Option<KeyDecision>,
    holds_new_keys: bool,
    trust_pending: bool,
) -> KeyStanding {
    if trust_pending && matches!(decision, None | Some(KeyDecision::Held)) {
        return KeyStanding {
            trust: KeyTrustLevel::Unknown,
            used: false,
            not_used_reason: Some(NotUsedReason::TrustPending),
            allowed_decisions: vec![
                KeyDecision::Verified,
                KeyDecision::Tofu,
                KeyDecision::Untrusted,
            ],
        };
    }
    match decision {
        Some(KeyDecision::Verified) => KeyStanding {
            trust: KeyTrustLevel::Verified,
            used: true,
            not_used_reason: None,
            allowed_decisions: vec![KeyDecision::Tofu, KeyDecision::Untrusted],
        },
        Some(KeyDecision::Tofu) => KeyStanding {
            trust: KeyTrustLevel::Tofu,
            used: true,
            not_used_reason: None,
            allowed_decisions: vec![KeyDecision::Verified, KeyDecision::Untrusted],
        },
        Some(KeyDecision::Untrusted) => KeyStanding {
            trust: KeyTrustLevel::Untrusted,
            used: false,
            not_used_reason: Some(NotUsedReason::Distrusted),
            allowed_decisions: vec![KeyDecision::Verified, KeyDecision::Tofu],
        },
        Some(KeyDecision::Held) => awaiting_decision(),
        None => {
            if holds_new_keys {
                awaiting_decision()
            } else {
                KeyStanding {
                    trust: KeyTrustLevel::Tofu,
                    used: true,
                    not_used_reason: None,
                    allowed_decisions: vec![KeyDecision::Verified, KeyDecision::Untrusted],
                }
            }
        }
    }
}

fn awaiting_decision() -> KeyStanding {
    KeyStanding {
        trust: KeyTrustLevel::Unknown,
        used: false,
        not_used_reason: Some(NotUsedReason::AwaitingDecision),
        allowed_decisions: vec![
            KeyDecision::Verified,
            KeyDecision::Tofu,
            KeyDecision::Untrusted,
        ],
    }
}

/// One decision mutation produced by [`plan_verified_sets_update`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyDecisionChange {
    pub peer: String,
    pub fingerprint: String,
    pub decision: Option<KeyDecision>,
}

/// Compute the decision updates that reconcile `local` verified sets to match
/// a newer synced `remote` snapshot. Added keys become `Verified`; keys
/// removed remotely drop verification back to `Tofu`.
pub fn plan_verified_sets_update(
    remote: &BTreeMap<String, Vec<String>>,
    local: &BTreeMap<String, Vec<String>>,
) -> Vec<KeyDecisionChange> {
    let mut all_peers = BTreeSet::new();
    for peer in remote.keys().chain(local.keys()) {
        all_peers.insert(peer.clone());
    }

    let mut changes = Vec::new();
    for peer in all_peers {
        let remote_set: BTreeSet<String> = remote
            .get(&peer)
            .into_iter()
            .flatten()
            .filter_map(|fp| canonical_fingerprint(fp))
            .collect();
        let local_set: BTreeSet<String> = local
            .get(&peer)
            .into_iter()
            .flatten()
            .filter_map(|fp| canonical_fingerprint(fp))
            .collect();

        for fp in &remote_set {
            if !local_set.contains(fp) {
                changes.push(KeyDecisionChange {
                    peer: peer.clone(),
                    fingerprint: fp.clone(),
                    decision: Some(KeyDecision::Verified),
                });
            }
        }
        for fp in &local_set {
            if !remote_set.contains(fp) {
                changes.push(KeyDecisionChange {
                    peer: peer.clone(),
                    fingerprint: fp.clone(),
                    decision: Some(KeyDecision::Tofu),
                });
            }
        }
    }
    changes
}

/// Deterministic JSON serialization with object keys sorted at every depth,
/// matching `canonicalJson` in `trustStateIntegrity.ts`.
pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    let key_json = serde_json::to_string(k).expect("string JSON encoding");
                    format!("{key_json}:{}", canonical_json(&map[k]))
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        other => serde_json::to_string(other).expect("primitive JSON encoding"),
    }
}

/// Wire-compatible TrustStateSeal v2 payload encrypted-and-signed to self.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustStateSealPayload {
    pub v: u32,
    pub sealed_at: String,
    pub decisions: BTreeMap<String, BTreeMap<String, KeyDecision>>,
    pub sync_version: i64,
    pub sets_adopted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_holds: Option<BTreeMap<String, Vec<String>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_peers: Option<BTreeMap<String, String>>,
}

/// Status of the local trust-state integrity seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustStateStatus {
    Uninitialized,
    Sealed,
    PendingSeal,
    AwaitingKey,
    Compromised,
}

/// Result of comparing local trust records against their integrity seal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustStateVerdict {
    pub status: TrustStateStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Vec<String>>,
}

/// Build a v2 [`TrustStateSealPayload`] from `records`.
pub fn build_trust_state_seal_payload(
    records: &TrustRecordsData,
    sealed_at: String,
) -> TrustStateSealPayload {
    TrustStateSealPayload {
        v: 2,
        sealed_at,
        decisions: records.decisions(),
        sync_version: records.sync_version,
        sets_adopted: records.sets_adopted,
        account_holds: Some(records.account_holds_map()),
        pqc_peers: Some(records.pqc_peers_map()),
    }
}

/// Return `decisions` minus any `Held` keys added where `sealed` had no
/// decision for that `(peer, fp)`. Holds that replaced a sealed decision and
/// sealed holds that disappeared are kept so tampering is still caught.
pub fn without_holds_added_since(
    decisions: &BTreeMap<String, BTreeMap<String, KeyDecision>>,
    sealed: &BTreeMap<String, BTreeMap<String, KeyDecision>>,
) -> BTreeMap<String, BTreeMap<String, KeyDecision>> {
    let mut out = BTreeMap::new();
    for (peer, keys) in decisions {
        let sealed_keys = sealed.get(peer);
        let mut kept = BTreeMap::new();
        for (fp, &decision) in keys {
            let existed_in_seal = sealed_keys.map(|m| m.contains_key(fp)).unwrap_or(false);
            if decision != KeyDecision::Held || existed_in_seal {
                kept.insert(fp.clone(), decision);
            }
        }
        if !kept.is_empty() {
            out.insert(peer.clone(), kept);
        }
    }
    out
}

/// Verify a decrypted TrustStateSeal v2 JSON payload against `records`.
///
/// Legacy v2 seals written before `pqcPeers` existed (field absent in JSON)
/// remain accepted without triggering false `Compromised` alerts, returning
/// `PendingSeal` if local `pqcPeers` are present so the seal upgrades cleanly.
pub fn verify_trust_state_seal_payload(
    payload_json: &str,
    records: &TrustRecordsData,
) -> TrustStateVerdict {
    let parsed: Value = match serde_json::from_str(payload_json) {
        Ok(v) => v,
        Err(_) => {
            return TrustStateVerdict {
                status: TrustStateStatus::Compromised,
                details: Some(vec!["Trust state seal payload is malformed".to_string()]),
            };
        }
    };
    let Some(obj) = parsed.as_object() else {
        return TrustStateVerdict {
            status: TrustStateStatus::Compromised,
            details: Some(vec!["Trust state seal payload is malformed".to_string()]),
        };
    };
    if obj.get("v").and_then(Value::as_u64) != Some(2)
        || !obj.get("decisions").map(Value::is_object).unwrap_or(false)
    {
        return TrustStateVerdict {
            status: TrustStateStatus::Compromised,
            details: Some(vec!["Trust state seal payload is malformed".to_string()]),
        };
    }

    let payload_decisions: BTreeMap<String, BTreeMap<String, KeyDecision>> =
        match serde_json::from_value(obj["decisions"].clone()) {
            Ok(d) => d,
            Err(_) => {
                return TrustStateVerdict {
                    status: TrustStateStatus::Compromised,
                    details: Some(vec!["Trust state seal payload is malformed".to_string()]),
                };
            }
        };

    let mut details = Vec::new();
    let local_decisions = records.decisions();
    let sealed_decisions = without_holds_added_since(&local_decisions, &payload_decisions);

    if canonical_json(&serde_json::to_value(&payload_decisions).unwrap_or(Value::Null))
        != canonical_json(&serde_json::to_value(&sealed_decisions).unwrap_or(Value::Null))
    {
        details.push("trust decisions differ".to_string());
    }

    let payload_sync_version = obj.get("syncVersion").and_then(Value::as_i64);
    if payload_sync_version != Some(records.sync_version) {
        details.push("verification sync version differs".to_string());
    }

    let payload_sets_adopted = obj.get("setsAdopted").and_then(Value::as_bool) == Some(true);
    if payload_sets_adopted != records.sets_adopted {
        details.push("verification sync format differs".to_string());
    }

    let payload_holds = obj
        .get("accountHolds")
        .map(parse_key_lists)
        .unwrap_or_default();
    if canonical_json(&serde_json::to_value(&payload_holds).unwrap_or(Value::Null))
        != canonical_json(&serde_json::to_value(records.account_holds_map()).unwrap_or(Value::Null))
    {
        details.push("keys held on the account's devices differ".to_string());
    }

    let local_pqc_peers = records.pqc_peers_map();
    let legacy_seal_without_pqc_peers = match obj.get("pqcPeers") {
        None | Some(Value::Null) => true,
        Some(_) => false,
    };
    if !legacy_seal_without_pqc_peers {
        let payload_pqc_peers = parse_pqc_peers(&obj["pqcPeers"]);
        if canonical_json(&serde_json::to_value(&payload_pqc_peers).unwrap_or(Value::Null))
            != canonical_json(&serde_json::to_value(&local_pqc_peers).unwrap_or(Value::Null))
        {
            details.push("PQC downgrade pins differ".to_string());
        }
    }

    if !details.is_empty() {
        return TrustStateVerdict {
            status: TrustStateStatus::Compromised,
            details: Some(details),
        };
    }

    let holds_added = canonical_json(
        &serde_json::to_value(&sealed_decisions).unwrap_or(Value::Null),
    ) != canonical_json(&serde_json::to_value(&local_decisions).unwrap_or(Value::Null));
    let needs_upgrade_seal = holds_added || (legacy_seal_without_pqc_peers && !local_pqc_peers.is_empty());

    TrustStateVerdict {
        status: if needs_upgrade_seal {
            TrustStateStatus::PendingSeal
        } else {
            TrustStateStatus::Sealed
        },
        details: None,
    }
}

/// Encrypt and sign a TrustStateSeal v2 payload to the account's own key.
pub fn seal_trust_state_armored(
    records: &TrustRecordsData,
    own_secret_armored: &str,
    own_public_armored: &str,
    sealed_at: String,
) -> Result<String> {
    let payload = build_trust_state_seal_payload(records, sealed_at);
    let json = serde_json::to_string(&payload).context("serialize trust state seal payload")?;
    encrypt_and_sign(own_secret_armored, &[own_public_armored.to_owned()], &json)
}

/// Decrypt, verify own-key authorship, and compare an armored TrustStateSeal
/// v2 against `records`.
pub fn verify_trust_state_seal_armored(
    seal_armored: Option<&str>,
    seal_written: bool,
    records: &TrustRecordsData,
    own_secret_armoreds: &[&str],
    own_public_armored: &str,
    own_fingerprint: &str,
) -> TrustStateVerdict {
    let empty = records.decisions().is_empty()
        && records.pqc_peers_map().is_empty()
        && records.account_holds_map().is_empty();
    let Some(armored) = seal_armored else {
        if seal_written {
            return TrustStateVerdict {
                status: TrustStateStatus::Compromised,
                details: Some(vec![
                    "Trust state seal was removed after previously being sealed".to_string(),
                ]),
            };
        }
        if empty {
            return TrustStateVerdict {
                status: TrustStateStatus::Uninitialized,
                details: None,
            };
        }
        return TrustStateVerdict {
            status: TrustStateStatus::PendingSeal,
            details: None,
        };
    };

    let decrypted = match decrypt_and_verify(
        armored.as_bytes(),
        own_secret_armoreds,
        &[own_public_armored.to_owned()],
    ) {
        Ok(d) => d,
        Err(_) => {
            if !seal_written && empty {
                return TrustStateVerdict {
                    status: TrustStateStatus::PendingSeal,
                    details: None,
                };
            }
            return TrustStateVerdict {
                status: TrustStateStatus::Compromised,
                details: Some(vec!["Trust state seal could not be decrypted".to_string()]),
            };
        }
    };

    let valid_signer = decrypted.signature_verified
        && decrypted
            .signer_fingerprint
            .as_deref()
            .map(|fp| fingerprints_equal(fp, own_fingerprint))
            .unwrap_or(false);
    if !valid_signer {
        if !seal_written && empty {
            return TrustStateVerdict {
                status: TrustStateStatus::PendingSeal,
                details: None,
            };
        }
        return TrustStateVerdict {
            status: TrustStateStatus::Compromised,
            details: Some(vec![
                "Trust state seal has invalid or foreign signature".to_string(),
            ]),
        };
    }

    verify_trust_state_seal_payload(&decrypted.plaintext, records)
}

/// Wire-compatible JSON payload for `urn:xmpp:fluux:verifications:1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationSetsPayload {
    pub v: u32,
    pub ts: i64,
    pub version: i64,
    pub verified: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub held: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_peers: Option<BTreeMap<String, String>>,
}

/// Decoded verification-sets snapshot from `urn:xmpp:fluux:verifications:1`
/// (or migrated from `urn:xmpp:fluux:verifications:0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationSetsSnapshot {
    pub sets: BTreeMap<String, Vec<String>>,
    pub version: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<BTreeMap<String, Vec<String>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_peers: Option<BTreeMap<String, String>>,
}

/// Encode a `urn:xmpp:fluux:verifications:1` JSON payload ready to be
/// encrypted-and-signed to self.
pub fn encode_verification_sets_payload(
    sets: &BTreeMap<String, Vec<String>>,
    version: i64,
    ts_ms: i64,
    held: &BTreeMap<String, Vec<String>>,
    pqc_peers: Option<&BTreeMap<String, String>>,
) -> Result<String> {
    let payload = VerificationSetsPayload {
        v: 1,
        ts: ts_ms,
        version,
        verified: normalize_key_lists_map(sets),
        held: normalize_key_lists_map(held),
        pqc_peers: pqc_peers.map(normalize_pqc_peers_map),
    };
    serde_json::to_string(&payload).context("encode verification sets payload")
}

/// Decode a `urn:xmpp:fluux:verifications:1` JSON payload into a
/// [`VerificationSetsSnapshot`]. Preserves `pqc_peers: None` when the sender
/// omitted `pqcPeers` so upgrading devices never wipe local PQC pins.
pub fn decode_verification_sets_payload(json: &str) -> Option<VerificationSetsSnapshot> {
    let parsed: Value = serde_json::from_str(json).ok()?;
    let obj: &Map<String, Value> = parsed.as_object()?;
    if obj.get("v").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let version = obj.get("version").and_then(Value::as_i64)?;
    let verified_val = obj.get("verified")?;
    if !verified_val.is_object() {
        return None;
    }
    let sets = parse_key_lists(verified_val);

    let held_map = obj.get("held").map(parse_key_lists).unwrap_or_default();
    let held = if held_map.is_empty() {
        None
    } else {
        Some(held_map)
    };

    let pqc_peers = match obj.get("pqcPeers") {
        Some(val) if !val.is_null() => Some(parse_pqc_peers(val)),
        _ => None,
    };

    Some(VerificationSetsSnapshot {
        sets,
        version,
        held,
        pqc_peers,
    })
}

/// Decode a legacy `urn:xmpp:fluux:verifications:0` (`v: 1` or `v: 2`) JSON
/// payload into a [`VerificationSetsSnapshot`].
pub fn decode_legacy_verifications_payload(json: &str) -> Option<VerificationSetsSnapshot> {
    let parsed: Value = serde_json::from_str(json).ok()?;
    let obj = parsed.as_object()?;
    let v = obj.get("v").and_then(Value::as_u64)?;
    if v != 1 && v != 2 {
        return None;
    }
    let verifications = obj.get("verifications").and_then(Value::as_object)?;
    let version = if v == 2 {
        obj.get("version").and_then(Value::as_i64).unwrap_or(0)
    } else {
        0
    };
    let mut sets = BTreeMap::new();
    for (peer, fp_val) in verifications {
        if let Some(fp) = fp_val.as_str().and_then(canonical_fingerprint) {
            sets.insert(peer.clone(), vec![fp]);
        }
    }
    Some(VerificationSetsSnapshot {
        sets,
        version,
        held: None,
        pqc_peers: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_key, KeyProfile};

    const FP_V6_A: &str = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    const FP_V4_B: &str = "FEDCBA9876543210FEDCBA9876543210FEDCBA98";

    fn sample_records() -> TrustRecordsData {
        let mut data = empty_trust_records();
        data.sync_version = 4;
        data.sets_adopted = true;
        data.peers.insert(
            "bob@example.com".to_string(),
            BTreeMap::from([(
                FP_V6_A.to_string(),
                KeyTrustRecord {
                    decision: KeyDecision::Verified,
                    decided_at: "2026-06-01T00:00:00Z".to_string(),
                },
            )]),
        );
        data.account_holds = Some(BTreeMap::from([(
            "carol@example.com".to_string(),
            vec![FP_V4_B.to_string()],
        )]));
        data.pqc_peers = Some(BTreeMap::from([(
            "bob@example.com".to_string(),
            "2026-06-01T00:00:00Z".to_string(),
        )]));
        data
    }

    #[test]
    fn trust_seal_v2_detects_tampering_of_decisions_and_pqc_peers() {
        let own = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let records = sample_records();

        let sealed_armored = seal_trust_state_armored(
            &records,
            &own.secret_armored,
            &own.public_armored,
            "2026-06-01T00:00:00Z".to_string(),
        )
        .unwrap();

        let ok = verify_trust_state_seal_armored(
            Some(&sealed_armored),
            true,
            &records,
            &[own.secret_armored.as_str()],
            &own.public_armored,
            &own.fingerprint,
        );
        assert_eq!(ok.status, TrustStateStatus::Sealed);

        // Tamper decision -> Compromised ("trust decisions differ").
        let mut tampered_decision = records.clone();
        tampered_decision
            .peers
            .get_mut("bob@example.com")
            .unwrap()
            .get_mut(FP_V6_A)
            .unwrap()
            .decision = KeyDecision::Tofu;
        let verdict = verify_trust_state_seal_armored(
            Some(&sealed_armored),
            true,
            &tampered_decision,
            &[own.secret_armored.as_str()],
            &own.public_armored,
            &own.fingerprint,
        );
        assert_eq!(verdict.status, TrustStateStatus::Compromised);
        assert!(verdict
            .details
            .unwrap()
            .iter()
            .any(|d| d.contains("trust decisions differ")));

        // Tamper pqcPeers (delete PQC downgrade pin) -> Compromised ("PQC downgrade pins differ").
        let mut tampered_pqc = records.clone();
        tampered_pqc.pqc_peers = None;
        let verdict_pqc = verify_trust_state_seal_armored(
            Some(&sealed_armored),
            true,
            &tampered_pqc,
            &[own.secret_armored.as_str()],
            &own.public_armored,
            &own.fingerprint,
        );
        assert_eq!(verdict_pqc.status, TrustStateStatus::Compromised);
        assert!(verdict_pqc
            .details
            .unwrap()
            .iter()
            .any(|d| d.contains("PQC downgrade pins differ")));
    }

    #[test]
    fn legacy_v2_seal_without_pqc_peers_stays_backward_compatible() {
        let mut records = sample_records();
        records.pqc_peers = None;

        // Legacy v2 seal JSON that omits `pqcPeers` completely.
        let legacy_seal_json = serde_json::json!({
            "v": 2,
            "sealedAt": "2026-05-01T00:00:00Z",
            "decisions": {
                "bob@example.com": {
                    FP_V6_A: "verified"
                }
            },
            "syncVersion": 4,
            "setsAdopted": true,
            "accountHolds": {
                "carol@example.com": [FP_V4_B]
            }
        })
        .to_string();

        // With no local pqcPeers, legacy seal is `Sealed`.
        let v_clean = verify_trust_state_seal_payload(&legacy_seal_json, &records);
        assert_eq!(v_clean.status, TrustStateStatus::Sealed);

        // Once local pqcPeers are added, legacy seal returns `PendingSeal` (NOT Compromised!).
        records.pqc_peers = Some(BTreeMap::from([(
            "bob@example.com".to_string(),
            "2026-06-01T00:00:00Z".to_string(),
        )]));
        let v_upgrade = verify_trust_state_seal_payload(&legacy_seal_json, &records);
        assert_eq!(v_upgrade.status, TrustStateStatus::PendingSeal);
    }

    #[test]
    fn verification_sync_v1_json_roundtrip_and_plan_update() {
        let sets = BTreeMap::from([("bob@example.com".to_string(), vec![FP_V6_A.to_string()])]);
        let held = BTreeMap::from([("carol@example.com".to_string(), vec![FP_V4_B.to_string()])]);
        let pqc_peers = BTreeMap::from([(
            "bob@example.com".to_string(),
            "2026-06-01T00:00:00Z".to_string(),
        )]);

        let encoded =
            encode_verification_sets_payload(&sets, 7, 1_780_000_000_000, &held, Some(&pqc_peers))
                .unwrap();
        let decoded = decode_verification_sets_payload(&encoded).unwrap();
        assert_eq!(decoded.version, 7);
        assert_eq!(decoded.sets, sets);
        assert_eq!(decoded.held, Some(held));
        assert_eq!(decoded.pqc_peers, Some(pqc_peers));

        // Reconciling local=[FP_V4_B] against remote=[FP_V6_A] promotes A to Verified and demotes B to Tofu.
        let local = BTreeMap::from([("bob@example.com".to_string(), vec![FP_V4_B.to_string()])]);
        let plan = plan_verified_sets_update(&decoded.sets, &local);
        assert_eq!(
            plan,
            vec![
                KeyDecisionChange {
                    peer: "bob@example.com".to_string(),
                    fingerprint: FP_V6_A.to_string(),
                    decision: Some(KeyDecision::Verified),
                },
                KeyDecisionChange {
                    peer: "bob@example.com".to_string(),
                    fingerprint: FP_V4_B.to_string(),
                    decision: Some(KeyDecision::Tofu),
                },
            ]
        );
    }

    #[test]
    fn key_standing_and_canonical_json_match_spec() {
        let held = key_standing(None, true, false);
        assert_eq!(held.trust, KeyTrustLevel::Unknown);
        assert!(!held.used);
        assert_eq!(held.not_used_reason, Some(NotUsedReason::AwaitingDecision));

        let pending = key_standing(Some(KeyDecision::Held), true, true);
        assert_eq!(pending.not_used_reason, Some(NotUsedReason::TrustPending));

        let blind = key_standing(None, false, false);
        assert_eq!(blind.trust, KeyTrustLevel::Tofu);
        assert!(blind.used);

        let a = serde_json::json!({"b": 1, "a": {"d": 2, "c": 3}});
        let b = serde_json::json!({"a": {"c": 3, "d": 2}, "b": 1});
        assert_eq!(canonical_json(&a), canonical_json(&b));
        assert_eq!(canonical_json(&a), r#"{"a":{"c":3,"d":2},"b":1}"#);
    }

    #[test]
    fn wiped_empty_records_with_deleted_seal_and_seal_written_is_compromised() {
        let own = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let empty = empty_trust_records();
        let verdict = verify_trust_state_seal_armored(
            None,
            true,
            &empty,
            &[own.secret_armored.as_str()],
            &own.public_armored,
            &own.fingerprint,
        );
        assert_eq!(verdict.status, TrustStateStatus::Compromised);

        // Unreadable / tampered seal with empty records and seal_written == true must also be Compromised.
        let bad_seal = verify_trust_state_seal_armored(
            Some("-----BEGIN PGP MESSAGE-----\nnot-valid\n-----END PGP MESSAGE-----"),
            true,
            &empty,
            &[own.secret_armored.as_str()],
            &own.public_armored,
            &own.fingerprint,
        );
        assert_eq!(bad_seal.status, TrustStateStatus::Compromised);
    }
}
