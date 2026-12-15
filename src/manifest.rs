//! Static, pubkey-pinned single-server (`N = 1`) anchor manifest, server entry, and offline genesis tickets (`SPEC.md` §6.3, §6.5).
//!
//! Phase 1 (`humoco-sync`) intentionally uses strictly `N = 1` (one fixed, pubkey-pinned
//! cooperative server per voucher for groups/regions — no custody, no zero-trust blockchain BFT).
//! Short outages degrade cleanly to Offline-Yellow; server dishonesty is cryptographically exposed
//! via `EquivocationProof` (and double-spenders via Layer-1 SST V5). Multi-operator fault-tolerant /
//! federated cells belong strictly in Phase 2 (`human-money-node` / HMNN v2, `ADR-001`). Do NOT
//! re-introduce multi-server committees, quorum thresholds, or BFT folding here.

use crate::crypto::{verify_ed25519_strict, ANCHOR_MANIFEST_DOMAIN, GENESIS_TICKET_DOMAIN};
use crate::retention::decode_quarter;
use crate::types::{serde_hex_32, serde_hex_64, serde_hex_opt_32, LockPubKey};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum UTF-8 byte length permitted for a server URL in `ServerEntry`.
pub const MAX_SERVER_URL_LEN: usize = 2048;

/// Public identity and signed endpoint coordinates of a single Sync Lock server (`SPEC.md` §6.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerEntry {
    /// Authenticated write endpoint base URL (e.g., `https://host/sync.php`).
    pub write_url: String,
    /// Unauthenticated public read endpoint base URL for lock files.
    pub read_url: String,
    /// Server administrative Ed25519 public key (reported in `?info`).
    #[serde(with = "serde_hex_32")]
    pub admin_pub: [u8; 32],
    /// Dedicated per-server Lock Channel Ed25519 public key (`S.lock_pub`).
    #[serde(with = "serde_hex_32")]
    pub lock_pub: LockPubKey,
    /// UTC Unix seconds timestamp signed inside `locator_sig` (`HUMOCO-LOCK-DELEGATE-V1`).
    pub locator_issued_at: u64,
    /// Admin-signed Ed25519 delegation signature binding `(write_url, read_url, locator_issued_at)`
    /// to `(admin_pub, lock_pub)`.
    #[serde(with = "serde_hex_64")]
    pub locator_sig: [u8; 64],
}

impl ServerEntry {
    /// Validates URL policies, key encodings, and the admin-signed `HUMOCO-LOCK-DELEGATE-V1` locator delegation.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !crate::crypto::is_valid_locator_url(&self.write_url) {
            return Err("invalid server write_url locator");
        }
        if !crate::crypto::is_valid_locator_url(&self.read_url) {
            return Err("invalid server read_url locator");
        }
        if self.locator_issued_at == 0 {
            return Err("server locator_issued_at must be positive");
        }
        if VerifyingKey::from_bytes(&self.admin_pub).is_err() {
            return Err("invalid server admin_pub Ed25519 key");
        }
        if VerifyingKey::from_bytes(&self.lock_pub).is_err() {
            return Err("invalid server lock_pub Ed25519 key");
        }
        let delegate_msg = crate::crypto::format_lock_delegate_message(
            &self.admin_pub,
            &self.lock_pub,
            &self.write_url,
            &self.read_url,
            self.locator_issued_at,
        );
        if !verify_ed25519_strict(&self.admin_pub, delegate_msg.as_bytes(), &self.locator_sig) {
            return Err("invalid server locator_sig delegation signature");
        }
        Ok(())
    }

    /// Returns `true` when two server entries represent the same cryptographic operator identity
    /// (`admin_pub` and `lock_pub`), ignoring mutable locator URLs and delegation signatures.
    pub fn same_identity(&self, other: &Self) -> bool {
        self.admin_pub == other.admin_pub && self.lock_pub == other.lock_pub
    }

    /// Appends the canonical 64-byte pubkey-only encoding used inside `HUMOCO_ANCHOR_MANIFEST_V1` (`SPEC.md` §6.3).
    ///
    /// Intentionally excludes mutable locator URLs (`write_url`/`read_url`) so server domain
    /// relocations preserve the voucher's immutable `anchor_id`.
    pub fn write_canonical(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.admin_pub);
        out.extend_from_slice(&self.lock_pub);
    }
}

/// Static, voucher-pinned single-server (`N = 1`) Sync Lock manifest (`SPEC.md` §6.3).
///
/// Phase 1 (`humoco-sync`) intentionally uses strictly `N = 1` (one fixed, pubkey-pinned
/// cooperative server per voucher for groups/regions — no custody, no zero-trust blockchain BFT).
/// Short outages degrade cleanly to Offline-Yellow; server dishonesty is cryptographically exposed
/// via `EquivocationProof` (and double-spenders via Layer-1 SST V5). Multi-operator fault-tolerant /
/// federated cells belong strictly in Phase 2 (`human-money-node` / HMNN v2, `ADR-001`).
/// Server domain relocations preserve the immutable `anchor_id` via signed `HUMOCO-LOCK-DELEGATE-V1`
/// locator updates (`admin_pub` stays pinned inside `anchor_id`).
///
/// **Architectural Invariant (ADR-001):** Intentionally models only a single Sync-Lock HTTPS
/// server (`N = 1`) with NO `backend_type` or `version` field. Alternative L2 backends (such as a
/// future HMNN mesh) branch above the manifest via distinct domain tags on `Voucher.layer2_anchor`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorManifest {
    /// Immutable Sync Lock server pinned for this voucher (`N = 1`).
    pub server: ServerEntry,
    /// Unlinkable per-anchor creator root authorization public key (`HUMOCO_ROOT_MIG_AUTH_V1`).
    #[serde(with = "serde_hex_32")]
    pub creator_root_pub: [u8; 32],
    /// Manifest creation timestamp in UTC Unix milliseconds.
    pub issued_at_ms: u64,
    /// Immutable bucket lock retention quarter (`YYYY-QN` encoded as `year * 4 + (q - 1)`).
    pub retain_until_quarter: u16,
}

impl AnchorManifest {
    /// Validates timestamp, retention quarter, `creator_root_pub`, and `self.server` (including `HUMOCO-LOCK-DELEGATE-V1`).
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.issued_at_ms == 0 {
            return Err("manifest issued_at_ms must be positive");
        }
        decode_quarter(self.retain_until_quarter)?;
        if VerifyingKey::from_bytes(&self.creator_root_pub).is_err() {
            return Err("invalid creator_root_pub Ed25519 key");
        }
        self.server.validate()?;
        Ok(())
    }

    /// Computes the canonical 32-byte pubkey-only `anchor_id` (`HUMOCO_ANCHOR_MANIFEST_V1`)
    /// from the fixed 132-byte preimage matching Layer 1 `voucher.layer2_anchor` (`SPEC.md` §6.3).
    ///
    /// Preimage: `ANCHOR_MANIFEST_DOMAIN (26B) || server.admin_pub (32B) || server.lock_pub (32B)
    /// || creator_root_pub (32B) || issued_at_ms.to_le_bytes() (8B) || retain_until_quarter.to_le_bytes() (2B)`.
    ///
    /// Domain separation (`ANCHOR_MANIFEST_DOMAIN`) keeps `Voucher.layer2_anchor` opaque and
    /// allows future L2 backends to introduce separate anchor formats under distinct domain tags
    /// (`ADR-001`) without breaking `AnchorManifest` or Layer 1.
    pub fn anchor_id(&self) -> Result<[u8; 32], &'static str> {
        self.validate()?;

        let mut buf = Vec::with_capacity(132);
        buf.extend_from_slice(ANCHOR_MANIFEST_DOMAIN);
        self.server.write_canonical(&mut buf);
        buf.extend_from_slice(&self.creator_root_pub);
        buf.extend_from_slice(&self.issued_at_ms.to_le_bytes());
        buf.extend_from_slice(&self.retain_until_quarter.to_le_bytes());

        Ok(Sha256::digest(&buf).into())
    }

    /// Verifies that this manifest is valid and its canonical `anchor_id()` equals `expected_anchor_id`.
    pub fn verify_anchor_id(&self, expected_anchor_id: &[u8; 32]) -> Result<(), &'static str> {
        let actual = self.anchor_id()?;
        if actual != *expected_anchor_id {
            return Err("manifest anchor_id mismatch");
        }
        Ok(())
    }

    /// Returns `true` when two manifests share identical `creator_root_pub`, `issued_at_ms`,
    /// retention quarter, and server identity (`admin_pub`, `lock_pub`), ignoring mutable server
    /// locator URLs and locator signatures.
    pub fn same_identity(&self, other: &Self) -> bool {
        self.creator_root_pub == other.creator_root_pub
            && self.issued_at_ms == other.issued_at_ms
            && self.retain_until_quarter == other.retain_until_quarter
            && self.server.same_identity(&other.server)
    }

    /// Merges newer admin-signed `(write_url, read_url, locator_issued_at, locator_sig)` locators
    /// from a verified candidate manifest with identical cryptographic identity.
    pub fn merge_locators(&mut self, candidate: &AnchorManifest) -> Result<bool, &'static str> {
        self.validate()?;
        candidate.validate()?;
        if !self.same_identity(candidate) {
            return Err("candidate manifest does not match local manifest identity");
        }
        if candidate.server.locator_issued_at > self.server.locator_issued_at {
            self.server.write_url = candidate.server.write_url.clone();
            self.server.read_url = candidate.server.read_url.clone();
            self.server.locator_issued_at = candidate.server.locator_issued_at;
            self.server.locator_sig = candidate.server.locator_sig;
            return Ok(true);
        }
        Ok(false)
    }

    /// Verifies two optional manifest candidates against `anchor_id` and returns a single manifest
    /// combining the newest admin-signed locators per server (`write_url`/`read_url`).
    pub fn merge_verified_locators(
        anchor_id: &[u8; 32],
        a: Option<&Self>,
        b: Option<&Self>,
    ) -> Result<Option<Self>, &'static str> {
        match (a, b) {
            (None, None) => Ok(None),
            (Some(m), None) | (None, Some(m)) => {
                m.verify_anchor_id(anchor_id)?;
                Ok(Some(m.clone()))
            }
            (Some(ma), Some(mb)) => {
                ma.verify_anchor_id(anchor_id)?;
                mb.verify_anchor_id(anchor_id)?;
                let mut merged = ma.clone();
                merged.merge_locators(mb)?;
                Ok(Some(merged))
            }
        }
    }
}

/// Server-signed offline genesis ticket authorizing initial bucket creation for an anchor set (`SPEC.md` §6.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisTicket {
    /// Canonical 32-byte `anchor_id` authorized by this ticket.
    #[serde(with = "serde_hex_32")]
    pub anchor_id: [u8; 32],
    /// Immutable bucket retention quarter authorized by the server.
    pub retain_until_quarter: u16,
    /// Server issuance timestamp in UTC Unix seconds.
    pub issued_at: u64,
    /// Issuing server's Lock Channel public key (`S.lock_pub`).
    #[serde(with = "serde_hex_32")]
    pub lock_pub: LockPubKey,
    /// Optional single-voucher binding (`derive_slot(anchor_id, init_ds_tag)`).
    #[serde(default, with = "serde_hex_opt_32")]
    pub bound_root_slot: Option<[u8; 32]>,
    /// Server Ed25519 signature (`S.lock_sk`) over `GenesisTicket::digest()`.
    #[serde(with = "serde_hex_64")]
    pub sig: [u8; 64],
}

impl GenesisTicket {
    /// Computes the canonical `HUMOCO_GENESIS_TICKET_V1` digest signed in `sig` (`SPEC.md` §6.3).
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(GENESIS_TICKET_DOMAIN);
        hasher.update(self.anchor_id);
        hasher.update(self.retain_until_quarter.to_le_bytes());
        hasher.update(self.issued_at.to_le_bytes());
        hasher.update(self.lock_pub);
        match self.bound_root_slot {
            Some(slot) => {
                hasher.update([1u8]);
                hasher.update(slot);
            }
            None => hasher.update([0u8]),
        }
        hasher.finalize().into()
    }

    /// Strictly verifies the server signature, non-zero `bound_root_slot`, and retention quarter validity.
    pub fn verify(&self) -> bool {
        if self.issued_at == 0 || decode_quarter(self.retain_until_quarter).is_err() {
            return false;
        }
        if self.bound_root_slot == Some([0u8; 32]) {
            return false;
        }
        let digest = self.digest();
        verify_ed25519_strict(&self.lock_pub, &digest, &self.sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retention::encode_quarter;
    use ed25519_dalek::{Signer, SigningKey};

    fn sample_server(seed: u8) -> ServerEntry {
        let admin_sk = SigningKey::from_bytes(&[seed; 32]);
        let admin = admin_sk.verifying_key().to_bytes();
        let lock = SigningKey::from_bytes(&[seed.wrapping_add(100); 32])
            .verifying_key()
            .to_bytes();
        let write_url = format!("https://s{seed}.example/sync.php");
        let read_url = format!("https://s{seed}.example/locks");
        let locator_issued_at = 1_794_916_800;
        let msg = crate::crypto::format_lock_delegate_message(
            &admin,
            &lock,
            &write_url,
            &read_url,
            locator_issued_at,
        );
        let locator_sig = admin_sk.sign(msg.as_bytes()).to_bytes();
        ServerEntry {
            write_url,
            read_url,
            admin_pub: admin,
            lock_pub: lock,
            locator_issued_at,
            locator_sig,
        }
    }

    fn relocate_server(
        entry: &mut ServerEntry,
        admin_sk: &SigningKey,
        write_url: &str,
        read_url: &str,
        ts: u64,
    ) {
        entry.write_url = write_url.to_string();
        entry.read_url = read_url.to_string();
        entry.locator_issued_at = ts;
        let msg = crate::crypto::format_lock_delegate_message(
            &entry.admin_pub,
            &entry.lock_pub,
            &entry.write_url,
            &entry.read_url,
            entry.locator_issued_at,
        );
        entry.locator_sig = admin_sk.sign(msg.as_bytes()).to_bytes();
    }

    fn sample_manifest() -> AnchorManifest {
        let creator_root_pub = SigningKey::from_bytes(&[201; 32])
            .verifying_key()
            .to_bytes();
        AnchorManifest {
            server: sample_server(1),
            creator_root_pub,
            issued_at_ms: 1_794_916_800_000,
            retain_until_quarter: encode_quarter(2031, 2).unwrap(),
        }
    }

    #[test]
    fn test_manifest_n1_single_server_normal_case_and_relocation() {
        let admin_sk = SigningKey::from_bytes(&[7; 32]);
        let creator_root_pub = SigningKey::from_bytes(&[205; 32])
            .verifying_key()
            .to_bytes();
        let m1 = AnchorManifest {
            server: sample_server(7),
            creator_root_pub,
            issued_at_ms: 1_794_916_800_000,
            retain_until_quarter: encode_quarter(2031, 4).unwrap(),
        };
        let id1 = m1.anchor_id().unwrap();

        let mut moved = m1.clone();
        relocate_server(
            &mut moved.server,
            &admin_sk,
            "https://regional-ha.example.org/sync.php",
            "https://regional-ha.example.org/locks",
            m1.server.locator_issued_at + 300,
        );
        assert_eq!(moved.anchor_id().unwrap(), id1);
        assert!(moved.verify_anchor_id(&id1).is_ok());

        let merged = AnchorManifest::merge_verified_locators(&id1, Some(&m1), Some(&moved))
            .unwrap()
            .unwrap();
        assert_eq!(
            merged.server.write_url,
            "https://regional-ha.example.org/sync.php"
        );
        assert_eq!(
            merged.server.read_url,
            "https://regional-ha.example.org/locks"
        );
    }

    #[test]
    fn test_manifest_anchor_id_is_deterministic_and_sensitive() {
        let m1 = sample_manifest();
        let id1 = m1.anchor_id().unwrap();
        assert_eq!(id1, m1.anchor_id().unwrap());

        let mut m2 = m1.clone();
        m2.retain_until_quarter += 1;
        assert_ne!(id1, m2.anchor_id().unwrap());
        assert_eq!(
            m2.verify_anchor_id(&id1),
            Err("manifest anchor_id mismatch")
        );

        let mut diff_admin_sk = m1.clone();
        let alt_admin_sk = SigningKey::from_bytes(&[9; 32]);
        diff_admin_sk.server.admin_pub = alt_admin_sk.verifying_key().to_bytes();
        relocate_server(
            &mut diff_admin_sk.server,
            &alt_admin_sk,
            &m1.server.write_url,
            &m1.server.read_url,
            m1.server.locator_issued_at,
        );
        assert_ne!(id1, diff_admin_sk.anchor_id().unwrap());

        let mut diff_lock = m1.clone();
        let admin_sk_1 = SigningKey::from_bytes(&[1; 32]);
        diff_lock.server.lock_pub = SigningKey::from_bytes(&[102; 32])
            .verifying_key()
            .to_bytes();
        relocate_server(
            &mut diff_lock.server,
            &admin_sk_1,
            &m1.server.write_url,
            &m1.server.read_url,
            m1.server.locator_issued_at,
        );
        assert_ne!(id1, diff_lock.anchor_id().unwrap());

        // Zero issued_at_ms rejected
        let mut zero_issued = m1.clone();
        zero_issued.issued_at_ms = 0;
        assert_eq!(
            zero_issued.validate().unwrap_err(),
            "manifest issued_at_ms must be positive"
        );

        // JSON roundtrip preserves exact anchor_id and uses `server` without `threshold`/`servers`
        let json = serde_json::to_string(&m1).unwrap();
        assert!(!json.contains("threshold"));
        assert!(!json.contains("servers"));
        let decoded: AnchorManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.anchor_id().unwrap(), id1);

        // Relocating locator URLs with identical keys and valid admin signature preserves anchor_id
        let mut relocated = m1.clone();
        relocate_server(
            &mut relocated.server,
            &admin_sk_1,
            "https://moved-s1.example/sync.php",
            "https://moved-s1.example/d-0001",
            m1.server.locator_issued_at + 10,
        );
        relocated.validate().unwrap();
        assert_eq!(relocated.anchor_id().unwrap(), id1);
        assert!(relocated.server.same_identity(&m1.server));
    }

    #[test]
    fn test_server_entry_locator_signature_and_url_policy() {
        let m1 = sample_manifest();
        let anchor_id = m1.anchor_id().unwrap();
        m1.validate().unwrap();

        let mut tampered_write = m1.clone();
        tampered_write.server.write_url = "https://evil-proxy.tld/sync.php".into();
        assert_eq!(
            tampered_write.validate(),
            Err("invalid server locator_sig delegation signature")
        );
        assert_eq!(
            tampered_write.verify_anchor_id(&anchor_id),
            Err("invalid server locator_sig delegation signature")
        );

        let mut tampered_read = m1.clone();
        tampered_read.server.read_url = "https://evil-proxy.tld/locks".into();
        assert_eq!(
            tampered_read.validate(),
            Err("invalid server locator_sig delegation signature")
        );

        let admin_sk = SigningKey::from_bytes(&[1; 32]);
        for bad_url in [
            "http://s1.example/sync.php",
            "https://user:pass@s1.example/sync.php",
            "https://s1.example/sync.php\nInjected",
        ] {
            let mut bad = m1.clone();
            relocate_server(
                &mut bad.server,
                &admin_sk,
                bad_url,
                &m1.server.read_url,
                m1.server.locator_issued_at + 1,
            );
            assert_eq!(bad.validate(), Err("invalid server write_url locator"));
        }

        let mut zero_ts = m1.clone();
        relocate_server(
            &mut zero_ts.server,
            &admin_sk,
            &m1.server.write_url,
            &m1.server.read_url,
            0,
        );
        assert_eq!(
            zero_ts.validate(),
            Err("server locator_issued_at must be positive")
        );
    }

    #[test]
    fn test_merge_verified_locators_relocation_and_rejections() {
        let admin_sk_1 = SigningKey::from_bytes(&[1; 32]);
        let base = sample_manifest();
        let anchor_id = base.anchor_id().unwrap();

        let mut newer = base.clone();
        relocate_server(
            &mut newer.server,
            &admin_sk_1,
            "https://s1-new.example/sync.php",
            "https://s1-new.example/locks",
            base.server.locator_issued_at + 100,
        );

        let merged = AnchorManifest::merge_verified_locators(&anchor_id, Some(&base), Some(&newer))
            .unwrap()
            .unwrap();
        assert_eq!(merged.server.write_url, "https://s1-new.example/sync.php");
        assert_eq!(merged.server.read_url, "https://s1-new.example/locks");
        assert_eq!(merged.anchor_id().unwrap(), anchor_id);

        // Stale or equal-timestamp candidate produces no change
        let mut copy = merged.clone();
        assert!(!copy.merge_locators(&base).unwrap());
        assert_eq!(copy, merged);

        let mut same_ts_other_url = merged.clone();
        relocate_server(
            &mut same_ts_other_url.server,
            &admin_sk_1,
            "https://s1-same-ts.example/sync.php",
            "https://s1-same-ts.example/locks",
            merged.server.locator_issued_at,
        );
        assert!(!copy.merge_locators(&same_ts_other_url).unwrap());
        assert_eq!(copy, merged);

        // Forged signature rejected
        let mut forged = base.clone();
        forged.server.locator_issued_at += 200;
        forged.server.write_url = "https://forged.example/sync.php".into();
        assert_eq!(
            AnchorManifest::merge_verified_locators(&anchor_id, Some(&base), Some(&forged)),
            Err("invalid server locator_sig delegation signature")
        );

        // Mismatched anchor_id rejected
        let mut other = base.clone();
        other.issued_at_ms += 1;
        assert_eq!(
            AnchorManifest::merge_verified_locators(&anchor_id, Some(&base), Some(&other)),
            Err("manifest anchor_id mismatch")
        );
    }

    #[test]
    fn test_same_identity_detects_every_single_field_mutation() {
        let base = sample_manifest();
        let s1 = base.server.clone();
        assert!(s1.same_identity(&s1));

        // ServerEntry::same_identity must reject differing admin_pub OR differing lock_pub independently.
        let mut diff_admin = s1.clone();
        diff_admin.admin_pub[0] ^= 0x01;
        assert!(!s1.same_identity(&diff_admin));

        let mut diff_lock = s1.clone();
        diff_lock.lock_pub[0] ^= 0x01;
        assert!(!s1.same_identity(&diff_lock));

        assert!(base.same_identity(&base));

        // Each identity field mutation independently flips AnchorManifest::same_identity to false.
        let mut diff_creator = base.clone();
        diff_creator.creator_root_pub[0] ^= 0x01;
        assert!(!base.same_identity(&diff_creator));

        let mut diff_issued = base.clone();
        diff_issued.issued_at_ms += 1;
        assert!(!base.same_identity(&diff_issued));

        let mut diff_retain = base.clone();
        diff_retain.retain_until_quarter += 1;
        assert!(!base.same_identity(&diff_retain));

        let mut diff_server = base.clone();
        diff_server.server.lock_pub[0] ^= 0x01;
        assert!(!base.same_identity(&diff_server));
    }

    #[test]
    fn test_genesis_ticket_verification_and_bound_root_slot() {
        let sk = SigningKey::from_bytes(&[42; 32]);
        let lock_pub = sk.verifying_key().to_bytes();
        let mut ticket = GenesisTicket {
            anchor_id: [0x11; 32],
            retain_until_quarter: encode_quarter(2031, 2).unwrap(),
            issued_at: 1_794_916_800,
            lock_pub,
            bound_root_slot: Some([0x22; 32]),
            sig: [0u8; 64],
        };
        ticket.sig = sk.sign(&ticket.digest()).to_bytes();
        assert!(ticket.verify());

        let mut tampered_slot = ticket.clone();
        tampered_slot.bound_root_slot = Some([0x23; 32]);
        assert!(!tampered_slot.verify());

        let mut zero_slot = ticket.clone();
        zero_slot.bound_root_slot = Some([0u8; 32]);
        zero_slot.sig = sk.sign(&zero_slot.digest()).to_bytes();
        assert!(!zero_slot.verify());
    }

    #[test]
    fn test_manifest_structs_deny_unknown_fields() {
        let manifest = sample_manifest();

        let mut server_val = serde_json::to_value(&manifest.server).unwrap();
        assert_eq!(
            serde_json::from_value::<ServerEntry>(server_val.clone()).unwrap(),
            manifest.server
        );
        server_val
            .as_object_mut()
            .unwrap()
            .insert("extra".to_string(), serde_json::json!(1));
        let err = serde_json::from_value::<ServerEntry>(server_val).unwrap_err();
        assert!(
            err.to_string().contains("unknown field `extra`"),
            "unexpected error: {err}"
        );

        let mut man_val = serde_json::to_value(&manifest).unwrap();
        assert_eq!(
            serde_json::from_value::<AnchorManifest>(man_val.clone()).unwrap(),
            manifest
        );
        man_val
            .as_object_mut()
            .unwrap()
            .insert("extra".to_string(), serde_json::json!(1));
        let err = serde_json::from_value::<AnchorManifest>(man_val).unwrap_err();
        assert!(
            err.to_string().contains("unknown field `extra`"),
            "unexpected error: {err}"
        );

        let sk = SigningKey::from_bytes(&[42; 32]);
        let mut ticket = GenesisTicket {
            anchor_id: [0x11; 32],
            retain_until_quarter: encode_quarter(2031, 2).unwrap(),
            issued_at: 1_794_916_800,
            lock_pub: sk.verifying_key().to_bytes(),
            bound_root_slot: None,
            sig: [0u8; 64],
        };
        ticket.sig = sk.sign(&ticket.digest()).to_bytes();
        let mut ticket_val = serde_json::to_value(&ticket).unwrap();
        assert_eq!(
            serde_json::from_value::<GenesisTicket>(ticket_val.clone()).unwrap(),
            ticket
        );
        ticket_val
            .as_object_mut()
            .unwrap()
            .insert("extra".to_string(), serde_json::json!(1));
        let err = serde_json::from_value::<GenesisTicket>(ticket_val).unwrap_err();
        assert!(
            err.to_string().contains("unknown field `extra`"),
            "unexpected error: {err}"
        );
    }
}
