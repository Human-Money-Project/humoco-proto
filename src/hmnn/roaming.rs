//! K2 Roaming certificates (`143 B`), server-pinned `RoamingPass`, monotonic `RoamingDebitReceipt`,
//! instant `RoamingPassVoidReceipt`, `RoamingSettlementProof`, and signed `OnboardingManifest` (`WP-2.4` / `WP-2.5`).

use crate::hmnn::allowance::epoch_month_of_utc_secs;
use crate::hmnn::codec::{validate_operator_url, Reader, Writer};
use crate::hmnn::constants::{
    HMNN_ONBOARDING_V1_DOMAIN, HMNN_ROAM_CERT_V1_DOMAIN, HMNN_ROAM_DEBIT_V1_DOMAIN,
    HMNN_ROAM_PASS_V1_DOMAIN, HMNN_ROAM_VOID_V1_DOMAIN, LIVE_CLOCK_SKEW_SECS,
    MAX_ROAMING_PASS_UNITS, ROAMING_ISSUER_CERT_LEN, ROAMING_PURPOSE_BOTH, ROAMING_PURPOSE_CREATE,
    ROAMING_PURPOSE_POSTAGE,
};
use crate::hmnn::error::HmnnWireError;
use crate::hmnn::stamp::{DelegationCert, StampPurpose, StampTrustPolicy};
use crate::{serde_hex_32, serde_hex_64, verify_ed25519_strict};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// Fixed 143-byte K2 roaming delegation certificate signed by cold `root_stamp_sk`.
///
/// Always paired with a matching `DelegationCert` (`IssuerCertBundle`) carrying identical
/// `issuer_cell_id`, `server_id`, `valid_from_month`, and `valid_until_month`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoamingIssuerCert {
    /// Format version (`1`).
    pub version: u8,
    /// Issuing cell identifier (`network_id`).
    #[serde(with = "serde_hex_32")]
    pub issuer_cell_id: [u8; 32],
    /// Monotonic issuing server identifier (`>= 1`, zero reserved for unassigned slots).
    pub server_id: u16,
    /// Monotonic cert sequence (checked against `min_cert_seq`, `revoked_servers`, and `revoked_roaming_origins`).
    pub roam_cert_seq: u32,
    /// First valid UTC `epoch_month`.
    pub valid_from_month: u16,
    /// Last valid UTC `epoch_month` (`1..=3` month span).
    pub valid_until_month: u16,
    /// Cold-signed monthly roaming issuance ceiling (`units/month`) for this origin server.
    pub max_roaming_month_units: u32,
    /// Dedicated hot Ed25519 public key strictly isolated from the Ristretto255 blind stamp key.
    #[serde(with = "serde_hex_32")]
    pub roam_ed25519_pub: [u8; 32],
    /// Cold `root_stamp_sk` Ed25519 signature over `SHA-256("HUMOCO_ROAM_CERT_V1" || body[0..79])`.
    #[serde(with = "serde_hex_64")]
    pub root_sig: [u8; 64],
}

impl RoamingIssuerCert {
    /// Validates structural bounds (`version`, `server_id >= 1`, `1..=3` month span, `max_roaming_month_units > 0`).
    pub fn validate_fields(&self) -> Result<(), HmnnWireError> {
        if self.version != 1 {
            return Err(HmnnWireError::UnsupportedVersion(u16::from(self.version)));
        }
        if self.server_id == 0 {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingIssuerCert server_id must be >= 1",
            ));
        }
        if self.valid_until_month < self.valid_from_month {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingIssuerCert valid_until_month < valid_from_month",
            ));
        }
        if self.valid_until_month - self.valid_from_month > 2 {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingIssuerCert validity span must be <= 3 months",
            ));
        }
        if self.max_roaming_month_units == 0 {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingIssuerCert max_roaming_month_units must be > 0",
            ));
        }
        Ok(())
    }

    /// Encodes the canonical 79-byte body (`body[0..79]`).
    pub fn body_bytes(&self) -> Result<[u8; 79], HmnnWireError> {
        self.validate_fields()?;
        let mut out = [0u8; 79];
        out[0] = self.version;
        out[1..33].copy_from_slice(&self.issuer_cell_id);
        out[33..35].copy_from_slice(&self.server_id.to_le_bytes());
        out[35..39].copy_from_slice(&self.roam_cert_seq.to_le_bytes());
        out[39..41].copy_from_slice(&self.valid_from_month.to_le_bytes());
        out[41..43].copy_from_slice(&self.valid_until_month.to_le_bytes());
        out[43..47].copy_from_slice(&self.max_roaming_month_units.to_le_bytes());
        out[47..79].copy_from_slice(&self.roam_ed25519_pub);
        Ok(out)
    }

    /// Computes `SHA-256(b"HUMOCO_ROAM_CERT_V1" || body[0..79])`.
    pub fn digest(&self) -> Result<[u8; 32], HmnnWireError> {
        let body = self.body_bytes()?;
        let mut h = Sha256::new();
        h.update(HMNN_ROAM_CERT_V1_DOMAIN);
        h.update(body);
        Ok(h.finalize().into())
    }

    /// Creates and cold-signs a `RoamingIssuerCert` using the cell's cold `root_stamp_sk`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        issuer_cell_id: [u8; 32],
        server_id: u16,
        roam_cert_seq: u32,
        valid_from_month: u16,
        valid_until_month: u16,
        max_roaming_month_units: u32,
        roam_ed25519_pub: [u8; 32],
        root_stamp_sk: &SigningKey,
    ) -> Result<Self, HmnnWireError> {
        let mut cert = Self {
            version: 1,
            issuer_cell_id,
            server_id,
            roam_cert_seq,
            valid_from_month,
            valid_until_month,
            max_roaming_month_units,
            roam_ed25519_pub,
            root_sig: [0u8; 64],
        };
        let digest = cert.digest()?;
        cert.root_sig = root_stamp_sk.sign(&digest).to_bytes();
        Ok(cert)
    }

    /// Strictly verifies field bounds and Ed25519 `root_sig` against `root_stamp_pub`.
    pub fn verify_with_root_key(&self, root_stamp_pub: &[u8; 32]) -> Result<(), HmnnWireError> {
        let digest = self.digest()?;
        if !verify_ed25519_strict(root_stamp_pub, &digest, &self.root_sig) {
            return Err(HmnnWireError::InvalidStamp(
                "invalid RoamingIssuerCert root_sig",
            ));
        }
        Ok(())
    }

    /// Verifies `issuer_cell_id`, `roam_cert_seq`, revocations, month expiration, and `root_sig` against a [`StampTrustPolicy`].
    pub fn verify_with_policy(
        &self,
        policy: &StampTrustPolicy<'_>,
        check_roaming_origin_revocation: bool,
        now_utc_secs: u64,
    ) -> Result<(), HmnnWireError> {
        let digest = self.digest()?;
        if self.issuer_cell_id != policy.cell_id {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingIssuerCert issuer_cell_id mismatch",
            ));
        }
        policy.check_cert_seq_allowed(
            self.server_id,
            self.roam_cert_seq,
            check_roaming_origin_revocation,
        )?;
        let now_month = epoch_month_of_utc_secs(now_utc_secs)?;
        if self.valid_until_month < now_month {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingIssuerCert is expired",
            ));
        }
        policy
            .verify_root_sig_with_overlap(
                &digest,
                &self.root_sig,
                Some(self.valid_until_month),
                now_utc_secs,
            )
            .map_err(|_| HmnnWireError::InvalidStamp("invalid RoamingIssuerCert root_sig"))
    }

    /// Verifies `root_sig` against current `root_stamp_pub` or valid `prev_root_stamp_pub` overlap.
    pub fn verify_with_roster_or_overlap(
        &self,
        root_stamp_pub: &[u8; 32],
        prev_root_stamp_pub: Option<([u8; 32], u16)>,
    ) -> Result<(), HmnnWireError> {
        if self.verify_with_root_key(root_stamp_pub).is_ok() {
            return Ok(());
        }
        if let Some((prev_pub, until_month)) = prev_root_stamp_pub {
            if self.valid_until_month <= until_month {
                return self.verify_with_root_key(&prev_pub);
            }
        }
        Err(HmnnWireError::InvalidStamp(
            "invalid RoamingIssuerCert root_sig",
        ))
    }

    /// Encodes the exact 143-byte wire layout (`79 B` body + `64 B` signature).
    pub fn to_bytes(&self) -> Result<[u8; ROAMING_ISSUER_CERT_LEN], HmnnWireError> {
        let body = self.body_bytes()?;
        let mut out = [0u8; ROAMING_ISSUER_CERT_LEN];
        out[0..79].copy_from_slice(&body);
        out[79..ROAMING_ISSUER_CERT_LEN].copy_from_slice(&self.root_sig);
        Ok(out)
    }

    /// Strictly decodes `143` bytes into `RoamingIssuerCert`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        if bytes.len() != ROAMING_ISSUER_CERT_LEN {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingIssuerCert must be 143 bytes",
            ));
        }
        let mut r = Reader::new(bytes);
        let cert = Self {
            version: r.read_u8()?,
            issuer_cell_id: r.read_fixed::<32>()?,
            server_id: r.read_u16()?,
            roam_cert_seq: r.read_u32()?,
            valid_from_month: r.read_u16()?,
            valid_until_month: r.read_u16()?,
            max_roaming_month_units: r.read_u32()?,
            roam_ed25519_pub: r.read_fixed::<32>()?,
            root_sig: r.read_fixed::<64>()?,
        };
        r.finish()?;
        cert.validate_fields()?;
        Ok(cert)
    }
}

/// Paired quarterly certificate bundle rolled atomically across `Active + Next` slots.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerCertBundle {
    /// 141-byte Ristretto255 blind-stamp `DelegationCert`.
    pub delegation_cert: DelegationCert,
    /// Paired 143-byte Ed25519 `RoamingIssuerCert`.
    pub roaming_cert: RoamingIssuerCert,
}

impl IssuerCertBundle {
    /// Verifies pair matching, `min_cert_seq`, revocations, expiry, and `root_sig` against a [`StampTrustPolicy`].
    pub fn validate_pair_with_policy(
        &self,
        policy: &StampTrustPolicy<'_>,
        now_utc_secs: u64,
    ) -> Result<(), HmnnWireError> {
        self.delegation_cert.validate_fields()?;
        self.roaming_cert.validate_fields()?;
        if self.delegation_cert.issuer_cell_id != self.roaming_cert.issuer_cell_id {
            return Err(HmnnWireError::InvalidStamp(
                "IssuerCertBundle issuer_cell_id mismatch",
            ));
        }
        if self.delegation_cert.server_id != self.roaming_cert.server_id {
            return Err(HmnnWireError::InvalidStamp(
                "IssuerCertBundle server_id mismatch",
            ));
        }
        if self.delegation_cert.valid_from_month != self.roaming_cert.valid_from_month
            || self.delegation_cert.valid_until_month != self.roaming_cert.valid_until_month
        {
            return Err(HmnnWireError::InvalidStamp(
                "IssuerCertBundle validity window mismatch",
            ));
        }
        if self.delegation_cert.issuer_cell_id != policy.cell_id {
            return Err(HmnnWireError::InvalidStamp(
                "IssuerCertBundle issuer_cell_id mismatches policy",
            ));
        }
        policy.check_cert_seq_allowed(
            self.delegation_cert.server_id,
            self.delegation_cert.cert_seq,
            false,
        )?;
        let deleg_digest = self.delegation_cert.digest()?;
        policy
            .verify_root_sig_with_overlap(
                &deleg_digest,
                &self.delegation_cert.root_sig,
                Some(self.delegation_cert.valid_until_month),
                now_utc_secs,
            )
            .map_err(|_| HmnnWireError::InvalidStamp("invalid DelegationCert root_sig"))?;
        self.roaming_cert
            .verify_with_policy(policy, false, now_utc_secs)
    }

    /// Validates pairing invariants (`issuer_cell_id`, `server_id`, validity window) and root signatures.
    pub fn validate_pair(
        &self,
        root_stamp_pub: &[u8; 32],
        prev_root_stamp_pub: Option<([u8; 32], u16)>,
    ) -> Result<(), HmnnWireError> {
        self.delegation_cert.validate_fields()?;
        self.roaming_cert.validate_fields()?;
        if self.delegation_cert.issuer_cell_id != self.roaming_cert.issuer_cell_id {
            return Err(HmnnWireError::InvalidStamp(
                "IssuerCertBundle issuer_cell_id mismatch",
            ));
        }
        if self.delegation_cert.server_id != self.roaming_cert.server_id {
            return Err(HmnnWireError::InvalidStamp(
                "IssuerCertBundle server_id mismatch",
            ));
        }
        if self.delegation_cert.valid_from_month != self.roaming_cert.valid_from_month
            || self.delegation_cert.valid_until_month != self.roaming_cert.valid_until_month
        {
            return Err(HmnnWireError::InvalidStamp(
                "IssuerCertBundle validity window mismatch",
            ));
        }
        let check_deleg = if self
            .delegation_cert
            .verify_with_root_key(root_stamp_pub)
            .is_ok()
        {
            Ok(())
        } else if let Some((prev_pub, until_month)) = prev_root_stamp_pub {
            if self.delegation_cert.valid_until_month <= until_month {
                self.delegation_cert.verify_with_root_key(&prev_pub)
            } else {
                Err(HmnnWireError::InvalidStamp(
                    "invalid DelegationCert root_sig",
                ))
            }
        } else {
            Err(HmnnWireError::InvalidStamp(
                "invalid DelegationCert root_sig",
            ))
        };
        check_deleg?;
        self.roaming_cert
            .verify_with_roster_or_overlap(root_stamp_pub, prev_root_stamp_pub)
    }
}

/// Server-pinned offline/failover `RoamingPass` (redeemable exclusively at `target_server_id`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoamingPass {
    /// Wire format version (`1`).
    pub version: u8,
    /// Shared cell identifier (`network_id`).
    #[serde(with = "serde_hex_32")]
    pub cell_id: [u8; 32],
    /// Origin stamp server identifier (`>= 1`).
    pub origin_server_id: u16,
    /// Pinned sibling target stamp server identifier (`>= 1`, `!= origin_server_id`).
    pub target_server_id: u16,
    /// Origin `RoamingIssuerCert.roam_cert_seq` at mint time.
    pub origin_roam_cert_seq: u32,
    /// Random 128-bit Zero-PII pass identifier.
    #[serde(with = "serde_hex_16")]
    pub pass_id: [u8; 16],
    /// Maximum total stamp units redeemable on this pass (`1..=MAX_ROAMING_PASS_UNITS`).
    pub max_units: u32,
    /// Bitmask (`0x01 = POSTAGE`, `0x02 = CREATE`, `0x03 = BOTH`).
    pub allowed_purpose_mask: u8,
    /// First valid UTC `epoch_month`.
    pub valid_from_month: u16,
    /// Last valid UTC `epoch_month` (normally same single calendar month; `+7d` redemption grace).
    pub valid_until_month: u16,
    /// Ephemeral per-pass Ed25519 holder public key held by the client app.
    #[serde(with = "serde_hex_32")]
    pub holder_pub: [u8; 32],
    /// Origin server Ed25519 signature (`roam_ed25519_sk`) over `signing_digest()`.
    #[serde(with = "serde_hex_64")]
    pub origin_sig: [u8; 64],
}

impl RoamingPass {
    /// Validates structural bounds and purpose mask.
    pub fn validate_fields(&self) -> Result<(), HmnnWireError> {
        if self.version != 1 {
            return Err(HmnnWireError::UnsupportedVersion(u16::from(self.version)));
        }
        if self.origin_server_id == 0 || self.target_server_id == 0 {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingPass server IDs must be >= 1",
            ));
        }
        if self.origin_server_id == self.target_server_id {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingPass target_server_id must differ from origin_server_id",
            ));
        }
        if self.max_units == 0 || self.max_units > MAX_ROAMING_PASS_UNITS {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingPass max_units out of 1..=4096 range",
            ));
        }
        if !matches!(
            self.allowed_purpose_mask,
            ROAMING_PURPOSE_POSTAGE | ROAMING_PURPOSE_CREATE | ROAMING_PURPOSE_BOTH
        ) {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingPass invalid allowed_purpose_mask",
            ));
        }
        if self.valid_until_month < self.valid_from_month {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingPass valid_until_month < valid_from_month",
            ));
        }
        Ok(())
    }

    /// Returns `true` iff `purpose` is permitted by `allowed_purpose_mask`.
    pub fn allows_purpose(&self, purpose: StampPurpose) -> bool {
        let bit = match purpose {
            StampPurpose::Postage => ROAMING_PURPOSE_POSTAGE,
            StampPurpose::Create => ROAMING_PURPOSE_CREATE,
        };
        (self.allowed_purpose_mask & bit) != 0
    }

    /// Computes canonical `SHA-256(b"HUMOCO_ROAM_PASS_V1" || body)`.
    pub fn signing_digest(&self) -> Result<[u8; 32], HmnnWireError> {
        self.validate_fields()?;
        let mut h = Sha256::new();
        h.update(HMNN_ROAM_PASS_V1_DOMAIN);
        h.update([self.version]);
        h.update(self.cell_id);
        h.update(self.origin_server_id.to_le_bytes());
        h.update(self.target_server_id.to_le_bytes());
        h.update(self.origin_roam_cert_seq.to_le_bytes());
        h.update(self.pass_id);
        h.update(self.max_units.to_le_bytes());
        h.update([self.allowed_purpose_mask]);
        h.update(self.valid_from_month.to_le_bytes());
        h.update(self.valid_until_month.to_le_bytes());
        h.update(self.holder_pub);
        Ok(h.finalize().into())
    }

    /// Signs a new `RoamingPass` with origin server's hot `roam_sk`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        cell_id: [u8; 32],
        origin_server_id: u16,
        target_server_id: u16,
        origin_roam_cert_seq: u32,
        pass_id: [u8; 16],
        max_units: u32,
        allowed_purpose_mask: u8,
        valid_from_month: u16,
        valid_until_month: u16,
        holder_pub: [u8; 32],
        roam_sk: &SigningKey,
    ) -> Result<Self, HmnnWireError> {
        let mut p = Self {
            version: 1,
            cell_id,
            origin_server_id,
            target_server_id,
            origin_roam_cert_seq,
            pass_id,
            max_units,
            allowed_purpose_mask,
            valid_from_month,
            valid_until_month,
            holder_pub,
            origin_sig: [0u8; 64],
        };
        let digest = p.signing_digest()?;
        p.origin_sig = roam_sk.sign(&digest).to_bytes();
        Ok(p)
    }

    /// Verifies pass validity bounds against `origin_cert` and checks `origin_sig`.
    pub fn verify(&self, origin_cert: &RoamingIssuerCert) -> Result<(), HmnnWireError> {
        origin_cert.validate_fields()?;
        let digest = self.signing_digest()?;
        if self.cell_id != origin_cert.issuer_cell_id {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingPass cell_id mismatches RoamingIssuerCert",
            ));
        }
        if self.origin_server_id != origin_cert.server_id {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingPass origin_server_id mismatches RoamingIssuerCert",
            ));
        }
        if self.origin_roam_cert_seq != origin_cert.roam_cert_seq {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingPass origin_roam_cert_seq mismatches RoamingIssuerCert",
            ));
        }
        if self.valid_from_month < origin_cert.valid_from_month
            || self.valid_until_month > origin_cert.valid_until_month
        {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingPass validity outside RoamingIssuerCert",
            ));
        }
        if !verify_ed25519_strict(&origin_cert.roam_ed25519_pub, &digest, &self.origin_sig) {
            return Err(HmnnWireError::InvalidStamp(
                "invalid RoamingPass origin_sig",
            ));
        }
        Ok(())
    }
}

/// Monotonic client debit receipt signed with ephemeral `holder_sk` in `/v1/stamp/issue`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoamingDebitReceipt {
    /// Pass identifier (`pass_id`).
    #[serde(with = "serde_hex_16")]
    pub pass_id: [u8; 16],
    /// Target stamp server identifier (`>= 1`).
    pub target_server_id: u16,
    /// Strictly monotonic debit sequence (`last_seq + 1`, or `== last_seq` on idempotent retry).
    pub debit_seq: u32,
    /// Monotonic cumulative units spent across this pass (`<= pass.max_units`).
    pub cumulative_spent: u32,
    /// Active `/v1/stamp/challenge` session identifier binding this debit to one stamp call.
    #[serde(with = "serde_hex_16")]
    pub session_id: [u8; 16],
    /// Client ephemeral Ed25519 signature (`holder_sk`) over `signing_digest()`.
    #[serde(with = "serde_hex_64")]
    pub holder_sig: [u8; 64],
}

impl RoamingDebitReceipt {
    /// Computes canonical `SHA-256(b"HUMOCO_ROAM_DEBIT_V1" || fields)`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(HMNN_ROAM_DEBIT_V1_DOMAIN);
        h.update(self.pass_id);
        h.update(self.target_server_id.to_le_bytes());
        h.update(self.debit_seq.to_le_bytes());
        h.update(self.cumulative_spent.to_le_bytes());
        h.update(self.session_id);
        h.finalize().into()
    }

    /// Creates and signs a `RoamingDebitReceipt` with the client pass's ephemeral `holder_sk`.
    pub fn create_signed(
        pass_id: [u8; 16],
        target_server_id: u16,
        debit_seq: u32,
        cumulative_spent: u32,
        session_id: [u8; 16],
        holder_sk: &SigningKey,
    ) -> Self {
        let mut rec = Self {
            pass_id,
            target_server_id,
            debit_seq,
            cumulative_spent,
            session_id,
            holder_sig: [0u8; 64],
        };
        rec.holder_sig = holder_sk.sign(&rec.signing_digest()).to_bytes();
        rec
    }

    /// Verifies non-zero sequence and Ed25519 `holder_sig` against `pass.holder_pub`.
    pub fn verify(&self, pass: &RoamingPass) -> Result<(), HmnnWireError> {
        if self.pass_id != pass.pass_id || self.target_server_id != pass.target_server_id {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingDebitReceipt pass/target mismatch",
            ));
        }
        if self.debit_seq == 0 {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingDebitReceipt debit_seq must be >= 1",
            ));
        }
        if self.cumulative_spent > pass.max_units {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingDebitReceipt cumulative_spent exceeds pass.max_units",
            ));
        }
        let digest = self.signing_digest();
        if !verify_ed25519_strict(&pass.holder_pub, &digest, &self.holder_sig) {
            return Err(HmnnWireError::InvalidStamp(
                "invalid RoamingDebitReceipt holder_sig",
            ));
        }
        Ok(())
    }
}

/// Immediate void receipt signed by target server #2 allowing #1 to release escrow early.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoamingPassVoidReceipt {
    /// Shared cell identifier (`network_id`).
    #[serde(with = "serde_hex_32")]
    pub cell_id: [u8; 32],
    /// Origin stamp server identifier (`>= 1`).
    pub origin_server_id: u16,
    /// Voided pass identifier (`pass_id`).
    #[serde(with = "serde_hex_16")]
    pub pass_id: [u8; 16],
    /// Target stamp server identifier (`>= 1`).
    pub target_server_id: u16,
    /// Final cumulative units already spent on `pass_id` prior to permanent void tombstoning.
    pub final_cumulative_spent: u32,
    /// Unix UTC timestamp of tombstoning on target server #2.
    pub voided_at_utc: u64,
    /// Target server Ed25519 signature (`target_roam_sk`) over `signing_digest()`.
    #[serde(with = "serde_hex_64")]
    pub target_sig: [u8; 64],
}

impl RoamingPassVoidReceipt {
    /// Computes canonical `SHA-256(b"HUMOCO_ROAM_VOID_V1" || fields)`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(HMNN_ROAM_VOID_V1_DOMAIN);
        h.update(self.cell_id);
        h.update(self.origin_server_id.to_le_bytes());
        h.update(self.pass_id);
        h.update(self.target_server_id.to_le_bytes());
        h.update(self.final_cumulative_spent.to_le_bytes());
        h.update(self.voided_at_utc.to_le_bytes());
        h.finalize().into()
    }

    /// Creates and signs a `RoamingPassVoidReceipt` using target server #2's `roam_sk`.
    pub fn create_signed(
        cell_id: [u8; 32],
        origin_server_id: u16,
        pass_id: [u8; 16],
        target_server_id: u16,
        final_cumulative_spent: u32,
        voided_at_utc: u64,
        target_roam_sk: &SigningKey,
    ) -> Self {
        let mut r = Self {
            cell_id,
            origin_server_id,
            pass_id,
            target_server_id,
            final_cumulative_spent,
            voided_at_utc,
            target_sig: [0u8; 64],
        };
        r.target_sig = target_roam_sk.sign(&r.signing_digest()).to_bytes();
        r
    }

    /// Verifies this void receipt against `target_roam_cert`.
    pub fn verify(&self, target_roam_cert: &RoamingIssuerCert) -> Result<(), HmnnWireError> {
        target_roam_cert.validate_fields()?;
        if self.cell_id != target_roam_cert.issuer_cell_id
            || self.target_server_id != target_roam_cert.server_id
        {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingPassVoidReceipt mismatches target RoamingIssuerCert",
            ));
        }
        let digest = self.signing_digest();
        if !verify_ed25519_strict(
            &target_roam_cert.roam_ed25519_pub,
            &digest,
            &self.target_sig,
        ) {
            return Err(HmnnWireError::InvalidStamp(
                "invalid RoamingPassVoidReceipt target_sig",
            ));
        }
        Ok(())
    }
}

/// Cryptographic B2B settlement proof bundle proving #2 issued stamps for #1's pass (`~360 B`/pass).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoamingSettlementProof {
    /// Origin server #1's cold-signed `RoamingIssuerCert`.
    pub origin_roam_cert: RoamingIssuerCert,
    /// Server #1's signed `RoamingPass` authorizing up to `max_units` on server #2.
    pub pass: RoamingPass,
    /// Highest client-signed monotonic `RoamingDebitReceipt` collected by server #2.
    pub final_debit: RoamingDebitReceipt,
}

impl RoamingSettlementProof {
    /// End-to-end cryptographic verification (`root_stamp_pub` -> `origin_roam_cert` -> `pass` -> `final_debit`).
    pub fn verify(
        &self,
        root_stamp_pub: &[u8; 32],
        prev_root_stamp_pub: Option<([u8; 32], u16)>,
    ) -> Result<(), HmnnWireError> {
        self.origin_roam_cert
            .verify_with_roster_or_overlap(root_stamp_pub, prev_root_stamp_pub)?;
        self.pass.verify(&self.origin_roam_cert)?;
        self.final_debit.verify(&self.pass)?;
        if self.final_debit.cumulative_spent == 0 {
            return Err(HmnnWireError::InvalidStamp(
                "RoamingSettlementProof requires cumulative_spent > 0",
            ));
        }
        Ok(())
    }
}

/// Public issuer directory entry inside a cold-signed [`OnboardingManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingIssuerEntry {
    /// Unique `DelegationCert.server_id` (`>= 1`).
    pub server_id: u16,
    /// Public stamp issuer HTTPS base URL (`/v1/stamp/*`).
    pub issuer_url: String,
    /// Optional member top-up HTTPS URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topup_url: Option<String>,
    /// Optional new-member registration HTTPS URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register_url: Option<String>,
}

/// Cold-signed cell onboarding manifest (`GET /v1/onboarding`) protecting clients against lock-node phishing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingManifest {
    /// Format version (`1`).
    pub version: u8,
    /// Cell `network_id`.
    #[serde(with = "serde_hex_32")]
    pub network_id: [u8; 32],
    /// Monotonic manifest sequence number.
    pub manifest_seq: u64,
    /// Unix UTC issuance timestamp.
    pub issued_at: u64,
    /// Cell operating tier (`0 = Typ A`, `1 = Typ B`, `2 = Typ C`).
    pub cell_tier: u8,
    /// Short plain-language cell description (`<= 256` UTF-8 bytes).
    pub description: String,
    /// Authorized blind stamp issuers (`<= 64`, sorted ascending by `server_id >= 1`).
    pub stamp_issuers: Vec<OnboardingIssuerEntry>,
    /// Cold `root_stamp_sk` Ed25519 signature over `signing_digest()`.
    #[serde(with = "serde_hex_64")]
    pub root_sig: [u8; 64],
}

impl OnboardingManifest {
    /// Validates manifest fields, issuer URLs, and strictly ascending `server_id >= 1`.
    pub fn validate_body(&self) -> Result<(), HmnnWireError> {
        if self.version != 1 {
            return Err(HmnnWireError::UnsupportedVersion(u16::from(self.version)));
        }
        if self.cell_tier > 2 {
            return Err(HmnnWireError::InvalidDirectory(
                "OnboardingManifest cell_tier must be 0, 1, or 2",
            ));
        }
        if self.description.len() > 256 || self.description.bytes().any(|b| b < 0x20) {
            return Err(HmnnWireError::InvalidString);
        }
        if self.stamp_issuers.len() > 64 {
            return Err(HmnnWireError::InvalidDirectory(
                "OnboardingManifest stamp_issuers exceeds 64",
            ));
        }
        let mut seen = BTreeSet::new();
        for (idx, e) in self.stamp_issuers.iter().enumerate() {
            if e.server_id == 0 {
                return Err(HmnnWireError::InvalidDirectory(
                    "OnboardingManifest server_id must be >= 1",
                ));
            }
            if idx > 0 && e.server_id <= self.stamp_issuers[idx - 1].server_id {
                return Err(HmnnWireError::InvalidDirectory(
                    "OnboardingManifest stamp_issuers must be strictly sorted by server_id",
                ));
            }
            if !seen.insert(e.server_id) {
                return Err(HmnnWireError::InvalidDirectory(
                    "OnboardingManifest duplicate server_id",
                ));
            }
            validate_operator_url(&e.issuer_url)?;
            if let Some(u) = &e.topup_url {
                validate_operator_url(u)?;
            }
            if let Some(u) = &e.register_url {
                validate_operator_url(u)?;
            }
        }
        Ok(())
    }

    /// Computes canonical `SHA-256(b"HUMOCO_ONBOARDING_V1" || body)`.
    pub fn signing_digest(&self) -> Result<[u8; 32], HmnnWireError> {
        self.validate_body()?;
        let mut w = Writer::with_capacity(256);
        w.write_u8(self.version);
        w.write_fixed(&self.network_id);
        w.write_u64(self.manifest_seq);
        w.write_u64(self.issued_at);
        w.write_u8(self.cell_tier);
        w.write_str(&self.description)?;
        w.write_u8(self.stamp_issuers.len() as u8);
        for e in &self.stamp_issuers {
            w.write_u16(e.server_id);
            w.write_str(&e.issuer_url)?;
            match &e.topup_url {
                Some(u) => {
                    w.write_u8(1);
                    w.write_str(u)?;
                }
                None => w.write_u8(0),
            }
            match &e.register_url {
                Some(u) => {
                    w.write_u8(1);
                    w.write_str(u)?;
                }
                None => w.write_u8(0),
            }
        }
        let mut h = Sha256::new();
        h.update(HMNN_ONBOARDING_V1_DOMAIN);
        h.update(w.into_vec());
        Ok(h.finalize().into())
    }

    /// Creates and cold-signs an `OnboardingManifest` with `root_stamp_sk`.
    pub fn create_signed(
        network_id: [u8; 32],
        manifest_seq: u64,
        issued_at: u64,
        cell_tier: u8,
        description: String,
        stamp_issuers: Vec<OnboardingIssuerEntry>,
        root_stamp_sk: &SigningKey,
    ) -> Result<Self, HmnnWireError> {
        let mut m = Self {
            version: 1,
            network_id,
            manifest_seq,
            issued_at,
            cell_tier,
            description,
            stamp_issuers,
            root_sig: [0u8; 64],
        };
        let digest = m.signing_digest()?;
        m.root_sig = root_stamp_sk.sign(&digest).to_bytes();
        Ok(m)
    }

    /// Verifies `OnboardingManifest` body, `network_id`, `issued_at <= now + 15m`, and cold `root_sig`
    /// against `policy` (checking `now_month <= until_month` on `prev_root_stamp_pub` overlap).
    pub fn verify(
        &self,
        policy: &StampTrustPolicy<'_>,
        now_utc_secs: u64,
    ) -> Result<(), HmnnWireError> {
        let digest = self.signing_digest()?;
        if self.network_id != policy.cell_id {
            return Err(HmnnWireError::InvalidDirectory(
                "OnboardingManifest network_id mismatches policy",
            ));
        }
        if self.issued_at > now_utc_secs.saturating_add(LIVE_CLOCK_SKEW_SECS) {
            return Err(HmnnWireError::InvalidDirectory(
                "OnboardingManifest issued_at exceeds current UTC + 15m skew",
            ));
        }
        policy.verify_root_sig_with_overlap(&digest, &self.root_sig, None, now_utc_secs)
    }
}

/// Serde helper encoding `[u8; 16]` as 32-char lowercase hex.
pub mod serde_hex_16 {
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serializes `[u8; 16]` as 32-char lowercase hex.
    pub fn serialize<S: Serializer>(val: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(val))
    }

    /// Deserializes a 32-char hex string into `[u8; 16]`.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        let raw = String::deserialize(d)?;
        let decoded = hex::decode(raw.trim()).map_err(serde::de::Error::custom)?;
        let arr: [u8; 16] = decoded
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 16 bytes (32 hex chars)"))?;
        Ok(arr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roaming_cert_bundle_pass_debit_void_and_settlement_roundtrip() {
        let root_sk = SigningKey::from_bytes(&[0x11; 32]);
        let root_pub = root_sk.verifying_key().to_bytes();
        let roam1_sk = SigningKey::from_bytes(&[0x21; 32]);
        let roam2_sk = SigningKey::from_bytes(&[0x22; 32]);
        let holder_sk = SigningKey::from_bytes(&[0x31; 32]);
        let cell_id = [0xAA; 32];

        let deleg_pub = curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT
            .compress()
            .to_bytes();
        let deleg =
            DelegationCert::create_signed(cell_id, 1, 10, 84, 86, 2_500, deleg_pub, &root_sk)
                .unwrap();
        let roam1 = RoamingIssuerCert::create_signed(
            cell_id,
            1,
            10,
            84,
            86,
            10_000,
            roam1_sk.verifying_key().to_bytes(),
            &root_sk,
        )
        .unwrap();
        let roam2 = RoamingIssuerCert::create_signed(
            cell_id,
            2,
            10,
            84,
            86,
            10_000,
            roam2_sk.verifying_key().to_bytes(),
            &root_sk,
        )
        .unwrap();

        let encoded = roam1.to_bytes().unwrap();
        assert_eq!(encoded.len(), ROAMING_ISSUER_CERT_LEN);
        assert_eq!(RoamingIssuerCert::from_bytes(&encoded).unwrap(), roam1);

        let bundle = IssuerCertBundle {
            delegation_cert: deleg,
            roaming_cert: roam1.clone(),
        };
        bundle.validate_pair(&root_pub, None).unwrap();

        let mut bad_bundle = bundle.clone();
        bad_bundle.roaming_cert.server_id = 2;
        assert_eq!(
            bad_bundle.validate_pair(&root_pub, None),
            Err(HmnnWireError::InvalidStamp(
                "IssuerCertBundle server_id mismatch"
            ))
        );

        let pass = RoamingPass::create_signed(
            cell_id,
            1,
            2,
            10,
            [0x55; 16],
            512,
            ROAMING_PURPOSE_BOTH,
            84,
            84,
            holder_sk.verifying_key().to_bytes(),
            &roam1_sk,
        )
        .unwrap();
        pass.verify(&roam1).unwrap();

        let debit =
            RoamingDebitReceipt::create_signed(pass.pass_id, 2, 1, 128, [0x66; 16], &holder_sk);
        debit.verify(&pass).unwrap();

        let settlement = RoamingSettlementProof {
            origin_roam_cert: roam1,
            pass: pass.clone(),
            final_debit: debit,
        };
        settlement.verify(&root_pub, None).unwrap();

        let void_rec = RoamingPassVoidReceipt::create_signed(
            cell_id,
            1,
            pass.pass_id,
            2,
            128,
            1_800_000_000,
            &roam2_sk,
        );
        void_rec.verify(&roam2).unwrap();
    }

    #[test]
    fn roaming_pass_verify_rejects_mismatched_cert_bounds_and_forged_sig() {
        let root_sk = SigningKey::from_bytes(&[10; 32]);
        let roam_sk = SigningKey::from_bytes(&[11; 32]);
        let holder_sk = SigningKey::from_bytes(&[12; 32]);
        let cell_id = [0xAA; 32];
        let roam_cert = RoamingIssuerCert::create_signed(
            cell_id,
            1,
            5,
            84,
            86,
            10_000,
            roam_sk.verifying_key().to_bytes(),
            &root_sk,
        )
        .unwrap();
        let valid_pass = RoamingPass::create_signed(
            cell_id,
            1,
            2,
            5,
            [0x33; 16],
            256,
            ROAMING_PURPOSE_BOTH,
            84,
            86,
            holder_sk.verifying_key().to_bytes(),
            &roam_sk,
        )
        .unwrap();
        valid_pass.verify(&roam_cert).unwrap();

        let mut wrong_cell = valid_pass.clone();
        wrong_cell.cell_id = [0xBB; 32];
        assert_eq!(
            wrong_cell.verify(&roam_cert),
            Err(HmnnWireError::InvalidStamp(
                "RoamingPass cell_id mismatches RoamingIssuerCert"
            ))
        );

        let mut wrong_srv = valid_pass.clone();
        wrong_srv.origin_server_id = 3;
        assert_eq!(
            wrong_srv.verify(&roam_cert),
            Err(HmnnWireError::InvalidStamp(
                "RoamingPass origin_server_id mismatches RoamingIssuerCert"
            ))
        );

        let mut wrong_seq = valid_pass.clone();
        wrong_seq.origin_roam_cert_seq = 6;
        assert_eq!(
            wrong_seq.verify(&roam_cert),
            Err(HmnnWireError::InvalidStamp(
                "RoamingPass origin_roam_cert_seq mismatches RoamingIssuerCert"
            ))
        );

        let mut early = valid_pass.clone();
        early.valid_from_month = 83;
        assert_eq!(
            early.verify(&roam_cert),
            Err(HmnnWireError::InvalidStamp(
                "RoamingPass validity outside RoamingIssuerCert"
            ))
        );

        let mut late = valid_pass.clone();
        late.valid_until_month = 87;
        assert_eq!(
            late.verify(&roam_cert),
            Err(HmnnWireError::InvalidStamp(
                "RoamingPass validity outside RoamingIssuerCert"
            ))
        );

        let mut bad_sig = valid_pass;
        bad_sig.origin_sig[0] ^= 0xFF;
        assert_eq!(
            bad_sig.verify(&roam_cert),
            Err(HmnnWireError::InvalidStamp(
                "invalid RoamingPass origin_sig"
            ))
        );
    }
}
