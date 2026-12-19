//! 3-step `EpochFrozenSnapshot`, 256-bucket `8 KB` anti-entropy digests, and `VmRollbackStamp` (`SPEC.md` §7.1–§7.2).

use crate::hmnn::codec::{Reader, Writer};
use crate::hmnn::constants::{
    HMNN_SNAPSHOT_V1_DOMAIN, HMNN_VM_STAMP_V1_DOMAIN, MAX_SNAPSHOT_ACCOUNTING_ENTRIES,
    MAX_SNAPSHOT_BYTES, SNAPSHOT_BUCKET_COUNT,
};
use crate::hmnn::error::HmnnWireError;
use crate::hmnn::governance::{HotKeyRevocation, RosterCheckpoint};
use crate::hmnn::quorum::QuorumSigBundle;
use crate::{decode_quarter, serde_hex_32, serde_hex_64, verify_ed25519_strict};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// External VM-rollback stamp embedded in `POST /v1/peer/pulse` and `DeltaPageResponse` (`SPEC.md` §7.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmRollbackStamp {
    /// Active snapshot epoch index.
    pub epoch_id: u32,
    /// Monotonic local `INGRESS_LOG` write sequence.
    pub write_seq: u64,
    /// SHA-256 fingerprint of `(epoch_id, write_seq, count, sha256_xor_fingerprint)`.
    #[serde(with = "serde_hex_32")]
    pub signing_state_hash: [u8; 32],
    /// Self-signed Ed25519 signature over `(network_id, lock_pub, epoch_id, write_seq, signing_state_hash)`.
    #[serde(with = "serde_hex_64")]
    pub sig: [u8; 64],
}

impl VmRollbackStamp {
    /// Computes `SHA-256(b"HUMOCO_HMNN_VM_STAMP_V1\0" || network_id || lock_pub || epoch_le || write_seq_le || signing_state_hash)`.
    pub fn compute_digest(
        network_id: &[u8; 32],
        lock_pub: &[u8; 32],
        epoch_id: u32,
        write_seq: u64,
        signing_state_hash: &[u8; 32],
    ) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(HMNN_VM_STAMP_V1_DOMAIN);
        h.update(network_id);
        h.update(lock_pub);
        h.update(epoch_id.to_le_bytes());
        h.update(write_seq.to_le_bytes());
        h.update(signing_state_hash);
        h.finalize().into()
    }

    /// Creates a self-signed `VmRollbackStamp` using the node's hot `lock_sk`.
    pub fn sign_with_key(
        network_id: &[u8; 32],
        epoch_id: u32,
        write_seq: u64,
        signing_state_hash: [u8; 32],
        lock_sk: &SigningKey,
    ) -> Self {
        let lock_pub = lock_sk.verifying_key().to_bytes();
        let digest = Self::compute_digest(
            network_id,
            &lock_pub,
            epoch_id,
            write_seq,
            &signing_state_hash,
        );
        Self {
            epoch_id,
            write_seq,
            signing_state_hash,
            sig: lock_sk.sign(&digest).to_bytes(),
        }
    }

    /// Strictly verifies this `VmRollbackStamp` against `(network_id, lock_pub)`.
    pub fn verify(&self, network_id: &[u8; 32], lock_pub: &[u8; 32]) -> bool {
        let digest = Self::compute_digest(
            network_id,
            lock_pub,
            self.epoch_id,
            self.write_seq,
            &self.signing_state_hash,
        );
        verify_ed25519_strict(lock_pub, &digest, &self.sig)
    }

    /// Encodes `4 + 8 + 32 + 64 = 108` bytes.
    pub fn encode_into(&self, writer: &mut Writer) {
        writer.write_u32(self.epoch_id);
        writer.write_u64(self.write_seq);
        writer.write_fixed(&self.signing_state_hash);
        writer.write_fixed(&self.sig);
    }

    /// Decodes 108 bytes from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        Ok(Self {
            epoch_id: reader.read_u32()?,
            write_seq: reader.read_u64()?,
            signing_state_hash: reader.read_fixed::<32>()?,
            sig: reader.read_fixed::<64>()?,
        })
    }
}

/// Deterministic slot record projection hashed into `bucket_digest[b]` (`SPEC.md` §7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotSlotDigestInput {
    /// First byte of `anchor_id` (`0x00..=0xFF` bucket key).
    pub bucket: u8,
    /// Full 32-byte `anchor_id` bound into the bucket digest (`PROTO-F1` / `NODE-ENG-F9`).
    pub anchor_id: [u8; 32],
    /// Canonical 32-byte slot identifier.
    pub slot: [u8; 32],
    /// Slot state tag (`0 = FirstWrite`, `1 = Conflict`, `2 = Finalized`, `3 = DualQcLocked`).
    pub state_tag: u8,
    /// Stored `branch_allowance` (`0..=255`).
    pub branch_allowance: u8,
    /// Stored `path_split_count` (`0..=MAX_SPLITS_PER_PATH`).
    pub path_split_count: u8,
    /// Primary `entry_hash` (`min_entry` when `Conflict`).
    pub entry_a_hash: [u8; 32],
    /// Secondary `entry_hash` iff `Conflict` or `DualQcLocked`.
    pub entry_b_hash: Option<[u8; 32]>,
    /// `true` iff a `CommitQc` is stored for this slot.
    pub has_qc: bool,
}

/// Compact, Zero-PII stamp attribution stored on committed slots (`WP-2.5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum SlotStampOrigin {
    /// Unstamped entry (`depth 1..=6` covered by parent `branch_allowance`).
    #[default]
    None,
    /// Stamped by an issuer belonging to this home cell (`server_id >= 1`).
    OwnServer(u16),
    /// Stamped via foreign partner cell `POSTAGE` (`cell_id`, `weight_class >= 64`).
    ForeignCell {
        /// Partner issuing cell identifier (`network_id`).
        #[serde(with = "serde_hex_32")]
        cell_id: [u8; 32],
        /// `true` iff `weight_class` was `64` or `128` (large bundle / spam indicator).
        postage_is_large: bool,
    },
}

impl SlotStampOrigin {
    /// Encodes canonical `SlotStampOrigin` (`1`, `3`, or `34` bytes), rejecting `OwnServer(0)`.
    pub fn encode_into(&self, writer: &mut Writer) -> Result<(), HmnnWireError> {
        match self {
            Self::None => writer.write_u8(0),
            Self::OwnServer(sid) => {
                if *sid == 0 {
                    return Err(HmnnWireError::InvalidBatch(
                        "OwnServer origin server_id must be >= 1",
                    ));
                }
                writer.write_u8(1);
                writer.write_u16(*sid);
            }
            Self::ForeignCell {
                cell_id,
                postage_is_large,
            } => {
                writer.write_u8(2);
                writer.write_fixed(cell_id);
                writer.write_u8(u8::from(*postage_is_large));
            }
        }
        Ok(())
    }

    /// Decodes canonical `SlotStampOrigin` from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        match reader.read_u8()? {
            0 => Ok(Self::None),
            1 => {
                let sid = reader.read_u16()?;
                if sid == 0 {
                    return Err(HmnnWireError::InvalidBatch(
                        "OwnServer origin server_id must be >= 1",
                    ));
                }
                Ok(Self::OwnServer(sid))
            }
            2 => {
                let cell_id = reader.read_fixed::<32>()?;
                let postage_is_large = reader.read_bool_u8()?;
                Ok(Self::ForeignCell {
                    cell_id,
                    postage_is_large,
                })
            }
            other => Err(HmnnWireError::InvalidTag(other)),
        }
    }

    /// Hashes this origin deterministically into `Sha256`.
    pub fn hash_into(&self, h: &mut Sha256) {
        match self {
            Self::None => h.update([0u8]),
            Self::OwnServer(sid) => {
                h.update([1u8]);
                h.update(sid.to_le_bytes());
            }
            Self::ForeignCell {
                cell_id,
                postage_is_large,
            } => {
                h.update([2u8]);
                h.update(cell_id);
                h.update([u8::from(*postage_is_large)]);
            }
        }
    }
}

/// Per-server own-cell accounting summary committed into [`EpochFrozenSnapshot`] (`WP-2.5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerEpochAccounting {
    /// Issuing server ID (`>= 1`, sorted ascending).
    pub server_id: u16,
    /// Number of finalized `depth == 0` anchors created via this server.
    pub depth0_count: u64,
    /// Exact `T(q)` weight units stamped on lock nodes (`CREATE` + `POSTAGE`).
    pub tq_units: u64,
    /// Quarter-accurate storage liability (`(initial_allowance + 1) * delta_q` for `depth == 0`, `delta_q` for paid `depth >= 1`).
    pub entry_quarters: u64,
}

impl ServerEpochAccounting {
    /// Encodes `2 + 8 + 8 + 8 = 26` bytes (`server_id >= 1`).
    pub fn encode_into(&self, writer: &mut Writer) -> Result<(), HmnnWireError> {
        if self.server_id == 0 {
            return Err(HmnnWireError::InvalidBatch(
                "ServerEpochAccounting server_id must be >= 1",
            ));
        }
        writer.write_u16(self.server_id);
        writer.write_u64(self.depth0_count);
        writer.write_u64(self.tq_units);
        writer.write_u64(self.entry_quarters);
        Ok(())
    }

    /// Decodes `26` bytes from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        let server_id = reader.read_u16()?;
        if server_id == 0 {
            return Err(HmnnWireError::InvalidBatch(
                "ServerEpochAccounting server_id must be >= 1",
            ));
        }
        Ok(Self {
            server_id,
            depth0_count: reader.read_u64()?,
            tq_units: reader.read_u64()?,
            entry_quarters: reader.read_u64()?,
        })
    }
}

/// Per-partner-cell foreign postage summary committed into [`EpochFrozenSnapshot`] (`WP-2.5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignCellEpochAccounting {
    /// Partner issuing cell identifier (`network_id`, sorted ascending).
    #[serde(with = "serde_hex_32")]
    pub issuer_cell_id: [u8; 32],
    /// Total finalized `M == 0` foreign-postage slots stored in this epoch.
    pub entry_count: u64,
    /// Exact `T(q)` weight units received (`matches GCRA`).
    pub tq_units: u64,
    /// Exact entry-quarters received (`sum(retain_until_quarter - snapshot_quarter).max(1)`).
    pub entry_quarters: u64,
    /// Everyday small postage entries (`4` / `16` weight class).
    pub postage_small_entries: u64,
    /// Large postage entries (`64` / `128` weight class).
    pub postage_large_entries: u64,
}

impl ForeignCellEpochAccounting {
    /// Encodes `32 + 8*5 = 72` bytes.
    pub fn encode_into(&self, writer: &mut Writer) {
        writer.write_fixed(&self.issuer_cell_id);
        writer.write_u64(self.entry_count);
        writer.write_u64(self.tq_units);
        writer.write_u64(self.entry_quarters);
        writer.write_u64(self.postage_small_entries);
        writer.write_u64(self.postage_large_entries);
    }

    /// Decodes `72` bytes from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        Ok(Self {
            issuer_cell_id: reader.read_fixed::<32>()?,
            entry_count: reader.read_u64()?,
            tq_units: reader.read_u64()?,
            entry_quarters: reader.read_u64()?,
            postage_small_entries: reader.read_u64()?,
            postage_large_entries: reader.read_u64()?,
        })
    }
}

/// Deterministic finalized depth-0 / postage accounting item hashed into `accounting_digest` (`SPEC.md` §7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountingDigestItem {
    /// Canonical slot identifier (for deterministic sorting).
    pub slot: [u8; 32],
    /// `depth == 0` flag (`true` for initial creation, `false` for postage spend).
    pub is_depth_zero: bool,
    /// Initial allowance (`127` or `255`) at `depth == 0`, else `0`.
    pub initial_allowance: u8,
    /// Required postage / creation weight accounted at commit.
    pub weight_units: u16,
    /// Stamp attribution (`None`, `OwnServer(id)`, or `ForeignCell`).
    pub stamp_origin: SlotStampOrigin,
}

/// Computes the 256 bucket digests (`8 KiB`), `locks_digest`, `accounting_digest`, and `snapshot_root` (`SPEC.md` §7.1).
pub fn compute_snapshot_digests(
    network_id: &[u8; 32],
    epoch_id: u32,
    slots: &[SnapshotSlotDigestInput],
    accounting_items: &[AccountingDigestItem],
) -> (
    [[u8; 32]; SNAPSHOT_BUCKET_COUNT],
    [u8; 32],
    [u8; 32],
    [u8; 32],
) {
    let mut bucketed: Vec<Vec<&SnapshotSlotDigestInput>> = vec![Vec::new(); SNAPSHOT_BUCKET_COUNT];
    for s in slots {
        bucketed[usize::from(s.bucket)].push(s);
    }

    let mut bucket_digests = [[0u8; 32]; SNAPSHOT_BUCKET_COUNT];
    let epoch_le = epoch_id.to_le_bytes();
    for (b, items) in bucketed.iter_mut().enumerate() {
        items.sort_by(|a, c| (a.slot, a.entry_a_hash).cmp(&(c.slot, c.entry_a_hash)));
        let mut h = Sha256::new();
        h.update(HMNN_SNAPSHOT_V1_DOMAIN);
        h.update([0x01]);
        h.update(epoch_le);
        h.update([b as u8]);
        for rec in items.iter() {
            h.update(rec.anchor_id);
            h.update(rec.slot);
            h.update([rec.state_tag]);
            h.update([rec.branch_allowance]);
            h.update([rec.path_split_count]);
            h.update(rec.entry_a_hash);
            if let Some(eb) = rec.entry_b_hash {
                h.update([1u8]);
                h.update(eb);
            } else {
                h.update([0u8]);
            }
            h.update([u8::from(rec.has_qc)]);
        }
        bucket_digests[b] = h.finalize().into();
    }

    let mut locks_h = Sha256::new();
    locks_h.update(HMNN_SNAPSHOT_V1_DOMAIN);
    locks_h.update([0x02]);
    locks_h.update(epoch_le);
    for bd in &bucket_digests {
        locks_h.update(bd);
    }
    let locks_digest: [u8; 32] = locks_h.finalize().into();

    let mut sorted_acc: Vec<&AccountingDigestItem> = accounting_items.iter().collect();
    sorted_acc.sort_by_key(|x| x.slot);
    let mut acc_h = Sha256::new();
    acc_h.update(HMNN_SNAPSHOT_V1_DOMAIN);
    acc_h.update([0x04]);
    acc_h.update(epoch_le);
    for item in sorted_acc {
        acc_h.update(item.slot);
        acc_h.update([u8::from(item.is_depth_zero)]);
        acc_h.update([item.initial_allowance]);
        acc_h.update(item.weight_units.to_le_bytes());
        item.stamp_origin.hash_into(&mut acc_h);
    }
    let accounting_digest: [u8; 32] = acc_h.finalize().into();

    let snapshot_root =
        compute_snapshot_root(network_id, epoch_id, &locks_digest, &accounting_digest);
    (
        bucket_digests,
        locks_digest,
        accounting_digest,
        snapshot_root,
    )
}

/// Computes `snapshot_root = SHA-256(b"HUMOCO_HMNN_SNAP_V1" || 0x05 || network_id || epoch_le || locks_digest || accounting_digest)`.
pub fn compute_snapshot_root(
    network_id: &[u8; 32],
    epoch_id: u32,
    locks_digest: &[u8; 32],
    accounting_digest: &[u8; 32],
) -> [u8; 32] {
    let mut root_h = Sha256::new();
    root_h.update(HMNN_SNAPSHOT_V1_DOMAIN);
    root_h.update([0x05]);
    root_h.update(network_id);
    root_h.update(epoch_id.to_le_bytes());
    root_h.update(locks_digest);
    root_h.update(accounting_digest);
    root_h.finalize().into()
}

/// Signed `EpochFrozenSnapshot` checkpoint (`SPEC.md` §7.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochFrozenSnapshot {
    /// Cell `network_id`.
    #[serde(with = "serde_hex_32")]
    pub network_id: [u8; 32],
    /// Frozen snapshot epoch index.
    pub epoch_id: u32,
    /// `RosterCheckpoint` epoch under which `lock_quorum_sigs` is verified.
    pub roster_epoch_id: u32,
    /// Deterministic UTC quarter (`YYYY-QN`) derived from the Step-1 cutover timestamp.
    pub snapshot_quarter: u16,
    /// Digest over all 256 prefix buckets (`locks_digest`).
    #[serde(with = "serde_hex_32")]
    pub locks_digest: [u8; 32],
    /// Digest over finalized `depth == 0` and postage counters (`accounting_digest`).
    #[serde(with = "serde_hex_32")]
    pub accounting_digest: [u8; 32],
    /// Combined root signed by `>= Q(N)` `lock_sk`s.
    #[serde(with = "serde_hex_32")]
    pub snapshot_root: [u8; 32],
    /// Total finalized `depth == 0` entries in this epoch.
    pub finalized_depth0_count: u64,
    /// Total finalized allowance/postage units in this epoch.
    pub finalized_weight_units: u64,
    /// Own-cell per-server totals signed by `>= Q(N)` (sorted ascending by `server_id`).
    #[serde(default)]
    pub own_server_totals: Vec<ServerEpochAccounting>,
    /// Foreign-partner-cell totals signed by `>= Q(N)` (sorted ascending by `issuer_cell_id`).
    #[serde(default)]
    pub foreign_cell_totals: Vec<ForeignCellEpochAccounting>,
    /// `>= Q(N)` `lock_pub` signatures over `signing_digest()`.
    pub lock_quorum_sigs: QuorumSigBundle,
}

impl EpochFrozenSnapshot {
    /// Computes the full snapshot quorum signing digest covering `snapshot_root` plus metadata and accounting totals.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(HMNN_SNAPSHOT_V1_DOMAIN);
        h.update([0x06]);
        h.update(self.snapshot_root);
        h.update(self.roster_epoch_id.to_le_bytes());
        h.update(self.snapshot_quarter.to_le_bytes());
        h.update(self.finalized_depth0_count.to_le_bytes());
        h.update(self.finalized_weight_units.to_le_bytes());
        h.update((self.own_server_totals.len() as u32).to_le_bytes());
        for s in &self.own_server_totals {
            h.update(s.server_id.to_le_bytes());
            h.update(s.depth0_count.to_le_bytes());
            h.update(s.tq_units.to_le_bytes());
            h.update(s.entry_quarters.to_le_bytes());
        }
        h.update((self.foreign_cell_totals.len() as u32).to_le_bytes());
        for f in &self.foreign_cell_totals {
            h.update(f.issuer_cell_id);
            h.update(f.entry_count.to_le_bytes());
            h.update(f.tq_units.to_le_bytes());
            h.update(f.entry_quarters.to_le_bytes());
            h.update(f.postage_small_entries.to_le_bytes());
            h.update(f.postage_large_entries.to_le_bytes());
        }
        h.finalize().into()
    }

    fn validate_body(&self) -> Result<(), HmnnWireError> {
        decode_quarter(self.snapshot_quarter)
            .map_err(|_| HmnnWireError::InvalidRetention("invalid snapshot_quarter"))?;
        let total_entries = self
            .own_server_totals
            .len()
            .saturating_add(self.foreign_cell_totals.len());
        if total_entries > MAX_SNAPSHOT_ACCOUNTING_ENTRIES {
            return Err(HmnnWireError::InvalidQuorumBundle(
                "EpochFrozenSnapshot accounting entries exceed 1024",
            ));
        }
        for (i, s) in self.own_server_totals.iter().enumerate() {
            if s.server_id == 0 || (i > 0 && s.server_id <= self.own_server_totals[i - 1].server_id)
            {
                return Err(HmnnWireError::InvalidQuorumBundle(
                    "EpochFrozenSnapshot own_server_totals invalid or unsorted",
                ));
            }
        }
        for (i, f) in self.foreign_cell_totals.iter().enumerate() {
            if i > 0 && f.issuer_cell_id <= self.foreign_cell_totals[i - 1].issuer_cell_id {
                return Err(HmnnWireError::InvalidQuorumBundle(
                    "EpochFrozenSnapshot foreign_cell_totals must be strictly sorted",
                ));
            }
        }
        let expected_root = compute_snapshot_root(
            &self.network_id,
            self.epoch_id,
            &self.locks_digest,
            &self.accounting_digest,
        );
        if self.snapshot_root != expected_root {
            return Err(HmnnWireError::InvalidQuorumBundle(
                "EpochFrozenSnapshot snapshot_root mismatch",
            ));
        }
        Ok(())
    }

    /// Validates accounting vector bounds/sorting, `snapshot_quarter`, `snapshot_root` derivation,
    /// and `>= Q(N)` non-revoked signatures against `roster` and `hot_key_revocations`.
    pub fn verify_against_roster(
        &self,
        roster: &RosterCheckpoint,
        hot_key_revocations: &[HotKeyRevocation],
    ) -> Result<usize, HmnnWireError> {
        if self.network_id != roster.network_id || self.roster_epoch_id != roster.epoch_id {
            return Err(HmnnWireError::InvalidQuorumBundle(
                "EpochFrozenSnapshot network_id or roster_epoch_id mismatch",
            ));
        }
        self.validate_body()?;
        let excluded: Vec<[u8; 32]> = hot_key_revocations
            .iter()
            .filter(|rev| {
                rev.network_id == roster.network_id
                    && rev.epoch_id == roster.epoch_id
                    && rev.verify(roster).is_ok()
            })
            .map(|rev| rev.old_lock_pub)
            .collect();
        let digest = self.signing_digest();
        self.lock_quorum_sigs
            .verify_excluding(&roster.lock_pubkeys(), &digest, &excluded)
    }

    /// Validates accounting vector bounds/sorting, `snapshot_quarter`, `snapshot_root` derivation, and `>= Q(N)` `lock_pubkeys` signatures.
    pub fn verify(&self, lock_pubkeys: &[[u8; 32]]) -> Result<(), HmnnWireError> {
        self.validate_body()?;
        let digest = self.signing_digest();
        self.lock_quorum_sigs.verify(lock_pubkeys, &digest)
    }

    /// Encodes `EpochFrozenSnapshot` into `writer`.
    pub fn encode_into(&self, writer: &mut Writer) -> Result<(), HmnnWireError> {
        let total_entries = self
            .own_server_totals
            .len()
            .saturating_add(self.foreign_cell_totals.len());
        if total_entries > MAX_SNAPSHOT_ACCOUNTING_ENTRIES {
            return Err(HmnnWireError::InvalidBatch(
                "EpochFrozenSnapshot accounting entries exceed 1024",
            ));
        }
        writer.write_fixed(&self.network_id);
        writer.write_u32(self.epoch_id);
        writer.write_u32(self.roster_epoch_id);
        writer.write_u16(self.snapshot_quarter);
        writer.write_fixed(&self.locks_digest);
        writer.write_fixed(&self.accounting_digest);
        writer.write_fixed(&self.snapshot_root);
        writer.write_u64(self.finalized_depth0_count);
        writer.write_u64(self.finalized_weight_units);
        writer.write_u16(self.own_server_totals.len() as u16);
        for s in &self.own_server_totals {
            s.encode_into(writer)?;
        }
        writer.write_u16(self.foreign_cell_totals.len() as u16);
        for f in &self.foreign_cell_totals {
            f.encode_into(writer);
        }
        self.lock_quorum_sigs.encode_into(writer)
    }

    /// Serializes `EpochFrozenSnapshot` enforcing `<= 80 KiB` (`MAX_SNAPSHOT_BYTES`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, HmnnWireError> {
        let mut w = Writer::with_capacity(512);
        self.encode_into(&mut w)?;
        let out = w.into_vec();
        if out.len() > MAX_SNAPSHOT_BYTES {
            return Err(HmnnWireError::InvalidBatch(
                "EpochFrozenSnapshot exceeds MAX_SNAPSHOT_BYTES (80 KiB)",
            ));
        }
        Ok(out)
    }

    /// Decodes `EpochFrozenSnapshot` from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HmnnWireError> {
        let network_id = reader.read_fixed::<32>()?;
        let epoch_id = reader.read_u32()?;
        let roster_epoch_id = reader.read_u32()?;
        let snapshot_quarter = reader.read_u16()?;
        decode_quarter(snapshot_quarter)
            .map_err(|_| HmnnWireError::InvalidRetention("invalid snapshot_quarter"))?;
        let locks_digest = reader.read_fixed::<32>()?;
        let accounting_digest = reader.read_fixed::<32>()?;
        let snapshot_root = reader.read_fixed::<32>()?;
        let finalized_depth0_count = reader.read_u64()?;
        let finalized_weight_units = reader.read_u64()?;
        let own_count = usize::from(reader.read_u16()?);
        reader.check_capacity(own_count, 26)?;
        if own_count > MAX_SNAPSHOT_ACCOUNTING_ENTRIES {
            return Err(HmnnWireError::InvalidBatch(
                "own_server_totals exceeds 1024",
            ));
        }
        let mut own_server_totals = Vec::with_capacity(own_count);
        for _ in 0..own_count {
            own_server_totals.push(ServerEpochAccounting::decode_from(reader)?);
        }
        let foreign_count = usize::from(reader.read_u16()?);
        reader.check_capacity(foreign_count, 72)?;
        if own_count.saturating_add(foreign_count) > MAX_SNAPSHOT_ACCOUNTING_ENTRIES {
            return Err(HmnnWireError::InvalidBatch(
                "EpochFrozenSnapshot accounting entries exceed 1024",
            ));
        }
        let mut foreign_cell_totals = Vec::with_capacity(foreign_count);
        for _ in 0..foreign_count {
            foreign_cell_totals.push(ForeignCellEpochAccounting::decode_from(reader)?);
        }
        let lock_quorum_sigs = QuorumSigBundle::decode_from(reader)?;
        Ok(Self {
            network_id,
            epoch_id,
            roster_epoch_id,
            snapshot_quarter,
            locks_digest,
            accounting_digest,
            snapshot_root,
            finalized_depth0_count,
            finalized_weight_units,
            own_server_totals,
            foreign_cell_totals,
            lock_quorum_sigs,
        })
    }

    /// Strictly decodes `EpochFrozenSnapshot` from canonical bytes (`<= 80 KiB`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HmnnWireError> {
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(HmnnWireError::InvalidBatch(
                "EpochFrozenSnapshot exceeds MAX_SNAPSHOT_BYTES (80 KiB)",
            ));
        }
        let mut r = Reader::new(bytes);
        let snap = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(snap)
    }
}
