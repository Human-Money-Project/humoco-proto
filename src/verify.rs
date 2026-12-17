//! Zero-trust receipt, equivocation, and strictly single-server (`N = 1`) checkout verdict
//! verifiers for HuMoCo Sync Locks (`SPEC.md` §6, Concept §5.3).
//!
//! Phase 1 (`humoco-sync`) intentionally uses strictly `N = 1` (one fixed, pubkey-pinned
//! cooperative server per voucher for groups/regions — no custody, no zero-trust blockchain BFT).
//! Short outages degrade cleanly to Offline-Yellow; server dishonesty is cryptographically exposed
//! via `EquivocationProof` (and double-spenders via Layer-1 SST V5). Multi-operator fault-tolerant /
//! federated cells belong strictly in Phase 2 (`human-money-node` / HMNN v2, `ADR-001`). Do NOT
//! re-introduce multi-server committees, quorum thresholds, or BFT folding here.

use crate::crypto::derive_bucket;
use crate::manifest::AnchorManifest;
use crate::retention::{decode_quarter, retention_covers};
use crate::types::{CheckoutVerdict, EquivocationProof, LockPubKey, LockReceipt, LockReceiptKind};
use ed25519_dalek::VerifyingKey;

impl LockReceipt {
    /// Strictly verifies that this receipt is a validly signed `FirstWrite` from
    /// `expected_lock_pub` binding `(anchor_id, expected_slot, expected_child_lock,
    /// expected_retain_until_quarter)` with a positive `write_seq` and non-zero `recipient_nonce`.
    pub fn verify_first_write(
        &self,
        expected_lock_pub: &LockPubKey,
        anchor_id: &[u8; 32],
        expected_slot: &[u8; 32],
        expected_child_lock: &[u8; 32],
        expected_retain_until_quarter: u16,
    ) -> Result<(), &'static str> {
        if VerifyingKey::from_bytes(expected_lock_pub).is_err() {
            return Err("invalid server lock_pub Ed25519 key");
        }
        decode_quarter(expected_retain_until_quarter)?;
        if self.kind != LockReceiptKind::FirstWrite {
            return Err("lock receipt must be FirstWrite");
        }
        if self.lock_pub != *expected_lock_pub {
            return Err("receipt signer does not match manifest server");
        }
        if self.slot != *expected_slot {
            return Err("receipt slot mismatch");
        }
        if self.child_lock != *expected_child_lock {
            return Err("receipt child_lock mismatch");
        }
        if self.recipient_nonce == [0u8; 32] {
            return Err("receipt recipient_nonce must be non-zero");
        }
        if self.write_seq == 0 {
            return Err("receipt write_seq must be positive");
        }
        decode_quarter(self.retain_until_quarter)?;
        if self.retain_until_quarter != expected_retain_until_quarter {
            return Err("receipt retain_until_quarter mismatch");
        }
        if self.bucket != derive_bucket(anchor_id, &self.lock_pub) {
            return Err("receipt bucket does not match anchor_id and lock_pub");
        }
        if !self.verify_signature() {
            return Err("invalid receipt signature");
        }
        Ok(())
    }

    /// Verifies `manifest` against `anchor_id` and checks that this receipt is a valid
    /// `FirstWrite` from `manifest.server.lock_pub` matching `(expected_slot, expected_child_lock)`
    /// and `manifest.retain_until_quarter`.
    pub fn verify_against_manifest(
        &self,
        manifest: &AnchorManifest,
        anchor_id: &[u8; 32],
        expected_slot: &[u8; 32],
        expected_child_lock: &[u8; 32],
    ) -> Result<(), &'static str> {
        manifest.verify_anchor_id(anchor_id)?;
        self.verify_first_write(
            &manifest.server.lock_pub,
            anchor_id,
            expected_slot,
            expected_child_lock,
            manifest.retain_until_quarter,
        )
    }
}

impl EquivocationProof {
    /// Verifies that both receipts are validly signed `FirstWrite` claims from the exact same
    /// server `lock_pub` on the same `(bucket, slot)`, committing conflicting `child_lock` or
    /// `entry_hash`.
    ///
    /// On success, returns the offending server's `LockPubKey`.
    pub fn verify(&self) -> Result<LockPubKey, &'static str> {
        if self.receipt_a.kind != LockReceiptKind::FirstWrite
            || self.receipt_b.kind != LockReceiptKind::FirstWrite
        {
            return Err("equivocation requires two FirstWrite receipts");
        }
        if self.receipt_a.lock_pub != self.receipt_b.lock_pub {
            return Err("equivocation receipts must share the same lock_pub");
        }
        if self.receipt_a.bucket != self.receipt_b.bucket {
            return Err("equivocation receipts must share the same bucket");
        }
        if self.receipt_a.slot != self.receipt_b.slot {
            return Err("equivocation receipts must reference the same slot");
        }
        if self.receipt_a.child_lock == self.receipt_b.child_lock
            && self.receipt_a.entry_hash == self.receipt_b.entry_hash
        {
            return Err("receipts do not conflict");
        }
        if !self.receipt_a.verify_signature() || !self.receipt_b.verify_signature() {
            return Err("invalid equivocation receipt signature");
        }
        Ok(self.receipt_a.lock_pub)
    }
}

/// Evaluates merchant PoS checkout receipts for a strictly `N = 1` pinned Sync-Lock server
/// together with `anchor_id` bucket binding and `init.deletable_at` vs. `retain_until_quarter`
/// retention enforcement (`SPEC.md` §6, Concept §5.3):
///
/// - Invalid `server_lock_pub` or uncovered retention immediately yields [`CheckoutVerdict::Red`].
/// - Server self-equivocation (two valid matching-quarter `FirstWrite` receipts with distinct
///   `(child_lock, entry_hash)` on the same `(bucket, slot)`) yields [`CheckoutVerdict::Red`]
///   regardless of `server_trusted`.
/// - When `!server_trusted` (untrusted or revoked offender server), any remaining state without
///   self-equivocation yields [`CheckoutVerdict::Yellow`] (never `Green`, never uncorroborated
///   `Red` from a bare `ConflictSeen` or unverified conflicting claim).
/// - When `server_trusted`:
///   - Any matching-quarter valid `ConflictSeen` OR `FirstWrite` with differing
///     `(child_lock, entry_hash)` yields [`CheckoutVerdict::Red`].
///   - Otherwise, iff `!wrong_quarter_seen` and at least one valid matching-quarter `FirstWrite`
///     matches `(expected_child_lock, expected_entry_hash)`, yields [`CheckoutVerdict::Green`].
///   - All other cases (no matching receipt or wrong `retain_until_quarter`) yield
///     [`CheckoutVerdict::Yellow`].
#[allow(clippy::too_many_arguments)]
pub fn evaluate_checkout(
    server_lock_pub: &LockPubKey,
    anchor_id: &[u8; 32],
    expected_slot: &[u8; 32],
    expected_child_lock: &[u8; 32],
    expected_entry_hash: &[u8; 32],
    init_deletable_at_ms: u64,
    manifest_retain_until_quarter: u16,
    receipts: &[LockReceipt],
    server_trusted: bool,
) -> CheckoutVerdict {
    if VerifyingKey::from_bytes(server_lock_pub).is_err()
        || !retention_covers(init_deletable_at_ms, manifest_retain_until_quarter)
    {
        return CheckoutVerdict::Red;
    }

    let expected_bucket = derive_bucket(anchor_id, server_lock_pub);
    let mut wrong_quarter_seen = false;
    let mut first_write_claim: Option<([u8; 32], [u8; 32])> = None;
    let mut has_expected_first_write = false;
    let mut has_conflict = false;

    for receipt in receipts {
        if receipt.lock_pub != *server_lock_pub
            || receipt.slot != *expected_slot
            || receipt.bucket != expected_bucket
            || receipt.recipient_nonce == [0u8; 32]
            || (receipt.kind == LockReceiptKind::FirstWrite && receipt.write_seq == 0)
            || decode_quarter(receipt.retain_until_quarter).is_err()
            || !receipt.verify_signature()
        {
            continue;
        }

        if receipt.retain_until_quarter != manifest_retain_until_quarter {
            wrong_quarter_seen = true;
            continue;
        }

        match receipt.kind {
            LockReceiptKind::FirstWrite => {
                let claim = (receipt.child_lock, receipt.entry_hash);
                if let Some(prev) = first_write_claim {
                    if prev != claim {
                        // Provable self-equivocation by the pinned server is always Red.
                        return CheckoutVerdict::Red;
                    }
                } else {
                    first_write_claim = Some(claim);
                }

                if receipt.child_lock == *expected_child_lock
                    && receipt.entry_hash == *expected_entry_hash
                {
                    has_expected_first_write = true;
                } else {
                    has_conflict = true;
                }
            }
            LockReceiptKind::ConflictSeen => {
                has_conflict = true;
            }
        }
    }

    if !server_trusted {
        return CheckoutVerdict::Yellow;
    }

    if has_conflict {
        return CheckoutVerdict::Red;
    }

    if !wrong_quarter_seen && has_expected_first_write {
        CheckoutVerdict::Green
    } else {
        CheckoutVerdict::Yellow
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::ServerEntry;
    use crate::retention::encode_quarter;
    use ed25519_dalek::{Signer, SigningKey};

    #[allow(clippy::too_many_arguments)]
    fn make_signed_receipt(
        sk: &SigningKey,
        kind: LockReceiptKind,
        anchor_id: &[u8; 32],
        slot: [u8; 32],
        child_lock: [u8; 32],
        entry_hash: [u8; 32],
        write_seq: u64,
        retain_until_quarter: u16,
    ) -> LockReceipt {
        let lock_pub = sk.verifying_key().to_bytes();
        let mut r = LockReceipt {
            kind,
            lock_pub,
            bucket: derive_bucket(anchor_id, &lock_pub),
            slot,
            child_lock,
            entry_hash,
            retain_until_quarter,
            write_seq,
            bucket_head: [0x55; 32],
            recipient_nonce: [0x99; 32],
            sig: [0; 64],
        };
        r.sig = sk.sign(&r.digest()).to_bytes();
        r
    }

    fn make_manifest(
        lock_sk: &SigningKey,
        retain_until_quarter: u16,
    ) -> (AnchorManifest, [u8; 32]) {
        let admin_sk = SigningKey::from_bytes(&[99; 32]);
        let admin_pub = admin_sk.verifying_key().to_bytes();
        let lock_pub = lock_sk.verifying_key().to_bytes();
        let creator_root_pub = SigningKey::from_bytes(&[98; 32]).verifying_key().to_bytes();
        let write_url = "https://lock.example/sync.php".to_string();
        let read_url = "https://lock.example/locks".to_string();
        let locator_issued_at = 1_794_916_800;
        let msg = crate::crypto::format_lock_delegate_message(
            &admin_pub,
            &lock_pub,
            &write_url,
            &read_url,
            locator_issued_at,
        );
        let locator_sig = admin_sk.sign(msg.as_bytes()).to_bytes();
        let manifest = AnchorManifest {
            server: ServerEntry {
                write_url,
                read_url,
                admin_pub,
                lock_pub,
                locator_issued_at,
                locator_sig,
            },
            creator_root_pub,
            issued_at_ms: 1_794_916_800_000,
            retain_until_quarter,
        };
        let anchor_id = manifest.anchor_id().unwrap();
        (manifest, anchor_id)
    }

    #[test]
    fn test_lock_receipt_verify_against_manifest_rejects_every_field_tamper() {
        let sk0 = SigningKey::from_bytes(&[20; 32]);
        let sk1 = SigningKey::from_bytes(&[21; 32]);
        let q = encode_quarter(2031, 2).unwrap();
        let (manifest, anchor_id) = make_manifest(&sk0, q);
        let slot = [0x32; 32];
        let child_a = [0x33; 32];
        let eh_a = [0x77; 32];

        let r0 = make_signed_receipt(
            &sk0,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_a,
            1,
            q,
        );
        r0.verify_against_manifest(&manifest, &anchor_id, &slot, &child_a)
            .unwrap();

        // JSON & bincode roundtrips preserve exact signature validity
        let r_json = serde_json::to_string(&r0).unwrap();
        let r_from_json: LockReceipt = serde_json::from_str(&r_json).unwrap();
        r_from_json
            .verify_against_manifest(&manifest, &anchor_id, &slot, &child_a)
            .unwrap();
        let r_bin = bincode::serialize(&r0).unwrap();
        let r_from_bin: LockReceipt = bincode::deserialize(&r_bin).unwrap();
        r_from_bin
            .verify_against_manifest(&manifest, &anchor_id, &slot, &child_a)
            .unwrap();

        // Wrong anchor_id rejected by verify_against_manifest
        let mut wrong_anchor = anchor_id;
        wrong_anchor[0] ^= 1;
        assert_eq!(
            r0.verify_against_manifest(&manifest, &wrong_anchor, &slot, &child_a),
            Err("manifest anchor_id mismatch")
        );

        // Wrong signer rejected
        let r_other = make_signed_receipt(
            &sk1,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_a,
            1,
            q,
        );
        assert_eq!(
            r_other.verify_against_manifest(&manifest, &anchor_id, &slot, &child_a),
            Err("receipt signer does not match manifest server")
        );

        // ConflictSeen rejected
        let r_cs = make_signed_receipt(
            &sk0,
            LockReceiptKind::ConflictSeen,
            &anchor_id,
            slot,
            child_a,
            eh_a,
            1,
            q,
        );
        assert_eq!(
            r_cs.verify_against_manifest(&manifest, &anchor_id, &slot, &child_a),
            Err("lock receipt must be FirstWrite")
        );

        // Wrong slot
        assert_eq!(
            r0.verify_against_manifest(&manifest, &anchor_id, &[0x99; 32], &child_a),
            Err("receipt slot mismatch")
        );

        // Wrong child_lock
        assert_eq!(
            r0.verify_against_manifest(&manifest, &anchor_id, &slot, &[0x99; 32]),
            Err("receipt child_lock mismatch")
        );

        // Zero nonce
        let mut r_zero_nonce = r0.clone();
        r_zero_nonce.recipient_nonce = [0u8; 32];
        r_zero_nonce.sig = sk0.sign(&r_zero_nonce.digest()).to_bytes();
        assert_eq!(
            r_zero_nonce.verify_against_manifest(&manifest, &anchor_id, &slot, &child_a),
            Err("receipt recipient_nonce must be non-zero")
        );

        // Zero write_seq
        let mut r_zero_seq = r0.clone();
        r_zero_seq.write_seq = 0;
        r_zero_seq.sig = sk0.sign(&r_zero_seq.digest()).to_bytes();
        assert_eq!(
            r_zero_seq.verify_against_manifest(&manifest, &anchor_id, &slot, &child_a),
            Err("receipt write_seq must be positive")
        );

        // Wrong quarter
        let mut r_wrong_q = r0.clone();
        r_wrong_q.retain_until_quarter = encode_quarter(2031, 3).unwrap();
        r_wrong_q.sig = sk0.sign(&r_wrong_q.digest()).to_bytes();
        assert_eq!(
            r_wrong_q.verify_against_manifest(&manifest, &anchor_id, &slot, &child_a),
            Err("receipt retain_until_quarter mismatch")
        );

        // Wrong bucket
        let mut r_wrong_bucket = r0.clone();
        r_wrong_bucket.bucket = [0x88; 32];
        r_wrong_bucket.sig = sk0.sign(&r_wrong_bucket.digest()).to_bytes();
        assert_eq!(
            r_wrong_bucket.verify_against_manifest(&manifest, &anchor_id, &slot, &child_a),
            Err("receipt bucket does not match anchor_id and lock_pub")
        );

        // Forged sig
        let mut r_forged = r0;
        r_forged.sig[0] ^= 0xFF;
        assert_eq!(
            r_forged.verify_against_manifest(&manifest, &anchor_id, &slot, &child_a),
            Err("invalid receipt signature")
        );
    }

    #[test]
    fn test_equivocation_proof_requires_two_valid_conflicting_first_writes() {
        let sk0 = SigningKey::from_bytes(&[25; 32]);
        let sk1 = SigningKey::from_bytes(&[26; 32]);
        let pk0 = sk0.verifying_key().to_bytes();
        let anchor_id = [0x35; 32];
        let slot = [0x36; 32];
        let child_a = [0x37; 32];
        let child_b = [0x38; 32];
        let q = encode_quarter(2031, 2).unwrap();

        let r0 = make_signed_receipt(
            &sk0,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            [0x77; 32],
            1,
            q,
        );
        let r0_b = make_signed_receipt(
            &sk0,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_b,
            [0x88; 32],
            2,
            q,
        );
        assert_eq!(
            EquivocationProof {
                receipt_a: r0.clone(),
                receipt_b: r0_b,
            }
            .verify(),
            Ok(pk0)
        );

        let r0_same_child_diff_eh = make_signed_receipt(
            &sk0,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            [0x89; 32],
            2,
            q,
        );
        assert_eq!(
            EquivocationProof {
                receipt_a: r0.clone(),
                receipt_b: r0_same_child_diff_eh,
            }
            .verify(),
            Ok(pk0)
        );

        // Non-conflicting pair rejected
        assert_eq!(
            EquivocationProof {
                receipt_a: r0.clone(),
                receipt_b: r0.clone(),
            }
            .verify(),
            Err("receipts do not conflict")
        );

        // Different lock_pub rejected
        let r1 = make_signed_receipt(
            &sk1,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_b,
            [0x88; 32],
            1,
            q,
        );
        assert_eq!(
            EquivocationProof {
                receipt_a: r0.clone(),
                receipt_b: r1,
            }
            .verify(),
            Err("equivocation receipts must share the same lock_pub")
        );

        let r0_cs = make_signed_receipt(
            &sk0,
            LockReceiptKind::ConflictSeen,
            &anchor_id,
            slot,
            child_b,
            [0x88; 32],
            2,
            q,
        );
        assert_eq!(
            EquivocationProof {
                receipt_a: r0.clone(),
                receipt_b: r0_cs,
            }
            .verify(),
            Err("equivocation requires two FirstWrite receipts")
        );

        let mut forged_b = make_signed_receipt(
            &sk0,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_b,
            [0x88; 32],
            2,
            q,
        );
        forged_b.sig[0] ^= 0xFF;
        assert_eq!(
            EquivocationProof {
                receipt_a: r0,
                receipt_b: forged_b,
            }
            .verify(),
            Err("invalid equivocation receipt signature")
        );
    }

    #[test]
    fn test_equivocation_proof_rejects_cross_bucket_first_writes() {
        let sk = SigningKey::from_bytes(&[71u8; 32]);
        let anchor_a = [0x11u8; 32];
        let anchor_b = [0x22u8; 32];
        let slot = [0x33u8; 32];
        let q = encode_quarter(2031, 4).unwrap();

        let ra = make_signed_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_a,
            slot,
            [0x44u8; 32],
            [0x55u8; 32],
            1,
            q,
        );
        let rb_other_bucket = make_signed_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_b,
            slot,
            [0x66u8; 32],
            [0x77u8; 32],
            1,
            q,
        );
        let rb_same_bucket = make_signed_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_a,
            slot,
            [0x66u8; 32],
            [0x77u8; 32],
            1,
            q,
        );

        let err = EquivocationProof {
            receipt_a: ra.clone(),
            receipt_b: rb_other_bucket,
        }
        .verify()
        .unwrap_err();
        assert_eq!(err, "equivocation receipts must share the same bucket");

        let ok_pub = EquivocationProof {
            receipt_a: ra,
            receipt_b: rb_same_bucket,
        }
        .verify()
        .expect("same-bucket conflicting FirstWrite receipts must prove equivocation");
        assert_eq!(ok_pub, sk.verifying_key().to_bytes());
    }

    #[test]
    fn test_n1_green_yellow_red_and_retention_policy() {
        let sk = SigningKey::from_bytes(&[10; 32]);
        let pk = sk.verifying_key().to_bytes();
        let anchor_id = [0xAA; 32];
        let slot = [0xBB; 32];
        let child_a = [0xCC; 32];
        let child_b = [0xDD; 32];
        let eh_a = [0x01; 32];
        let eh_b = [0x02; 32];
        let q_2031_q2 = encode_quarter(2031, 2).unwrap();
        let covered_ms = 1_893_456_000_000; // 2030-01-01
        let uncovered_ms = 2_000_000_000_000; // 2033

        let r_ok = make_signed_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_a,
            1,
            q_2031_q2,
        );

        // Empty receipts -> Yellow
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q_2031_q2,
                &[],
                true,
            ),
            CheckoutVerdict::Yellow
        );

        // Trusted valid FirstWrite + covered retention -> Green
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q_2031_q2,
                std::slice::from_ref(&r_ok),
                true,
            ),
            CheckoutVerdict::Green
        );

        // Untrusted valid FirstWrite -> Yellow
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q_2031_q2,
                std::slice::from_ref(&r_ok),
                false,
            ),
            CheckoutVerdict::Yellow
        );

        // ConflictSeen from trusted server -> Red
        let conflict = make_signed_receipt(
            &sk,
            LockReceiptKind::ConflictSeen,
            &anchor_id,
            slot,
            child_b,
            eh_b,
            1,
            q_2031_q2,
        );
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q_2031_q2,
                &[r_ok.clone(), conflict.clone()],
                true,
            ),
            CheckoutVerdict::Red
        );

        // Forged ConflictSeen MUST be ignored (-> Green)
        let mut forged_conflict = conflict;
        forged_conflict.sig[0] ^= 0xFF;
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q_2031_q2,
                &[r_ok.clone(), forged_conflict],
                true,
            ),
            CheckoutVerdict::Green
        );

        // Uncovered deletable_at fails retention -> Red
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                uncovered_ms,
                q_2031_q2,
                std::slice::from_ref(&r_ok),
                true,
            ),
            CheckoutVerdict::Red
        );

        // Invalid server_lock_pub (not a valid Ed25519 key) -> Red
        let invalid_pk = [0u8; 32]; // all-zero is actually identity point (valid in some encodings? Let's test non-canonical/bad point)
        let mut bad_point = [0xFFu8; 32];
        while VerifyingKey::from_bytes(&bad_point).is_ok() {
            bad_point[0] ^= 0x01;
        }
        assert_eq!(
            evaluate_checkout(
                &bad_point,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q_2031_q2,
                &[r_ok],
                true,
            ),
            CheckoutVerdict::Red
        );
        let _ = invalid_pk;
    }

    #[test]
    fn test_n1_untrusted_bare_conflict_seen_returns_yellow_not_red() {
        let sk = SigningKey::from_bytes(&[30; 32]);
        let pk = sk.verifying_key().to_bytes();
        let anchor_id = [0x41; 32];
        let slot = [0x42; 32];
        let child_a = [0x43; 32];
        let child_b = [0x44; 32];
        let eh_a = [0x45; 32];
        let eh_b = [0x46; 32];
        let q = encode_quarter(2031, 2).unwrap();
        let covered_ms = 1_893_456_000_000;

        let conflict = make_signed_receipt(
            &sk,
            LockReceiptKind::ConflictSeen,
            &anchor_id,
            slot,
            child_b,
            eh_b,
            1,
            q,
        );
        // Positive control: trusted server bare ConflictSeen yields Red.
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                std::slice::from_ref(&conflict),
                true,
            ),
            CheckoutVerdict::Red
        );
        // Untrusted / offender server bare ConflictSeen yields Yellow (no uncorroborated Red).
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                &[conflict],
                false,
            ),
            CheckoutVerdict::Yellow
        );

        // Untrusted self-equivocation (two conflicting FirstWrite receipts) STILL yields Red.
        let fw_a = make_signed_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_a,
            1,
            q,
        );
        let fw_b = make_signed_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_b,
            eh_b,
            2,
            q,
        );
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                &[fw_a, fw_b],
                false,
            ),
            CheckoutVerdict::Red
        );
    }

    #[test]
    fn test_conflict_seen_with_zero_write_seq_triggers_red_while_first_write_zero_ignored() {
        let sk = SigningKey::from_bytes(&[40; 32]);
        let pk = sk.verifying_key().to_bytes();
        let anchor_id = [0x51; 32];
        let slot = [0x52; 32];
        let child_a = [0x53; 32];
        let child_b = [0x54; 32];
        let eh_a = [0x55; 32];
        let eh_b = [0x56; 32];
        let q = encode_quarter(2031, 2).unwrap();
        let covered_ms = 1_893_456_000_000;

        let fw_zero = make_signed_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_a,
            0,
            q,
        );
        let cs_zero = make_signed_receipt(
            &sk,
            LockReceiptKind::ConflictSeen,
            &anchor_id,
            slot,
            child_b,
            eh_b,
            0,
            q,
        );

        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                &[fw_zero],
                true,
            ),
            CheckoutVerdict::Yellow
        );
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                &[cs_zero],
                true,
            ),
            CheckoutVerdict::Red
        );
    }

    #[test]
    fn test_evaluate_checkout_requires_exact_expected_entry_hash_uniform_red() {
        let sk = SigningKey::from_bytes(&[50; 32]);
        let pk = sk.verifying_key().to_bytes();
        let anchor_id = [0x61; 32];
        let slot = [0x62; 32];
        let child_a = [0x63; 32];
        let eh_ok = [0x64; 32];
        let eh_bad = [0x65; 32];
        let q = encode_quarter(2031, 2).unwrap();
        let covered_ms = 1_893_456_000_000;

        let fw_ok = make_signed_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_ok,
            1,
            q,
        );
        let fw_bad = make_signed_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_bad,
            1,
            q,
        );

        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_ok,
                covered_ms,
                q,
                &[fw_ok],
                true,
            ),
            CheckoutVerdict::Green
        );
        // Same child_lock with mismatched entry_hash (B1) -> Red when trusted, Yellow when untrusted.
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_ok,
                covered_ms,
                q,
                std::slice::from_ref(&fw_bad),
                true,
            ),
            CheckoutVerdict::Red
        );
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_ok,
                covered_ms,
                q,
                &[fw_bad],
                false,
            ),
            CheckoutVerdict::Yellow
        );
    }

    #[test]
    fn evaluate_checkout_rejects_wrong_quarter_server() {
        let sk = SigningKey::from_bytes(&[70; 32]);
        let pk = sk.verifying_key().to_bytes();
        let anchor_id = [0x81; 32];
        let slot = [0x82; 32];
        let child_a = [0x83; 32];
        let child_b = [0x84; 32];
        let eh_a = [0x85; 32];
        let eh_b = [0x86; 32];
        let q = encode_quarter(2031, 2).unwrap();
        let wrong_q = encode_quarter(2031, 3).unwrap();
        let covered_ms = 1_893_456_000_000;

        let fw_valid = make_signed_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_a,
            1,
            q,
        );
        let fw_wrong_q = make_signed_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_a,
            1,
            wrong_q,
        );
        let comp_wrong_q = make_signed_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_b,
            eh_b,
            1,
            wrong_q,
        );

        // Wrong-quarter receipt alone -> Yellow (never Green).
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                std::slice::from_ref(&fw_wrong_q),
                true,
            ),
            CheckoutVerdict::Yellow
        );
        // Valid-quarter + wrong-quarter together -> still Yellow (wrong_quarter_seen blocks Green).
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                &[fw_valid, fw_wrong_q],
                true,
            ),
            CheckoutVerdict::Yellow
        );
        // Competing claim on wrong quarter is skipped -> Yellow.
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                &[comp_wrong_q],
                true,
            ),
            CheckoutVerdict::Yellow
        );
    }

    #[test]
    fn evaluate_checkout_preserves_first_write_plus_conflict_seen_and_dual_conflict() {
        let sk = SigningKey::from_bytes(&[72; 32]);
        let pk = sk.verifying_key().to_bytes();
        let anchor_id = [0x81; 32];
        let slot = [0x82; 32];
        let child_a = [0x83; 32];
        let child_b = [0x84; 32];
        let eh_a = [0x85; 32];
        let eh_b = [0x86; 32];
        let q = encode_quarter(2031, 2).unwrap();
        let covered_ms = 1_893_456_000_000;

        let fw_b = make_signed_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_b,
            eh_b,
            1,
            q,
        );
        let cs_b = make_signed_receipt(
            &sk,
            LockReceiptKind::ConflictSeen,
            &anchor_id,
            slot,
            child_b,
            eh_b,
            1,
            q,
        );
        let cs_a = make_signed_receipt(
            &sk,
            LockReceiptKind::ConflictSeen,
            &anchor_id,
            slot,
            child_a,
            eh_a,
            1,
            q,
        );

        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                &[fw_b, cs_b.clone()],
                true,
            ),
            CheckoutVerdict::Red
        );
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                &[cs_a, cs_b],
                true,
            ),
            CheckoutVerdict::Red
        );
    }

    #[test]
    fn evaluate_checkout_rejects_malformed_fields_and_ignores_wrong_signer() {
        let sk = SigningKey::from_bytes(&[75; 32]);
        let pk = sk.verifying_key().to_bytes();
        let other_sk = SigningKey::from_bytes(&[76; 32]);
        let anchor_id = [0x81; 32];
        let slot = [0x82; 32];
        let child_a = [0x83; 32];
        let eh_a = [0x85; 32];
        let q = encode_quarter(2031, 2).unwrap();
        let covered_ms = 1_893_456_000_000;

        let base = make_signed_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_a,
            1,
            q,
        );

        let mut wrong_slot = base.clone();
        wrong_slot.slot = [0x99; 32];
        wrong_slot.sig = sk.sign(&wrong_slot.digest()).to_bytes();
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                &[wrong_slot],
                true,
            ),
            CheckoutVerdict::Yellow
        );

        let mut zero_nonce = base.clone();
        zero_nonce.recipient_nonce = [0u8; 32];
        zero_nonce.sig = sk.sign(&zero_nonce.digest()).to_bytes();
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                &[zero_nonce],
                true,
            ),
            CheckoutVerdict::Yellow
        );

        let mut wrong_bucket = base.clone();
        wrong_bucket.bucket = [0x77; 32];
        wrong_bucket.sig = sk.sign(&wrong_bucket.digest()).to_bytes();
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                &[wrong_bucket],
                true,
            ),
            CheckoutVerdict::Yellow
        );

        let mut invalid_quarter = base;
        invalid_quarter.retain_until_quarter = 0;
        invalid_quarter.sig = sk.sign(&invalid_quarter.digest()).to_bytes();
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                &[invalid_quarter],
                true,
            ),
            CheckoutVerdict::Yellow
        );

        let wrong_signer = make_signed_receipt(
            &other_sk,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            slot,
            child_a,
            eh_a,
            1,
            q,
        );
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_id,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                &[wrong_signer],
                true,
            ),
            CheckoutVerdict::Yellow
        );
    }

    #[test]
    fn evaluate_checkout_handles_conflict_seen_on_expected_and_cross_bucket_receipts() {
        let sk = SigningKey::from_bytes(&[81u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let anchor_a = [0xA1u8; 32];
        let anchor_b = [0xB2u8; 32];
        let slot = [0xC3u8; 32];
        let child_a = [0xD4u8; 32];
        let eh_a = [0xE5u8; 32];
        let q = encode_quarter(2031, 4).unwrap();
        let covered_ms = 1_800_000_000_000;

        let fw_a = make_signed_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_a,
            slot,
            child_a,
            eh_a,
            1,
            q,
        );
        let fw_b_other_anchor = make_signed_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_b,
            slot,
            [0x01u8; 32],
            [0x02u8; 32],
            1,
            q,
        );
        // Cross-bucket receipt on another anchor must be ignored and never trigger false Red.
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_a,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                &[fw_a.clone(), fw_b_other_anchor],
                true,
            ),
            CheckoutVerdict::Green
        );

        // ConflictSeen carrying expected (child_a, eh_a) alone MUST return Red for trusted server.
        let cs_expected = make_signed_receipt(
            &sk,
            LockReceiptKind::ConflictSeen,
            &anchor_a,
            slot,
            child_a,
            eh_a,
            1,
            q,
        );
        assert_eq!(
            evaluate_checkout(
                &pk,
                &anchor_a,
                &slot,
                &child_a,
                &eh_a,
                covered_ms,
                q,
                &[fw_a, cs_expected],
                true,
            ),
            CheckoutVerdict::Red
        );
    }
}
