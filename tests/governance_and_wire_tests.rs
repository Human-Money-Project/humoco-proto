//! Security regression tests for `humoco-proto::hmnn` roster transitions,
//! wire decoder bounds/consistency checks, retention expiration, signed snapshots,
//! and self-signed `VmRollbackStamp` (`H5`).

use ed25519_dalek::{Signer, SigningKey};
use humoco_proto::hmnn::*;
use humoco_proto::{
    compute_root_mig_auth_digest, derive_slot, encode_quarter, hash_encrypted_payload,
    hash_pubkey_sha3, CausalOutputProof, LockEntry, HOP_ENCRYPTED_PAYLOAD_LEN,
};

fn det_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn build_7_operator_cell(
    now_secs: u64,
) -> ([u8; 32], RosterCheckpoint, Vec<SigningKey>, Vec<SigningKey>) {
    let mut raw: Vec<(SigningKey, SigningKey, String)> = (0..7)
        .map(|i| {
            (
                det_key(10 + i as u8),
                det_key(40 + i as u8),
                format!("https://op-{i}.cell.example"),
            )
        })
        .collect();
    raw.sort_by(|a, b| {
        a.0.verifying_key()
            .to_bytes()
            .cmp(&b.0.verifying_key().to_bytes())
    });
    let gov_sks: Vec<SigningKey> = raw.iter().map(|(g, _, _)| g.clone()).collect();
    let lock_sks: Vec<SigningKey> = raw.iter().map(|(_, l, _)| l.clone()).collect();
    let operators: Vec<OperatorEntry> = raw
        .into_iter()
        .map(|(g, l, u)| OperatorEntry {
            gov_pub: g.verifying_key().to_bytes(),
            lock_pub: l.verifying_key().to_bytes(),
            base_url: u,
        })
        .collect();

    let r0 = RosterCheckpoint {
        network_id: [0u8; 32],
        epoch_id: 0,
        prev_roster_hash: [0u8; 32],
        protocol_version: 1,
        key_suite: 1,
        cell_mode: CellMode::Active,
        drain_until_quarter: 0,
        issued_at: now_secs,
        roster_valid_until: now_secs + ROSTER_MAX_VALIDITY_SECS,
        notice_published_at: 0,
        root_stamp_pub: det_key(99).verifying_key().to_bytes(),
        prev_root_stamp_pub: None,
        min_cert_seq: 1,
        max_retention_quarters: 44,
        snapshot_root: [0u8; 32],
        cell_daily_own_cap: DEFAULT_CELL_DAILY_OWN_CAP,
        cell_global_foreign_cap: Q_GLOBAL_DAY,
        custom_partner_caps: Vec::new(),
        revoked_servers: Vec::new(),
        revoked_roaming_origins: Vec::new(),
        operators,
        gov_quorum_sigs: QuorumSigBundle {
            signer_bitmap: 0,
            sigs: Vec::new(),
        },
    };
    let gov_refs: Vec<&SigningKey> = gov_sks.iter().collect();
    let genesis =
        CellGenesis::create_signed(now_secs, [0x11; 32], "Cell-A".to_string(), r0, &gov_refs)
            .unwrap();
    let network_id = genesis.verify().unwrap();
    (network_id, genesis.initial_roster, gov_sks, lock_sks)
}

fn sample_lock_entry(anchor_id: [u8; 32], pow_nonce: u64) -> (HmnnAnchorParams, LockEntry) {
    let params = HmnnAnchorParams {
        network_id: [0x22; 32],
        creator_root_pub: det_key(3).verifying_key().to_bytes(),
        retain_until_quarter: encode_quarter(2035, 1).unwrap(),
    };
    let aid = if anchor_id == [0u8; 32] {
        params.anchor_id()
    } else {
        anchor_id
    };
    let creator_sk = det_key(3);
    let sender_sk = det_key(4);
    let sender_pub = sender_sk.verifying_key().to_bytes();
    let slot = derive_slot(&aid, &[0x07; 32]);
    let payload = [0xAA; HOP_ENCRYPTED_PAYLOAD_LEN];
    let mut proof = CausalOutputProof {
        anchor_id: aid,
        slot,
        parent_slot: [0u8; 32],
        output_branch: 0,
        depth: 0,
        child_lock: [0x08; 32],
        sender_pubkey: sender_pub,
        receiver_pubkey_hash: hash_pubkey_sha3(&[0x55; 32]),
        change_pubkey_hash: None,
        encrypted_payload_hash: hash_encrypted_payload(&payload),
        causal_sig: [0u8; 64],
    };
    proof.causal_sig = sender_sk.sign(&proof.digest().unwrap()).to_bytes();
    let root_sig = creator_sk
        .sign(&compute_root_mig_auth_digest(&aid, &slot, &sender_pub))
        .to_bytes();
    let entry = LockEntry {
        slot,
        parent_slot: [0u8; 32],
        output_branch: 0,
        depth: 0,
        child_lock: [0x08; 32],
        sender_pubkey: sender_pub,
        receiver_pubkey_hash: proof.receiver_pubkey_hash,
        change_pubkey_hash: None,
        causal_sig: proof.causal_sig,
        root_mig_sig: Some(root_sig),
        encrypted_payload: payload,
        pow_nonce,
    };
    (params, entry)
}

#[test]
fn proto_swap_gov_key_rejects_existing_or_duplicate_target() {
    let now = 1_797_000_000u64;
    let (_net, r0, gov_sks, _) = build_7_operator_cell(now);

    // Valid 3 simultaneous 1-to-1 SwapGovKey swaps (churn_cap(7) == 2, so all 3 MUST consume 0 churn slots)
    let fresh_sk0 = det_key(199);
    let fresh_pub0 = fresh_sk0.verifying_key().to_bytes();
    let fresh_sk2 = det_key(198);
    let fresh_pub2 = fresh_sk2.verifying_key().to_bytes();
    let fresh_sk4 = det_key(196);
    let fresh_pub4 = fresh_sk4.verifying_key().to_bytes();
    let mut r1_ok = r0.clone();
    r1_ok.epoch_id = 1;
    r1_ok.prev_roster_hash = r0.roster_hash().unwrap();
    r1_ok.issued_at = now + 10;
    r1_ok.roster_valid_until = r1_ok.issued_at + ROSTER_MAX_VALIDITY_SECS;
    r1_ok.operators[0].gov_pub = fresh_pub0;
    r1_ok.operators[2].gov_pub = fresh_pub2;
    r1_ok.operators[4].gov_pub = fresh_pub4;
    r1_ok.operators.sort_by(|a, b| a.gov_pub.cmp(&b.gov_pub));
    let mut sw_ok0 = SwapGovKey {
        network_id: r1_ok.network_id,
        epoch_id: 1,
        old_gov_pub: r0.operators[0].gov_pub,
        new_gov_pub: fresh_pub0,
        issued_at: now,
        old_gov_sig: [0u8; 64],
    };
    sw_ok0.old_gov_sig = gov_sks[0].sign(&sw_ok0.digest()).to_bytes();
    let mut sw_ok2 = SwapGovKey {
        network_id: r1_ok.network_id,
        epoch_id: 1,
        old_gov_pub: r0.operators[2].gov_pub,
        new_gov_pub: fresh_pub2,
        issued_at: now,
        old_gov_sig: [0u8; 64],
    };
    sw_ok2.old_gov_sig = gov_sks[2].sign(&sw_ok2.digest()).to_bytes();
    let mut sw_ok4 = SwapGovKey {
        network_id: r1_ok.network_id,
        epoch_id: 1,
        old_gov_pub: r0.operators[4].gov_pub,
        new_gov_pub: fresh_pub4,
        issued_at: now,
        old_gov_sig: [0u8; 64],
    };
    sw_ok4.old_gov_sig = gov_sks[4].sign(&sw_ok4.digest()).to_bytes();
    let d_ok = r1_ok.roster_hash().unwrap();
    let pairs_ok: Vec<(usize, [u8; 64])> = (1..=5)
        .map(|i| (i, gov_sks[i].sign(&d_ok).to_bytes()))
        .collect();
    r1_ok.gov_quorum_sigs = QuorumSigBundle::from_indexed_sigs(7, pairs_ok).unwrap();
    r1_ok
        .verify_transition(&r0, &[], &[], &[sw_ok0.clone(), sw_ok2, sw_ok4])
        .unwrap();

    // Swap where old_k still remains in next roster (new_k inserted instead of replacing old_k) -> REJECTED
    let mut r1_kept_old = r0.clone();
    r1_kept_old.epoch_id = 1;
    r1_kept_old.prev_roster_hash = r0.roster_hash().unwrap();
    r1_kept_old.issued_at = now + 10;
    r1_kept_old.roster_valid_until = r1_kept_old.issued_at + ROSTER_MAX_VALIDITY_SECS;
    let mut op_extra = r0.operators[0].clone();
    op_extra.gov_pub = fresh_pub0;
    op_extra.lock_pub = det_key(197).verifying_key().to_bytes();
    r1_kept_old.operators.push(op_extra);
    r1_kept_old
        .operators
        .sort_by(|a, b| a.gov_pub.cmp(&b.gov_pub));
    assert_eq!(
        r1_kept_old.verify_transition(&r0, &[], &[], &[sw_ok0]),
        Err(HmnnWireError::InvalidRoster(
            "SwapGovKey did not replace old_gov_pub with new_gov_pub"
        ))
    );

    // Replacing op[0] -> op[1]'s ALREADY existing key (collides with prev_govs -> churn bypass!)
    let existing_target = r0.operators[1].gov_pub;
    let mut r1 = r0.clone();
    r1.epoch_id = 1;
    r1.prev_roster_hash = r0.roster_hash().unwrap();
    r1.issued_at = now + 10;
    r1.roster_valid_until = r1.issued_at + ROSTER_MAX_VALIDITY_SECS;
    r1.operators.remove(0);

    let mut sw_collide = SwapGovKey {
        network_id: r1.network_id,
        epoch_id: 1,
        old_gov_pub: r0.operators[0].gov_pub,
        new_gov_pub: existing_target,
        issued_at: now,
        old_gov_sig: [0u8; 64],
    };
    sw_collide.old_gov_sig = gov_sks[0].sign(&sw_collide.digest()).to_bytes();

    let d1 = r1.roster_hash().unwrap();
    let pairs: Vec<(usize, [u8; 64])> = (1..=5)
        .map(|i| (i, gov_sks[i].sign(&d1).to_bytes()))
        .collect();
    r1.gov_quorum_sigs = QuorumSigBundle::from_indexed_sigs(7, pairs).unwrap();

    assert_eq!(
        r1.verify_transition(&r0, &[], &[], &[sw_collide]),
        Err(HmnnWireError::InvalidRoster(
            "SwapGovKey new_gov_pub collides with existing or swapped operator"
        ))
    );

    // Duplicate new_gov_pub across two swaps (operators 0 and 1 mapping onto one new key)
    let shared_new = det_key(200);
    let shared_new_pub = shared_new.verifying_key().to_bytes();
    let mut r1_dup = r0.clone();
    r1_dup.epoch_id = 1;
    r1_dup.prev_roster_hash = r0.roster_hash().unwrap();
    r1_dup.issued_at = now + 10;
    r1_dup.roster_valid_until = r1_dup.issued_at + ROSTER_MAX_VALIDITY_SECS;
    r1_dup.operators[0].gov_pub = shared_new_pub;
    r1_dup.operators.remove(1);
    r1_dup.operators.sort_by(|a, b| a.gov_pub.cmp(&b.gov_pub));
    let mut sw_a = SwapGovKey {
        network_id: r1_dup.network_id,
        epoch_id: 1,
        old_gov_pub: r0.operators[0].gov_pub,
        new_gov_pub: shared_new_pub,
        issued_at: now,
        old_gov_sig: [0u8; 64],
    };
    sw_a.old_gov_sig = gov_sks[0].sign(&sw_a.digest()).to_bytes();
    let mut sw_b = SwapGovKey {
        network_id: r1_dup.network_id,
        epoch_id: 1,
        old_gov_pub: r0.operators[1].gov_pub,
        new_gov_pub: shared_new_pub,
        issued_at: now,
        old_gov_sig: [0u8; 64],
    };
    sw_b.old_gov_sig = gov_sks[1].sign(&sw_b.digest()).to_bytes();
    assert_eq!(
        r1_dup.verify_transition(&r0, &[], &[], &[sw_a, sw_b]),
        Err(HmnnWireError::InvalidRoster(
            "SwapGovKey new_gov_pub collides with existing or swapped operator"
        ))
    );
}

#[test]
fn proto_voluntary_exit_requires_departing_operator_signature() {
    let now = 1_797_000_000u64;
    let (_net, r0, gov_sks, _) = build_7_operator_cell(now);

    let mut r1 = r0.clone();
    r1.epoch_id = 1;
    r1.prev_roster_hash = r0.roster_hash().unwrap();
    r1.issued_at = now + 10;
    r1.roster_valid_until = r1.issued_at + ROSTER_MAX_VALIDITY_SECS;
    // Remove operator at non-zero index (idx = 2) with 0d notice to cover `1u64 << idx`.
    r1.operators.remove(2);

    let digest = r1.roster_hash().unwrap();

    // Quorum WITHOUT operator 2's signature claiming voluntary_exit -> REJECTED!
    let without_op2: Vec<(usize, [u8; 64])> = [0, 1, 3, 4, 5]
        .into_iter()
        .map(|i| (i, gov_sks[i].sign(&digest).to_bytes()))
        .collect();
    r1.gov_quorum_sigs = QuorumSigBundle::from_indexed_sigs(7, without_op2).unwrap();
    assert_eq!(
        r1.verify_transition(&r0, &[], &[r0.operators[2].gov_pub], &[]),
        Err(HmnnWireError::InvalidRoster(
            "voluntary_exit requires departing operator gov_sk signature"
        ))
    );

    // Same transition INCLUDING operator 2's own cold signature -> ACCEPTED!
    let with_op2: Vec<(usize, [u8; 64])> = (1..=5)
        .map(|i| (i, gov_sks[i].sign(&digest).to_bytes()))
        .collect();
    r1.gov_quorum_sigs = QuorumSigBundle::from_indexed_sigs(7, with_op2).unwrap();
    r1.verify_transition(&r0, &[], &[r0.operators[2].gov_pub], &[])
        .unwrap();
}

#[test]
fn proto_wire_decoders_reject_inflated_counts_and_nonzero_pow() {
    // 1. FederationDirectory inflated cell_count (0xFFFF) on short buffer
    let mut bad_dir = Vec::new();
    bad_dir.extend_from_slice(&HMNN_PROTOCOL_VERSION.to_le_bytes());
    bad_dir.push(HMNN_KEY_SUITE_ED25519);
    bad_dir.extend_from_slice(&[0x11; 32]); // federation_id
    bad_dir.extend_from_slice(&1u64.to_le_bytes()); // dir_seq
    bad_dir.extend_from_slice(&100u64.to_le_bytes()); // issued_at
    bad_dir.extend_from_slice(&200u64.to_le_bytes()); // valid_until
    bad_dir.extend_from_slice(&u16::MAX.to_le_bytes()); // cell_count
    assert_eq!(
        FederationDirectory::from_bytes(&bad_dir),
        Err(HmnnWireError::UnexpectedEof)
    );

    // 2. AnchorLocksResponse inflated slot count & non-zero pow_nonce & bad state consistency
    let mut bad_al = Vec::new();
    bad_al.extend_from_slice(&ANCHOR_LOCKS_MAGIC);
    bad_al.push(1);
    bad_al.extend_from_slice(&0u32.to_le_bytes());
    bad_al.extend_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(
        AnchorLocksResponse::from_bytes(&bad_al),
        Err(HmnnWireError::UnexpectedEof)
    );

    let (params, bad_pow_entry) = sample_lock_entry([0u8; 32], 42);
    let mut al_pow = AnchorLocksResponse {
        version: 1,
        epoch_id: 0,
        slots: vec![AnchorLockSlotView {
            state: WireSlotStateTag::FirstWrite,
            branch_allowance: 127,
            entry_a: bad_pow_entry.clone(),
            entry_b: None,
            commit_qc: None,
        }],
    }
    .to_bytes()
    .unwrap();
    assert_eq!(
        AnchorLocksResponse::from_bytes(&al_pow),
        Err(HmnnWireError::NonZeroPowNonce(42))
    );
    al_pow.clear();

    let (_, good_entry) = sample_lock_entry([0u8; 32], 0);
    let bad_state_al = AnchorLocksResponse {
        version: 1,
        epoch_id: 0,
        slots: vec![AnchorLockSlotView {
            state: WireSlotStateTag::Finalized,
            branch_allowance: 127,
            entry_a: good_entry.clone(),
            entry_b: None,
            commit_qc: None,
        }],
    }
    .to_bytes()
    .unwrap();
    assert_eq!(
        AnchorLocksResponse::from_bytes(&bad_state_al),
        Err(HmnnWireError::InvalidBatch(
            "Finalized slot view requires commit_qc without entry_b"
        ))
    );

    // 3. SnapshotPageResponse rejects mismatched bucket & non-zero pow_nonce & inflated count
    let mut bad_sp = Vec::new();
    bad_sp.extend_from_slice(&SNAPSHOT_PAGE_MAGIC);
    bad_sp.push(1);
    bad_sp.extend_from_slice(&0u32.to_le_bytes());
    bad_sp.extend_from_slice(&0u64.to_le_bytes());
    bad_sp.push(0);
    bad_sp.extend_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(
        SnapshotPageResponse::from_bytes(&bad_sp),
        Err(HmnnWireError::UnexpectedEof)
    );

    let wrong_bucket_sp = SnapshotPageResponse {
        version: 1,
        epoch_id: 0,
        next_cursor: 0,
        has_more: false,
        records: vec![SnapshotSlotRecord {
            bucket: params.anchor_id()[0].wrapping_add(1),
            anchor_params: params,
            state: WireSlotStateTag::FirstWrite,
            branch_allowance: 127,
            path_split_count: 0,
            accounted_weight_units: 0,
            stamp_origin: SlotStampOrigin::None,
            entry_a: good_entry,
            entry_b: None,
            commit_qc: None,
        }],
    }
    .to_bytes()
    .unwrap();
    assert_eq!(
        SnapshotPageResponse::from_bytes(&wrong_bucket_sp),
        Err(HmnnWireError::InvalidBatch(
            "snapshot bucket mismatches anchor_id[0]"
        ))
    );
}

#[test]
fn proto_retention_rejects_expired_quarter() {
    // 2026-12-11 UTC lies in quarter 2026 Q4.
    let now_2026 = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let current_q = encode_quarter(2026, 4).unwrap();
    let max_q = encode_quarter(2028, 4).unwrap(); // current_q + 8 when cell_max_quarters == 8

    // Boundary: exact current_q is valid
    let at_current = HmnnAnchorParams {
        network_id: [0x11; 32],
        creator_root_pub: [0x22; 32],
        retain_until_quarter: current_q,
    };
    at_current
        .validate_retention(now_2026, None, 44, true)
        .unwrap();

    // Boundary: current_q - 1 (already expired) is rejected for genesis
    let just_expired = HmnnAnchorParams {
        network_id: [0x11; 32],
        creator_root_pub: [0x22; 32],
        retain_until_quarter: current_q - 1,
    };
    assert_eq!(
        just_expired.validate_retention(now_2026, None, 44, true),
        Err(HmnnWireError::InvalidRetention(
            "retain_until_quarter is already expired"
        ))
    );

    // Older expired quarter is also rejected
    let old_expired = HmnnAnchorParams {
        network_id: [0x11; 32],
        creator_root_pub: [0x22; 32],
        retain_until_quarter: encode_quarter(2020, 1).unwrap(),
    };
    assert_eq!(
        old_expired.validate_retention(now_2026, None, 44, true),
        Err(HmnnWireError::InvalidRetention(
            "retain_until_quarter is already expired"
        ))
    );

    // Boundary: exact max_q is valid, max_q + 1 fails for genesis
    let at_max = HmnnAnchorParams {
        network_id: [0x11; 32],
        creator_root_pub: [0x22; 32],
        retain_until_quarter: max_q,
    };
    at_max.validate_retention(now_2026, None, 8, true).unwrap();

    let over_max = HmnnAnchorParams {
        network_id: [0x11; 32],
        creator_root_pub: [0x22; 32],
        retain_until_quarter: max_q + 1,
    };
    assert_eq!(
        over_max.validate_retention(now_2026, None, 8, true),
        Err(HmnnWireError::InvalidRetention(
            "retain_until_quarter exceeds retention horizon cap"
        ))
    );

    // Non-genesis (depth >= 1): honors 30-day post-quarter purge grace and does not retroactively apply lowered cell_max_quarters
    let q3_2026 = encode_quarter(2026, 3).unwrap();
    let q3_purge_at = humoco_proto::bucket_purge_after_secs(q3_2026).unwrap();
    let q3_params = HmnnAnchorParams {
        network_id: [0x11; 32],
        creator_root_pub: [0x22; 32],
        retain_until_quarter: q3_2026,
    };
    // 1 second before purge deadline: accepted for depth >= 1, rejected for genesis
    q3_params
        .validate_retention(q3_purge_at - 1, None, 44, false)
        .unwrap();
    assert_eq!(
        q3_params.validate_retention(q3_purge_at - 1, None, 44, true),
        Err(HmnnWireError::InvalidRetention(
            "retain_until_quarter is already expired"
        ))
    );
    // Exact purge deadline: rejected for depth >= 1
    assert_eq!(
        q3_params.validate_retention(q3_purge_at, None, 44, false),
        Err(HmnnWireError::InvalidRetention(
            "retain_until_quarter is already expired"
        ))
    );
    // Already-anchored voucher exceeding a lowered cell_max_quarters still spends at depth >= 1
    over_max
        .validate_retention(now_2026, None, 8, false)
        .unwrap();
    // Invalid pre-2020 timestamp fails closed even for depth >= 1
    assert_eq!(
        q3_params.validate_retention(0, None, 44, false),
        Err(HmnnWireError::InvalidRetention(
            "invalid current UTC timestamp"
        ))
    );

    // Boundary: voucher_deletable_at_ms must be covered by retain_until_quarter
    let valid_future = HmnnAnchorParams {
        network_id: [0x11; 32],
        creator_root_pub: [0x22; 32],
        retain_until_quarter: encode_quarter(2027, 4).unwrap(),
    };
    let covered_ms = ymd_first_utc_secs(2027, 6).unwrap() * 1000;
    valid_future
        .validate_retention(now_2026, Some(covered_ms), 44, true)
        .unwrap();
    let uncovered_ms = ymd_first_utc_secs(2030, 1).unwrap() * 1000;
    assert_eq!(
        valid_future.validate_retention(now_2026, Some(uncovered_ms), 44, true),
        Err(HmnnWireError::InvalidRetention(
            "retain_until_quarter does not cover voucher deletable_at"
        ))
    );
}

#[test]
fn proto_snapshot_signs_metadata_and_vm_stamp_verifies_key() {
    let now = 1_797_000_000u64;
    let (net, r0, _, lock_sks) = build_7_operator_cell(now);
    let lock_pubs = r0.lock_pubkeys();

    let (locks_d, acc_d, root) = (
        [0x11; 32],
        [0x22; 32],
        compute_snapshot_root(&net, 0, &[0x11; 32], &[0x22; 32]),
    );
    let mut snap = EpochFrozenSnapshot {
        network_id: net,
        epoch_id: 0,
        roster_epoch_id: 0,
        snapshot_quarter: encode_quarter(2026, 4).unwrap(),
        locks_digest: locks_d,
        accounting_digest: acc_d,
        snapshot_root: root,
        finalized_depth0_count: 10,
        finalized_weight_units: 1280,
        own_server_totals: Vec::new(),
        foreign_cell_totals: Vec::new(),
        lock_quorum_sigs: QuorumSigBundle {
            signer_bitmap: 0,
            sigs: Vec::new(),
        },
    };
    let digest = snap.signing_digest();
    let pairs: Vec<(usize, [u8; 64])> = (0..5)
        .map(|i| (i, lock_sks[i].sign(&digest).to_bytes()))
        .collect();
    snap.lock_quorum_sigs = QuorumSigBundle::from_indexed_sigs(7, pairs).unwrap();
    snap.verify(&lock_pubs).unwrap();

    // Tampering metadata fields MUST fail signature verification!
    let mut tampered = snap.clone();
    tampered.finalized_depth0_count = 999;
    assert_eq!(
        tampered.verify(&lock_pubs),
        Err(HmnnWireError::InvalidSignature)
    );
    let mut tampered_weight = snap;
    tampered_weight.finalized_weight_units = 0;
    assert_eq!(
        tampered_weight.verify(&lock_pubs),
        Err(HmnnWireError::InvalidSignature)
    );

    // VmRollbackStamp self-signed verification
    let stamp = VmRollbackStamp::sign_with_key(&net, 0, 7, [0xAB; 32], &lock_sks[0]);
    assert!(stamp.verify(&net, &lock_pubs[0]));
    assert!(!stamp.verify(&net, &lock_pubs[1]));
    let mut forged = stamp;
    forged.write_seq = 9_999;
    assert!(!forged.verify(&net, &lock_pubs[0]));
}

#[test]
fn proto_phase2_federation_roster_and_throttled_revoked_servers() {
    use curve25519_dalek::{constants::RISTRETTO_BASEPOINT_POINT, scalar::Scalar};
    use rand::{rngs::StdRng, SeedableRng};

    let now = ymd_first_utc_secs(2026, 12).unwrap() + 10 * 86_400;
    let fed_id = [0x33; 32];
    let mut g_sks = [det_key(10), det_key(11), det_key(12), det_key(13)];
    g_sks.sort_by_key(|sk| sk.verifying_key().to_bytes());
    let g_pubs: Vec<[u8; 32]> = g_sks.iter().map(|s| s.verifying_key().to_bytes()).collect();

    let mut fed0 = FederationRoster {
        federation_id: fed_id,
        epoch_id: 0,
        prev_roster_hash: [0u8; 32],
        issued_at: now,
        valid_until: now + ROSTER_MAX_VALIDITY_SECS,
        gov_pubkeys: g_pubs.clone(),
        gov_quorum_sigs: QuorumSigBundle {
            signer_bitmap: 0,
            sigs: Vec::new(),
        },
    };
    let h0 = fed0.roster_hash().unwrap();
    let pairs0: Vec<(usize, [u8; 64])> =
        (0..3).map(|i| (i, g_sks[i].sign(&h0).to_bytes())).collect();
    fed0.gov_quorum_sigs = QuorumSigBundle::from_indexed_sigs(4, pairs0).unwrap();
    fed0.verify_self_signed().unwrap();

    // Rotate key 0 via SwapGovKey into epoch 1
    let new_sk = det_key(91);
    let swap = SwapGovKey::sign(
        fed_id,
        1,
        &g_sks[0],
        new_sk.verifying_key().to_bytes(),
        now + 60,
    );
    let mut g1_pubs = g_pubs[1..].to_vec();
    g1_pubs.push(new_sk.verifying_key().to_bytes());
    g1_pubs.sort();

    let mut fed1 = FederationRoster {
        federation_id: fed_id,
        epoch_id: 1,
        prev_roster_hash: h0,
        issued_at: now + 60,
        valid_until: now + 60 + ROSTER_MAX_VALIDITY_SECS,
        gov_pubkeys: g1_pubs,
        gov_quorum_sigs: QuorumSigBundle {
            signer_bitmap: 0,
            sigs: Vec::new(),
        },
    };
    let h1 = fed1.roster_hash().unwrap();
    let pairs1: Vec<(usize, [u8; 64])> =
        (0..3).map(|i| (i, g_sks[i].sign(&h1).to_bytes())).collect();
    fed1.gov_quorum_sigs = QuorumSigBundle::from_indexed_sigs(4, pairs1).unwrap();
    fed1.verify_transition(&fed0, &[swap]).unwrap();

    // Variable AlliedCellEntry (revoked_servers + prev_root_stamp_pub) + CellStatus::Throttled
    let old_root = det_key(77);
    let new_root = det_key(78);
    let cur_month = encode_epoch_month(2026, 12).unwrap();
    let cell_id = [0xAA; 32];
    let entry = AlliedCellEntry {
        cell_id,
        root_stamp_pub: new_root.verifying_key().to_bytes(),
        status: CellStatus::Throttled,
        tier_flags: 1,
        min_cert_seq: 1,
        prev_root_stamp_pub: Some((old_root.verifying_key().to_bytes(), cur_month + 2)),
        revoked_servers: vec![(2, 5)],
    };
    let raw_entry = entry.to_bytes().unwrap();
    assert!((MIN_FED_CELL_ENTRY_LEN..=MAX_FED_CELL_ENTRY_LEN).contains(&raw_entry.len()));
    assert_eq!(AlliedCellEntry::from_bytes(&raw_entry).unwrap(), entry);

    let mut rng = StdRng::seed_from_u64(0xABCD);
    let base_sk = Scalar::from(424_242u64);
    let base_pub = (base_sk * RISTRETTO_BASEPOINT_POINT).compress().to_bytes();
    let cert_s1 = DelegationCert::create_signed(
        cell_id,
        1,
        1,
        cur_month,
        cur_month + 1,
        2_500,
        base_pub,
        &old_root,
    )
    .unwrap();
    let target = [0xBB; 32];
    let bundle_root = [0xCC; 32];
    let p_attr = derive_tweaked_pubkey(&base_pub, StampPurpose::Postage, cur_month, 16).unwrap();
    let x_attr = derive_tweaked_secret(&base_sk, StampPurpose::Postage, cur_month, 16);
    let msg_h = compute_stamp_message(&target, &bundle_root, StampPurpose::Postage, cur_month, 16);
    let (comm, nonces) = issuer_start_blind_session(&mut rng, StampPurpose::Postage, cur_month, 16);
    let (breq, bst) = client_blind_message(&mut rng, &comm, p_attr, msg_h).unwrap();
    let bresp = issuer_sign_blinded_clause(&mut rng, nonces, &x_attr, &breq).unwrap();
    let cstamp = client_unblind_stamp(&bst, &bresp).unwrap();

    // Server 1 passes under Throttled + prev_root_stamp_pub overlap; server 2 with seq 4 fails.
    let st_s1 = StampAttachment {
        purpose: StampPurpose::Postage,
        epoch_month: cur_month,
        weight_class: 16,
        cert: cert_s1,
        cell_stamp: cstamp.clone(),
    };
    st_s1.verify(&target, &bundle_root, &entry, now).unwrap();

    let cert_s2 = DelegationCert::create_signed(
        cell_id,
        2,
        4,
        cur_month,
        cur_month + 1,
        2_500,
        base_pub,
        &new_root,
    )
    .unwrap();
    let st_s2 = StampAttachment {
        purpose: StampPurpose::Postage,
        epoch_month: cur_month,
        weight_class: 16,
        cert: cert_s2,
        cell_stamp: cstamp,
    };
    assert_eq!(
        st_s2.verify(&target, &bundle_root, &entry, now),
        Err(HmnnWireError::InvalidStamp(
            "DelegationCert server_id revoked in cell/directory"
        ))
    );
}

#[test]
fn proto_phase2_snapshot_totals_binding_and_entry_cap() {
    let now = 1_797_000_000u64;
    let (net, r0, _, lock_sks) = build_7_operator_cell(now);
    let lock_pubs = r0.lock_pubkeys();
    let mut snap = EpochFrozenSnapshot {
        network_id: net,
        epoch_id: 0,
        roster_epoch_id: 0,
        snapshot_quarter: encode_quarter(2026, 4).unwrap(),
        locks_digest: [0x11; 32],
        accounting_digest: [0x22; 32],
        snapshot_root: compute_snapshot_root(&net, 0, &[0x11; 32], &[0x22; 32]),
        finalized_depth0_count: 2,
        finalized_weight_units: 144,
        own_server_totals: vec![ServerEpochAccounting {
            server_id: 1,
            depth0_count: 1,
            tq_units: 128,
            entry_quarters: 512,
        }],
        foreign_cell_totals: vec![ForeignCellEpochAccounting {
            issuer_cell_id: [0xAB; 32],
            entry_count: 1,
            tq_units: 16,
            entry_quarters: 8,
            postage_small_entries: 1,
            postage_large_entries: 0,
        }],
        lock_quorum_sigs: QuorumSigBundle {
            signer_bitmap: 0,
            sigs: Vec::new(),
        },
    };
    let digest = snap.signing_digest();
    let pairs: Vec<(usize, [u8; 64])> = (0..5)
        .map(|i| (i, lock_sks[i].sign(&digest).to_bytes()))
        .collect();
    snap.lock_quorum_sigs = QuorumSigBundle::from_indexed_sigs(7, pairs).unwrap();

    let raw = snap.to_bytes().unwrap();
    let decoded = EpochFrozenSnapshot::from_bytes(&raw).unwrap();
    decoded.verify(&lock_pubs).unwrap();

    let mut tampered = decoded;
    tampered.foreign_cell_totals[0].entry_quarters += 1;
    assert_eq!(
        tampered.verify(&lock_pubs),
        Err(HmnnWireError::InvalidSignature)
    );

    // Accounting entry cap (> 1024) rejected on decode & encode
    let mut oversized = snap;
    oversized.own_server_totals = (1..=1_025u16)
        .map(|id| ServerEpochAccounting {
            server_id: id,
            depth0_count: 0,
            tq_units: 0,
            entry_quarters: 0,
        })
        .collect();
    assert_eq!(
        oversized.to_bytes(),
        Err(HmnnWireError::InvalidBatch(
            "EpochFrozenSnapshot accounting entries exceed 1024"
        ))
    );
}

#[test]
fn proto_phase2_onboarding_manifest_and_stamp_auth_json() {
    let root_sk = det_key(88);
    let root_pub = root_sk.verifying_key().to_bytes();
    let net_id = [0x99; 32];
    let mut manifest = OnboardingManifest::create_signed(
        net_id,
        1,
        1_797_000_000,
        0,
        "Regio-Notar Nord".to_string(),
        vec![OnboardingIssuerEntry {
            server_id: 1,
            issuer_url: "https://issuer1.regio.example".to_string(),
            topup_url: Some("https://topup.regio.example".to_string()),
            register_url: None,
        }],
        &root_sk,
    )
    .unwrap();
    let policy = StampTrustPolicy {
        cell_id: net_id,
        root_stamp_pub: root_pub,
        prev_root_stamp_pub: None,
        min_cert_seq: 1,
        revoked_servers: &[],
        revoked_roaming_origins: &[],
    };
    manifest.verify(&policy, 1_797_000_000).unwrap();

    manifest.description = "Evil".to_string();
    assert_eq!(
        manifest.verify(&policy, 1_797_000_000),
        Err(HmnnWireError::InvalidSignature)
    );

    let auth = StampAuth::AccountToken {
        auth_token: "tok-123".to_string(),
    };
    let json = serde_json::to_string(&auth).unwrap();
    assert!(json.contains("\"kind\":\"account_token\""));
    assert_eq!(serde_json::from_str::<StampAuth>(&json).unwrap(), auth);

    for origin in [
        SlotStampOrigin::None,
        SlotStampOrigin::OwnServer(7),
        SlotStampOrigin::ForeignCell {
            cell_id: [0xAB; 32],
            postage_is_large: true,
        },
    ] {
        let origin_json = serde_json::to_string(&origin).unwrap();
        assert_eq!(
            serde_json::from_str::<SlotStampOrigin>(&origin_json).unwrap(),
            origin
        );
    }
}

#[test]
fn proto_verify_roster_chain_and_manifest_overlap_and_server_id_symmetry() {
    let now = 1_797_000_000u64;
    let (net_id, r0, gov_sks, _) = build_7_operator_cell(now);

    assert_eq!(verify_roster_chain(&r0, &[]).unwrap(), r0);

    let mut r1 = r0.clone();
    r1.epoch_id = 1;
    r1.prev_roster_hash = r0.roster_hash().unwrap();
    r1.issued_at = now + 60;
    r1.roster_valid_until = r1.issued_at + ROSTER_MAX_VALIDITY_SECS;
    let d1 = r1.roster_hash().unwrap();
    let sigs1: Vec<(usize, [u8; 64])> = (0..5)
        .map(|i| (i, gov_sks[i].sign(&d1).to_bytes()))
        .collect();
    r1.gov_quorum_sigs = QuorumSigBundle::from_indexed_sigs(7, sigs1).unwrap();
    assert_eq!(
        verify_roster_chain(&r0, &[r0.clone(), r1.clone()]).unwrap(),
        r1
    );

    // Forged self-signed epoch-0 replacement must be rejected
    let mut forged_r0 = r0.clone();
    forged_r0.root_stamp_pub = det_key(201).verifying_key().to_bytes();
    let df = forged_r0.roster_hash().unwrap();
    let sigsf: Vec<(usize, [u8; 64])> = (0..5)
        .map(|i| (i, gov_sks[i].sign(&df).to_bytes()))
        .collect();
    forged_r0.gov_quorum_sigs = QuorumSigBundle::from_indexed_sigs(7, sigsf).unwrap();
    assert_eq!(
        verify_roster_chain(&r0, &[forged_r0]),
        Err(HmnnWireError::InvalidRoster(
            "roster_chain root does not match trusted_anchor"
        ))
    );

    // Non-monotonic epoch must be rejected
    assert_eq!(
        verify_roster_chain(&r0, &[r1.clone(), r1.clone()]),
        Err(HmnnWireError::InvalidRoster(
            "non-monotonic roster_chain epoch_id"
        ))
    );

    // 0-day SwapGovKey & voluntary exit (notice_published_at == 0) must pass verify_roster_chain
    let swap_sk = det_key(202);
    let swap_pub = swap_sk.verifying_key().to_bytes();
    let mut r2 = r1.clone();
    r2.epoch_id = 2;
    r2.prev_roster_hash = r1.roster_hash().unwrap();
    r2.issued_at = now + 120;
    r2.roster_valid_until = r2.issued_at + ROSTER_MAX_VALIDITY_SECS;
    r2.notice_published_at = 0;
    r2.operators[0].gov_pub = swap_pub;
    r2.operators.remove(6);
    r2.operators.sort_by(|a, b| a.gov_pub.cmp(&b.gov_pub));
    let d2 = r2.roster_hash().unwrap();
    let sigs2: Vec<(usize, [u8; 64])> = (0..5)
        .map(|i| (i, gov_sks[i].sign(&d2).to_bytes()))
        .collect();
    r2.gov_quorum_sigs = QuorumSigBundle::from_indexed_sigs(7, sigs2).unwrap();
    assert_eq!(
        verify_roster_chain(&r0, &[r1.clone(), r2.clone()]).unwrap(),
        r2
    );

    // Corrupted quorum signature in chain must be rejected
    let mut bad_r2 = r2;
    bad_r2.gov_quorum_sigs.sigs[0][0] ^= 0xFF;
    assert_eq!(
        verify_roster_chain(&r0, &[r1, bad_r2]),
        Err(HmnnWireError::InvalidSignature)
    );

    // OnboardingManifest overlap key valid in until_month, rejected in until_month + 1
    let old_sk = det_key(91);
    let old_pub = old_sk.verifying_key().to_bytes();
    let new_pub = det_key(92).verifying_key().to_bytes();
    let oct_ts = ymd_first_utc_secs(2026, 10).unwrap() + 1_000;
    let nov_ts = ymd_first_utc_secs(2026, 11).unwrap() + 1_000;
    let oct_m = encode_epoch_month(2026, 10).unwrap();

    let m_ok = OnboardingManifest::create_signed(
        net_id,
        1,
        oct_ts,
        0,
        "Cell".to_string(),
        vec![OnboardingIssuerEntry {
            server_id: 1,
            issuer_url: "https://i1.example".to_string(),
            topup_url: None,
            register_url: None,
        }],
        &old_sk,
    )
    .unwrap();
    let overlap_policy = StampTrustPolicy {
        cell_id: net_id,
        root_stamp_pub: new_pub,
        prev_root_stamp_pub: Some((old_pub, oct_m)),
        min_cert_seq: 1,
        revoked_servers: &[],
        revoked_roaming_origins: &[],
    };
    m_ok.verify(&overlap_policy, oct_ts).unwrap();

    let m_expired = OnboardingManifest::create_signed(
        net_id,
        2,
        nov_ts,
        0,
        "Cell".to_string(),
        vec![OnboardingIssuerEntry {
            server_id: 1,
            issuer_url: "https://i1.example".to_string(),
            topup_url: None,
            register_url: None,
        }],
        &old_sk,
    )
    .unwrap();
    assert_eq!(
        m_expired.verify(&overlap_policy, nov_ts),
        Err(HmnnWireError::InvalidSignature)
    );
    // PROTO-F5: backdated manifest verified in nov_ts must STILL fail!
    assert_eq!(
        m_ok.verify(&overlap_policy, nov_ts),
        Err(HmnnWireError::InvalidSignature)
    );

    // ServerEpochAccounting encode_into symmetry: reject server_id == 0
    let mut w = Writer::with_capacity(32);
    let zero_srv = ServerEpochAccounting {
        server_id: 0,
        depth0_count: 1,
        tq_units: 10,
        entry_quarters: 4,
    };
    assert_eq!(
        zero_srv.encode_into(&mut w),
        Err(HmnnWireError::InvalidBatch(
            "ServerEpochAccounting server_id must be >= 1"
        ))
    );
}
