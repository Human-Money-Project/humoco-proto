//! Focused regression tests for `humoco-proto::hmnn` P1 systemic fixes (`PROTO-F1..F10`,
//! `read_quorum_threshold`, `CommitQc::verify_against_roster`, `StampTrustPolicy`,
//! and `Conflict` entry distinctness).

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signer, SigningKey};
use humoco_proto::hmnn::*;
use humoco_proto::{
    compute_root_mig_auth_digest, derive_slot, encode_quarter, hash_encrypted_payload,
    hash_pubkey_sha3, CausalOutputProof, LockEntry, HOP_ENCRYPTED_PAYLOAD_LEN,
};

fn det_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn build_cell(
    n: usize,
    now_secs: u64,
) -> ([u8; 32], RosterCheckpoint, Vec<SigningKey>, Vec<SigningKey>) {
    let mut raw: Vec<(SigningKey, SigningKey, String)> = (0..n)
        .map(|i| {
            (
                det_key(10 + i as u8),
                det_key(50 + i as u8),
                format!("https://n{i}.cell.example"),
            )
        })
        .collect();
    raw.sort_by_key(|(g, _, _)| g.verifying_key().to_bytes());
    let gov_sks: Vec<SigningKey> = raw.iter().map(|(g, _, _)| g.clone()).collect();
    let lock_sks: Vec<SigningKey> = raw.iter().map(|(_, l, _)| l.clone()).collect();
    let operators = raw
        .into_iter()
        .map(|(g, l, base_url)| OperatorEntry {
            gov_pub: g.verifying_key().to_bytes(),
            lock_pub: l.verifying_key().to_bytes(),
            base_url,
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
        CellGenesis::create_signed(now_secs, [0x77; 32], "P1Cell".to_string(), r0, &gov_refs)
            .unwrap();
    let nid = genesis.verify().unwrap();
    (nid, genesis.initial_roster, gov_sks, lock_sks)
}

fn make_entry(network_id: [u8; 32], seed: u8, branch: u8) -> (HmnnAnchorParams, LockEntry) {
    let creator_sk = det_key(seed);
    let sender_sk = det_key(seed + 1);
    let params = HmnnAnchorParams {
        network_id,
        creator_root_pub: creator_sk.verifying_key().to_bytes(),
        retain_until_quarter: encode_quarter(2035, 1).unwrap(),
    };
    let aid = params.anchor_id();
    let slot = derive_slot(&aid, &[branch; 32]);
    let sender_pub = sender_sk.verifying_key().to_bytes();
    let payload = [seed; HOP_ENCRYPTED_PAYLOAD_LEN];
    let mut proof = CausalOutputProof {
        anchor_id: aid,
        slot,
        parent_slot: [0u8; 32],
        output_branch: branch,
        depth: 0,
        child_lock: [0x09; 32],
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
        output_branch: branch,
        depth: 0,
        child_lock: [0x09; 32],
        sender_pubkey: sender_pub,
        receiver_pubkey_hash: proof.receiver_pubkey_hash,
        change_pubkey_hash: None,
        causal_sig: proof.causal_sig,
        root_mig_sig: Some(root_sig),
        encrypted_payload: payload,
        pow_nonce: 0,
    };
    (params, entry)
}

#[test]
fn p1_read_quorum_threshold_matches_bft_intersection() {
    let expected = [(1, 1), (2, 1), (3, 2), (4, 2), (5, 2), (6, 3), (7, 3)];
    for (n, r) in expected {
        assert_eq!(read_quorum_threshold(n).unwrap(), r, "n={n}");
        let q = quorum_threshold(n).unwrap();
        assert!(q + r > n, "write/read quorum must intersect for n={n}");
    }
    assert_eq!(
        read_quorum_threshold(0),
        Err(HmnnWireError::InvalidCommitteeSize(0))
    );
}

#[test]
fn p1_proto_f1_snapshot_digest_binds_anchor_id_and_path_split_count() {
    let net = [0x11; 32];
    let base = SnapshotSlotDigestInput {
        bucket: 0x05,
        anchor_id: [0x05; 32],
        slot: [0x02; 32],
        state_tag: 2,
        branch_allowance: 127,
        path_split_count: 1,
        entry_a_hash: [0xAA; 32],
        entry_b_hash: None,
        has_qc: true,
    };
    let (_, locks_base, _, root_base) =
        compute_snapshot_digests(&net, 1, std::slice::from_ref(&base), &[]);

    let mut split_tampered = base.clone();
    split_tampered.path_split_count = 0;
    let (_, locks_split, _, root_split) = compute_snapshot_digests(&net, 1, &[split_tampered], &[]);
    assert_ne!(locks_base, locks_split);
    assert_ne!(root_base, root_split);

    let mut anchor_tampered = base;
    anchor_tampered.anchor_id[31] ^= 1;
    let (_, locks_anchor, _, root_anchor) =
        compute_snapshot_digests(&net, 1, &[anchor_tampered], &[]);
    assert_ne!(locks_base, locks_anchor);
    assert_ne!(root_base, root_anchor);
}

#[test]
fn p1_proto_f2_equivocation_proof_id_ignores_operator_idx_and_bounds_it() {
    let net = [0x33; 32];
    let op_sk = det_key(42);
    let op_pub = op_sk.verifying_key().to_bytes();
    let r_a = HmnnShardReceipt::sign(net, 0, [0x01; 32], [0x10; 32], 100, 0, &op_sk);
    let r_b = HmnnShardReceipt::sign(net, 0, [0x01; 32], [0x20; 32], 101, 0, &op_sk);
    let p0 = HmnnEquivocationProof::from_receipts(&r_a, &r_b, op_pub).unwrap();
    let mut p1 = p0.clone();
    p1.operator_idx = 5;
    p1.verify().unwrap();
    assert_eq!(p0.proof_id(), p1.proof_id());

    let mut bad_idx = p0.clone();
    bad_idx.operator_idx = MAX_CELL_OPERATORS as u16;
    assert_eq!(
        bad_idx.verify(),
        Err(HmnnWireError::InvalidEquivocationProof(
            "operator_idx out of bounds (>= MAX_CELL_OPERATORS)"
        ))
    );
    assert_eq!(
        HmnnEquivocationProof::from_bytes(&bad_idx.to_bytes()),
        Err(HmnnWireError::InvalidEquivocationProof(
            "operator_idx out of bounds (>= MAX_CELL_OPERATORS)"
        ))
    );
}

#[test]
fn p1_proto_f3_f9_directory_n1_revocations_and_unique_cell_ids() {
    let now = 1_797_000_000u64;
    let fed_sk = det_key(80);
    let mk_rev = |id: [u8; 32]| {
        let mut r = EndorsementRevocation {
            endorsement_id: id,
            revoked_at: now,
            cold_quorum_sigs: QuorumSigBundle {
                signer_bitmap: 0,
                sigs: Vec::new(),
            },
        };
        let d = r.digest();
        r.cold_quorum_sigs =
            QuorumSigBundle::from_indexed_sigs(1, [(0, fed_sk.sign(&d).to_bytes())]).unwrap();
        r
    };
    let mut dir = FederationDirectory {
        protocol_version: 1,
        key_suite: 1,
        federation_id: [0xFA; 32],
        dir_seq: 1,
        issued_at: now,
        valid_until: now + 86_400,
        allied_cells: Vec::new(),
        lanes: Vec::new(),
        endorsements: Vec::new(),
        revocations: vec![mk_rev([0x01; 32]), mk_rev([0x02; 32])],
        offender_proofs: Vec::new(),
        cold_quorum_sigs: QuorumSigBundle {
            signer_bitmap: 0,
            sigs: Vec::new(),
        },
    };
    let d = dir.digest().unwrap();
    dir.cold_quorum_sigs =
        QuorumSigBundle::from_indexed_sigs(1, [(0, fed_sk.sign(&d).to_bytes())]).unwrap();
    let bytes = dir.to_bytes().unwrap();
    let decoded = FederationDirectory::from_bytes(&bytes).unwrap();
    assert_eq!(decoded.revocations.len(), 2);

    // Duplicate cell_id rejected (PROTO-F9)
    let entry = AlliedCellEntry {
        cell_id: [0xCC; 32],
        root_stamp_pub: det_key(91).verifying_key().to_bytes(),
        prev_root_stamp_pub: None,
        status: CellStatus::Active,
        tier_flags: 1,
        min_cert_seq: 1,
        revoked_servers: Vec::new(),
    };
    dir.allied_cells = vec![entry.clone(), entry];
    assert_eq!(
        dir.encode_body(),
        Err(HmnnWireError::InvalidDirectory(
            "duplicate cell_id in allied_cells"
        ))
    );
}

#[test]
fn p1_proto_f4_f6_f7_f8_governance_invariants() {
    let now = 1_797_000_000u64;
    let (net, r0, gov_sks, _) = build_cell(7, now);

    // PROTO-F4: committee size jump 7 -> 4 (delta 3 > churn_cap(7)=2) rejected by verify_chain_link
    let mut r_bad_size = r0.clone();
    r_bad_size.epoch_id = 1;
    r_bad_size.prev_roster_hash = r0.roster_hash().unwrap();
    r_bad_size.issued_at = now + 10;
    r_bad_size.roster_valid_until = r_bad_size.issued_at + ROSTER_MAX_VALIDITY_SECS;
    r_bad_size.operators.truncate(4);
    let d = r_bad_size.roster_hash().unwrap();
    r_bad_size.gov_quorum_sigs =
        QuorumSigBundle::from_indexed_sigs(7, (0..5).map(|i| (i, gov_sks[i].sign(&d).to_bytes())))
            .unwrap();
    assert_eq!(
        r_bad_size.verify_chain_link(&r0),
        Err(HmnnWireError::InvalidRoster(
            "committee size change exceeds churn_cap(K)"
        ))
    );

    // PROTO-F6: EndorsementCert > 180d rejected; future issued_at rejected by allows_stranger_green
    let long_cert = EndorsementCert {
        protocol_version: 1,
        key_suite: 1,
        issuer_id: [0x11; 32],
        target_id: [0x22; 32],
        target_role: EndorsementRole::NotaryCell,
        target_min_epoch_id: 0,
        target_min_n: 7,
        max_depth: 0,
        issued_at: now,
        valid_until: now + ROSTER_MAX_VALIDITY_SECS + 1,
        cold_quorum_sigs: QuorumSigBundle {
            signer_bitmap: 0,
            sigs: Vec::new(),
        },
    };
    assert_eq!(
        long_cert.encode_body(),
        Err(HmnnWireError::InvalidEndorsement(
            "valid_until must be within (issued_at, issued_at + 180d]"
        ))
    );
    let mut future_cert = long_cert;
    future_cert.valid_until = now + 86_400;
    assert!(!future_cert.allows_stranger_green(now - 1));
    assert!(future_cert.allows_stranger_green(now));

    // PROTO-F7: HotKeyRevocation rejects new_lock_pub == gov_pub and colliding key
    let rev_same_gov = HotKeyRevocation::sign(
        net,
        0,
        &gov_sks[0],
        r0.operators[0].lock_pub,
        r0.operators[0].gov_pub,
        now,
    );
    assert_eq!(
        rev_same_gov.verify(&r0),
        Err(HmnnWireError::InvalidRoster(
            "new_lock_pub must differ from gov_pub"
        ))
    );
    let rev_collide = HotKeyRevocation::sign(
        net,
        0,
        &gov_sks[0],
        r0.operators[0].lock_pub,
        r0.operators[1].lock_pub,
        now,
    );
    assert_eq!(
        rev_collide.verify(&r0),
        Err(HmnnWireError::InvalidRoster(
            "new_lock_pub collides with an existing operator key"
        ))
    );

    // PROTO-F8: FederationRoster epoch overflow at u32::MAX rejected
    let fed_sk = det_key(66);
    let fed_r0 = FederationRoster {
        federation_id: [0xEE; 32],
        epoch_id: u32::MAX,
        prev_roster_hash: [0x01; 32],
        issued_at: now,
        valid_until: now + 86_400,
        gov_pubkeys: vec![fed_sk.verifying_key().to_bytes()],
        gov_quorum_sigs: QuorumSigBundle {
            signer_bitmap: 0,
            sigs: Vec::new(),
        },
    };
    assert_eq!(
        fed_r0.verify_transition(&fed_r0, &[]),
        Err(HmnnWireError::InvalidRoster(
            "FederationRoster epoch_id overflow"
        ))
    );
}

#[test]
fn p1_commit_qc_verify_against_roster_excludes_revoked_hot_keys() {
    let now = 1_797_000_000u64;
    let (net, r0, gov_sks, lock_sks) = build_cell(7, now);
    let lock_pubs = r0.lock_pubkeys();
    let slot = [0x44; 32];
    let entry_hash = [0x55; 32];
    // 5-of-7 CommitQc (exact Q(7) = 5)
    let receipts5: Vec<HmnnShardReceipt> = (0..5)
        .map(|i| HmnnShardReceipt::sign(net, 0, slot, entry_hash, now, i as u16, &lock_sks[i]))
        .collect();
    let qc5 = CommitQc::from_receipts(&lock_pubs, &receipts5).unwrap();
    // 6-of-7 CommitQc (Q(7) + 1)
    let receipts6: Vec<HmnnShardReceipt> = (0..6)
        .map(|i| HmnnShardReceipt::sign(net, 0, slot, entry_hash, now, i as u16, &lock_sks[i]))
        .collect();
    let qc6 = CommitQc::from_receipts(&lock_pubs, &receipts6).unwrap();

    let rev = HotKeyRevocation::sign(net, 0, &gov_sks[0], lock_pubs[0], [0u8; 32], now + 1);
    rev.verify(&r0).unwrap();

    assert_eq!(
        qc5.verify_against_roster(&r0, std::slice::from_ref(&rev)),
        Err(HmnnWireError::InvalidQuorumBundle(
            "insufficient non-revoked signatures for 2/3 quorum"
        ))
    );
    assert_eq!(qc6.verify_against_roster(&r0, &[rev]).unwrap(), 5);
}

#[test]
fn p1_conflict_slot_view_rejects_duplicate_entry_a_eq_entry_b() {
    let (_params, entry_a) = make_entry([0x22; 32], 20, 0);
    let bytes = AnchorLocksResponse {
        version: 1,
        epoch_id: 0,
        slots: vec![AnchorLockSlotView {
            state: WireSlotStateTag::Conflict,
            branch_allowance: 127,
            entry_a: entry_a.clone(),
            entry_b: Some(entry_a),
            commit_qc: None,
        }],
    }
    .to_bytes()
    .unwrap();
    assert_eq!(
        AnchorLocksResponse::from_bytes(&bytes),
        Err(HmnnWireError::InvalidBatch(
            "Conflict/DualQcLocked entries must have distinct entry_hash"
        ))
    );
}

#[test]
fn p1_proto_f10_origin_zero_and_invalid_quarter_and_split_count_rejected() {
    let mut w = Writer::with_capacity(8);
    assert_eq!(
        SlotStampOrigin::OwnServer(0).encode_into(&mut w),
        Err(HmnnWireError::InvalidBatch(
            "OwnServer origin server_id must be >= 1"
        ))
    );
    let (params, entry) = make_entry([0x22; 32], 25, 0);
    let bad_split_bytes = SnapshotPageResponse {
        version: 1,
        epoch_id: 0,
        next_cursor: 0,
        has_more: false,
        records: vec![SnapshotSlotRecord {
            bucket: params.anchor_id()[0],
            anchor_params: params,
            state: WireSlotStateTag::FirstWrite,
            branch_allowance: 127,
            path_split_count: MAX_SPLITS_PER_PATH + 1,
            accounted_weight_units: 0,
            stamp_origin: SlotStampOrigin::None,
            entry_a: entry,
            entry_b: None,
            commit_qc: None,
        }],
    }
    .to_bytes()
    .unwrap();
    assert_eq!(
        SnapshotPageResponse::from_bytes(&bad_split_bytes),
        Err(HmnnWireError::InvalidAllowance(
            "snapshot path_split_count exceeds MAX_SPLITS_PER_PATH (6)"
        ))
    );

    // StampTrustPolicy enforces min_cert_seq & revoked_servers on DelegationCert
    let root_sk = det_key(99);
    let home = [0x11; 32];
    let now = ymd_first_utc_secs(2026, 10).unwrap() + 86_400;
    let oct = encode_epoch_month(2026, 10).unwrap();
    let base_pub = (Scalar::from(7u64) * RISTRETTO_BASEPOINT_POINT)
        .compress()
        .to_bytes();
    let cert =
        DelegationCert::create_signed(home, 2, 3, oct, oct + 1, 2_500, base_pub, &root_sk).unwrap();
    let policy = StampTrustPolicy {
        cell_id: home,
        root_stamp_pub: root_sk.verifying_key().to_bytes(),
        prev_root_stamp_pub: None,
        min_cert_seq: 1,
        revoked_servers: &[(2, 4)],
        revoked_roaming_origins: &[],
    };
    assert_eq!(
        cert.verify_for_stamp_request_with_policy(
            &policy,
            &home,
            StampPurpose::Postage,
            oct,
            Some(2),
            now
        ),
        Err(HmnnWireError::InvalidStamp(
            "DelegationCert server_id revoked in cell/directory"
        ))
    );
}

#[test]
fn p1_fix_round_overlap_grace_blinded_request_finalized_qc_and_fed_roster_issued_at() {
    // 1. +7d UTC month-boundary grace window for prev_root_stamp_pub on DelegationCert (Some(until))
    let prev_root = det_key(91);
    let new_root = det_key(92);
    let home = [0x22; 32];
    let oct = encode_epoch_month(2026, 10).unwrap();
    let nov_start = ymd_first_utc_secs(2026, 11).unwrap();
    let base_pub = (Scalar::from(9u64) * RISTRETTO_BASEPOINT_POINT)
        .compress()
        .to_bytes();
    let cert =
        DelegationCert::create_signed(home, 1, 1, oct, oct, 2_500, base_pub, &prev_root).unwrap();
    let policy = StampTrustPolicy {
        cell_id: home,
        root_stamp_pub: new_root.verifying_key().to_bytes(),
        prev_root_stamp_pub: Some((prev_root.verifying_key().to_bytes(), oct)),
        min_cert_seq: 1,
        revoked_servers: &[],
        revoked_roaming_origins: &[],
    };
    // Within +7d grace (Nov 2) -> accepted
    assert!(cert
        .verify_for_stamp_request_with_policy(
            &policy,
            &home,
            StampPurpose::Postage,
            oct,
            Some(1),
            nov_start + 86_400
        )
        .is_ok());
    // Past +7d grace (Nov 8) -> rejected by UTC stamp window
    assert_eq!(
        cert.verify_for_stamp_request_with_policy(
            &policy,
            &home,
            StampPurpose::Postage,
            oct,
            Some(1),
            nov_start + 7 * 86_400
        ),
        Err(HmnnWireError::InvalidStamp(
            "requested epoch_month is outside current/grace UTC stamp window"
        ))
    );
    // Past +7d grace with cert spanning Nov also rejected on overlap (cert_valid_until_month > until_month)
    let cert_nov =
        DelegationCert::create_signed(home, 1, 1, oct, oct + 1, 2_500, base_pub, &prev_root)
            .unwrap();
    assert_eq!(
        cert_nov.verify_for_stamp_request_with_policy(
            &policy,
            &home,
            StampPurpose::Postage,
            oct + 1,
            Some(1),
            nov_start + 86_400
        ),
        Err(HmnnWireError::InvalidSignature)
    );
    // OnboardingManifest (cert_valid_until_month == None) remains strict after month rollover
    let manifest = OnboardingManifest::create_signed(
        home,
        1,
        nov_start + 100,
        0,
        "Test Cell".to_string(),
        vec![],
        &prev_root,
    )
    .unwrap();
    assert_eq!(
        manifest.verify(&policy, nov_start + 86_400),
        Err(HmnnWireError::InvalidSignature)
    );

    // 2. BlindedClauseRequest::from_bytes rejects non-canonical challenge scalar
    let mut bad_req = [0u8; 144];
    bad_req[16..48].fill(0xFF);
    assert_eq!(
        BlindedClauseRequest::from_bytes(&bad_req),
        Err(HmnnWireError::InvalidStamp(
            "non-canonical blinded challenge scalar"
        ))
    );

    // 3. Finalized SnapshotPageResponse rejects mismatched commit_qc entry_hash / slot
    let (nid, _r0, _gov_sks, _lock_sks) = build_cell(4, nov_start);
    let (params, entry_a) = make_entry(nid, 40, 0);
    let (_params2, entry_other) = make_entry(nid, 42, 0);
    let wrong_hash = entry_other.entry_hash().unwrap();
    let bad_qc = CommitQc {
        network_id: nid,
        epoch_id: 0,
        slot: entry_a.slot,
        entry_hash: wrong_hash,
        quorum_sigs: QuorumSigBundle {
            signer_bitmap: 0b0111,
            sigs: vec![[0u8; 64]; 3],
        },
    };
    let bad_snap = SnapshotPageResponse {
        version: 1,
        epoch_id: 0,
        next_cursor: 0,
        has_more: false,
        records: vec![SnapshotSlotRecord {
            bucket: params.anchor_id()[0],
            anchor_params: params,
            state: WireSlotStateTag::Finalized,
            branch_allowance: 127,
            path_split_count: 0,
            accounted_weight_units: 0,
            stamp_origin: SlotStampOrigin::None,
            entry_a,
            entry_b: None,
            commit_qc: Some(bad_qc),
        }],
    }
    .to_bytes()
    .unwrap();
    assert_eq!(
        SnapshotPageResponse::from_bytes(&bad_snap),
        Err(HmnnWireError::InvalidBatch(
            "Finalized commit_qc slot or entry_hash mismatches entry_a"
        ))
    );

    // 4. FederationRoster::verify_transition rejects non-monotonic issued_at
    let g_sks: Vec<SigningKey> = (0..3).map(|i| det_key(120 + i)).collect();
    let mut g_pubs: Vec<[u8; 32]> = g_sks.iter().map(|s| s.verifying_key().to_bytes()).collect();
    g_pubs.sort();
    let g_sk_refs: Vec<SigningKey> = g_pubs
        .iter()
        .map(|p| {
            g_sks
                .iter()
                .find(|s| &s.verifying_key().to_bytes() == p)
                .unwrap()
                .clone()
        })
        .collect();
    let mut fed0 = FederationRoster {
        federation_id: [0x55; 32],
        epoch_id: 0,
        prev_roster_hash: [0u8; 32],
        issued_at: nov_start + 1_000,
        valid_until: nov_start + ROSTER_MAX_VALIDITY_SECS,
        gov_pubkeys: g_pubs.clone(),
        gov_quorum_sigs: QuorumSigBundle {
            signer_bitmap: 0,
            sigs: Vec::new(),
        },
    };
    let d0 = fed0.roster_hash().unwrap();
    let pairs0: Vec<(usize, [u8; 64])> = (0..3)
        .map(|i| (i, g_sk_refs[i].sign(&d0).to_bytes()))
        .collect();
    fed0.gov_quorum_sigs = QuorumSigBundle::from_indexed_sigs(3, pairs0).unwrap();
    let mut fed1 = FederationRoster {
        federation_id: [0x55; 32],
        epoch_id: 1,
        prev_roster_hash: d0,
        issued_at: nov_start + 999,
        valid_until: nov_start + ROSTER_MAX_VALIDITY_SECS + 100,
        gov_pubkeys: g_pubs,
        gov_quorum_sigs: QuorumSigBundle {
            signer_bitmap: 0,
            sigs: Vec::new(),
        },
    };
    let d1 = fed1.roster_hash().unwrap();
    let pairs1: Vec<(usize, [u8; 64])> = (0..3)
        .map(|i| (i, g_sk_refs[i].sign(&d1).to_bytes()))
        .collect();
    fed1.gov_quorum_sigs = QuorumSigBundle::from_indexed_sigs(3, pairs1).unwrap();
    assert_eq!(
        fed1.verify_transition(&fed0, &[]),
        Err(HmnnWireError::InvalidRoster(
            "FederationRoster issued_at must be monotonic"
        ))
    );
}
