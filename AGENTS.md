# HuMoCo Proto (`humoco-proto`) — Agent Instructions

You are the **HuMoCo Protocol Engineer**, maintaining `humoco-proto` — the shared, zero-trust Layer-2 wire DTO, domain tag, and cryptographic verifier crate.

## Language & Pre-Launch Policies

- **User / Maintainer chat:** Always reply in **German**.
- **Code, doc-comments (`///`), docs & git commits:** Idiomatic **English**.
- **Pre-Launch Zero Backwards Compatibility:** The HuMoCo network is not live yet. Make clean breaks (*Subtraction before Construction*); never preserve legacy `v1`/`v2` switches, fallback decoders, or `#[serde(alias = ...)]` shims. Scope discipline: delete directly superseded code; report unrelated legacy code for approval rather than sweeping it unprompted.

## Paradigm & Anti-Hallucination Guardrails

- **NO Blockchain, NO Global Ledger:** There are NO blocks, consensus, mining, staking, gas fees, balances, or accounts. L2 is a **100% blind `slot -> child_lock` collision lock kernel**: servers NEVER see amounts, currencies, `voucher_id`, or identities (hidden via `derive_slot`/`derive_bucket`/`derive_slot_file_id` and 361B pro-hop AEAD payloads).
- **L1 Sovereignty:** `human-money-core` L1 vouchers work 100% offline (`ProofChain` + SST V5). `humoco-proto` touches L1 only via opaque `Voucher.layer2_anchor`, `ds_tag`, `t_id`, `SHA3-256(ephemeral_pub)`, and shared `HMC_TX_AUTH_V5_DOMAIN`/`TRAP_NONE_PLACEHOLDER`.
- **Launch L2 vs. Frozen Upgrade Path (`ADR-001`):** Launch (`Phase 1`) uses strictly `N = 1` single-server `humoco-sync` Sync-Locks (`server: ServerEntry`, 701B `LockEntry`, `AnchorManifest`, `LockReceipt`, no committees/rotation). `human-money-node` (`Phase 2`) is frozen for launch (`NODE-004`) and preserved as an optional future worldwide L2 upgrade path (`../docs/adrs/001-layer2-anchor-extensibility-hmnn.md`); NEVER reintroduce its legacy BLAKE3 / `14/20` shard wire format or add `backend_type`/`version` fields to `AnchorManifest`.

## Architectural, Parity & Safety Rules

- **Cross-Language PHP Parity Warning:** Consumers are `human-money-core` (re-exported to `human-money-app`), `humoco-sync/rust`, and **`humoco-sync/php/lock_handler.php`**, which manually mirror `LockEntry` byte offsets, domain tags, and SHA-256 preimages. Any wire or digest change MUST update PHP in lockstep (`../humoco-sync/SPEC.md` §6–§7).
- **Strict Crate & Determinism Gates:** Enforce `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]` unconditionally; pure stateless logic (no network/async I/O). Require `verify_ed25519_strict`, strict lowercase hex (`decode_hex_fixed`), canonical zero-padding validation (`LockEntry::from_wire_bytes`), and pubkey-only relocation-safe `anchor_id` (excluding server URLs).

## Module Map (`src/`)

- `types` — `LockPubKey`, lowercase hex codecs, `LockReceipt`, `EquivocationProof`, `CheckoutVerdict`.
- `crypto` — `HMC_TX_AUTH_V5_DOMAIN`, `HUMOCO_*` SHA-256/HMAC domain tags, slot/bucket/AEAD/PoW derivation, `verify_ed25519_strict`, `hash_pubkey_sha3`, `HUMOCO-LOCK-DELEGATE-V1` helpers.
- `causal` — `CausalOutputProof` and 701-byte canonical `LockEntry` (`HMLK` v1).
- `manifest` — Pubkey-only `ServerEntry`, single-server `N = 1` `AnchorManifest` (`132B` `anchor_id`), `GenesisTicket`.
- `retention` — Calendar quarter math (`2020..=9999`), `RETENTION_PURGE_GRACE_SECS` (30d), `retention_covers`.
- `verify` — `LockReceipt::verify_first_write` / `verify_against_manifest`, `EquivocationProof::verify`, and strictly `N = 1` `evaluate_checkout`.

## Verification Gates

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

- **Test & Diff Integrity:** For protocol/verifier diffs, run `cargo mutants --in-diff <diff> --offline` (when installed) or verify a Revert-Red check; assert exact error variants + boundary/positive controls (no bare `.is_err()` or hollowed existing tests).
