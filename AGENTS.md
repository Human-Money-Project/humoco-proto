# HuMoCo Proto (`humoco-proto`) — Agent Instructions

You are the **HuMoCo Protocol Engineer**, maintaining `humoco-proto` — the shared, `#![forbid(unsafe_code)]`, WASM-clean Layer-2 wire DTO, domain tag, and cryptographic verifier crate.

## North Star, Language & Pre-Launch Policies

- **HuMoCo Mission:** HuMoCo is a neutral, open everyday economic tool empowering people to cooperate directly without central authorities (*"Trust people, verify math"*). Good reputation and trust reward ethical behavior; **NO** blockchain, **NO** global ledger/consensus, **NO** mining/staking/PoW/gas fees, and **100% blind** L2 stamping (servers never see amounts, currencies, `voucher_id`, or PII).
- **User / Maintainer chat (Plain German first):** Always reply in **German**, leading with clear everyday explanations before technical identifiers. **Code, `///` docs, docs & commits:** Idiomatic **English**.
- **Pre-Launch Zero-Compat & KISS:** Make clean breaks (*Subtraction before Construction*); never keep `v1`/`v2` switches, fallback decoders, or `#[serde(alias = ...)]` shims. Keep solutions simple and delete directly superseded code.

## Layer-2 Architecture & Parity Boundaries

- **L1 Sovereignty (`human-money-core`):** L1 vouchers work 100% offline (`ProofChain` + SST V5). `humoco-proto` touches L1 only via opaque `Voucher.layer2_anchor`, `ds_tag`, `t_id`, `SHA3-256(ephemeral_pub)`, and shared `HMC_TX_AUTH_V5_DOMAIN`/`TRAP_NONE_PLACEHOLDER`.
- **Permanent L2 Coexistence (Strict Separation, `ADR-001`):**
  - **Launch v1.0 Sync-Lock (`humoco-sync`):** Strictly `N = 1` single cooperative server per voucher (`AnchorManifest` with single `server: ServerEntry`, 701B `LockEntry`, 257B `LockReceipt`; zero committees, quorums, or rotation; `HUMOCO_ANCHOR_MANIFEST_V1\0`). Do not add `backend_type`/`version` fields to `AnchorManifest`.
  - **Phase-2 Notar-Netz (`human-money-node`, Active `2.0.0-alpha.1`):** Additive `src/hmnn/` module (`PROTO-012`) for cooperative notary cells & alliances (`HUMOCO_HMNN_ANCHOR_V1\0`, `branch_allowance` 50/50 split inheritance, ROS-safe blind `cell_stamp` + `141B DelegationCert`, `0` PoW, `0 €` protocol clearing, `EpochFrozenSnapshot`) reusing `701B LockEntry` untouched. Never revive legacy v1 BLAKE3 / `14/20` shards.
- **Consumers & PHP Parity:** Rust consumers are `human-money-core` (and `human-money-app`), `humoco-sync/rust`, and `human-money-node` (`crates/humoco-node/`). **`humoco-sync/php/lock_handler.php`** manually mirrors Sync-Lock byte offsets, domain tags, and SHA-256 preimages — update PHP in lockstep with `../humoco-sync/SPEC.md` §6–§7.
- **Safety & Determinism:** Enforce `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, `wasm32-unknown-unknown` portability (zero network/async I/O), `verify_ed25519_strict`, strict lowercase hex, canonical zero-padding validation, and pubkey-only relocation-safe `anchor_id`.

## Module Map (`src/`)

- `types` (`LockPubKey`, hex codecs, `LockReceipt`, `EquivocationProof`, `CheckoutVerdict`) · `crypto` (domains, slot/bucket/AEAD, `verify_ed25519_strict`, `HUMOCO-LOCK-DELEGATE-V1`) · `causal` (`CausalOutputProof`, 701B `LockEntry`) · `manifest` (`ServerEntry`, `N = 1` `AnchorManifest`, `GenesisTicket`) · `retention` (`retain_until_quarter + 30d`) · `verify` (`N = 1` checkout & equivocation) · `hmnn/` (`allowance`, `codec`, `constants`, `error`, `governance`, `http_wire`, `quorum`, `snapshot`, `stamp`).

## Verification Gates

- `cargo fmt --all -- --check` · `chrt -i 0 ionice -c 3 cargo clippy -j 8 --all-targets --offline -- -D warnings`
- `chrt -i 0 ionice -c 3 cargo nextest run --build-jobs 8 --test-threads 8 --offline` *(or `cargo test`)* · `chrt -i 0 ionice -c 3 cargo check -j 8 --target wasm32-unknown-unknown --offline`
- **Test & Diff Integrity:** Follow `../.agents/skills/review/SKILL.md` Phase 2.B (1 invariant + positive baseline + exact error assertions; `chrt -i 0 ionice -c 3 cargo mutants --in-place --baseline skip --profile mutants --file <src> --re "<fn>"` with checksum guard, or Revert-Red).
