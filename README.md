<div align="center">

<img src="https://raw.githubusercontent.com/Human-Money-Project/.github/main/profile/assets/logo-256.png" alt="Human Money Logo" width="84" />

# `humoco-proto` — Shared Layer-2 Wire & Verifier Kernel

**Version:** `0.3.3` · **Safety:** `#![forbid(unsafe_code)]` · `#![deny(missing_docs)]` · **`wasm32`-clean** · **License:** Apache-2.0

</div>

`humoco-proto` is the single source of truth for Layer-2 wire formats, cryptographic domain separators, quarterly retention math, and zero-trust verifiers in the **Human Money** ecosystem. By sharing one audited Rust kernel across clients and servers — with zero unsafe code and full `wasm32-unknown-unknown` portability — both Launch v1.0 Sync-Locks and Phase-2 Notary Cells verify identical bytes everywhere.

---

## What Lives Here

### 1. Launch v1.0: Strictly `N = 1` Cooperative Sync-Locks
* **`types.rs`** — Canonical `701B LockEntry`, `257B LockReceipt`, `GenesisTicket`, `EquivocationProof`, and `SyncRevocationNotice`.
* **`manifest.rs`** — Static, pubkey-pinned single-server `AnchorManifest` (`132B` `anchor_id`, `HUMOCO-LOCK-DELEGATE-V1` domain relocation without changing `anchor_id`).
* **`causal.rs`** — B1 payload-bound `CausalOutputProof` (`SHA-256(encrypted_payload)`) verifying causal spend history without exposing voucher plaintext.
* **`crypto.rs`** — Domain separators (`HMC_TX_AUTH_V5_DOMAIN`, `HUMOCO_LOCK_RECEIPT_V1`, etc.) and signature verification helpers.
* **`retention.rs` & `verify.rs`** — Quarterly lock retention helpers (`YYYY-QN` + 30d grace) and single-server `evaluate_checkout` policy checks.

### 2. Phase-2: Cooperative HMNN v2+ Notary Cells & Alliances (`src/hmnn/`)
* **`allowance.rs`** — Embedded `branch_allowance` 50/50 split inheritance and `T(q)` 7-day grace math keeping 95–99% of transfers globally stamp-free.
* **`stamp.rs`** — ROS-safe 4-clause Ristretto255 Blind Schnorr `cell_stamp` and `141B DelegationCert` for rare `POSTAGE` (`M == 0`) minting/resets.
* **`governance.rs`** — `CellGenesis`, `RosterCheckpoint`, `RosterHeartbeat`, `HotKeyRevocation`, `SwapGovKey`, and `< 10 KB` `FederationDirectory` with `key_suite` PQ reserve.
* **`quorum.rs` & `snapshot.rs`** — `CommitQc`, `HmnnShardReceipt`, `HmnnEquivocationProof`, and 256-bucket `EpochFrozenSnapshot` digests.
* **`http_wire.rs`, `codec.rs`, `constants.rs`, `error.rs`** — Deterministic binary hot-path codecs and pure HTTP/2 wire DTOs.

---

## Ecosystem Consumers

- [`human-money-core`](https://github.com/Human-Money-Project/human-money-core) (`human_money_core` `0.8.6`) — L1/L2 client & WASM bridge
- [`human-money-postbox`](https://github.com/Human-Money-Project/human-money-postbox) (`human-money-postbox` `0.4.16`) — Rust daemon (`php/` mirrors wire parity in PHP ≥ 8.1)
- [`human-money-node`](https://github.com/Human-Money-Project/human-money-node) (`2.0.0-alpha.4`) — Phase-2 cooperative notary cells
- [`human-money-app`](https://github.com/Human-Money-Project/human-money-app) (`0.12.1`) — Desktop & Mobile (Android) Tauri v2 client

---

## Development & Verification

```bash
git clone https://github.com/Human-Money-Project/humoco-proto.git
cd humoco-proto

cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo check --target wasm32-unknown-unknown
```

See [`STATUS.md`](STATUS.md) for version history and milestone details (`PROTO-001`–`PROTO-012`).

## License

Licensed under the **Apache License 2.0** — see [`LICENSE`](LICENSE) for details.
