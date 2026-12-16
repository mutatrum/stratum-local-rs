# `stratum-local` Rust Crate

[![crates.io](https://img.shields.io/crates/v/stratum-local.svg)](https://crates.io/crates/stratum-local)
[![docs.rs](https://docs.rs/stratum-local/badge.svg)](https://docs.rs/stratum-local)

Zero-allocation `#![no_std]` protocol library for **Stratum Local** ([BIP: Stratum Local](https://git.mutatrum.com/mutatrum/stratum-local/src/branch/main/spec/bip-stratum-local.md)), targeting embedded mining firmware (ESP32, ARM Cortex-M, bare-metal ASIC control boards) as well as host-side Rust nodes, intermediaries, and tools.

- `#![no_std]` with zero heap allocation (`alloc` is not required).
- `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used)]`.
- Zero mandatory dependencies with default features (`default = []`).
- Verified against the normative wire, coinbase, Merkle, block header, and High-Bit prefix-slicing vectors in [`spec/bip-stratum-local/test-vectors.md`](https://git.mutatrum.com/mutatrum/stratum-local/src/branch/main/spec/bip-stratum-local/test-vectors.md).

## Modules

| Module | Purpose |
| :--- | :--- |
| `wire::capnp` | Minimal bounds-checked single-segment unpacked Cap'n Proto reader and writer. |
| `wire::messages` | Typed `StratumMessage` codec (`RegisterRequest`, `RegisterResponse`, `MiningJob`, `SubmitShare`, `ShareResponse`, `SetTarget`), `parse_frame_len`, `decode_frame`, `encode_frame`, and Appendix B.1 / Section 1.1 validation. |
| `wire::frame_buffer` | Cancellation-safe static `FrameBuffer<N>` for `embedded-io-async` streams (behind the `embedded-io-async` feature). |
| `wire::tokio_io` | Cancellation-safe `TokioFrameReader` and async `write_frame` helpers for `tokio::io` streams (behind the `tokio` feature). |
| `coinbase` | Streaming legacy coinbase serialization (`stream_legacy_coinbase`, plus `stream_coinbase_prefix` / `stream_coinbase_suffix` for template-splitting miners), `CompactSize` helpers, `TxOut` builder and `templateVouts` validator, BIP 141 `coinbaseWeightNeed` calculation, 80-byte block header assembly, little-endian PoW `check_target`, and optional `SHA256d` Merkle root folding (`sha2` feature). |
| `target` | Zero-allocation 256-bit LE target math (`DIFF1_TARGET_LE`, `cmp_u256_le`, `min_target_le`, `max_target_le`, `nbits_to_target_le`, `target_from_difficulty`). |
| `prefix_slicer` | Section 4.2 self-describing High-Bit extranonce prefix encoding and decoding (`encode_slot`, `decode_slot`, `prefix_len`, `is_valid_prefix`). |
| `address` | Zero-allocation Bitcoin address to `scriptPubKey` decoder supporting Base58Check (P2PKH, P2SH) and Bech32/Bech32m (P2WPKH, P2WSH, P2TR, and witness v2..=16) for mainnet, testnet/signet, and regtest (behind the `address` feature). |
| `miner` | `#![no_std]` zero-allocation miner helpers: `validate_job_additions`, `prepare_job`, `PreparedJob::build_submit_share`, `TargetState`, and `InFlightShares<N, M>` (behind the `miner` feature). |
| `proxy` | `#![no_std]` zero-allocation Section 6.2 intermediary splicing (`splice_mining_job`, `splice_submit_share`) and topology loop detection (`is_looped_job`) (behind the `proxy` feature). |
| `server` | Node and intermediary downstream components: `ExtranonceAllocator` (with quarantine), `Vardiff` (with `targetId` retention and intermediary upstream ceiling clamp), `DuplicateShareFilter`, and `validate_share_protocol` (behind the `server` feature). |

## Cargo Features

| Feature | Dependencies | Adds |
| :--- | :--- | :--- |
| *(default)* | None | Wire codec, `coinbase` streaming & budget helpers, `target` math, `check_target`, `prefix_slicer`, network magic constants (`MAINNET_MAGIC`, `TESTNET4_MAGIC`, `TESTNET5_MAGIC`, `SIGNET_MAGIC`, `REGTEST_MAGIC`). |
| `std` | `std` | Standard library support (implied by `server` and `tokio`). |
| `digest` | `digest` (`no_std`) | `double_sha256_with`, `header_hash_with`, `compute_merkle_root_with`, `MerkleResult`: generic over the SHA-256 implementation, any `digest::Digest` with a 32-byte output (a hardware SHA accelerator's, for one). |
| `sha2` | `sha2` (`no_std`), `digest` | `double_sha256`, `header_hash`, `compute_merkle_root` with `sha2::Sha256`. |
| `address` | `bs58` (`no_std`), `sha2` | `decode_script_pubkey`, `AddressError`. |
| `miner` | None (`no_std`) | `validate_job_additions`, `ValidatedJobAdditions`, `PreparedJob`, `TargetState`, `InFlightShares`, `build_miner_extranonce` (plus `prepare_job_with` when `digest` is enabled, and `prepare_job` when `sha2` is enabled). |
| `proxy` | None (`no_std`) | `splice_mining_job`, `splice_submit_share`, `is_looped_job`, `JobSpliceParams`, `ShareSpliceBuffers`. |
| `server` | `std`, `sha2` | `ExtranonceAllocator`, `Vardiff`, `DuplicateShareFilter`, `validate_share_protocol`. |
| `embedded-io-async` | `embedded-io-async` | Cancellation-safe `FrameBuffer<N>` and `FrameError`. |
| `tokio` | `std`, `tokio` | Cancellation-safe `TokioFrameReader` and async `write_frame` over `tokio::io`. |
| `defmt` | `defmt` | `defmt::Format` derives on status and error enums. |

## Usage

Add the crate to `Cargo.toml` (enabling only the features you need):

```toml
[dependencies]
stratum-local = { version = "0.5", features = ["miner", "address", "embedded-io-async"] }
```

### Decoding a Frame & Streaming a Candidate Coinbase

```rust,no_run
use stratum_local::{
    CoinbaseParts, StratumMessage, build_block_header, check_target, coinbase_weight_need,
    compute_merkle_root, decode_frame, header_hash,
};

fn handle_frame(frame: &[u8], session_extranonce: &[u8], target: &[u8; 32]) {
    if let Ok(StratumMessage::MiningJob(job)) = decode_frame(frame) {
        let parts = CoinbaseParts {
            coinbase_version: job.coinbase_version,
            coinbase_sequence: job.coinbase_sequence,
            coinbase_lock_time: job.coinbase_lock_time,
            script_sig_head: job.script_sig_head,
            miner_extranonce: session_extranonce,
            template_graffiti: job.template_graffiti,
            miner_graffiti: &[],
            script_sig_tail: job.script_sig_tail,
            miner_vout_count: 0,
            miner_vouts: &[],
            template_vout_count: job.template_vout_count,
            template_vouts: job.template_vouts,
            merkle_path: job.merkle_path,
        };

        let merkle = compute_merkle_root(&parts);
        let _weight_need = coinbase_weight_need(merkle.legacy_tx_len);
        let header = build_block_header(
            job.version,
            job.prev_hash,
            &merkle.merkle_root,
            job.ntime,
            job.nbits,
            0,
        );
        let digest = header_hash(&header);
        let _meets_target = check_target(&digest, target);
    }
}
```

## Building & Testing

```bash
# Run all normative vector and role tests with every optional feature enabled
cargo test --all-features

# Verify zero-dependency no_std core build and tests
cargo test --no-default-features

# Lint with Clippy (pedantic + deny unwrap_used)
cargo clippy --all-targets --all-features -- -D warnings
```

## License

Dual-licensed under `BSD-2-Clause OR CC0-1.0` ([LICENSE-BSD-2-Clause](LICENSE-BSD-2-Clause), [LICENSE-CC0](LICENSE-CC0)).
