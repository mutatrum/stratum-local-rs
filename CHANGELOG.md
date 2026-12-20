# Changelog

All notable changes to `stratum-local` (the Rust crate) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this crate adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.2] - 2026-12-20

### Added

- `max_graffiti_budget(script_sig_head_len, template_graffiti_len, script_sig_tail_len) -> u8` (`coinbase`, re-exported at crate root): `#![no_std]` `const fn` computing the maximum safe `MiningJob.graffiti_budget` headroom under the 100-byte BIP 34 `scriptSig` ceiling while reserving `MAX_EXTRANONCE_LEN` (16 bytes) for extranonce.

### Fixed

- **Proxy headroom reservation (`proxy::transform_job`)**: switched `effective_budget` calculation to `max_graffiti_budget`, reserving the full 16-byte `MAX_EXTRANONCE_LEN` ceiling per Spec Section 4.1 instead of only 4 bytes.
- **Monotonic vardiff timestamps (`server::Vardiff`)**: clamped `last_activity` and `window_start` with `.max(now)` so a stale/non-monotonic timestamp passed into `record_share` cannot move state backward.

## [0.5.1] - 2026-12-17

### Added

- `stream_coinbase_prefix` and `stream_coinbase_suffix` (`coinbase`, re-exported at crate root): zero-allocation `#![no_std]` streaming of the legacy coinbase halves before and after `miner_extranonce` for template-splitting miners and `(coinbase1, coinbase2)` inspection. `stream_legacy_coinbase` now composes them directly.
- `CoinbaseParts::from_job`: `const fn` constructor from a decoded `MiningJob` plus miner-supplied extranonce, graffiti, and payout outputs.
- `network_name(magic: u32) -> &'static str`: maps `networkMagic` constants to human-readable network names (`"mainnet"`, `"testnet4"`, `"testnet5"`, `"signet"`, `"regtest"`, or `"unknown"`).

## [0.5.0] - 2026-12-16

Implements Stratum Local spec v0.4.0 (policy cleanup, `mutatrum/stratum-local#18`).

### Breaking Changes

- Marked all public error enums `#[non_exhaustive]` (`AddressError`, `DecodeError`, `EncodeError`, `FrameError`, `JobPrepError`, `ShareValidationError`, `SpliceError`) so future spec additions can ship without breaking SemVer. Downstream exhaustive `match` expressions must add a wildcard `_` arm.
- Added `ShareValidationError::EmptyCoinbaseVouts` (`"empty-coinbase-vouts"`), returned by `validate_share_protocol` when `template_vout_count + miner_vout_count == 0`.

### Changed

- **Pre-SegWit Open Mode (`templateVoutCount == 0`)**: `validate_mining_job` and `validate_template_vouts` now accept `template_vout_count == 0` when `template_vouts` is empty (serialized as a NULL pointer per Section 1.1). Segment 0 streaming-order validation is guarded on `!template_vouts.is_empty()`.
- **Pre-BIP 34 (`scriptSigHead`)**: `validate_mining_job` now allows empty `script_sig_head` (serialized as a NULL pointer), while assembled `scriptSig` lengths remain bounded to `2..=100` bytes. `proxy::is_looped_job` guards against empty `broadcast.script_sig_head`.
- **Reward balance**: relaxed `miner::validate_job_additions` from `unallocated_sats + sum(template_vouts) == total_sats` to `<= total_sats`, matching wire validation and Bitcoin consensus.

## [0.4.0] - 2026-12-14

Implements Stratum Local spec v0.3.0.

### Breaking Changes

- **`tokio` feature**: replaced `read_frame` with cancellation-safe `TokioFrameReader` so `tokio::select!` callers cannot lose partial frame state on cancellation.
- **`miner` feature**: decoupled `miner` from `digest`; `prepare_job_with` now requires both `miner` and `digest` (and `prepare_job` requires `miner` and `sha2`).

### Added

- `miner::validate_job_additions` and `ValidatedJobAdditions` for validating job budgets, rolling extranonce width, graffiti, and multi-output `miner_vouts` without computing a Merkle root.
- `CoinbaseParts::legacy_tx_len()` and `CoinbaseParts::weight_need()` for computing coinbase byte length and BIP 141 weight need without hashing or streaming.

## [0.3.0] - 2026-12-10

Initial crates.io release implementing Stratum Local spec v0.3.0.

### Added

- Zero-allocation `#![no_std]` single-segment unpacked Cap'n Proto wire codec (`wire::capnp`, `wire::messages`) with Section 1.1 and Appendix B.1 validation.
- Legacy coinbase streaming, `CompactSize` helpers, `TxOutIter`, BIP 141 weight budget calculation, 80-byte header assembly, and little-endian PoW `check_target` (`coinbase`).
- Generic `digest` feature (`double_sha256_with`, `header_hash_with`, `compute_merkle_root_with`, `prepare_job_with`) for hardware SHA-256 accelerators, alongside software `sha2` helpers.
- High-Bit extranonce prefix slicing (`prefix_slicer`), 256-bit LE target math (`target`), and zero-allocation Base58Check/Bech32/Bech32m address decoding (`address`).
- Miner job preparation and share tracking (`miner`), Section 6.2 intermediary splicing and loop detection (`proxy`), and server session helpers (`ExtranonceAllocator`, `Vardiff` with observed-floor Pareto ramp and silence drought lifeline, `DuplicateShareFilter`, `validate_share_protocol`).
- Cancellation-safe `FrameBuffer<N>` (`embedded-io-async`), async `tokio` framing helpers (`tokio`), and optional `defmt::Format` derives (`defmt`).

[0.5.2]: https://git.mutatrum.com/mutatrum/stratum-local-rs/compare/v0.5.1...v0.5.2
[0.5.1]: https://git.mutatrum.com/mutatrum/stratum-local-rs/compare/v0.5.0...v0.5.1
[0.5.0]: https://git.mutatrum.com/mutatrum/stratum-local-rs/compare/v0.4.0...v0.5.0
[0.4.0]: https://git.mutatrum.com/mutatrum/stratum-local-rs/compare/v0.3.0...v0.4.0
[0.3.0]: https://git.mutatrum.com/mutatrum/stratum-local-rs/releases/tag/v0.3.0
