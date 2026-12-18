// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Zero-allocation `#![no_std]` protocol library for **Stratum Local**.
//!
//! Implements single-segment unpacked Cap'n Proto wire framing (`stratum.capnp`),
//! candidate legacy coinbase streaming and weight budget helpers, and Section 4.2
//! high-bit extranonce prefix slicing with zero dependencies by default.
//!
//! Optional Cargo features:
//! - `std`: enables standard library support (required by `server` and `tokio`)
//! - `digest`: `compute_merkle_root_with`, `header_hash_with`, `double_sha256_with`, generic
//!   over the SHA-256 implementation (any `digest::Digest` with a 32-byte output, such as a
//!   hardware SHA accelerator's)
//! - `sha2`: `compute_merkle_root`, `header_hash`, `double_sha256` (`sha2::Sha256`; implies `digest`)
//! - `address`: zero-allocation Bitcoin address to `scriptPubKey` decoding
//! - `miner`: `#![no_std]` miner job preparation, `SubmitShare` assembly, and `InFlightShares`
//! - `proxy`: `#![no_std]` Section 6.2 intermediary job/share splicing and loop detection
//! - `server`: `ExtranonceAllocator`, `Vardiff`, `DuplicateShareFilter`, and `validate_share_protocol`
//! - `embedded-io-async`: cancellation-safe [`FrameBuffer`]
//! - `tokio`: async `read_frame` / `write_frame` helpers for `tokio::io`
//! - `defmt`: `defmt::Format` derives on status and error enums

#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "address")]
pub mod address;
pub mod coinbase;
#[cfg(feature = "miner")]
pub mod miner;
pub mod prefix_slicer;
#[cfg(feature = "proxy")]
pub mod proxy;
#[cfg(feature = "server")]
pub mod server;
pub mod target;
pub mod wire;

/// Default Direct Framed TCP port for `stratum-local://`.
pub const DEFAULT_PORT: u16 = 3332;

/// Default TLS-encapsulated TCP port for `stratum-local+tls://`.
pub const DEFAULT_TLS_PORT: u16 = 4332;

/// Bitcoin mainnet P2P message start (wire `F9 BE B4 D9`, LE `u32`).
pub const MAINNET_MAGIC: u32 = 0xD9B4_BEF9;

/// Bitcoin testnet4 P2P message start (wire `1C 16 3F 28`, LE `u32`).
pub const TESTNET4_MAGIC: u32 = 0x283F_161C;

/// Bitcoin testnet5 P2P message start (BIP 95 `"FIVE"`, wire `46 49 56 45`, LE `u32`).
pub const TESTNET5_MAGIC: u32 = 0x4556_4946;

/// Bitcoin signet P2P message start (wire `0A 03 CF 40`, LE `u32`).
pub const SIGNET_MAGIC: u32 = 0x40CF_030A;

/// Bitcoin regtest P2P message start (wire `FA BF B5 DA`, LE `u32`).
pub const REGTEST_MAGIC: u32 = 0xDAB5_BFFA;

/// Human-readable Bitcoin network name for a P2P `networkMagic` value.
#[must_use]
pub const fn network_name(magic: u32) -> &'static str {
    match magic {
        MAINNET_MAGIC => "mainnet",
        TESTNET4_MAGIC => "testnet4",
        TESTNET5_MAGIC => "testnet5",
        SIGNET_MAGIC => "signet",
        REGTEST_MAGIC => "regtest",
        _ => "unknown",
    }
}

#[cfg(feature = "address")]
pub use crate::address::{AddressError, decode_script_pubkey};
pub use crate::coinbase::{
    CoinbaseParts, MAX_COINBASE_WEIGHT_NEED, MAX_MINER_EXTRANONCE_LEN, MAX_SCRIPT_PUBKEY_LEN,
    MAX_SCRIPTSIG_LEN, MAX_TXOUT_LEN, MIN_SCRIPTSIG_LEN, TxOutIter, WITNESS_RESERVED_WEIGHT,
    WITNESS_SCALE_FACTOR, build_block_header, build_txout, check_target, coinbase_weight_need,
    compact_size_len, iter_txouts, max_graffiti_budget, parse_txout, read_compact_size,
    stream_coinbase_prefix, stream_coinbase_suffix, stream_legacy_coinbase,
    validate_template_vouts, vout_compact_size_delta, write_compact_size,
};
#[cfg(feature = "digest")]
pub use crate::coinbase::{
    MerkleResult, compute_merkle_root_with, double_sha256_with, header_hash_with,
};
#[cfg(feature = "sha2")]
pub use crate::coinbase::{compute_merkle_root, double_sha256, header_hash};
#[cfg(all(feature = "miner", feature = "sha2"))]
pub use crate::miner::prepare_job;
#[cfg(all(feature = "miner", feature = "digest"))]
pub use crate::miner::prepare_job_with;
#[cfg(feature = "miner")]
pub use crate::miner::{
    DEFAULT_MAX_IN_FLIGHT_SHARES, InFlightShares, JobPrepError, PreparedJob, TargetState,
    ValidatedJobAdditions, build_miner_extranonce, validate_job_additions,
};
pub use crate::prefix_slicer::{
    MAX_PREFIX_LEN, MAX_SLOT_ID, TIER0_LIMIT, TIER1_LIMIT, TIER2_LIMIT, decode_slot, encode_slot,
    is_valid_prefix, prefix_len, slot_encoded_len,
};
#[cfg(feature = "proxy")]
pub use crate::proxy::{
    CLOSED_MODE_MIN_DOWNSTREAM_EXTRANONCE, JobSpliceParams, OPEN_MODE_MIN_DOWNSTREAM_EXTRANONCE,
    ShareSpliceBuffers, SpliceError, is_looped_job, splice_mining_job, splice_submit_share,
};
#[cfg(feature = "server")]
pub use crate::server::{
    DuplicateShareFilter, ExtranonceAllocator, ExtranonceLease, QUARANTINE_DURATION,
    ShareValidationError, ValidatedShare, Vardiff, VardiffConfig, validate_share_protocol,
};
pub use crate::target::{
    DIFF1_TARGET_LE, cmp_u256_le, difficulty_from_target, max_target_le, min_target_le,
    nbits_to_target_le, target_from_difficulty,
};
pub use crate::wire::{
    DISC_MINING_JOB, DISC_REGISTER_REQUEST, DISC_REGISTER_RESPONSE, DISC_SET_TARGET,
    DISC_SHARE_RESPONSE, DISC_SUBMIT_SHARE, DecodeError, EncodeError, MAX_FRAME_SIZE,
    MAX_MERKLE_PATH_LEN, MAX_MINER_GRAFFITI_LEN, MAX_REASON_LEN, MAX_SERVER_AGENT_LEN,
    MAX_SERVER_IDENTITY_LEN, MAX_SESSION_EXTRANONCE_LEN, MAX_USER_AGENT_LEN, MAX_USER_IDENTITY_LEN,
    MiningJob, RegisterRequest, RegisterResponse, RegisterStatus, SetTarget, ShareResponse,
    ShareStatus, StratumMessage, SubmitShare, WORD_BYTES, decode_frame, decode_payload,
    encode_frame, encode_payload, expected_merkle_depth, parse_frame_len,
};
#[cfg(feature = "embedded-io-async")]
pub use crate::wire::{FrameBuffer, FrameError};
#[cfg(feature = "tokio")]
pub use crate::wire::{
    TokioFrameReader, decode_frame_io, encode_frame_vec, write_frame, write_frame_timeout,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_name_matches_known_magics() {
        assert_eq!(network_name(MAINNET_MAGIC), "mainnet");
        assert_eq!(network_name(TESTNET4_MAGIC), "testnet4");
        assert_eq!(network_name(TESTNET5_MAGIC), "testnet5");
        assert_eq!(network_name(SIGNET_MAGIC), "signet");
        assert_eq!(network_name(REGTEST_MAGIC), "regtest");
        assert_eq!(network_name(0x1234_5678), "unknown");
    }
}
