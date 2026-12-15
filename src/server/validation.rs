// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Protocol-level `SubmitShare` validation and duplicate share filtering for
//! servers and intermediaries.

use core::fmt;
use std::collections::HashSet;

use crate::coinbase::{
    CoinbaseParts, MAX_SCRIPTSIG_LEN, MIN_SCRIPTSIG_LEN, WITNESS_SCALE_FACTOR, build_block_header,
    check_target, compute_merkle_root, header_hash, validate_template_vouts,
    vout_compact_size_delta,
};
use crate::wire::{MiningJob, SubmitShare};

/// Two-generation duplicate share filter keyed strictly on 32-byte header hash.
///
/// Rotating `current` into `previous` at capacity prevents full-clear replay
/// windows, and keying only on header hash (which already commits to
/// `prev_hash`) avoids resetting on tip changes.
pub struct DuplicateShareFilter {
    current: HashSet<[u8; 32]>,
    previous: HashSet<[u8; 32]>,
    gen_cap: usize,
}

impl DuplicateShareFilter {
    /// Create a new filter retaining up to `gen_cap` hashes per generation.
    #[must_use]
    pub fn new(gen_cap: usize) -> Self {
        Self {
            current: HashSet::new(),
            previous: HashSet::new(),
            gen_cap: gen_cap.max(1),
        }
    }

    /// Returns `true` if `hash` is present in either the current or previous
    /// generation.
    #[must_use]
    pub fn contains(&self, hash: &[u8; 32]) -> bool {
        self.current.contains(hash) || self.previous.contains(hash)
    }

    /// Insert `hash`, rotating generations when `current` reaches `gen_cap`.
    pub fn insert(&mut self, hash: [u8; 32]) {
        if self.current.len() >= self.gen_cap {
            self.previous = core::mem::take(&mut self.current);
        }
        self.current.insert(hash);
    }
}

/// Protocol-level reason [`validate_share_protocol`] rejected a [`SubmitShare`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareValidationError {
    /// `miner_extranonce` does not start with the session's `session_extranonce`.
    BadExtranoncePrefix,
    /// `version` modified bits outside `MiningJob.version_rolling_mask`.
    BadVersionBits,
    /// `miner_graffiti` is non-empty in Closed Mode or exceeds `graffiti_budget`.
    GraffitiBudgetExceeded,
    /// Total coinbase `scriptSig` length violates Open or Closed Mode bounds.
    ScriptSigBounds,
    /// `miner_vouts` is structurally malformed or inconsistent with `miner_vout_count`.
    MalformedMinerVouts,
    /// Combined coinbase output count is zero (`template_vout_count + miner_vout_count == 0`).
    EmptyCoinbaseVouts,
    /// Sum of `miner_vouts` exceeds `MiningJob.unallocated_sats`.
    RewardExceeded,
    /// Miner additions exceed `MiningJob.coinbase_weight_budget`.
    WeightBudgetExceeded,
    /// `SubmitShare.target_id` was unknown/purged and the share did not meet
    /// the network target (Section 5: `ShareStatus::Stale`, `"stale-target"`).
    StaleTarget,
    /// Header hash did not meet the session target (nor the network target).
    LowDifficulty,
}

impl ShareValidationError {
    /// Canonical Stratum Local diagnostic reason string for `ShareResponse.reason`.
    #[must_use]
    pub const fn reason_code(self) -> &'static str {
        match self {
            Self::BadExtranoncePrefix => "bad-extranonce-prefix",
            Self::BadVersionBits => "bad-version-bits",
            Self::GraffitiBudgetExceeded => "graffiti-budget-exceeded",
            Self::ScriptSigBounds => "scriptsig-bounds",
            Self::MalformedMinerVouts => "malformed-miner-vouts",
            Self::EmptyCoinbaseVouts => "empty-coinbase-vouts",
            Self::RewardExceeded => "reward-exceeded",
            Self::WeightBudgetExceeded => "weight-budget-exceeded",
            Self::StaleTarget => "stale-target",
            Self::LowDifficulty => "low-difficulty",
        }
    }
}

impl fmt::Display for ShareValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason_code())
    }
}

impl core::error::Error for ShareValidationError {}

/// Proof-of-work artifacts produced by [`validate_share_protocol`] for an
/// accepted share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedShare {
    /// 80-byte serialized block header.
    pub header: [u8; 80],
    /// 32-byte `SHA256d(header)` in little-endian byte order.
    pub header_hash: [u8; 32],
    /// Computed 32-byte Merkle root (internal `SHA256d` byte order).
    pub merkle_root: [u8; 32],
    /// Legacy coinbase transaction byte length.
    pub legacy_tx_len: usize,
    /// `true` if `header_hash <= network_target_le` (candidate block solution).
    pub meets_network_target: bool,
}

/// Perform protocol-level `SubmitShare` validation (prefix ownership, version
/// rolling mask, Open/Closed Mode `scriptSig`, `graffitiBudget`, `minerVouts`
/// structure/reward/weight budgets, Merkle root, and `PoW` target checks).
///
/// Pass `session_target_le = None` when `share.target_id` was unknown or purged:
/// per Section 5, such a share is rejected with [`ShareValidationError::StaleTarget`]
/// unless it satisfies `network_target_le`.
///
/// # Errors
///
/// Returns [`ShareValidationError`] on any protocol violation or insufficient
/// proof-of-work.
pub fn validate_share_protocol(
    job: &MiningJob<'_>,
    share: &SubmitShare<'_>,
    session_extranonce: &[u8],
    session_target_le: Option<&[u8; 32]>,
    network_target_le: &[u8; 32],
) -> Result<ValidatedShare, ShareValidationError> {
    if !share.miner_extranonce.starts_with(session_extranonce) {
        return Err(ShareValidationError::BadExtranoncePrefix);
    }

    if (share.version & !job.version_rolling_mask) != (job.version & !job.version_rolling_mask) {
        return Err(ShareValidationError::BadVersionBits);
    }

    if job.script_sig_len > 0 {
        if !share.miner_graffiti.is_empty() {
            return Err(ShareValidationError::GraffitiBudgetExceeded);
        }
    } else if share.miner_graffiti.len() > usize::from(job.graffiti_budget) {
        return Err(ShareValidationError::GraffitiBudgetExceeded);
    }

    let total_ss_len = job.script_sig_head.len()
        + share.miner_extranonce.len()
        + job.template_graffiti.len()
        + share.miner_graffiti.len()
        + job.script_sig_tail.len();
    if job.script_sig_len > 0 {
        if total_ss_len != usize::from(job.script_sig_len) {
            return Err(ShareValidationError::ScriptSigBounds);
        }
    } else if !(MIN_SCRIPTSIG_LEN..=MAX_SCRIPTSIG_LEN).contains(&total_ss_len) {
        return Err(ShareValidationError::ScriptSigBounds);
    }

    let miner_sats = validate_template_vouts(share.miner_vouts, share.miner_vout_count)
        .ok_or(ShareValidationError::MalformedMinerVouts)?;
    if job.template_vout_count == 0 && share.miner_vout_count == 0 {
        return Err(ShareValidationError::EmptyCoinbaseVouts);
    }
    if miner_sats > job.unallocated_sats {
        return Err(ShareValidationError::RewardExceeded);
    }

    let delta_cs = vout_compact_size_delta(job.template_vout_count, share.miner_vout_count);
    let added_bytes = share.miner_extranonce.len()
        + share.miner_graffiti.len()
        + share.miner_vouts.len()
        + delta_cs;
    let added_wu = added_bytes.saturating_mul(WITNESS_SCALE_FACTOR);
    if added_wu > job.coinbase_weight_budget as usize {
        return Err(ShareValidationError::WeightBudgetExceeded);
    }

    let merkle = compute_merkle_root(&CoinbaseParts {
        coinbase_version: job.coinbase_version,
        coinbase_sequence: job.coinbase_sequence,
        coinbase_lock_time: job.coinbase_lock_time,
        script_sig_head: job.script_sig_head,
        miner_extranonce: share.miner_extranonce,
        template_graffiti: job.template_graffiti,
        miner_graffiti: share.miner_graffiti,
        script_sig_tail: job.script_sig_tail,
        miner_vout_count: share.miner_vout_count,
        miner_vouts: share.miner_vouts,
        template_vout_count: job.template_vout_count,
        template_vouts: job.template_vouts,
        merkle_path: job.merkle_path,
    });

    let header = build_block_header(
        share.version,
        job.prev_hash,
        &merkle.merkle_root,
        share.ntime,
        job.nbits,
        share.nonce,
    );
    let digest = header_hash(&header);
    let meets_network_target = check_target(&digest, network_target_le);

    if !meets_network_target {
        let Some(target_le) = session_target_le else {
            return Err(ShareValidationError::StaleTarget);
        };
        if !check_target(&digest, target_le) {
            return Err(ShareValidationError::LowDifficulty);
        }
    }

    Ok(ValidatedShare {
        header,
        header_hash: digest,
        merkle_root: merkle.merkle_root,
        legacy_tx_len: merkle.legacy_tx_len,
        meets_network_target,
    })
}
