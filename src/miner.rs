// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! `#![no_std]`, zero-allocation miner-side protocol helpers.
//!
//! Covers candidate `MiningJob` validation and preparation, Open/Closed Mode
//! `minerExtranonce` construction, `SubmitShare` assembly with `targetId` and
//! BIP 320 `version` blending, and fixed-capacity in-flight `shareId` tracking.
//!
//! Two miner architectures are supported directly:
//! - **Per-roll miners**: call [`prepare_job`] or [`prepare_job_with`] on each
//!   `extranonce2` roll to compute a ready-to-hash `merkle_root` in one
//!   streaming pass without storing serialized coinbase buffers.
//! - **Template-splitting miners**: call [`validate_job_additions`] once per
//!   `MiningJob`, then [`crate::coinbase::stream_coinbase_prefix`] and
//!   [`crate::coinbase::stream_coinbase_suffix`] to feed a shared SV1/SV2-style
//!   job dispatcher that rolls `extranonce2` between prefix and suffix.

use core::fmt;

#[cfg(feature = "digest")]
use digest::{Digest, consts::U32};

#[cfg(feature = "digest")]
use crate::coinbase::CoinbaseParts;
#[cfg(feature = "digest")]
use crate::coinbase::compute_merkle_root_with;
use crate::coinbase::{
    MAX_MINER_EXTRANONCE_LEN, MAX_SCRIPTSIG_LEN, MAX_TXOUT_LEN, MIN_SCRIPTSIG_LEN,
    WITNESS_SCALE_FACTOR, build_txout, coinbase_weight_need, compact_size_len,
    validate_template_vouts, vout_compact_size_delta,
};
use crate::target::DIFF1_TARGET_LE;
use crate::wire::{MiningJob, SetTarget, SubmitShare};

/// Recommended maximum unacknowledged shares tracked concurrently per session
/// (Section 2.3).
pub const DEFAULT_MAX_IN_FLIGHT_SHARES: usize = 16;

/// Reason [`prepare_job`] rejected an inbound [`MiningJob`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum JobPrepError {
    /// `MiningJob.nbits` was zero.
    ZeroNbits,
    /// `MiningJob.template_vouts` failed structural validation or overflowed satoshis.
    MalformedTemplateVouts,
    /// `unallocated_sats + sum(template_vouts) > total_sats` or `sum(miner_vouts) > unallocated_sats`.
    RewardBalanceMismatch,
    /// `scriptSig` length bounds could not be satisfied (Open or Closed Mode).
    ScriptSigBounds,
    /// Miner additions exceeded `MiningJob.coinbase_weight_budget`.
    WeightBudgetExceeded,
    /// Computed `coinbaseWeightNeed` exceeded protocol bounds.
    InvalidCoinbaseWeight,
}

impl fmt::Display for JobPrepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroNbits => f.write_str("mining job has zero nbits"),
            Self::MalformedTemplateVouts => f.write_str("malformed templateVouts"),
            Self::RewardBalanceMismatch => f.write_str("reward balance mismatch"),
            Self::ScriptSigBounds => f.write_str("scriptSig length bounds violated"),
            Self::WeightBudgetExceeded => f.write_str("coinbase weight budget exceeded"),
            Self::InvalidCoinbaseWeight => f.write_str("invalid coinbaseWeightNeed"),
        }
    }
}

impl core::error::Error for JobPrepError {}

/// Session-scoped difficulty target state (`SetTarget` / `targetId`, Section 5 & 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetState {
    target: [u8; 32],
    target_id: u8,
    has_explicit_target: bool,
}

impl Default for TargetState {
    fn default() -> Self {
        Self::new()
    }
}

impl TargetState {
    /// Create initial target state (`target_id = 0`, difficulty-1 target).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            target: DIFF1_TARGET_LE,
            target_id: 0,
            has_explicit_target: false,
        }
    }

    /// Apply a received [`SetTarget`] message immediately.
    pub fn apply(&mut self, msg: &SetTarget<'_>) {
        self.target = *msg.target;
        self.target_id = msg.target_id;
        self.has_explicit_target = true;
    }

    /// Active 32-byte little-endian target.
    #[must_use]
    pub const fn target(&self) -> &[u8; 32] {
        &self.target
    }

    /// Active `targetId` to echo in `SubmitShare.target_id`.
    #[must_use]
    pub const fn target_id(&self) -> u8 {
        self.target_id
    }

    /// Returns `true` if at least one `SetTarget` has been received.
    #[must_use]
    pub const fn has_explicit_target(&self) -> bool {
        self.has_explicit_target
    }

    /// Returns `true` if the session is permitted to mine on received jobs
    /// (Sections 2.1 and 6.1: sessions with `nominal_hash_rate > 0` MUST wait
    /// for an explicit `SetTarget`; sessions with `nominal_hash_rate == 0`
    /// operate immediately using the default diff-1 target).
    #[must_use]
    pub const fn ready_for_jobs(&self, nominal_hash_rate: u64) -> bool {
        self.has_explicit_target || nominal_hash_rate == 0
    }
}

/// Validated, ready-to-hash job state and submit context produced by [`prepare_job`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreparedJob {
    /// Wire `MiningJob.job_id`.
    pub job_id: u32,
    /// Base block header `nVersion` (LE).
    pub version: u32,
    /// Allowed rollable version bits (BIP 320).
    pub version_rolling_mask: u32,
    /// 32-byte previous block hash (LE).
    pub prev_hash: [u8; 32],
    /// Computed Merkle root (internal `SHA256d` byte order).
    pub merkle_root: [u8; 32],
    /// Base block header timestamp (Unix epoch seconds).
    pub ntime: u32,
    /// Compact network difficulty target (`nBits`).
    pub nbits: u32,
    /// Candidate block height.
    pub height: u32,
    /// Unallocated satoshis from the template.
    pub unallocated_sats: u64,
    /// Total number of outputs in the candidate coinbase (`miner + template`).
    pub total_vout_count: u16,
    /// `true` if a miner payout `TxOut` was included in the candidate coinbase.
    pub has_miner_vout: bool,
    /// Total extended coinbase weight (WU) to report in `SubmitShare.coinbase_weight_need`.
    pub coinbase_weight_need: u32,
    /// Byte length of `miner_graffiti` included in the candidate coinbase.
    pub miner_graffiti_len: u8,
    miner_extranonce: [u8; MAX_MINER_EXTRANONCE_LEN],
    miner_extranonce_len: u8,
}

impl PreparedJob {
    /// Fixed per-job `minerExtranonce` bytes used to compute `merkle_root`.
    #[must_use]
    pub fn miner_extranonce(&self) -> &[u8] {
        &self.miner_extranonce[..usize::from(self.miner_extranonce_len)]
    }

    /// Assemble a wire [`SubmitShare`] for a hardware solution on this job.
    ///
    /// Blends `version_bits` into `self.version` under `self.version_rolling_mask`,
    /// slices `graffiti` to `self.miner_graffiti_len`, and serializes the miner
    /// payout `TxOut` into `vout_buf` if `self.has_miner_vout` is true.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn build_submit_share<'a>(
        &'a self,
        share_id: u8,
        target_id: u8,
        nonce: u32,
        ntime: u32,
        version_bits: u32,
        graffiti: &'a [u8],
        payout_script: Option<&[u8]>,
        vout_buf: &'a mut [u8; MAX_TXOUT_LEN],
    ) -> SubmitShare<'a> {
        let full_version = (self.version & !self.version_rolling_mask)
            | (version_bits & self.version_rolling_mask);

        let graffiti_len = usize::from(self.miner_graffiti_len).min(graffiti.len());
        let miner_graffiti = &graffiti[..graffiti_len];

        let miner_vout_len = if self.has_miner_vout {
            payout_script.and_then(|script| build_txout(self.unallocated_sats, script, vout_buf))
        } else {
            None
        };
        let (miner_vout_count, miner_vouts) = match miner_vout_len {
            Some(len) => (1u16, &vout_buf[..len]),
            None => (0u16, &[][..]),
        };

        SubmitShare {
            share_id,
            target_id,
            job_id: self.job_id,
            nonce,
            ntime,
            version: full_version,
            miner_extranonce: self.miner_extranonce(),
            miner_graffiti,
            miner_vout_count,
            miner_vouts,
            coinbase_weight_need: self.coinbase_weight_need,
        }
    }
}

/// Build the per-job `minerExtranonce` (starting with `session_extranonce`)
/// obeying Open Mode (`script_sig_len == 0`) or Closed Mode (`script_sig_len > 0`)
/// bounds.
///
/// Writes the resulting extranonce into `out` and returns its byte length, or
/// `None` if `scriptSig` bounds cannot be satisfied.
#[must_use]
pub fn build_miner_extranonce(
    session_extranonce: &[u8],
    job: &MiningJob<'_>,
    miner_graffiti_len: usize,
    out: &mut [u8; MAX_MINER_EXTRANONCE_LEN],
) -> Option<usize> {
    if session_extranonce.len() > MAX_MINER_EXTRANONCE_LEN {
        return None;
    }

    let base_ss_len = job.script_sig_head.len()
        + job.template_graffiti.len()
        + miner_graffiti_len
        + job.script_sig_tail.len();

    out.fill(0);
    out[..session_extranonce.len()].copy_from_slice(session_extranonce);

    if job.script_sig_len > 0 {
        // Closed Mode: exact scriptSig length dictated by server.
        let required_total = usize::from(job.script_sig_len);
        let required_en_len = required_total.checked_sub(base_ss_len)?;
        if required_en_len < session_extranonce.len()
            || required_en_len > MAX_MINER_EXTRANONCE_LEN
            || required_en_len == 0
        {
            return None;
        }
        Some(required_en_len)
    } else {
        // Open Mode: dynamic scriptSig length in [2..=100].
        let mut en_len = session_extranonce.len();
        let mut total = base_ss_len + en_len;
        if total < MIN_SCRIPTSIG_LEN {
            let pad = MIN_SCRIPTSIG_LEN - total;
            en_len = en_len.checked_add(pad)?;
            total = base_ss_len + en_len;
        }
        if total > MAX_SCRIPTSIG_LEN || en_len == 0 || en_len > MAX_MINER_EXTRANONCE_LEN {
            return None;
        }
        Some(en_len)
    }
}

/// Validated Open/Closed Mode coinbase layout and weight budgets produced by
/// [`validate_job_additions`].
///
/// Designed for both rolling-extranonce miners (e.g. multi-threaded daemons or
/// ASIC controllers that roll `en2` per work unit) and multi-output payout
/// miners that construct arbitrary `minerVouts` before hashing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedJobAdditions {
    /// Rolling extranonce bytes appended after `session_extranonce` (`0` when
    /// Closed Mode leaves no room beyond `session_extranonce`).
    pub en2_len: usize,
    /// Total `minerExtranonce` length (`session_extranonce.len() + en2_len`).
    pub miner_extranonce_len: usize,
    /// Prefix length of the caller's `graffiti` slice included in the coinbase.
    pub miner_graffiti_len: usize,
    /// Total coinbase output count (`template_vout_count + miner_vout_count`).
    pub total_vout_count: u16,
    /// Total serialized `scriptSig` byte length.
    pub script_sig_len: usize,
    /// Extended BIP 141 coinbase weight (`legacy_tx_len * 4 + 36` WU).
    pub coinbase_weight_need: u32,
}

/// Validate an inbound [`MiningJob`] against arbitrary `miner_vouts`,
/// `graffiti`, and desired Open Mode rolling `en2` width without computing a
/// Merkle root.
///
/// Enforces all Section 4.1 and Section 4.3 invariants: non-zero `nbits`,
/// canonical `templateVouts` and `minerVouts`, reward balance
/// (`unallocatedSats + sum(templateVouts) <= totalSats` and
/// `sum(minerVouts) <= unallocatedSats`), non-zero total output count,
/// Open/Closed Mode `scriptSig` bounds (including Closed Mode `en2 == 0`),
/// `coinbaseWeightBudget`, and `MAX_COINBASE_WEIGHT_NEED`.
///
/// # Errors
///
/// Returns [`JobPrepError`] if any protocol or budget invariant is violated.
pub fn validate_job_additions(
    job: &MiningJob<'_>,
    session_extranonce: &[u8],
    desired_en2_len: usize,
    miner_vouts: &[u8],
    miner_vout_count: u16,
    graffiti: &[u8],
) -> Result<ValidatedJobAdditions, JobPrepError> {
    if job.nbits == 0 {
        return Err(JobPrepError::ZeroNbits);
    }
    if session_extranonce.is_empty() || session_extranonce.len() > MAX_MINER_EXTRANONCE_LEN {
        return Err(JobPrepError::ScriptSigBounds);
    }

    let template_sats = validate_template_vouts(job.template_vouts, job.template_vout_count)
        .ok_or(JobPrepError::MalformedTemplateVouts)?;

    let sum_ok = job
        .unallocated_sats
        .checked_add(template_sats)
        .is_some_and(|sum| sum <= job.total_sats);
    if !sum_ok {
        return Err(JobPrepError::RewardBalanceMismatch);
    }

    let miner_sats = if miner_vout_count == 0 {
        if !miner_vouts.is_empty() {
            return Err(JobPrepError::MalformedTemplateVouts);
        }
        0
    } else {
        validate_template_vouts(miner_vouts, miner_vout_count)
            .ok_or(JobPrepError::MalformedTemplateVouts)?
    };
    if miner_sats > job.unallocated_sats {
        return Err(JobPrepError::RewardBalanceMismatch);
    }

    let total_vout_count = job
        .template_vout_count
        .checked_add(miner_vout_count)
        .ok_or(JobPrepError::MalformedTemplateVouts)?;
    if total_vout_count == 0 {
        return Err(JobPrepError::MalformedTemplateVouts);
    }

    let fixed_ss_len =
        job.script_sig_head.len() + job.template_graffiti.len() + job.script_sig_tail.len();

    let delta_cs = vout_compact_size_delta(job.template_vout_count, miner_vout_count);

    let (en2_len, miner_graffiti_len) = compute_en2_and_graffiti(
        job,
        session_extranonce.len(),
        fixed_ss_len,
        desired_en2_len,
        miner_vouts.len(),
        delta_cs,
        graffiti.len(),
    )?;

    let miner_extranonce_len = session_extranonce.len() + en2_len;
    let script_sig_len = fixed_ss_len + miner_extranonce_len + miner_graffiti_len;

    let added_bytes = miner_extranonce_len + miner_graffiti_len + miner_vouts.len() + delta_cs;
    let added_wu = added_bytes.saturating_mul(WITNESS_SCALE_FACTOR);
    if added_wu > job.coinbase_weight_budget as usize {
        return Err(JobPrepError::WeightBudgetExceeded);
    }

    // Fixed legacy coinbase framing: 4 + 1 + 36 + 4 + 4 = 49 bytes.
    let legacy_tx_len = 49usize
        .checked_add(compact_size_len(script_sig_len as u64))
        .and_then(|n| n.checked_add(script_sig_len))
        .and_then(|n| n.checked_add(compact_size_len(u64::from(total_vout_count))))
        .and_then(|n| n.checked_add(miner_vouts.len()))
        .and_then(|n| n.checked_add(job.template_vouts.len()))
        .ok_or(JobPrepError::InvalidCoinbaseWeight)?;

    let weight_need =
        coinbase_weight_need(legacy_tx_len).ok_or(JobPrepError::InvalidCoinbaseWeight)?;

    Ok(ValidatedJobAdditions {
        en2_len,
        miner_extranonce_len,
        miner_graffiti_len,
        total_vout_count,
        script_sig_len,
        coinbase_weight_need: weight_need,
    })
}

fn compute_en2_and_graffiti(
    job: &MiningJob<'_>,
    session_en_len: usize,
    fixed_ss_len: usize,
    desired_en2_len: usize,
    miner_vouts_len: usize,
    delta_cs: usize,
    graffiti_len: usize,
) -> Result<(usize, usize), JobPrepError> {
    if job.script_sig_len > 0 {
        let required_total = usize::from(job.script_sig_len);
        if !(MIN_SCRIPTSIG_LEN..=MAX_SCRIPTSIG_LEN).contains(&required_total) {
            return Err(JobPrepError::ScriptSigBounds);
        }
        let required_en_len = required_total
            .checked_sub(fixed_ss_len)
            .ok_or(JobPrepError::ScriptSigBounds)?;
        if required_en_len < session_en_len || required_en_len > MAX_MINER_EXTRANONCE_LEN {
            return Err(JobPrepError::ScriptSigBounds);
        }
        return Ok((required_en_len - session_en_len, 0));
    }

    let max_en2_by_extranonce = MAX_MINER_EXTRANONCE_LEN.saturating_sub(session_en_len);
    let max_en2_by_scriptsig = MAX_SCRIPTSIG_LEN.saturating_sub(fixed_ss_len + session_en_len);
    let mut en2 = desired_en2_len
        .min(max_en2_by_extranonce)
        .min(max_en2_by_scriptsig);

    let base_len = fixed_ss_len + session_en_len + en2;
    if base_len > MAX_SCRIPTSIG_LEN {
        return Err(JobPrepError::ScriptSigBounds);
    }
    let max_graffiti = usize::from(job.graffiti_budget).min(MAX_SCRIPTSIG_LEN - base_len);
    let g_len = graffiti_len.min(max_graffiti);

    let used_wu =
        (session_en_len + g_len + miner_vouts_len + delta_cs).saturating_mul(WITNESS_SCALE_FACTOR);
    let weight_room =
        (job.coinbase_weight_budget as usize).saturating_sub(used_wu) / WITNESS_SCALE_FACTOR;
    en2 = en2.min(weight_room);

    let min_base = fixed_ss_len + session_en_len + en2 + g_len;
    if min_base < MIN_SCRIPTSIG_LEN {
        let pad = MIN_SCRIPTSIG_LEN - min_base;
        en2 = en2.checked_add(pad).ok_or(JobPrepError::ScriptSigBounds)?;
        if session_en_len + en2 > MAX_MINER_EXTRANONCE_LEN
            || fixed_ss_len + session_en_len + en2 + g_len > MAX_SCRIPTSIG_LEN
        {
            return Err(JobPrepError::ScriptSigBounds);
        }
    }
    Ok((en2, g_len))
}

/// [`prepare_job_with`] using software [`sha2::Sha256`] for the Merkle root.
///
/// # Errors
///
/// Returns [`JobPrepError`] if the job violates Section 4.1 or Section 4.3
/// invariants or if miner additions exceed the job's budgets.
#[cfg(feature = "sha2")]
pub fn prepare_job(
    job: &MiningJob<'_>,
    session_extranonce: &[u8],
    payout_script: Option<&[u8]>,
    graffiti: &[u8],
) -> Result<PreparedJob, JobPrepError> {
    prepare_job_with::<sha2::Sha256>(job, session_extranonce, payout_script, graffiti)
}

/// Validate an inbound [`MiningJob`], apply optional payout script and vanity
/// graffiti within protocol budgets, and compute the candidate Merkle root
/// using `D` (any [`Digest`] with a 32-byte output, such as a hardware SHA
/// accelerator) and `coinbaseWeightNeed`.
///
/// # Errors
///
/// Returns [`JobPrepError`] if the job violates Section 4.1 or Section 4.3
/// invariants or if miner additions exceed the job's budgets.
#[cfg(feature = "digest")]
pub fn prepare_job_with<D: Digest<OutputSize = U32>>(
    job: &MiningJob<'_>,
    session_extranonce: &[u8],
    payout_script: Option<&[u8]>,
    graffiti: &[u8],
) -> Result<PreparedJob, JobPrepError> {
    let mut miner_vout_buf = [0u8; MAX_TXOUT_LEN];
    let miner_vout_len = if job.unallocated_sats > 0 {
        payout_script
            .and_then(|script| build_txout(job.unallocated_sats, script, &mut miner_vout_buf))
    } else {
        None
    };
    let (miner_vout_count, miner_vouts, has_miner_vout) = match miner_vout_len {
        Some(len) => (1u16, &miner_vout_buf[..len], true),
        None => (0u16, &[][..], false),
    };

    // Omit graffiti entirely if it exceeds graffiti_budget (preserves whole-tag semantics).
    let candidate_graffiti: &[u8] =
        if !graffiti.is_empty() && graffiti.len() <= usize::from(job.graffiti_budget) {
            graffiti
        } else {
            &[]
        };

    let validated = validate_job_additions(
        job,
        session_extranonce,
        0,
        miner_vouts,
        miner_vout_count,
        candidate_graffiti,
    )?;

    let miner_graffiti = &candidate_graffiti[..validated.miner_graffiti_len];
    let mut miner_extranonce = [0u8; MAX_MINER_EXTRANONCE_LEN];
    miner_extranonce[..session_extranonce.len()].copy_from_slice(session_extranonce);

    let merkle = compute_merkle_root_with::<D>(&CoinbaseParts {
        coinbase_version: job.coinbase_version,
        coinbase_sequence: job.coinbase_sequence,
        coinbase_lock_time: job.coinbase_lock_time,
        script_sig_head: job.script_sig_head,
        miner_extranonce: &miner_extranonce[..validated.miner_extranonce_len],
        template_graffiti: job.template_graffiti,
        miner_graffiti,
        script_sig_tail: job.script_sig_tail,
        miner_vout_count,
        miner_vouts,
        template_vout_count: job.template_vout_count,
        template_vouts: job.template_vouts,
        merkle_path: job.merkle_path,
    });

    let miner_graffiti_len =
        u8::try_from(validated.miner_graffiti_len).map_err(|_| JobPrepError::ScriptSigBounds)?;
    let extranonce_len_u8 =
        u8::try_from(validated.miner_extranonce_len).map_err(|_| JobPrepError::ScriptSigBounds)?;

    Ok(PreparedJob {
        job_id: job.job_id,
        version: job.version,
        version_rolling_mask: job.version_rolling_mask,
        prev_hash: *job.prev_hash,
        merkle_root: merkle.merkle_root,
        ntime: job.ntime,
        nbits: job.nbits,
        height: job.height,
        unallocated_sats: job.unallocated_sats,
        total_vout_count: validated.total_vout_count,
        has_miner_vout,
        coinbase_weight_need: validated.coinbase_weight_need,
        miner_graffiti_len,
        miner_extranonce,
        miner_extranonce_len: extranonce_len_u8,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InFlightEntry<M> {
    share_id: u8,
    wire_job_id: u32,
    meta: M,
}

/// Fixed-capacity, zero-allocation tracker for unacknowledged `SubmitShare`
/// requests awaiting `ShareResponse` correlation.
///
/// Works for both leaf miners (e.g. `M = u64` pool difficulty) and
/// intermediaries correlating upstream shares back to downstream sessions.
#[derive(Debug, Clone)]
pub struct InFlightShares<const N: usize, M = ()> {
    next_share_id: u8,
    slots: [Option<InFlightEntry<M>>; N],
}

impl<const N: usize, M: Copy> Default for InFlightShares<N, M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, M: Copy> InFlightShares<N, M> {
    /// Construct an empty tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_share_id: 1,
            slots: [None; N],
        }
    }

    /// Allocate an unused 8-bit `shareId` and store `(wire_job_id, meta)`.
    ///
    /// Returns `None` if all `N` slots are currently occupied.
    pub fn allocate(&mut self, wire_job_id: u32, meta: M) -> Option<u8> {
        let free_slot = self.slots.iter().position(Option::is_none)?;

        let mut candidate = self.next_share_id;
        for _ in 0..=u8::MAX {
            let in_use = self
                .slots
                .iter()
                .flatten()
                .any(|entry| entry.share_id == candidate);
            if !in_use {
                self.next_share_id = candidate.wrapping_add(1);
                self.slots[free_slot] = Some(InFlightEntry {
                    share_id: candidate,
                    wire_job_id,
                    meta,
                });
                return Some(candidate);
            }
            candidate = candidate.wrapping_add(1);
        }
        None
    }

    /// Remove and return the metadata for `(wire_job_id, share_id)`.
    pub fn take(&mut self, wire_job_id: u32, share_id: u8) -> Option<M> {
        for slot in &mut self.slots {
            if let Some(entry) = *slot
                && entry.wire_job_id == wire_job_id
                && entry.share_id == share_id
            {
                *slot = None;
                return Some(entry.meta);
            }
        }
        None
    }

    /// Drop all tracked in-flight entries.
    pub fn clear(&mut self) {
        self.slots = [None; N];
    }

    /// Number of currently tracked in-flight shares.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Returns `true` if no shares are currently in flight.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
