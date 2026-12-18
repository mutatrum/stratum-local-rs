// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! `#![no_std]`, zero-allocation intermediary (proxy / router / micro-pool)
//! job and share composition per Section 6.2 of the Stratum Local specification.
//!
//! Because coinbase `scriptSig` and `TxOut` concatenation are associative, an
//! intermediary can splice its upstream `sessionExtranonce`, optional vanity
//! graffiti, and optional fee/payout outputs into downstream `MiningJob`s and
//! re-splice returned `SubmitShare`s without recomputing Merkle or witness
//! commitments.

use core::fmt;

use crate::coinbase::{
    MAX_COINBASE_WEIGHT_NEED, MAX_MINER_EXTRANONCE_LEN, MAX_SCRIPTSIG_LEN, WITNESS_SCALE_FACTOR,
    max_graffiti_budget, validate_template_vouts, vout_compact_size_delta,
};
use crate::wire::{MAX_MINER_GRAFFITI_LEN, MiningJob, SubmitShare};

/// Minimum remaining `scriptSig` headroom required for downstream miners in
/// Open Mode (Section 6.2).
pub const OPEN_MODE_MIN_DOWNSTREAM_EXTRANONCE: usize = 4;

/// Minimum remaining `scriptSig` headroom required for downstream miners in
/// Closed Mode (Section 6.2).
pub const CLOSED_MODE_MIN_DOWNSTREAM_EXTRANONCE: usize = 1;

/// Reason [`splice_mining_job`] or [`splice_submit_share`] failed.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SpliceError {
    /// Caller-provided scratch buffer is too small for the spliced output.
    BufferTooSmall,
    /// Upstream `MiningJob` failed basic validation.
    InvalidUpstreamJob,
    /// Intermediary graffiti is forbidden in Closed Mode (`script_sig_len > 0`).
    ClosedModeGraffitiForbidden,
    /// Intermediary graffiti exceeds upstream `graffiti_budget`.
    GraffitiExceedsBudget,
    /// Intermediary `mid_vouts` failed structural `TxOut` validation.
    MalformedMidVouts,
    /// Intermediary `mid_vouts` satoshi sum exceeds `upstream.unallocated_sats`.
    InsufficientUnallocatedSats,
    /// Resulting static `scriptSig` exceeds 100 bytes or leaves insufficient
    /// room for downstream `minerExtranonce`.
    ScriptSigHeadroomExceeded,
    /// Spliced additions exceed `upstream.coinbase_weight_budget`.
    WeightBudgetExceeded,
    /// Downstream `SubmitShare.miner_extranonce` does not start with
    /// `downstream_session_extranonce`.
    ExtranoncePrefixMismatch,
    /// Concatenated `E_up || miner_extranonce_down` exceeds [`MAX_MINER_EXTRANONCE_LEN`].
    ExtranonceTooLong,
    /// Concatenated `G_mid || miner_graffiti_down` exceeds [`MAX_MINER_GRAFFITI_LEN`].
    GraffitiTooLong,
    /// Restated `coinbaseWeightNeed` exceeds [`MAX_COINBASE_WEIGHT_NEED`].
    WeightNeedOverflow,
}

impl fmt::Display for SpliceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall => f.write_str("splice output buffer too small"),
            Self::InvalidUpstreamJob => f.write_str("invalid upstream MiningJob"),
            Self::ClosedModeGraffitiForbidden => {
                f.write_str("intermediary graffiti forbidden in Closed Mode")
            }
            Self::GraffitiExceedsBudget => {
                f.write_str("intermediary graffiti exceeds upstream graffitiBudget")
            }
            Self::MalformedMidVouts => f.write_str("malformed intermediary mid_vouts"),
            Self::InsufficientUnallocatedSats => {
                f.write_str("intermediary mid_vouts exceed unallocatedSats")
            }
            Self::ScriptSigHeadroomExceeded => {
                f.write_str("spliced scriptSig leaves insufficient downstream headroom")
            }
            Self::WeightBudgetExceeded => {
                f.write_str("spliced additions exceed coinbaseWeightBudget")
            }
            Self::ExtranoncePrefixMismatch => {
                f.write_str("downstream minerExtranonce does not match sessionExtranonce")
            }
            Self::ExtranonceTooLong => {
                f.write_str("spliced minerExtranonce exceeds protocol maximum")
            }
            Self::GraffitiTooLong => f.write_str("spliced minerGraffiti exceeds protocol maximum"),
            Self::WeightNeedOverflow => {
                f.write_str("restated coinbaseWeightNeed exceeds protocol maximum")
            }
        }
    }
}

impl core::error::Error for SpliceError {}

/// Intermediary splice parameters applied to an upstream [`MiningJob`] and
/// inverted on returned [`SubmitShare`] messages (Section 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobSpliceParams<'a> {
    /// Upstream `RegisterResponse.session_extranonce` (`E_up`).
    pub upstream_extranonce: &'a [u8],
    /// Optional intermediary graffiti tag (`G_mid`), appended in Open Mode only.
    pub mid_graffiti: &'a [u8],
    /// Optional serialized intermediary fee/payout `TxOut`s (`V_mid`),
    /// prepended ahead of upstream `template_vouts`.
    pub mid_vouts: &'a [u8],
    /// Number of serialized `TxOut`s in `mid_vouts`.
    pub mid_vout_count: u16,
}

/// Caller-provided scratch buffers for [`splice_submit_share`].
pub struct ShareSpliceBuffers<'a> {
    /// Buffer for `E_up || miner_extranonce_down` (at least `MAX_MINER_EXTRANONCE_LEN`).
    pub extranonce_buf: &'a mut [u8],
    /// Buffer for `G_mid || miner_graffiti_down`.
    pub graffiti_buf: &'a mut [u8],
    /// Buffer for `miner_vouts_down || V_mid`.
    pub vouts_buf: &'a mut [u8],
}

/// Derive a downstream [`MiningJob`] from an upstream [`MiningJob`] per
/// Section 6.2 of the Stratum Local specification.
///
/// Writes `scriptSigHead_down = scriptSigHead_up || E_up` into `head_buf`,
/// `templateGraffiti_down = templateGraffiti_up || G_mid` into `graffiti_buf`,
/// and `templateVouts_down = V_mid || V_up` into `vouts_buf`, updating
/// `template_vout_count`, `unallocated_sats`, `graffiti_budget`, and
/// `coinbase_weight_budget`.
///
/// # Errors
///
/// Returns [`SpliceError`] if any budget, headroom, or buffer constraint is
/// violated.
#[allow(clippy::too_many_lines)]
pub fn splice_mining_job<'a>(
    upstream: &MiningJob<'a>,
    params: &JobSpliceParams<'_>,
    head_buf: &'a mut [u8],
    graffiti_buf: &'a mut [u8],
    vouts_buf: &'a mut [u8],
) -> Result<MiningJob<'a>, SpliceError> {
    if params.upstream_extranonce.is_empty() {
        return Err(SpliceError::InvalidUpstreamJob);
    }

    // Validate mid_graffiti against Closed Mode and upstream graffitiBudget.
    if !params.mid_graffiti.is_empty() {
        if upstream.script_sig_len > 0 {
            return Err(SpliceError::ClosedModeGraffitiForbidden);
        }
        if params.mid_graffiti.len() > usize::from(upstream.graffiti_budget) {
            return Err(SpliceError::GraffitiExceedsBudget);
        }
    }

    // Validate mid_vouts and compute satoshi deduction.
    let mid_sats = if params.mid_vout_count == 0 {
        if !params.mid_vouts.is_empty() {
            return Err(SpliceError::MalformedMidVouts);
        }
        0u64
    } else {
        validate_template_vouts(params.mid_vouts, params.mid_vout_count)
            .ok_or(SpliceError::MalformedMidVouts)?
    };

    let unallocated_sats = upstream
        .unallocated_sats
        .checked_sub(mid_sats)
        .ok_or(SpliceError::InsufficientUnallocatedSats)?;

    let template_vout_count = upstream
        .template_vout_count
        .checked_add(params.mid_vout_count)
        .ok_or(SpliceError::MalformedMidVouts)?;

    // Check scriptSig static lengths and downstream extranonce headroom.
    let head_len = upstream
        .script_sig_head
        .len()
        .checked_add(params.upstream_extranonce.len())
        .ok_or(SpliceError::ScriptSigHeadroomExceeded)?;
    let tgraf_len = upstream
        .template_graffiti
        .len()
        .checked_add(params.mid_graffiti.len())
        .ok_or(SpliceError::ScriptSigHeadroomExceeded)?;
    let static_ss_len = head_len
        .checked_add(tgraf_len)
        .and_then(|v| v.checked_add(upstream.script_sig_tail.len()))
        .ok_or(SpliceError::ScriptSigHeadroomExceeded)?;

    let graffiti_budget = if upstream.script_sig_len > 0 {
        // Closed Mode: at least 1 byte remaining for downstream minerExtranonce.
        let required = usize::from(upstream.script_sig_len);
        if static_ss_len > MAX_SCRIPTSIG_LEN
            || static_ss_len
                .checked_add(CLOSED_MODE_MIN_DOWNSTREAM_EXTRANONCE)
                .is_none_or(|min_total| min_total > required)
        {
            return Err(SpliceError::ScriptSigHeadroomExceeded);
        }
        0u8
    } else {
        // Open Mode: at least 4 bytes remaining for downstream minerExtranonce.
        if static_ss_len
            .checked_add(OPEN_MODE_MIN_DOWNSTREAM_EXTRANONCE)
            .is_none_or(|min_total| min_total > MAX_SCRIPTSIG_LEN)
        {
            return Err(SpliceError::ScriptSigHeadroomExceeded);
        }
        let max_ss_headroom =
            max_graffiti_budget(head_len, tgraf_len, upstream.script_sig_tail.len());
        let remaining_budget = upstream
            .graffiti_budget
            .saturating_sub(u8::try_from(params.mid_graffiti.len()).unwrap_or(u8::MAX));
        remaining_budget.min(max_ss_headroom)
    };

    // Deduct weight budget: 4 * (len(E_up) + len(G_mid) + len(V_mid) + compactSizeDelta).
    let delta_cs = vout_compact_size_delta(upstream.template_vout_count, params.mid_vout_count);
    let added_bytes = params
        .upstream_extranonce
        .len()
        .checked_add(params.mid_graffiti.len())
        .and_then(|v| v.checked_add(params.mid_vouts.len()))
        .and_then(|v| v.checked_add(delta_cs))
        .ok_or(SpliceError::WeightBudgetExceeded)?;
    let added_wu = added_bytes
        .checked_mul(WITNESS_SCALE_FACTOR)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or(SpliceError::WeightBudgetExceeded)?;
    let coinbase_weight_budget = upstream
        .coinbase_weight_budget
        .checked_sub(added_wu)
        .ok_or(SpliceError::WeightBudgetExceeded)?;

    // Assemble spliced slices into caller buffers.
    let head_dest = head_buf
        .get_mut(..head_len)
        .ok_or(SpliceError::BufferTooSmall)?;
    head_dest[..upstream.script_sig_head.len()].copy_from_slice(upstream.script_sig_head);
    head_dest[upstream.script_sig_head.len()..].copy_from_slice(params.upstream_extranonce);

    let tgraf_dest = graffiti_buf
        .get_mut(..tgraf_len)
        .ok_or(SpliceError::BufferTooSmall)?;
    tgraf_dest[..upstream.template_graffiti.len()].copy_from_slice(upstream.template_graffiti);
    tgraf_dest[upstream.template_graffiti.len()..].copy_from_slice(params.mid_graffiti);

    let vouts_len = params
        .mid_vouts
        .len()
        .checked_add(upstream.template_vouts.len())
        .ok_or(SpliceError::BufferTooSmall)?;
    let vouts_dest = vouts_buf
        .get_mut(..vouts_len)
        .ok_or(SpliceError::BufferTooSmall)?;
    vouts_dest[..params.mid_vouts.len()].copy_from_slice(params.mid_vouts);
    vouts_dest[params.mid_vouts.len()..].copy_from_slice(upstream.template_vouts);

    Ok(MiningJob {
        script_sig_head: head_dest,
        template_graffiti: tgraf_dest,
        template_vout_count,
        template_vouts: vouts_dest,
        unallocated_sats,
        coinbase_weight_budget,
        graffiti_budget,
        ..*upstream
    })
}

/// Re-splice a downstream [`SubmitShare`] for upstream forwarding per
/// Section 6.2 of the Stratum Local specification.
///
/// Verifies `downstream.miner_extranonce.starts_with(downstream_session_extranonce)`,
/// builds:
/// - `miner_extranonce_up = E_up || miner_extranonce_down`
/// - `miner_graffiti_up = G_mid || miner_graffiti_down`
/// - `miner_vouts_up = miner_vouts_down || V_mid`
/// - `coinbase_weight_need = max(downstream.coinbase_weight_need, max_reported_weight_need) + 4 * len(V_mid)`
///
/// # Errors
///
/// Returns [`SpliceError`] if prefix verification fails, fields exceed protocol
/// limits, or any output buffer is too small.
#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
pub fn splice_submit_share<'a>(
    downstream: &SubmitShare<'_>,
    downstream_session_extranonce: &[u8],
    upstream_job_id: u32,
    upstream_share_id: u8,
    upstream_target_id: u8,
    params: &JobSpliceParams<'_>,
    max_reported_weight_need: u32,
    buffers: ShareSpliceBuffers<'a>,
) -> Result<SubmitShare<'a>, SpliceError> {
    if !downstream
        .miner_extranonce
        .starts_with(downstream_session_extranonce)
    {
        return Err(SpliceError::ExtranoncePrefixMismatch);
    }

    let en_len = params
        .upstream_extranonce
        .len()
        .checked_add(downstream.miner_extranonce.len())
        .ok_or(SpliceError::ExtranonceTooLong)?;
    if en_len > MAX_MINER_EXTRANONCE_LEN {
        return Err(SpliceError::ExtranonceTooLong);
    }
    let en_dest = buffers
        .extranonce_buf
        .get_mut(..en_len)
        .ok_or(SpliceError::BufferTooSmall)?;
    en_dest[..params.upstream_extranonce.len()].copy_from_slice(params.upstream_extranonce);
    en_dest[params.upstream_extranonce.len()..].copy_from_slice(downstream.miner_extranonce);

    let graf_len = params
        .mid_graffiti
        .len()
        .checked_add(downstream.miner_graffiti.len())
        .ok_or(SpliceError::GraffitiTooLong)?;
    if graf_len > MAX_MINER_GRAFFITI_LEN {
        return Err(SpliceError::GraffitiTooLong);
    }
    let graf_dest = buffers
        .graffiti_buf
        .get_mut(..graf_len)
        .ok_or(SpliceError::BufferTooSmall)?;
    graf_dest[..params.mid_graffiti.len()].copy_from_slice(params.mid_graffiti);
    graf_dest[params.mid_graffiti.len()..].copy_from_slice(downstream.miner_graffiti);

    let vout_count = downstream
        .miner_vout_count
        .checked_add(params.mid_vout_count)
        .ok_or(SpliceError::MalformedMidVouts)?;
    let vouts_len = downstream
        .miner_vouts
        .len()
        .checked_add(params.mid_vouts.len())
        .ok_or(SpliceError::BufferTooSmall)?;
    let vouts_dest = buffers
        .vouts_buf
        .get_mut(..vouts_len)
        .ok_or(SpliceError::BufferTooSmall)?;
    vouts_dest[..downstream.miner_vouts.len()].copy_from_slice(downstream.miner_vouts);
    vouts_dest[downstream.miner_vouts.len()..].copy_from_slice(params.mid_vouts);

    let mid_vouts_wu = params
        .mid_vouts
        .len()
        .checked_mul(WITNESS_SCALE_FACTOR)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or(SpliceError::WeightNeedOverflow)?;
    let base_need = downstream
        .coinbase_weight_need
        .max(max_reported_weight_need);
    let coinbase_weight_need = base_need
        .checked_add(mid_vouts_wu)
        .filter(|&w| w <= MAX_COINBASE_WEIGHT_NEED)
        .ok_or(SpliceError::WeightNeedOverflow)?;

    Ok(SubmitShare {
        share_id: upstream_share_id,
        target_id: upstream_target_id,
        job_id: upstream_job_id,
        nonce: downstream.nonce,
        ntime: downstream.ntime,
        version: downstream.version,
        miner_extranonce: en_dest,
        miner_graffiti: graf_dest,
        miner_vout_count: vout_count,
        miner_vouts: vouts_dest,
        coinbase_weight_need,
    })
}

/// Detect whether an incoming upstream [`MiningJob`] echoes a job recently
/// broadcast downstream by this intermediary (Section 6.2 topology loop
/// detection).
#[must_use]
pub fn is_looped_job(incoming: &MiningJob<'_>, broadcast: &MiningJob<'_>) -> bool {
    !broadcast.script_sig_head.is_empty()
        && incoming.prev_hash == broadcast.prev_hash
        && incoming.merkle_path == broadcast.merkle_path
        && incoming.total_sats == broadcast.total_sats
        && incoming.script_sig_tail == broadcast.script_sig_tail
        && incoming
            .script_sig_head
            .starts_with(broadcast.script_sig_head)
}
