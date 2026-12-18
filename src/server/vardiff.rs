// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Per-session variable difficulty (Vardiff) and `SetTarget` `targetId`
//! tracking per Section 5 and Section 6.1 of the Stratum Local specification.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::target::{
    DIFF1_TARGET_LE, difficulty_from_target, max_target_le, target_from_difficulty,
};

/// Default number of recent `(target_id, target_le)` pairs retained per session.
const DEFAULT_RETAINED_TARGETS: usize = 4;

/// Number of shares before evaluating a vardiff retarget.
const RETARGET_MIN_SHARES: u32 = 4;

/// Maximum difficulty step factor per retarget (clamped to `[0.25, 4.0]`).
const MAX_STEP_UP: f64 = 4.0;
const MAX_STEP_DOWN: f64 = 0.25;

/// Minimum recommended share interval per Section 5 (1 second).
const MIN_TARGET_INTERVAL: Duration = Duration::from_secs(1);

/// Default silence duration before stepping down difficulty (drought lifeline).
const DEFAULT_DROUGHT_INTERVAL: Duration = Duration::from_secs(60);

/// Configuration for [`Vardiff`].
#[derive(Debug, Clone, Copy)]
pub struct VardiffConfig {
    /// Minimum session difficulty floor.
    pub min_difficulty: f64,
    /// Starting difficulty when `nominal_hash_rate == 0`.
    pub start_difficulty: f64,
    /// Target interval between valid shares (clamped to `>= 1s`).
    pub target_interval: Duration,
    /// Silence duration before stepping difficulty down (`Duration::ZERO` disables).
    pub drought_interval: Duration,
    /// Network `PoW` limit in 32-byte little-endian format.
    pub pow_limit_le: [u8; 32],
    /// Maximum number of retained `(target_id, target_le)` entries.
    pub retained_targets: usize,
}

impl Default for VardiffConfig {
    fn default() -> Self {
        Self {
            min_difficulty: 1.0,
            start_difficulty: 1.0,
            target_interval: Duration::from_secs(15),
            drought_interval: DEFAULT_DROUGHT_INTERVAL,
            pow_limit_le: DIFF1_TARGET_LE,
            retained_targets: DEFAULT_RETAINED_TARGETS,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct RetainedTarget {
    target_id: u8,
    target_le: [u8; 32],
}

/// Per-session variable difficulty and `targetId` state machine.
///
/// Supports both leaf servers/nodes (clamping targets so they are never harder
/// than the network target when `network_target < DIFF1_TARGET_LE`) and
/// intermediaries (via [`Self::set_upstream_ceiling_target`] to enforce the
/// Section 6.1 one-way ceiling `T_down >= T_up`, i.e. `D_down <= D_up`).
pub struct Vardiff {
    min_difficulty: f64,
    target_interval: Duration,
    drought_interval: Duration,
    pow_limit_le: [u8; 32],
    upstream_ceiling_target_le: Option<[u8; 32]>,
    nominal_hash_rate: u64,
    current_difficulty: f64,
    next_target_id: u8,
    max_retained: usize,
    retained: VecDeque<RetainedTarget>,
    window_start: Instant,
    last_activity: Instant,
    shares_in_window: u32,
    window_min_hash_diff: f64,
}

impl Vardiff {
    /// Initialize vardiff for a newly registered session.
    ///
    /// When `nominal_hash_rate > 0`, computes an initial difficulty targeting
    /// `cfg.target_interval`, clamped to `>= cfg.min_difficulty`.
    #[must_use]
    pub fn new(cfg: VardiffConfig, nominal_hash_rate: u64) -> Self {
        Self::new_at(cfg, nominal_hash_rate, Instant::now())
    }

    /// Deterministic variant of [`Self::new`] using caller-supplied `now`.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn new_at(cfg: VardiffConfig, nominal_hash_rate: u64, now: Instant) -> Self {
        let min_diff = if cfg.min_difficulty.is_finite() && cfg.min_difficulty > 0.0 {
            cfg.min_difficulty
        } else {
            1.0
        };
        let mut diff = if cfg.start_difficulty.is_finite() && cfg.start_difficulty > 0.0 {
            cfg.start_difficulty.max(min_diff)
        } else {
            min_diff
        };
        let target_interval = cfg.target_interval.max(MIN_TARGET_INTERVAL);

        if nominal_hash_rate > 0 {
            let desired =
                (nominal_hash_rate as f64 * target_interval.as_secs_f64()) / 4_294_967_296.0;
            if desired.is_finite() && desired > 0.0 {
                diff = desired.max(min_diff);
            }
        }

        let max_retained = cfg.retained_targets.max(1);
        let mut retained = VecDeque::with_capacity(max_retained);
        // Record implicit targetId = 0 for nominalHashRate == 0 sessions.
        if nominal_hash_rate == 0 {
            let default_target = target_from_difficulty(diff, &cfg.pow_limit_le);
            retained.push_back(RetainedTarget {
                target_id: 0,
                target_le: default_target,
            });
        }

        Self {
            min_difficulty: min_diff,
            target_interval,
            drought_interval: cfg.drought_interval,
            pow_limit_le: cfg.pow_limit_le,
            upstream_ceiling_target_le: None,
            nominal_hash_rate,
            current_difficulty: diff,
            next_target_id: 1,
            max_retained,
            retained,
            window_start: now,
            last_activity: now,
            shares_in_window: 0,
            window_min_hash_diff: 0.0,
        }
    }

    /// Current floating-point session difficulty.
    #[must_use]
    pub const fn current_difficulty(&self) -> f64 {
        self.current_difficulty
    }

    /// Set or clear an upstream target floor (difficulty ceiling) for
    /// intermediaries (Section 6.1: `D_down <= D_up`, equivalently
    /// `T_down >= T_up`).
    ///
    /// When set, emitted targets are clamped to `max_target_le(computed, ceiling)`.
    pub fn set_upstream_ceiling_target(&mut self, upstream_target_le: Option<[u8; 32]>) {
        self.upstream_ceiling_target_le = upstream_target_le;
    }

    /// Current active target (the most recently issued target, if any).
    #[must_use]
    pub fn current_target(&self) -> Option<[u8; 32]> {
        self.retained.back().map(|entry| entry.target_le)
    }

    /// Compute the effective target for the current difficulty, applying the
    /// Section 5 network target clamp (`max(computed, network_target)`) and
    /// any Section 6.1 upstream ceiling target.
    #[must_use]
    pub fn effective_target(&self, network_target_le: &[u8; 32]) -> [u8; 32] {
        let mut target = target_from_difficulty(self.current_difficulty, &self.pow_limit_le);
        target = max_target_le(&target, network_target_le);
        // Section 6.1: Intermediary one-way ceiling clamp (T_down >= T_up).
        if let Some(ceiling) = &self.upstream_ceiling_target_le {
            target = max_target_le(&target, ceiling);
        }
        target
    }

    /// Re-evaluate clamping when a new job arrives with a tighter or looser
    /// `network_target_le`, returning `Some((target_id, target_le))` if a new
    /// `SetTarget` should be emitted.
    pub fn on_new_network_target(
        &mut self,
        network_target_le: &[u8; 32],
    ) -> Option<(u8, [u8; 32])> {
        let desired = self.effective_target(network_target_le);
        if self.current_target() == Some(desired) {
            None
        } else {
            Some(self.issue_target(network_target_le))
        }
    }

    /// Allocate the next `target_id` (`1..=255`, wrapping back to `1`), record
    /// the clamped target in the retention window, and return `(target_id, target_le)`
    /// for emission in a `SetTarget` frame.
    pub fn issue_target(&mut self, network_target_le: &[u8; 32]) -> (u8, [u8; 32]) {
        let target_le = self.effective_target(network_target_le);
        let target_id = self.next_target_id;
        self.next_target_id = if target_id == u8::MAX {
            1
        } else {
            target_id + 1
        };

        if self.retained.len() >= self.max_retained {
            self.retained.pop_front();
        }
        self.retained.push_back(RetainedTarget {
            target_id,
            target_le,
        });
        (target_id, target_le)
    }

    /// Look up the retained target for `target_id` and purge any older targets
    /// issued prior to it (Section 5).
    ///
    /// Returns `None` if `target_id` is unknown, purged, or evicted.
    pub fn resolve_target(
        &mut self,
        target_id: u8,
        network_target_le: &[u8; 32],
    ) -> Option<[u8; 32]> {
        let pos = self
            .retained
            .iter()
            .position(|entry| entry.target_id == target_id)?;
        // Purge strictly older targets now that the client has advanced.
        for _ in 0..pos {
            self.retained.pop_front();
        }
        let entry = self.retained.front()?;
        Some(max_target_le(&entry.target_le, network_target_le))
    }

    /// Record an accepted share and return `Some((target_id, target_le))` if a
    /// new `SetTarget` should be emitted.
    pub fn record_share(&mut self, network_target_le: &[u8; 32]) -> Option<(u8, [u8; 32])> {
        self.record_share_inner(Instant::now(), None, network_target_le)
    }

    /// Record an accepted share together with its 32-byte little-endian header
    /// hash so upstream vardiff can ramp immediately when a downstream
    /// intermediary filters shares at a higher difficulty (`D_down > D_up`).
    pub fn record_share_with_hash(
        &mut self,
        header_hash_le: &[u8; 32],
        network_target_le: &[u8; 32],
    ) -> Option<(u8, [u8; 32])> {
        self.record_share_with_hash_at(Instant::now(), header_hash_le, network_target_le)
    }

    /// Deterministic variant of [`Self::record_share`] using caller-supplied `now`.
    pub fn record_share_at(
        &mut self,
        now: Instant,
        network_target_le: &[u8; 32],
    ) -> Option<(u8, [u8; 32])> {
        self.record_share_inner(now, None, network_target_le)
    }

    /// Deterministic variant of [`Self::record_share_with_hash`] using
    /// caller-supplied `now`.
    pub fn record_share_with_hash_at(
        &mut self,
        now: Instant,
        header_hash_le: &[u8; 32],
        network_target_le: &[u8; 32],
    ) -> Option<(u8, [u8; 32])> {
        let hash_diff = difficulty_from_target(header_hash_le);
        let observed = (hash_diff > 0.0 && hash_diff.is_finite()).then_some(hash_diff);
        self.record_share_inner(now, observed, network_target_le)
    }

    fn record_share_inner(
        &mut self,
        now: Instant,
        actual_hash_diff: Option<f64>,
        network_target_le: &[u8; 32],
    ) -> Option<(u8, [u8; 32])> {
        self.last_activity = self.last_activity.max(now);
        self.shares_in_window = self.shares_in_window.saturating_add(1);
        if let Some(d) = actual_hash_diff
            && (self.window_min_hash_diff <= 0.0 || d < self.window_min_hash_diff)
        {
            self.window_min_hash_diff = d;
        }
        let elapsed = now.saturating_duration_since(self.window_start);
        let target_window = self.target_interval.saturating_mul(RETARGET_MIN_SHARES);

        if self.shares_in_window < RETARGET_MIN_SHARES && elapsed < target_window {
            return None;
        }

        let shares = self.shares_in_window;
        let min_hash_diff = self.window_min_hash_diff;
        let elapsed_secs = elapsed.as_secs_f64().max(0.001);
        let actual_interval = elapsed_secs / f64::from(shares);
        let desired_interval = self.target_interval.as_secs_f64();
        let ratio = (desired_interval / actual_interval).clamp(MAX_STEP_DOWN, MAX_STEP_UP);

        // Detect downstream filtering on intermediary sessions
        // (`nominal_hash_rate == 0`, e.g. sl-router running D_down >> D_up):
        // for N shares mined at D_down, E[min(H_i)] = D_down * N / (N - 1), so
        // ((N - 1) / N) * min(H_i) is an unbiased Pareto estimate of D_down.
        // Gating on `nominal_hash_rate == 0` prevents lucky hash streaks from
        // causing false-positive jumps on direct miners.
        let observed_floor = if self.nominal_hash_rate == 0
            && min_hash_diff > 0.0
            && shares >= RETARGET_MIN_SHARES
            && shares > 1
        {
            let n = f64::from(shares);
            min_hash_diff * ((n - 1.0) / n)
        } else {
            0.0
        };
        let observed_floor_jump = observed_floor >= self.current_difficulty * 2.5;

        // Avoid noisy micro-adjustments within +/-20% unless jumping to observed
        // floor; keep the window open so Poisson sample size continues growing.
        if !observed_floor_jump && (0.8..=1.25).contains(&ratio) {
            return None;
        }

        let mut new_diff = (self.current_difficulty * ratio).max(self.min_difficulty);
        if observed_floor_jump && observed_floor > new_diff {
            new_diff = observed_floor;
        }
        if !new_diff.is_finite() || (new_diff - self.current_difficulty).abs() < f64::EPSILON {
            self.window_start = self.window_start.max(now);
            self.shares_in_window = 0;
            self.window_min_hash_diff = 0.0;
            return None;
        }

        let old_effective = self.effective_target(network_target_le);
        self.current_difficulty = new_diff;
        self.window_start = self.window_start.max(now);
        self.shares_in_window = 0;
        self.window_min_hash_diff = 0.0;
        let new_effective = self.effective_target(network_target_le);
        if new_effective == old_effective {
            return None;
        }

        Some(self.issue_target(network_target_le))
    }

    /// Evaluate share silence (drought) and step difficulty down if the session
    /// has been silent for at least `drought_interval`.
    ///
    /// Returns `Some((target_id, target_le))` when a lower difficulty target
    /// should be sent to the miner.
    pub fn check_drought(&mut self, network_target_le: &[u8; 32]) -> Option<(u8, [u8; 32])> {
        self.check_drought_at(Instant::now(), network_target_le)
    }

    /// Deterministic variant of [`Self::check_drought`] using caller-supplied `now`.
    pub fn check_drought_at(
        &mut self,
        now: Instant,
        network_target_le: &[u8; 32],
    ) -> Option<(u8, [u8; 32])> {
        if self.drought_interval.is_zero() {
            return None;
        }
        let silence = now.saturating_duration_since(self.last_activity);
        if silence < self.drought_interval {
            return None;
        }

        let silence_secs = silence.as_secs_f64().max(0.001);
        let factor = (self.target_interval.as_secs_f64() / silence_secs).clamp(MAX_STEP_DOWN, 0.5);
        let new_diff = (self.current_difficulty * factor).max(self.min_difficulty);

        self.window_start = now;
        self.last_activity = self.last_activity.max(now);
        self.shares_in_window = 0;
        self.window_min_hash_diff = 0.0;

        if !new_diff.is_finite() || new_diff >= self.current_difficulty - f64::EPSILON {
            return None;
        }

        let old_effective = self.effective_target(network_target_le);
        self.current_difficulty = new_diff;
        let new_effective = self.effective_target(network_target_le);
        if new_effective == old_effective {
            return None;
        }

        Some(self.issue_target(network_target_le))
    }
}
