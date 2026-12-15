// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Server-side and intermediary downstream components for Stratum Local.
//!
//! Provides:
//! - [`ExtranonceAllocator`] / [`ExtranonceLease`]: Section 4.2 High-Bit
//!   prefix allocator with post-disconnect quarantine and zero-share bypass.
//! - [`Vardiff`] / [`VardiffConfig`]: Section 5 per-session variable
//!   difficulty with `targetId` retention/purging and optional Section 6.1
//!   upstream difficulty ceiling clamping for intermediaries.
//! - [`DuplicateShareFilter`]: Two-generation header-hash duplicate detector.
//! - [`validate_share_protocol`]: Protocol-level `SubmitShare` validation
//!   (prefix ownership, version rolling mask, Open/Closed Mode `scriptSig`,
//!   `graffitiBudget`, `minerVouts` reward/weight checks, Merkle/header `PoW`,
//!   and Section 5 `targetId` / block-target handling).

pub mod extranonce;
pub mod validation;
pub mod vardiff;

pub use crate::server::extranonce::{ExtranonceAllocator, ExtranonceLease, QUARANTINE_DURATION};
pub use crate::server::validation::{
    DuplicateShareFilter, ShareValidationError, ValidatedShare, validate_share_protocol,
};
pub use crate::server::vardiff::{Vardiff, VardiffConfig};
