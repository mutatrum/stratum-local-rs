// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Candidate legacy coinbase assembly, budget checks, and Merkle root
//! derivation per Sections 3.1, 3.4, 3.5, and 4.3 of the Stratum Local
//! specification.

#[cfg(feature = "digest")]
use digest::{Digest, consts::U32};
#[cfg(feature = "sha2")]
use sha2::Sha256;

/// Maximum `scriptPubKey` length produced by standard Bitcoin payout addresses
/// (witness v0..=16 with a 40-byte program is 42 bytes).
pub const MAX_SCRIPT_PUBKEY_LEN: usize = 42;

/// Maximum serialized `TxOut` length for a standard single miner payout output:
/// 8-byte value + 1-byte `CompactSize` length + `scriptPubKey`.
pub const MAX_TXOUT_LEN: usize = 8 + 1 + MAX_SCRIPT_PUBKEY_LEN;

/// BIP 141 non-witness byte weight multiplier.
pub const WITNESS_SCALE_FACTOR: usize = 4;

/// Witness overhead added to a legacy coinbase transaction weight:
/// marker (1) + flag (1) + witness stack count (1) + item len (1) +
/// 32-byte witness reserved value = 36 WU.
pub const WITNESS_RESERVED_WEIGHT: usize = 36;

/// Consensus ceiling on coinbase `scriptSig` byte length.
pub const MAX_SCRIPTSIG_LEN: usize = 100;

/// Consensus floor on coinbase `scriptSig` byte length.
pub const MIN_SCRIPTSIG_LEN: usize = 2;

/// Maximum length of `SubmitShare.minerExtranonce` (Appendix B.1).
pub const MAX_MINER_EXTRANONCE_LEN: usize = 16;

/// Maximum `SubmitShare.coinbaseWeightNeed` (Appendix B.1).
pub const MAX_COINBASE_WEIGHT_NEED: u32 = 4_000_000;

/// Compute the maximum `MiningJob.graffitiBudget` (Section 4.1) that fits
/// within the 100-byte coinbase `scriptSig` ceiling alongside static
/// `scriptSigHead`, `templateGraffiti`, `scriptSigTail`, and worst-case
/// `MAX_MINER_EXTRANONCE_LEN` (16 bytes).
#[must_use]
#[allow(clippy::cast_possible_truncation)] // remaining <= MAX_SCRIPTSIG_LEN (100) <= u8::MAX
pub const fn max_graffiti_budget(
    script_sig_head_len: usize,
    template_graffiti_len: usize,
    script_sig_tail_len: usize,
) -> u8 {
    let fixed = script_sig_head_len
        .saturating_add(MAX_MINER_EXTRANONCE_LEN)
        .saturating_add(template_graffiti_len)
        .saturating_add(script_sig_tail_len);
    let remaining = MAX_SCRIPTSIG_LEN.saturating_sub(fixed);
    if remaining > u8::MAX as usize {
        u8::MAX
    } else {
        remaining as u8
    }
}

/// Byte length of a Bitcoin `CompactSize` integer.
#[must_use]
pub const fn compact_size_len(value: u64) -> usize {
    if value < 253 {
        1
    } else if value <= 0xFFFF {
        3
    } else if value <= 0xFFFF_FFFF {
        5
    } else {
        9
    }
}

/// Encode `value` as Bitcoin `CompactSize` into `out`, returning bytes written.
#[must_use]
#[allow(clippy::cast_possible_truncation)]
pub fn write_compact_size(value: u64, out: &mut [u8; 9]) -> usize {
    if value < 253 {
        out[0] = value as u8;
        1
    } else if value <= 0xFFFF {
        out[0] = 0xFD;
        let bytes = (value as u16).to_le_bytes();
        out[1..3].copy_from_slice(&bytes);
        3
    } else if value <= 0xFFFF_FFFF {
        out[0] = 0xFE;
        let bytes = (value as u32).to_le_bytes();
        out[1..5].copy_from_slice(&bytes);
        5
    } else {
        out[0] = 0xFF;
        let bytes = value.to_le_bytes();
        out[1..9].copy_from_slice(&bytes);
        9
    }
}

/// Decode a canonical Bitcoin `CompactSize` at `*offset`, advancing `*offset`.
///
/// Returns `None` on truncation or non-minimal encoding.
pub fn read_compact_size(buf: &[u8], offset: &mut usize) -> Option<u64> {
    let first = *buf.get(*offset)?;
    *offset = offset.checked_add(1)?;
    match first {
        0..=252 => Some(u64::from(first)),
        0xFD => {
            let end = offset.checked_add(2)?;
            let slice: [u8; 2] = buf.get(*offset..end)?.try_into().ok()?;
            *offset = end;
            let val = u16::from_le_bytes(slice);
            (val >= 253).then_some(u64::from(val))
        }
        0xFE => {
            let end = offset.checked_add(4)?;
            let slice: [u8; 4] = buf.get(*offset..end)?.try_into().ok()?;
            *offset = end;
            let val = u32::from_le_bytes(slice);
            (val > 0xFFFF).then_some(u64::from(val))
        }
        0xFF => {
            let end = offset.checked_add(8)?;
            let slice: [u8; 8] = buf.get(*offset..end)?.try_into().ok()?;
            *offset = end;
            let val = u64::from_le_bytes(slice);
            (val > 0xFFFF_FFFF).then_some(val)
        }
    }
}

/// Parse one serialized Bitcoin `TxOut` (`nValue` + `CompactSize` + `scriptPubKey`)
/// from `buf` starting at `*offset`, advancing `*offset` past the record.
///
/// Returns `Some((value_sats, script_pubkey))` or `None` if truncated.
#[must_use]
pub fn parse_txout<'a>(buf: &'a [u8], offset: &mut usize) -> Option<(u64, &'a [u8])> {
    let val_end = offset.checked_add(8)?;
    let value_bytes: [u8; 8] = buf.get(*offset..val_end)?.try_into().ok()?;
    let mut cursor = val_end;
    let value = u64::from_le_bytes(value_bytes);
    let script_len = read_compact_size(buf, &mut cursor)?;
    let script_len = usize::try_from(script_len).ok()?;
    let script_end = cursor.checked_add(script_len)?;
    let script = buf.get(cursor..script_end)?;
    *offset = script_end;
    Some((value, script))
}

/// Zero-allocation iterator over validated serialized `TxOut` records.
#[derive(Debug, Clone)]
pub struct TxOutIter<'a> {
    raw: &'a [u8],
    offset: usize,
    remaining: u16,
}

impl<'a> Iterator for TxOutIter<'a> {
    type Item = (u64, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let item = parse_txout(self.raw, &mut self.offset)?;
        self.remaining -= 1;
        Some(item)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = usize::from(self.remaining);
        (n, Some(n))
    }
}

impl ExactSizeIterator for TxOutIter<'_> {}

/// Validate that `raw` contains exactly `expected_count` well-formed serialized
/// `TxOut` records with no trailing bytes, returning a zero-allocation iterator
/// over `(value_sats, script_pubkey)` pairs.
///
/// Accepts `expected_count == 0` when `raw` is empty.
#[must_use]
pub fn iter_txouts(raw: &[u8], expected_count: u16) -> Option<TxOutIter<'_>> {
    if expected_count == 0 {
        return raw.is_empty().then_some(TxOutIter {
            raw,
            offset: 0,
            remaining: 0,
        });
    }
    validate_template_vouts(raw, expected_count)?;
    Some(TxOutIter {
        raw,
        offset: 0,
        remaining: expected_count,
    })
}

/// Validate that `template_vouts` contains exactly `vout_count` well-formed
/// serialized `TxOut` records with no trailing bytes, returning the sum of
/// their `nValue` fields in satoshis.
///
/// Accepts `vout_count == 0` when `template_vouts` is empty (returning `Some(0)`).
/// Returns `None` on structural mismatch or satoshi overflow.
#[must_use]
pub fn validate_template_vouts(template_vouts: &[u8], vout_count: u16) -> Option<u64> {
    if vout_count == 0 {
        return template_vouts.is_empty().then_some(0);
    }
    if template_vouts.is_empty() {
        return None;
    }
    let mut offset = 0usize;
    let mut total = 0u64;
    for _ in 0..vout_count {
        let val_end = offset.checked_add(8)?;
        let value_bytes: [u8; 8] = template_vouts.get(offset..val_end)?.try_into().ok()?;
        offset = val_end;
        let value = u64::from_le_bytes(value_bytes);
        total = total.checked_add(value)?;

        let script_len = read_compact_size(template_vouts, &mut offset)?;
        let script_len = usize::try_from(script_len).ok()?;
        if template_vouts.len().checked_sub(offset)? < script_len {
            return None;
        }
        offset = offset.checked_add(script_len)?;
    }
    (offset == template_vouts.len()).then_some(total)
}

/// Serialize one Bitcoin `TxOut` paying `sats` to `script_pubkey` into `out`.
///
/// Returns the number of bytes written, or `None` if `script_pubkey` is empty
/// or `out` is too small.
#[must_use]
pub fn build_txout(sats: u64, script_pubkey: &[u8], out: &mut [u8]) -> Option<usize> {
    if script_pubkey.is_empty() {
        return None;
    }
    let mut cs_buf = [0u8; 9];
    let cs_len = write_compact_size(script_pubkey.len() as u64, &mut cs_buf);
    let total_len = 8usize
        .checked_add(cs_len)?
        .checked_add(script_pubkey.len())?;
    let dest = out.get_mut(..total_len)?;
    dest[0..8].copy_from_slice(&sats.to_le_bytes());
    dest[8..8 + cs_len].copy_from_slice(&cs_buf[..cs_len]);
    dest[8 + cs_len..total_len].copy_from_slice(script_pubkey);
    Some(total_len)
}

/// Compute `compactSizeLen(base + added) - compactSizeLen(base)` for coinbase
/// `vout` count per Section 4.3.
#[must_use]
pub const fn vout_compact_size_delta(template_vout_count: u16, miner_vout_count: u16) -> usize {
    let base = template_vout_count as u64;
    let total = base + (miner_vout_count as u64);
    compact_size_len(total) - compact_size_len(base)
}

/// Compute the BIP 141 extended witness coinbase weight (WU) for a legacy
/// coinbase transaction of `legacy_tx_len` bytes, including the 32-byte
/// BIP 141 witness reserved value (`legacy_tx_len * 4 + 36`).
#[must_use]
pub fn coinbase_weight_need(legacy_tx_len: usize) -> Option<u32> {
    let wu = legacy_tx_len
        .checked_mul(WITNESS_SCALE_FACTOR)?
        .checked_add(WITNESS_RESERVED_WEIGHT)?;
    let wu = u32::try_from(wu).ok()?;
    (1..=MAX_COINBASE_WEIGHT_NEED).contains(&wu).then_some(wu)
}

/// Inputs required to serialize or hash the candidate legacy coinbase
/// transaction and fold `merkle_path` into the 32-byte block header Merkle root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoinbaseParts<'a> {
    /// Coinbase transaction `nVersion` (LE).
    pub coinbase_version: u32,
    /// Coinbase input `nSequence` (LE).
    pub coinbase_sequence: u32,
    /// Coinbase transaction `nLockTime` (LE).
    pub coinbase_lock_time: u32,
    /// Mandatory BIP 34 height push (+ upstream prefix).
    pub script_sig_head: &'a [u8],
    /// Miner's `minerExtranonce`.
    pub miner_extranonce: &'a [u8],
    /// Server/template graffiti slice.
    pub template_graffiti: &'a [u8],
    /// Miner's optional graffiti slice.
    pub miner_graffiti: &'a [u8],
    /// Optional trailing `scriptSig` bytes.
    pub script_sig_tail: &'a [u8],
    /// Number of serialized `TxOut`s in `miner_vouts`.
    pub miner_vout_count: u16,
    /// Serialized miner `TxOut`s placed before `template_vouts`.
    pub miner_vouts: &'a [u8],
    /// Number of serialized `TxOut`s in `template_vouts`.
    pub template_vout_count: u16,
    /// Serialized template `TxOut`s.
    pub template_vouts: &'a [u8],
    /// Contiguous concatenation of 32-byte Merkle branches.
    pub merkle_path: &'a [u8],
}

impl<'a> CoinbaseParts<'a> {
    /// Construct [`CoinbaseParts`] from a decoded [`crate::MiningJob`] and the
    /// miner-supplied extranonce, graffiti, and payout outputs.
    ///
    /// For template-splitting miners using [`stream_coinbase_prefix`] and
    /// [`stream_coinbase_suffix`], `miner_extranonce` may be `&[]`.
    #[must_use]
    pub const fn from_job(
        job: &crate::wire::MiningJob<'a>,
        miner_extranonce: &'a [u8],
        miner_graffiti: &'a [u8],
        miner_vout_count: u16,
        miner_vouts: &'a [u8],
    ) -> Self {
        Self {
            coinbase_version: job.coinbase_version,
            coinbase_sequence: job.coinbase_sequence,
            coinbase_lock_time: job.coinbase_lock_time,
            script_sig_head: job.script_sig_head,
            miner_extranonce,
            template_graffiti: job.template_graffiti,
            miner_graffiti,
            script_sig_tail: job.script_sig_tail,
            miner_vout_count,
            miner_vouts,
            template_vout_count: job.template_vout_count,
            template_vouts: job.template_vouts,
            merkle_path: job.merkle_path,
        }
    }

    /// Total byte length of the assembled coinbase `scriptSig`.
    #[must_use]
    pub const fn script_sig_len(&self) -> usize {
        self.script_sig_head.len()
            + self.miner_extranonce.len()
            + self.template_graffiti.len()
            + self.miner_graffiti.len()
            + self.script_sig_tail.len()
    }

    /// Exact serialized byte length of the candidate legacy coinbase transaction,
    /// computed without hashing or materializing the transaction.
    ///
    /// Matches the byte count returned by [`stream_legacy_coinbase`].
    #[must_use]
    pub fn legacy_tx_len(&self) -> Option<usize> {
        // Fixed legacy coinbase framing:
        // nVersion (4) + vin_count (1) + prevout (36) + nSequence (4) + nLockTime (4) = 49 bytes.
        const FIXED_OVERHEAD: usize = 49;

        let ss_len = self
            .script_sig_head
            .len()
            .checked_add(self.miner_extranonce.len())?
            .checked_add(self.template_graffiti.len())?
            .checked_add(self.miner_graffiti.len())?
            .checked_add(self.script_sig_tail.len())?;
        let total_vout_count =
            u64::from(self.miner_vout_count) + u64::from(self.template_vout_count);

        FIXED_OVERHEAD
            .checked_add(compact_size_len(ss_len as u64))?
            .checked_add(ss_len)?
            .checked_add(compact_size_len(total_vout_count))?
            .checked_add(self.miner_vouts.len())?
            .checked_add(self.template_vouts.len())
    }

    /// Extended BIP 141 coinbase weight (`legacy_tx_len * 4 + 36` WU) without
    /// hashing the coinbase transaction.
    #[must_use]
    pub fn weight_need(&self) -> Option<u32> {
        self.legacy_tx_len().and_then(coinbase_weight_need)
    }
}

/// Stream the candidate legacy coinbase bytes preceding `miner_extranonce`
/// into `sink`:
/// `nVersion(4) || vin_count(1) || null_prevout(36) || CompactSize(scriptSig_len) || script_sig_head`.
///
/// Use this together with [`stream_coinbase_suffix`] when your miner's shared
/// job dispatcher (SV1/SV2-style `ExtendedJob` / `MerkleRootTemplate`) rolls
/// `extranonce2` between a pre-split `coinbase_prefix` and `coinbase_suffix`,
/// or when inspecting a coinbase as `(coinbase1, coinbase2)`. When
/// `miner_extranonce` is already concrete (per-roll miners, server/proxy share
/// validation), use [`stream_legacy_coinbase`] instead.
///
/// `extranonce_len` is the total byte length of `miner_extranonce`
/// (`session_extranonce || en2`) that the caller will insert between prefix and
/// suffix. `parts.miner_extranonce` is not read by this function, so callers
/// may leave it empty (`&[]`).
///
/// Returns the exact number of prefix bytes streamed.
pub fn stream_coinbase_prefix<F: FnMut(&[u8])>(
    parts: &CoinbaseParts<'_>,
    extranonce_len: usize,
    mut sink: F,
) -> usize {
    let script_sig_len = parts.script_sig_head.len()
        + extranonce_len
        + parts.template_graffiti.len()
        + parts.miner_graffiti.len()
        + parts.script_sig_tail.len();

    let mut cs_buf = [0u8; 9];
    let mut len = 0usize;

    let mut feed = |bytes: &[u8]| {
        if !bytes.is_empty() {
            sink(bytes);
            len += bytes.len();
        }
    };

    // nVersion (4B LE) + vin count (1) + null prevout hash (32B) + prevout index (0xFFFFFFFF).
    feed(&parts.coinbase_version.to_le_bytes());
    feed(&[0x01]);
    feed(&[0x00; 32]);
    feed(&0xFFFF_FFFFu32.to_le_bytes());

    // CompactSize(scriptSig length) + script_sig_head.
    let ss_cs_len = write_compact_size(script_sig_len as u64, &mut cs_buf);
    feed(&cs_buf[..ss_cs_len]);
    feed(parts.script_sig_head);

    len
}

/// Stream the candidate legacy coinbase bytes following `miner_extranonce`
/// into `sink`:
/// `template_graffiti || miner_graffiti || script_sig_tail || nSequence(4) || CompactSize(vout_count) || miner_vouts || template_vouts || nLockTime(4)`.
///
/// Companion to [`stream_coinbase_prefix`] for template-splitting miners and
/// `(coinbase1, coinbase2)` inspection. For full-coinbase hashing with a
/// concrete `miner_extranonce`, use [`stream_legacy_coinbase`].
///
/// Returns the exact number of suffix bytes streamed.
pub fn stream_coinbase_suffix<F: FnMut(&[u8])>(parts: &CoinbaseParts<'_>, mut sink: F) -> usize {
    let total_vout_count = u64::from(parts.miner_vout_count) + u64::from(parts.template_vout_count);

    let mut cs_buf = [0u8; 9];
    let mut len = 0usize;

    let mut feed = |bytes: &[u8]| {
        if !bytes.is_empty() {
            sink(bytes);
            len += bytes.len();
        }
    };

    // Remaining scriptSig parts after miner_extranonce.
    feed(parts.template_graffiti);
    feed(parts.miner_graffiti);
    feed(parts.script_sig_tail);

    // nSequence (4B LE).
    feed(&parts.coinbase_sequence.to_le_bytes());

    // CompactSize(vout count) + minerVouts || templateVouts.
    let vout_cs_len = write_compact_size(total_vout_count, &mut cs_buf);
    feed(&cs_buf[..vout_cs_len]);
    feed(parts.miner_vouts);
    feed(parts.template_vouts);

    // nLockTime (4B LE).
    feed(&parts.coinbase_lock_time.to_le_bytes());

    len
}

/// Stream the exact candidate legacy coinbase transaction bytes into `sink`
/// without materializing the transaction in a buffer, returning the total
/// serialized byte length (`legacy_tx_len`).
///
/// Use this when `parts.miner_extranonce` is already fixed (e.g. per-roll
/// hashing via `compute_merkle_root*` or server/proxy share validation). For
/// template-splitting miners that roll `extranonce2` between a stored prefix
/// and suffix, use [`stream_coinbase_prefix`] and [`stream_coinbase_suffix`].
///
/// `sink` may feed a software SHA-256 hasher, a hardware SHA-256 peripheral,
/// or a caller-provided byte buffer.
pub fn stream_legacy_coinbase<F: FnMut(&[u8])>(parts: &CoinbaseParts<'_>, mut sink: F) -> usize {
    let mut legacy_tx_len = stream_coinbase_prefix(parts, parts.miner_extranonce.len(), &mut sink);
    if !parts.miner_extranonce.is_empty() {
        sink(parts.miner_extranonce);
        legacy_tx_len += parts.miner_extranonce.len();
    }
    legacy_tx_len += stream_coinbase_suffix(parts, &mut sink);
    legacy_tx_len
}

/// Assemble an 80-byte candidate Bitcoin block header per Section 3.5.
#[must_use]
pub fn build_block_header(
    version: u32,
    prev_hash: &[u8; 32],
    merkle_root: &[u8; 32],
    ntime: u32,
    nbits: u32,
    nonce: u32,
) -> [u8; 80] {
    let mut header = [0u8; 80];
    header[0..4].copy_from_slice(&version.to_le_bytes());
    header[4..36].copy_from_slice(prev_hash);
    header[36..68].copy_from_slice(merkle_root);
    header[68..72].copy_from_slice(&ntime.to_le_bytes());
    header[72..76].copy_from_slice(&nbits.to_le_bytes());
    header[76..80].copy_from_slice(&nonce.to_le_bytes());
    header
}

/// Return `true` if `hash <= target`, evaluating both 32-byte arrays as
/// 256-bit little-endian unsigned integers (Section 1.1).
#[must_use]
pub const fn check_target(hash: &[u8; 32], target: &[u8; 32]) -> bool {
    let mut i = 32usize;
    while i > 0 {
        i -= 1;
        if hash[i] < target[i] {
            return true;
        }
        if hash[i] > target[i] {
            return false;
        }
    }
    true
}

/// Compute `SHA256(SHA256(data))`.
#[cfg(feature = "sha2")]
#[must_use]
pub fn double_sha256(data: &[u8]) -> [u8; 32] {
    double_sha256_with::<Sha256>(data)
}

/// Compute `SHA256(SHA256(data))` with the SHA-256 implementation `D`: any
/// [`Digest`] with a 32-byte output, such as a hardware SHA accelerator's.
#[cfg(feature = "digest")]
#[must_use]
pub fn double_sha256_with<D: Digest<OutputSize = U32>>(data: &[u8]) -> [u8; 32] {
    let first = D::digest(data);
    D::digest(first).into()
}

/// Compute the 32-byte `PoW` digest `SHA256d(header)` in internal little-endian
/// byte order.
#[cfg(feature = "sha2")]
#[must_use]
pub fn header_hash(header: &[u8; 80]) -> [u8; 32] {
    header_hash_with::<Sha256>(header)
}

/// [`header_hash`] with the SHA-256 implementation `D` (see [`double_sha256_with`]).
#[cfg(feature = "digest")]
#[must_use]
pub fn header_hash_with<D: Digest<OutputSize = U32>>(header: &[u8; 80]) -> [u8; 32] {
    double_sha256_with::<D>(header)
}

/// Output of [`compute_merkle_root_with`].
#[cfg(feature = "digest")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerkleResult {
    /// Leaf 0 coinbase `txid` (`SHA256d(legacyCoinbaseTx)`).
    pub coinbase_txid: [u8; 32],
    /// Final 32-byte Merkle root in internal `SHA256d` byte order.
    pub merkle_root: [u8; 32],
    /// Exact byte length of the serialized legacy coinbase transaction.
    pub legacy_tx_len: usize,
}

/// Stream the candidate legacy coinbase transaction through `SHA256d` without
/// materializing it in a buffer, then fold `merkle_path` into the Merkle root.
///
/// `merkle_path.len()` must be a multiple of 32.
#[cfg(feature = "sha2")]
#[must_use]
pub fn compute_merkle_root(parts: &CoinbaseParts<'_>) -> MerkleResult {
    compute_merkle_root_with::<Sha256>(parts)
}

/// [`compute_merkle_root`] with the SHA-256 implementation `D`: any [`Digest`]
/// with a 32-byte output, such as a hardware SHA accelerator's.
///
/// `merkle_path.len()` must be a multiple of 32.
#[cfg(feature = "digest")]
#[must_use]
pub fn compute_merkle_root_with<D: Digest<OutputSize = U32>>(
    parts: &CoinbaseParts<'_>,
) -> MerkleResult {
    let mut hasher = D::new();
    let legacy_tx_len = stream_legacy_coinbase(parts, |chunk| hasher.update(chunk));

    let first = hasher.finalize();
    let coinbase_txid: [u8; 32] = D::digest(first).into();

    let mut node = coinbase_txid;
    let mut concat = [0u8; 64];
    for branch in parts.merkle_path.chunks_exact(32) {
        concat[..32].copy_from_slice(&node);
        concat[32..].copy_from_slice(branch);
        node = double_sha256_with::<D>(&concat);
    }

    MerkleResult {
        coinbase_txid,
        merkle_root: node,
        legacy_tx_len,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_tx_len_and_weight_need_match_stream_legacy_coinbase() {
        let miner_vouts = [0xAAu8; 34];
        let template_vouts = [0xBBu8; 47];

        for (miner_count, template_count) in [(0u16, 1u16), (1, 1), (2, 251), (1, 253)] {
            let parts = CoinbaseParts {
                coinbase_version: 2,
                coinbase_sequence: 0xFFFF_FFFF,
                coinbase_lock_time: 0,
                script_sig_head: &[0x03, 0x20, 0xa1, 0x07],
                miner_extranonce: &[1, 2, 3, 4, 5, 6, 7, 8],
                template_graffiti: b"/pool/",
                miner_graffiti: b"/mujina/",
                script_sig_tail: &[0x00],
                miner_vout_count: miner_count,
                miner_vouts: if miner_count > 0 { &miner_vouts } else { &[] },
                template_vout_count: template_count,
                template_vouts: &template_vouts,
                merkle_path: &[],
            };

            let streamed_len = stream_legacy_coinbase(&parts, |_| {});
            assert_eq!(parts.script_sig_len(), 4 + 8 + 6 + 8 + 1);
            assert_eq!(parts.legacy_tx_len(), Some(streamed_len));
            assert_eq!(parts.weight_need(), coinbase_weight_need(streamed_len));
        }
    }

    #[test]
    fn prefix_and_suffix_concat_matches_stream_legacy_coinbase() {
        let miner_vouts = [0xAAu8; 34];
        let template_vouts = [0xBBu8; 47];
        let en = [1u8, 2, 3, 4, 5, 6, 7, 8];

        let full_parts = CoinbaseParts {
            coinbase_version: 2,
            coinbase_sequence: 0xFFFF_FFFF,
            coinbase_lock_time: 0,
            script_sig_head: &[0x03, 0x20, 0xa1, 0x07],
            miner_extranonce: &en,
            template_graffiti: b"/pool/",
            miner_graffiti: b"/miner/",
            script_sig_tail: &[0x00],
            miner_vout_count: 1,
            miner_vouts: &miner_vouts,
            template_vout_count: 253,
            template_vouts: &template_vouts,
            merkle_path: &[],
        };
        let split_parts = CoinbaseParts {
            miner_extranonce: &[],
            ..full_parts
        };

        let mut expected = [0u8; 256];
        let mut expected_len = 0usize;
        let ret_full = stream_legacy_coinbase(&full_parts, |b| {
            expected[expected_len..expected_len + b.len()].copy_from_slice(b);
            expected_len += b.len();
        });
        assert_eq!(ret_full, expected_len);

        let mut assembled = [0u8; 256];
        let mut pos = 0usize;
        let ret_prefix = stream_coinbase_prefix(&split_parts, en.len(), |b| {
            assembled[pos..pos + b.len()].copy_from_slice(b);
            pos += b.len();
        });
        assert_eq!(ret_prefix, pos);
        assembled[pos..pos + en.len()].copy_from_slice(&en);
        pos += en.len();
        let ret_suffix = stream_coinbase_suffix(&split_parts, |b| {
            assembled[pos..pos + b.len()].copy_from_slice(b);
            pos += b.len();
        });
        assert_eq!(ret_prefix + en.len() + ret_suffix, pos);
        assert_eq!(&assembled[..pos], &expected[..expected_len]);
    }

    #[test]
    fn from_job_copies_all_template_fields() {
        let prev = [0x11u8; 32];
        let vouts = [0xBBu8; 22];
        let merkle = [0xCCu8; 32];
        let job = crate::wire::MiningJob {
            job_id: 42,
            version_rolling_mask: 0x1FFF_E000,
            coinbase_version: 2,
            coinbase_sequence: 0xFFFF_FFFE,
            coinbase_lock_time: 123,
            script_sig_head: &[0x03, 0x01, 0x02, 0x03],
            template_graffiti: b"/pool/",
            script_sig_tail: &[0x99],
            template_vout_count: 1,
            template_vouts: &vouts,
            merkle_path: &merkle,
            version: 0x2000_0000,
            prev_hash: &prev,
            ntime: 1_700_000_000,
            nbits: 0x1d00_ffff,
            height: 900_000,
            total_sats: 312_500_000,
            unallocated_sats: 312_500_000,
            tx_count: 2,
            coinbase_weight_budget: 8_000,
            graffiti_budget: 16,
            script_sig_len: 0,
        };
        let miner_vouts = [0xAAu8; 34];
        let parts = CoinbaseParts::from_job(&job, &[1, 2, 3, 4], b"/rig/", 1, &miner_vouts);
        assert_eq!(parts.coinbase_version, 2);
        assert_eq!(parts.coinbase_sequence, 0xFFFF_FFFE);
        assert_eq!(parts.coinbase_lock_time, 123);
        assert_eq!(parts.script_sig_head, job.script_sig_head);
        assert_eq!(parts.miner_extranonce, &[1, 2, 3, 4]);
        assert_eq!(parts.template_graffiti, b"/pool/");
        assert_eq!(parts.miner_graffiti, b"/rig/");
        assert_eq!(parts.script_sig_tail, &[0x99]);
        assert_eq!(parts.miner_vout_count, 1);
        assert_eq!(parts.miner_vouts, &miner_vouts);
        assert_eq!(parts.template_vout_count, 1);
        assert_eq!(parts.template_vouts, &vouts);
        assert_eq!(parts.merkle_path, &merkle);
    }
}
