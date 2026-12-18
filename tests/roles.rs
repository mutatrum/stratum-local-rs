// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Tests for `target`, `miner`, `proxy`, `server`, and `tokio` role support.

use stratum_local::{
    DIFF1_TARGET_LE, cmp_u256_le, max_target_le, min_target_le, nbits_to_target_le,
    target_from_difficulty,
};

#[cfg(all(feature = "miner", feature = "sha2"))]
use stratum_local::{MAX_TXOUT_LEN, MiningJob};

#[cfg(all(feature = "miner", feature = "sha2"))]
fn sample_witness_vout() -> [u8; 47] {
    let mut out = [0u8; 47];
    // 0-sat witness commitment OP_RETURN (38 bytes script: 6a 24 aa21a9ed + 32 zeros)
    out[8] = 38;
    out[9] = 0x6a;
    out[10] = 0x24;
    out[11] = 0xaa;
    out[12] = 0x21;
    out[13] = 0xa9;
    out[14] = 0xed;
    out
}

#[cfg(all(feature = "miner", feature = "sha2"))]
fn sample_job<'a>(prev_hash: &'a [u8; 32], template_vouts: &'a [u8]) -> MiningJob<'a> {
    MiningJob {
        job_id: 101,
        version_rolling_mask: 0x1FFF_E000,
        coinbase_version: 2,
        coinbase_sequence: 0xFFFF_FFFF,
        coinbase_lock_time: 0,
        script_sig_head: &[0x03, 0x20, 0xa1, 0x07],
        template_graffiti: b"/node/",
        script_sig_tail: &[],
        template_vout_count: 1,
        template_vouts,
        merkle_path: &[],
        version: 0x2000_0000,
        prev_hash,
        ntime: 0x6553_F100,
        nbits: 0x207F_FFFF, // regtest
        height: 500_000,
        total_sats: 312_500_000,
        unallocated_sats: 312_500_000,
        tx_count: 1,
        coinbase_weight_budget: 8000,
        graffiti_budget: 32,
        script_sig_len: 0,
    }
}

#[test]
fn target_math_and_nbits_conversion() {
    // Genesis / diff-1 compact target 0x1d00ffff == DIFF1_TARGET_LE
    let diff1 = nbits_to_target_le(0x1d00_ffff).expect("valid nbits");
    assert_eq!(diff1, DIFF1_TARGET_LE);

    // Regtest 0x207fffff -> 0x7fffff << (8 * 29)
    let regtest = nbits_to_target_le(0x207f_ffff).expect("valid regtest nbits");
    assert_eq!(regtest[31], 0x7f);
    assert_eq!(regtest[30], 0xff);
    assert_eq!(regtest[29], 0xff);
    assert_eq!(regtest[28], 0x00);

    // Invalid nbits: zero, negative sign bit, overflow
    assert!(nbits_to_target_le(0).is_none());
    assert!(nbits_to_target_le(0x1d80_ffff).is_none());
    assert!(nbits_to_target_le(0x2101_0000).is_none());

    // target_from_difficulty(1.0) == DIFF1_TARGET_LE
    let t1 = target_from_difficulty(1.0, &regtest);
    assert_eq!(t1, DIFF1_TARGET_LE);
    let t2 = target_from_difficulty(2.0, &regtest);
    assert_eq!(cmp_u256_le(&t2, &t1), core::cmp::Ordering::Less);
    assert_eq!(min_target_le(&t1, &t2), t2);
    assert_eq!(max_target_le(&t1, &t2), t1);

    // Clamped to pow_limit_le when diff is tiny
    let clamped = target_from_difficulty(1e-20, &DIFF1_TARGET_LE);
    assert_eq!(clamped, DIFF1_TARGET_LE);
}

#[cfg(all(feature = "miner", feature = "sha2"))]
mod miner_tests {
    use super::*;
    use stratum_local::{InFlightShares, JobPrepError, SetTarget, TargetState, prepare_job};

    #[test]
    fn prepare_job_and_build_submit_share() {
        let prev = [0x11u8; 32];
        let vouts = sample_witness_vout();
        let job = sample_job(&prev, &vouts);
        let payout_script = [
            0x00u8, 0x14, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
            0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        ];

        let prepared = prepare_job(&job, &[0x01, 0x02], Some(&payout_script), b"forge")
            .expect("valid open-mode job");
        assert_eq!(prepared.job_id, 101);
        assert!(prepared.has_miner_vout);
        assert_eq!(prepared.total_vout_count, 2);
        assert_eq!(prepared.miner_graffiti_len, 5);
        assert_eq!(prepared.miner_extranonce(), &[0x01, 0x02]);

        let mut vout_buf = [0u8; MAX_TXOUT_LEN];
        let share = prepared.build_submit_share(
            7,
            3,
            0xDEAD_BEEF,
            job.ntime + 1,
            0x0000_2000 | 0xFFFF_FFFF, // only mask bits should apply
            b"forge",
            Some(&payout_script),
            &mut vout_buf,
        );
        assert_eq!(share.share_id, 7);
        assert_eq!(share.target_id, 3);
        assert_eq!(share.job_id, 101);
        assert_eq!(share.version, 0x2000_0000 | 0x1FFF_E000);
        assert_eq!(share.miner_graffiti, b"forge");
        assert_eq!(share.miner_vout_count, 1);
        assert_eq!(share.miner_vouts.len(), 8 + 1 + payout_script.len());
    }

    #[test]
    fn closed_mode_and_error_paths() {
        let prev = [0x22u8; 32];
        let vouts = sample_witness_vout();
        let mut job = sample_job(&prev, &vouts);
        // Closed mode: head (4) + template_graffiti (6) + miner_extranonce (8) = 18
        job.script_sig_len = 18;
        job.graffiti_budget = 0;

        let prepared = prepare_job(&job, &[0x01, 0x02], None, b"ignored")
            .expect("closed mode pads extranonce");
        assert_eq!(prepared.miner_graffiti_len, 0);
        assert_eq!(prepared.miner_extranonce(), &[0x01, 0x02, 0, 0, 0, 0, 0, 0]);

        // Zero nbits rejected
        let mut bad = job;
        bad.nbits = 0;
        assert_eq!(
            prepare_job(&bad, &[0x01], None, &[]),
            Err(JobPrepError::ZeroNbits)
        );

        // Reward under-allocation (<= total_sats) is allowed by consensus/spec.
        let mut burned = job;
        burned.unallocated_sats = burned.total_sats - 1;
        assert!(prepare_job(&burned, &[0x01], None, &[]).is_ok());

        // Reward overflow (> total_sats) rejected.
        let mut bad = job;
        bad.unallocated_sats = bad.total_sats + 1;
        assert_eq!(
            prepare_job(&bad, &[0x01], None, &[]),
            Err(JobPrepError::RewardBalanceMismatch)
        );

        // Pre-SegWit Open Mode (template_vout_count == 0): requires miner output.
        let mut pre_segwit = sample_job(&prev, &[]);
        pre_segwit.template_vout_count = 0;
        assert_eq!(
            prepare_job(&pre_segwit, &[0x01], None, &[]),
            Err(JobPrepError::MalformedTemplateVouts)
        );
        let payout_spk = [0x51u8; 1];
        let pre_ok =
            prepare_job(&pre_segwit, &[0x01], Some(&payout_spk), &[]).expect("miner payout ok");
        assert_eq!(pre_ok.total_vout_count, 1);
    }

    #[test]
    fn target_state_and_in_flight_shares() {
        let mut ts = TargetState::new();
        assert_eq!(ts.target_id(), 0);
        assert_eq!(*ts.target(), DIFF1_TARGET_LE);
        assert!(ts.ready_for_jobs(0));
        assert!(!ts.ready_for_jobs(1_000_000));

        let custom = [0x42u8; 32];
        ts.apply(&SetTarget {
            target: &custom,
            target_id: 5,
        });
        assert_eq!(ts.target_id(), 5);
        assert_eq!(*ts.target(), custom);
        assert!(ts.ready_for_jobs(1_000_000));

        let mut inflight = InFlightShares::<2, u64>::new();
        let s1 = inflight.allocate(10, 100).expect("slot 1");
        let s2 = inflight.allocate(10, 200).expect("slot 2");
        assert_ne!(s1, s2);
        assert!(inflight.allocate(10, 300).is_none());
        assert_eq!(inflight.take(10, s1), Some(100));
        assert_eq!(inflight.take(10, s1), None);
        assert_eq!(inflight.len(), 1);
    }

    #[test]
    fn validate_job_additions_rolling_and_multi_vout() {
        use stratum_local::{build_txout, validate_job_additions};

        let prev = [0x33u8; 32];
        let vouts = sample_witness_vout();
        let job = sample_job(&prev, &vouts);

        // Two miner payout outputs summing to unallocated_sats.
        let mut miner_vouts = Vec::new();
        let mut buf = [0u8; MAX_TXOUT_LEN];
        let spk = [
            0x00u8, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
        ];
        let n1 = build_txout(100_000_000, &spk, &mut buf).expect("txout 1");
        miner_vouts.extend_from_slice(&buf[..n1]);
        let n2 = build_txout(job.unallocated_sats - 100_000_000, &spk, &mut buf).expect("txout 2");
        miner_vouts.extend_from_slice(&buf[..n2]);

        // Open Mode: 4-byte rolling en2 + graffiti + 2 miner outputs.
        let open = validate_job_additions(&job, &[1, 2, 3, 4], 4, &miner_vouts, 2, b"/mujina/")
            .expect("open mode rolling job");
        assert_eq!(open.en2_len, 4);
        assert_eq!(open.miner_extranonce_len, 8);
        assert_eq!(open.miner_graffiti_len, 8);
        assert_eq!(open.total_vout_count, 3);
        assert!(open.coinbase_weight_need > 0);

        // Closed Mode with en2 == 0 is accepted.
        let mut closed = job;
        closed.script_sig_len =
            u8::try_from(closed.script_sig_head.len() + closed.template_graffiti.len() + 4)
                .expect("fits u8");
        let closed_res =
            validate_job_additions(&closed, &[1, 2, 3, 4], 4, &miner_vouts, 2, b"/mujina/")
                .expect("closed mode en2 == 0");
        assert_eq!(closed_res.en2_len, 0);
        assert_eq!(closed_res.miner_extranonce_len, 4);
        assert_eq!(closed_res.miner_graffiti_len, 0);

        // Tight coinbase_weight_budget clamps rolling en2 instead of failing or stripping graffiti.
        let mut tight = job;
        // Budget allows en1(4) + en2(2) + graffiti(8) + miner_vouts(62) = 76 bytes = 304 WU.
        tight.coinbase_weight_budget =
            u32::try_from((4 + 2 + 8 + miner_vouts.len()) * 4).expect("u32");
        let clamped =
            validate_job_additions(&tight, &[1, 2, 3, 4], 4, &miner_vouts, 2, b"/mujina/")
                .expect("tight weight clamps en2");
        assert_eq!(clamped.en2_len, 2);
        assert_eq!(clamped.miner_graffiti_len, 8);

        // Miner payouts exceeding unallocated_sats are rejected.
        let mut over = Vec::new();
        let n_over = build_txout(job.unallocated_sats + 1, &spk, &mut buf).expect("over txout");
        over.extend_from_slice(&buf[..n_over]);
        assert_eq!(
            validate_job_additions(&job, &[1, 2, 3, 4], 4, &over, 1, b""),
            Err(JobPrepError::RewardBalanceMismatch)
        );
    }
}

#[cfg(all(feature = "miner", feature = "proxy", feature = "server"))]
mod end_to_end_proxy_and_server_tests {
    use super::*;
    use std::time::{Duration, Instant};
    use stratum_local::{
        DuplicateShareFilter, ExtranonceAllocator, JobSpliceParams, ShareSpliceBuffers,
        ShareValidationError, Vardiff, VardiffConfig, build_txout, is_looped_job, prepare_job,
        splice_mining_job, splice_submit_share, validate_share_protocol,
    };

    #[test]
    fn associative_proxy_splicing_matches_upstream_server_validation() {
        let prev = [0xAAu8; 32];
        let vouts = sample_witness_vout();
        let upstream_job = sample_job(&prev, &vouts);

        // Intermediary has upstream prefix E_up, adds graffiti G_mid, and takes a 1_000_000 sat fee output V_mid.
        let mut mid_vout_buf = [0u8; MAX_TXOUT_LEN];
        let mid_script = [0x51u8; 34]; // dummy P2TR-sized script
        let mid_vout_len =
            build_txout(1_000_000, &mid_script, &mut mid_vout_buf).expect("mid txout");
        let params = JobSpliceParams {
            upstream_extranonce: &[0x01, 0x02],
            mid_graffiti: b"proxy/",
            mid_vouts: &mid_vout_buf[..mid_vout_len],
            mid_vout_count: 1,
        };

        let mut head_buf = [0u8; 100];
        let mut tgraf_buf = [0u8; 100];
        let mut vouts_buf = [0u8; 256];
        let downstream_job = splice_mining_job(
            &upstream_job,
            &params,
            &mut head_buf,
            &mut tgraf_buf,
            &mut vouts_buf,
        )
        .expect("valid splice");

        assert_eq!(
            downstream_job.unallocated_sats,
            upstream_job.unallocated_sats - 1_000_000
        );
        assert_eq!(downstream_job.template_vout_count, 2);
        assert!(is_looped_job(&downstream_job, &upstream_job));
        assert!(!is_looped_job(&upstream_job, &downstream_job));

        // Downstream leaf miner prepares the spliced job with its own payout script + graffiti.
        let miner_session_en = &[0x03u8];
        let miner_script = [
            0x00u8, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
        ];
        let prepared = prepare_job(
            &downstream_job,
            miner_session_en,
            Some(&miner_script),
            b"miner",
        )
        .expect("miner prepares spliced job");

        let mut miner_vout_buf = [0u8; MAX_TXOUT_LEN];
        let down_share = prepared.build_submit_share(
            1,
            1,
            42,
            downstream_job.ntime,
            0x0000_4000,
            b"miner",
            Some(&miner_script),
            &mut miner_vout_buf,
        );

        // Intermediary re-splices the share for upstream submission.
        let mut up_en = [0u8; 16];
        let mut up_graf = [0u8; 64];
        let mut up_vouts = [0u8; 256];
        let up_share = splice_submit_share(
            &down_share,
            miner_session_en,
            upstream_job.job_id,
            9,
            2,
            &params,
            0,
            ShareSpliceBuffers {
                extranonce_buf: &mut up_en,
                graffiti_buf: &mut up_graf,
                vouts_buf: &mut up_vouts,
            },
        )
        .expect("valid share re-splice");

        // Upstream server validates the re-spliced share against the ORIGINAL upstream_job.
        let easy_target = [0xFFu8; 32];
        let validated = validate_share_protocol(
            &upstream_job,
            &up_share,
            params.upstream_extranonce,
            Some(&easy_target),
            &easy_target,
        )
        .expect("upstream server accepts re-spliced share");

        // Exact Merkle root equality proves Section 6.2 associativity end-to-end!
        assert_eq!(validated.merkle_root, prepared.merkle_root);
        assert!(validated.meets_network_target);
    }

    #[test]
    fn server_extranonce_vardiff_and_validation_rules() {
        let now = Instant::now();
        let alloc = ExtranonceAllocator::new(Duration::from_secs(120));
        let l0 = alloc.allocate_at(now).expect("slot 0");
        let l1 = alloc.allocate_at(now).expect("slot 1");
        assert_ne!(l0.prefix, l1.prefix);

        // Zero-share release bypasses quarantine
        alloc.release_with_quarantine_at(l0.slot_id, false, now);
        let l0_again = alloc.allocate_at(now).expect("reused immediately");
        assert_eq!(l0_again.slot_id, l0.slot_id);

        // Quarantined release is held until 120s pass
        alloc.release_with_quarantine_at(l1.slot_id, true, now);
        let l2 = alloc
            .allocate_at(now + Duration::from_secs(60))
            .expect("slot 2");
        assert_ne!(l2.slot_id, l1.slot_id);
        let l1_after = alloc
            .allocate_at(now + Duration::from_secs(120))
            .expect("slot 1 reaped");
        assert_eq!(l1_after.slot_id, l1.slot_id);

        // Vardiff: targetId retention, purging, and intermediary ceiling clamp
        let regtest = nbits_to_target_le(0x207f_ffff).expect("regtest");
        let prod_net = target_from_difficulty(1_000.0, &DIFF1_TARGET_LE);
        let mut vd = Vardiff::new_at(
            VardiffConfig {
                min_difficulty: 1.0,
                start_difficulty: 1.0,
                target_interval: Duration::from_secs(10),
                pow_limit_le: regtest,
                retained_targets: 4,
                ..VardiffConfig::default()
            },
            10_000_000_000, // 10 GH/s -> diff ~23.28
            now,
        );
        let (tid1, t1) = vd.issue_target(&prod_net);
        assert_eq!(tid1, 1);

        // Set upstream ceiling target to DIFF1 (easier than t1) -> clamps downward
        vd.set_upstream_ceiling_target(Some(DIFF1_TARGET_LE));
        let (tid2, t2) = vd.issue_target(&prod_net);
        assert_eq!(tid2, 2);
        assert_eq!(t2, DIFF1_TARGET_LE);
        assert_eq!(cmp_u256_le(&t1, &t2), core::cmp::Ordering::Less);

        // Resolving tid2 purges tid1
        assert_eq!(vd.resolve_target(tid2, &prod_net), Some(t2));
        assert_eq!(vd.resolve_target(tid1, &prod_net), None);

        // Drought step-down after 60s of silence lowers difficulty toward min_difficulty
        vd.set_upstream_ceiling_target(None);
        let before_drought = vd.current_difficulty();
        assert!(
            vd.check_drought_at(now + Duration::from_secs(30), &prod_net)
                .is_none()
        );
        let stepped = vd.check_drought_at(now + Duration::from_secs(60), &prod_net);
        assert!(stepped.is_some());
        assert!(vd.current_difficulty() < before_drought);

        // DuplicateShareFilter two-generation rotation
        let mut dup = DuplicateShareFilter::new(2);
        dup.insert([1u8; 32]);
        dup.insert([2u8; 32]);
        assert!(dup.contains(&[1u8; 32]));
        dup.insert([3u8; 32]); // rotates [1, 2] to previous
        assert!(dup.contains(&[1u8; 32]));
        dup.insert([4u8; 32]);
        dup.insert([5u8; 32]); // rotates [3, 4] to previous, drops [1, 2]
        assert!(!dup.contains(&[1u8; 32]));
        assert!(dup.contains(&[3u8; 32]));

        // Stale target rejected unless block-target met
        let prev = [0x33u8; 32];
        let vouts = sample_witness_vout();
        let job = sample_job(&prev, &vouts);
        let prepared = prepare_job(&job, &[0x05], None, &[]).expect("job");
        let mut vbuf = [0u8; MAX_TXOUT_LEN];
        let share = prepared.build_submit_share(1, 99, 0, job.ntime, 0, &[], None, &mut vbuf);
        let impossible_net = [0x00u8; 32];
        assert_eq!(
            validate_share_protocol(&job, &share, &[0x05], None, &impossible_net),
            Err(ShareValidationError::StaleTarget)
        );
    }

    #[test]
    fn server_empty_coinbase_vouts_validation() {
        let prev = [0x33u8; 32];
        let mut pre_segwit = sample_job(&prev, &[]);
        pre_segwit.template_vout_count = 0;
        let easy_target = [0xFFu8; 32];
        let impossible_net = [0x00u8; 32];
        let mut vbuf = [0u8; MAX_TXOUT_LEN];

        let payout_spk = [0x51u8; 1];
        let pre_prepared =
            prepare_job(&pre_segwit, &[0x05], Some(&payout_spk), &[]).expect("pre-segwit job");
        let paid_share = pre_prepared.build_submit_share(
            2,
            1,
            0,
            pre_segwit.ntime,
            0,
            &[],
            Some(&payout_spk),
            &mut vbuf,
        );
        assert!(
            validate_share_protocol(
                &pre_segwit,
                &paid_share,
                &[0x05],
                Some(&easy_target),
                &impossible_net
            )
            .is_ok()
        );

        let mut empty_share = paid_share;
        empty_share.miner_vout_count = 0;
        empty_share.miner_vouts = &[];
        assert_eq!(
            validate_share_protocol(
                &pre_segwit,
                &empty_share,
                &[0x05],
                Some(&easy_target),
                &impossible_net
            ),
            Err(ShareValidationError::EmptyCoinbaseVouts)
        );
        assert_eq!(
            ShareValidationError::EmptyCoinbaseVouts.reason_code(),
            "empty-coinbase-vouts"
        );

        let mut trailing_share = empty_share;
        trailing_share.miner_vouts = &[0x00];
        assert_eq!(
            validate_share_protocol(
                &pre_segwit,
                &trailing_share,
                &[0x05],
                Some(&easy_target),
                &impossible_net
            ),
            Err(ShareValidationError::MalformedMinerVouts)
        );
    }

    #[test]
    fn vardiff_pareto_observed_floor_ramp_and_direct_miner_gate() {
        use std::time::{Duration, Instant};
        use stratum_local::target::{DIFF1_TARGET_LE, target_from_difficulty};

        let net_target = [0x00u8; 32]; // high-difficulty network target
        let cfg = VardiffConfig {
            min_difficulty: 1.0,
            start_difficulty: 1.0,
            target_interval: Duration::from_secs(10),
            pow_limit_le: DIFF1_TARGET_LE,
            ..VardiffConfig::default()
        };

        // 1. Proxy / intermediary session (nominal_hash_rate == 0) submitting
        //    shares filtered downstream at diff >= 100 while D_up = 1.0, even
        //    at nominal 10s cadence (inside timing deadband).
        let t0 = Instant::now();
        let mut proxy_vd = Vardiff::new_at(cfg, 0, t0);
        let h_100 = target_from_difficulty(100.0, &DIFF1_TARGET_LE);
        let h_250 = target_from_difficulty(250.0, &DIFF1_TARGET_LE);

        assert!(
            proxy_vd
                .record_share_with_hash_at(t0 + Duration::from_secs(10), &h_250, &net_target)
                .is_none()
        );
        assert!(
            proxy_vd
                .record_share_with_hash_at(t0 + Duration::from_secs(20), &h_100, &net_target)
                .is_none()
        );
        assert!(
            proxy_vd
                .record_share_with_hash_at(t0 + Duration::from_secs(30), &h_250, &net_target)
                .is_none()
        );
        let retarget =
            proxy_vd.record_share_with_hash_at(t0 + Duration::from_secs(40), &h_250, &net_target);
        assert!(
            retarget.is_some(),
            "intermediary should ramp to Pareto floor"
        );
        // ((4 - 1) / 4) * min(H_i) = 0.75 * 100.0 = 75.0
        assert!(
            (proxy_vd.current_difficulty() - 75.0).abs() < 0.5,
            "expected ~75.0, got {}",
            proxy_vd.current_difficulty()
        );

        // 2. Direct miner (nominal_hash_rate > 0) with a lucky 4-share streak
        //    at nominal cadence MUST NOT jump via the Pareto floor estimator.
        let mut direct_vd = Vardiff::new_at(cfg, 429_496_730, t0); // ~diff 1.0 at 10s
        let initial_diff = direct_vd.current_difficulty();
        for i in 1..=4u64 {
            assert!(
                direct_vd
                    .record_share_with_hash_at(
                        t0 + Duration::from_secs(10 * i),
                        &h_100,
                        &net_target
                    )
                    .is_none(),
                "direct miner must not trigger Pareto floor jump on lucky streak"
            );
        }
        assert!((direct_vd.current_difficulty() - initial_diff).abs() < f64::EPSILON);
    }

    #[test]
    fn vardiff_out_of_order_timestamp_does_not_regress_activity() {
        use std::time::{Duration, Instant};
        use stratum_local::target::DIFF1_TARGET_LE;

        let net_target = [0x00u8; 32];
        let cfg = VardiffConfig {
            min_difficulty: 1.0,
            start_difficulty: 16.0,
            target_interval: Duration::from_secs(10),
            drought_interval: Duration::from_secs(60),
            pow_limit_le: DIFF1_TARGET_LE,
            ..VardiffConfig::default()
        };
        let t0 = Instant::now();
        let mut vd = Vardiff::new_at(cfg, 0, t0);

        // Normal share at t0 + 50s advances last_activity to t0 + 50s.
        let _ = vd.record_share_with_hash_at(
            t0 + Duration::from_secs(50),
            &DIFF1_TARGET_LE,
            &net_target,
        );
        // Late out-of-order share timestamped at t0 + 5s must not pull last_activity backward.
        let _ = vd.record_share_with_hash_at(
            t0 + Duration::from_secs(5),
            &DIFF1_TARGET_LE,
            &net_target,
        );
        // At t0 + 80s (30s since t0 + 50s, < 60s drought), drought must NOT trigger.
        assert!(
            vd.check_drought_at(t0 + Duration::from_secs(80), &net_target)
                .is_none()
        );
        // At t0 + 110s (60s since t0 + 50s), drought triggers normally.
        assert!(
            vd.check_drought_at(t0 + Duration::from_secs(110), &net_target)
                .is_some()
        );
    }

    #[test]
    fn max_graffiti_budget_computes_scriptsig_headroom() {
        use stratum_local::max_graffiti_budget;

        // 4B BIP34 + 3B sigop shield = 7B head, 18B template graffiti, 0B tail
        // => 100 - 7 - 16 - 18 = 59 bytes.
        assert_eq!(max_graffiti_budget(7, 18, 0), 59);
        // Exact 100-byte fit leaves 0 bytes.
        assert_eq!(max_graffiti_budget(9, 75, 0), 0);
        // Overflow saturates to 0.
        assert_eq!(max_graffiti_budget(9, 90, 10), 0);
        assert_eq!(max_graffiti_budget(usize::MAX, 1, 1), 0);
    }
}

#[cfg(feature = "tokio")]
mod tokio_tests {
    use stratum_local::{
        MAX_FRAME_SIZE, RegisterRequest, StratumMessage, TokioFrameReader, decode_payload,
        encode_frame, write_frame,
    };

    #[tokio::test]
    async fn tokio_frame_roundtrip_and_eof() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let msg = StratumMessage::RegisterRequest(RegisterRequest {
            user_identity: "rig01",
            user_agent: "test/1.0",
            nominal_hash_rate: 1_000_000,
        });
        let mut wire = [0u8; 256];
        let len = encode_frame(&msg, &mut wire).expect("encode");

        write_frame(&mut client, &wire[..len]).await.expect("write");
        drop(client);

        let mut reader = TokioFrameReader::new(MAX_FRAME_SIZE);
        let rx = reader
            .read_frame(&mut server)
            .await
            .expect("read")
            .expect("frame");
        let decoded = decode_payload(rx).expect("decode");
        assert_eq!(decoded, msg);

        // Clean EOF returns Ok(None)
        assert!(reader.read_frame(&mut server).await.expect("eof").is_none());
    }

    #[tokio::test]
    async fn tokio_frame_reader_is_cancellation_safe() {
        use stratum_local::{TokioFrameReader, decode_frame};
        use tokio::io::AsyncWriteExt as _;

        let (mut client, mut server) = tokio::io::duplex(1024);
        let msg = StratumMessage::RegisterRequest(RegisterRequest {
            user_identity: "rig02",
            user_agent: "mujina/0.1",
            nominal_hash_rate: 500_000_000_000,
        });
        let mut wire = [0u8; 256];
        let len = encode_frame(&msg, &mut wire).expect("encode");

        let mut reader = TokioFrameReader::new(MAX_FRAME_SIZE);

        // Write 3 bytes of the 8-byte header, then cancel mid-header via select!.
        client
            .write_all(&wire[..3])
            .await
            .expect("write hdr part 1");
        tokio::select! {
            _ = reader.read_frame(&mut server) => panic!("should not complete with 3 bytes"),
            () = tokio::time::sleep(std::time::Duration::from_millis(15)) => {}
        }

        // Write rest of header + 8 bytes of body, then cancel mid-body.
        client
            .write_all(&wire[3..16])
            .await
            .expect("write hdr+body part");
        tokio::select! {
            _ = reader.read_frame(&mut server) => panic!("should not complete with 16 bytes"),
            () = tokio::time::sleep(std::time::Duration::from_millis(15)) => {}
        }

        // Write the rest of the frame and verify exact decode.
        client.write_all(&wire[16..len]).await.expect("write rest");
        drop(client);

        let frame = reader
            .read_frame(&mut server)
            .await
            .expect("read")
            .expect("some frame");
        assert_eq!(decode_frame(frame).expect("decode"), msg);

        // Clean EOF returns Ok(None).
        assert!(reader.read_frame(&mut server).await.expect("eof").is_none());
    }
}
