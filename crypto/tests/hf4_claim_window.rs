// SPDX-License-Identifier: BSD-3-Clause
//!
//! The B2 claim window, ported from Go's `HF4B2Policy.ClaimWindowOpen`.
//!
//! # WHAT WAS MISSING
//!
//! `crypto/src/hf4_schedule.rs` documents itself, point by point, as Go parity
//! for the B2 policy: `mul_div_floor` against `mulDivFloor`, `validate` against
//! `HF4B2Policy.Validate` including check ORDER, `epoch_at_topo_height` against
//! `EpochAtTopoHeight`, `entitlement` against `Entitlement`. The module even
//! carries `claim_window_topos` as a validated field. But nothing READ it: the
//! one policy surface that consumes the window — Go's `ClaimWindowOpen` — had no
//! Rust counterpart at all.
//!
//! Measured at the pinned pre-fix blob `bebb34b1` (see the control at the end of
//! this file): `grep -c claim_window_open` over that blob returns 0. In the Go
//! tree at `69325183` the same census returns 2, both in `ClaimWindowOpen`.
//!
//! # WHY THE PORT HAS TO CARRY THE OVERFLOW GUARD, NOT JUST THE COMPARISON
//!
//! The rule is a half-open interval, `[H0, H0 + W)`. A port written from the
//! pre-fix module has exactly one thing to copy — a comparison — and the
//! natural way to write it is `h < H0 + W`. On the consensus surface that is
//! wrong at the top of the range, because `H0 + W` is chain state and chain
//! state can sum past `u64::MAX`. A wrapped deadline lands BELOW activation,
//! so every height the caller can reach reads as past the deadline and the
//! window is silently and permanently CLOSED — an unavailable answer wearing
//! the shape of a definitive one. Go refuses the sum instead, and refuses it
//! BEFORE the `h >= H0` comparison, so `false` from the predicate always means
//! "outside a deadline that existed".
//!
//! `control_the_unchecked_expression_closes_a_live_window` below executes that
//! exact unchecked expression and measures it giving the wrong answer, which is
//! what makes the guard load-bearing rather than decorative.

use dero_crypto::hf4_schedule::{B2ScheduleParams, ScheduleError};

/// The approved 4-epoch shape, reused so the window cases read like the Go
/// `testPolicy()` fixtures rather than an invented one.
fn policy() -> B2ScheduleParams {
    B2ScheduleParams {
        budget: 400,
        eligible_total: 1000,
        claim_window_topos: 100,
        topos_per_epoch: 10,
        release_epochs: 4,
    }
}

/// The window is half-open and sits at the two boundaries Go pins.
#[test]
fn the_window_is_half_open_at_activation_and_the_deadline() {
    let p = policy();
    let activation = 500u64;

    assert_eq!(
        p.claim_window_open(499, activation),
        Ok(false),
        "the window must not be open before activation"
    );
    assert_eq!(
        p.claim_window_open(activation, activation),
        Ok(true),
        "the window must be open AT activation, not one topoheight later"
    );
    assert_eq!(
        p.claim_window_open(599, activation),
        Ok(true),
        "599 is the last topoheight inside a window of 100 opened at 500"
    );
    assert_eq!(
        p.claim_window_open(600, activation),
        Ok(false),
        "600 is the exclusive deadline and must read closed"
    );
}

/// An unrepresentable deadline is refused, never reported as a closed window.
#[test]
fn a_deadline_that_overflows_u64_is_refused_not_closed() {
    let mut p = policy();
    p.claim_window_topos = 10;
    let activation = u64::MAX - 5;

    let got = p.claim_window_open(activation, activation);
    assert_eq!(
        got,
        Err(ScheduleError::ClaimDeadlineOverflows {
            activation_topo_height: activation,
            claim_window_topos: 10,
        }),
        "a deadline past the u64 range must be a refusal, not a verdict"
    );
}

/// Policy validation outranks the window question, matching Go's order.
#[test]
fn an_invalid_policy_is_refused_before_the_window_is_consulted() {
    let p = B2ScheduleParams {
        claim_window_topos: 0,
        ..policy()
    };
    assert_eq!(
        p.claim_window_open(500, 500),
        Err(ScheduleError::ZeroWindowOrEpochSpan {
            claim_window_topos: 0,
            topos_per_epoch: 10,
        }),
        "the window predicate must validate the policy before answering"
    );

    // The same policy also has no deadline at all, which is the point: the
    // caller learns the policy is broken rather than that some window is shut.
    let short = B2ScheduleParams {
        release_epochs: 1,
        ..policy()
    };
    assert_eq!(
        short.claim_window_open(500, 500),
        Err(ScheduleError::ShortSchedule { release_epochs: 1 })
    );
}

/// CONTROL: the unchecked expression the pre-fix module leaves a port to write
/// returns a wrong answer where the guard returns a refusal.
///
/// This is the defect the guard exists for, executed rather than described. It
/// uses `wrapping_add` because that is what a release-mode `+` does on the same
/// operands; the debug-mode panic is the other half of the same fault.
#[test]
fn control_the_unchecked_expression_closes_a_live_window() {
    let mut p = policy();
    p.claim_window_topos = 10;
    let activation = u64::MAX - 5;

    // The window a caller would reach for: `h < H0 + W`.
    let wrapped_deadline = activation.wrapping_add(p.claim_window_topos);
    assert_eq!(
        wrapped_deadline, 4,
        "10 past u64::MAX-5 wraps to 4; the arithmetic is the fault"
    );

    // Activation itself is a topoheight that exists, and the real window must
    // accept it. The unchecked comparison rejects it, and rejects every height
    // above it too, because no reachable height is below 4.
    assert!(
        activation >= wrapped_deadline,
        "the wrapped deadline lands below activation, so `h < deadline` is \
         false for activation and for every height after it"
    );

    // The guard answers the same call with a refusal instead of a false.
    assert_eq!(
        p.claim_window_open(activation, activation),
        Err(ScheduleError::ClaimDeadlineOverflows {
            activation_topo_height: activation,
            claim_window_topos: 10,
        }),
        "the guarded path must not reproduce the wrapped verdict"
    );

    // And the boundary below the wrap is still a real answer, so the guard is
    // not simply refusing anything large.
    let fits = u64::MAX - p.claim_window_topos;
    assert_eq!(
        p.claim_window_open(fits, fits),
        Ok(true),
        "a deadline that exactly reaches u64::MAX is representable and open"
    );
}

/// CONTROL by value: the pinned pre-fix blob had no claim-window predicate at
/// all, and the current module has one.
///
/// Without this arm the test file would only prove that a function I just wrote
/// behaves as I wrote it. Materialising `bebb34b1` through `git cat-file` is what
/// binds the claim to the tree the routine found, not to my memory of it.
#[test]
fn control_the_pinned_pre_fix_blob_had_no_claim_window() {
    use std::path::PathBuf;
    use std::process::Command;

    const PRE_FIX_BLOB: &str = "bebb34b1afa34d0b1eaccc9f6fe1df801a6897d4";

    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo = manifest
        .parent()
        .expect("crypto crate has a parent directory")
        .to_path_buf();

    let read_blob = |spec: &str| -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .arg("cat-file")
            .arg("blob")
            .arg(spec)
            .output()
            .unwrap_or_else(|e| panic!("git cat-file blob {spec}: {e}"));
        assert!(
            out.status.success(),
            "git cat-file blob {spec} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("pre-fix module is UTF-8")
    };

    let pre_fix = read_blob(PRE_FIX_BLOB);
    assert!(
        !pre_fix.trim().is_empty(),
        "the pinned pre-fix blob must not read as empty; an empty read would \
         make the absence count below vacuous"
    );
    assert_eq!(
        pre_fix.matches("claim_window_open").count(),
        0,
        "the pinned pre-fix blob must not contain the predicate, or this pin \
         is not measuring the change"
    );
    // Positive control on the SAME reader: the blob does carry the field and the
    // epoch function, so a zero above is an absence of the predicate and not a
    // failed read of the file.
    assert!(
        pre_fix.contains("claim_window_topos"),
        "the pre-fix blob must still mention claim_window_topos, proving the \
         reader returned the real module"
    );
    assert!(
        pre_fix.contains("epoch_at_topo_height"),
        "the pre-fix blob must still define the epoch function"
    );

    // The working tree is the right subject here, NOT `HEAD:`: this arm runs
    // before the commit exists, and a control that only passes after the commit
    // cannot gate the change it is meant to gate.
    let current = std::fs::read_to_string(manifest.join("src/hf4_schedule.rs"))
        .expect("working tree module must be readable");
    assert!(
        current.matches("claim_window_open").count() > 0,
        "the working tree must carry the predicate; the pre-fix blob above \
         proves the same text was absent before this change"
    );
}
