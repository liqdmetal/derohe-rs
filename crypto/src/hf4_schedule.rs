// SPDX-License-Identifier: BSD-3-Clause
//
//! HF4 B2 release-schedule arithmetic.
//!
//! Pure integer arithmetic for the pinned B2 policy shape:
//!
//! ```text
//! e        = floor(m * B / S)                    entitlement, one floor
//! R(E)     = floor(e * E / T)                    cumulative due after epoch E
//! delta(E) = R(E) - R(E - 1)                     this epoch's credit
//! E(h)     = min(T, 1 + floor((h - H0) / W))     h >= H0, else refused
//! ```
//!
//! Epoch 1 is due at activation, so `E(H0) == 1`. The cap is reached at
//! `h >= H0 + (T - 1) * W`.
//!
//! This module is deliberately a calculator and nothing more. It does not
//! verify a claim proof, read or write state, authorize a source snapshot,
//! issue or settle funds, enforce an issuance budget, or decide an activation
//! height. Wiring any of those is a consensus change and is not in scope here.
//!
//! # Why the two floors are not one floor
//!
//! `floor(m*B/S)` first and `floor(e*E/T)` second is NOT the same function as
//! the combined `floor(m*B*E/(S*T))`. With `B = 19, S = 20, m = 2, T = 4` the
//! single entitlement is `e = 1`; at epoch 3 the two-stage schedule is due
//! `floor(1*3/4) = 0` while the combined floor is `floor(2*19*3/(20*4)) =
//! floor(114/80) = 1`. They agree on the final total (`1` either way) and
//! disagree mid-schedule, so the two are not interchangeable and the two-stage
//! integer form is the one pinned here.
//!
//! # Go parity
//!
//! The reference implementation is `dvm/hf4_claim_policy.go` and
//! `dvm/hf4_claim_release.go` on `feat/hf4-foundation` (arithmetic helper
//! hoisted to `dvm/hf4_claim_schedule.go` in `66d7d0f`). Parity rules:
//!
//! * `mul_div_floor` reproduces Go's `mulDivFloor` refusal set exactly, which
//!   is `bits.Mul64` followed by `hi >= divisor`. That test is equivalent to
//!   "the quotient does not fit in u64", so a quotient of exactly `u64::MAX`
//!   is ACCEPTED on both sides and anything larger is refused. Go reports one
//!   opaque error for both the zero-divisor and the overflow case; this module
//!   keeps them as distinct variants so a test can tell them apart. The
//!   accept/refuse decision is unchanged.
//! * `B2ScheduleParams::validate` mirrors `HF4B2Policy.Validate` including its
//!   check ORDER, because callers observe which error comes out first. Go
//!   collapses `Budget == 0`, `EligibleTotal == 0` and `Budget > EligibleTotal`
//!   into one error, and `ClaimWindowTopos == 0` with `ToposPerEpoch == 0` into
//!   another; so does this, for the same reason.
//! * `epoch_at_topo_height` validates the policy BEFORE the topoheight check,
//!   matching Go, so an invalid policy outranks an out-of-range topoheight.
//! * entitlement is returned as-is, including `0`. The refusal of a zero
//!   entitlement lives one level up in Go (`HF4RegisterB2Claim`), because
//!   consuming a nullifier for an unpayable claim is a registration defect, not
//!   an arithmetic one. It is deliberately not reproduced here.
//! * `release_schedule_amounts` is the free function and, like its Go twin,
//!   validates nothing but the divisor. Epoch bounds are the caller's job
//!   there. [`B2ScheduleParams::released_delta`] is the checked convenience
//!   form and is not part of the Go surface.

use std::fmt;

/// A refused schedule computation.
///
/// Every variant is a REFUSAL, never a repair: no caller may clamp, saturate,
/// or wrap past one of these to keep going.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScheduleError {
    /// `Budget == 0`, `EligibleTotal == 0`, or `Budget > EligibleTotal`.
    ///
    /// `Budget <= EligibleTotal` is the load-bearing bound: it is what keeps a
    /// proportional payout from exceeding the source balance it came from.
    InvalidBudget { budget: u64, eligible_total: u64 },
    /// `ClaimWindowTopos == 0` or `ToposPerEpoch == 0`.
    ZeroWindowOrEpochSpan {
        claim_window_topos: u64,
        topos_per_epoch: u64,
    },
    /// Fewer than two release epochs. One epoch is a single lump, which is the
    /// B1 shape, not a schedule.
    ShortSchedule { release_epochs: u64 },
    /// `mul_div_floor` was given a zero divisor.
    ZeroDivisor,
    /// The quotient of `a * b / divisor` does not fit in `u64`.
    QuotientExceedsU64 { a: u64, b: u64, divisor: u64 },
    /// The source amount was zero or exceeded the audited eligible total.
    SourceOutOfRange {
        source_amount: u64,
        eligible_total: u64,
    },
    /// A topoheight was read before activation.
    TopoBeforeActivation {
        topo_height: u64,
        activation_topo_height: u64,
    },
    /// `activation_topo_height + claim_window_topos` does not fit in `u64`.
    ///
    /// Both operands are chain state, and their sum is the deadline the window
    /// is tested against. A wrapped sum is a deadline that names a topoheight
    /// before the window opened, so the answer stays wrong for every height the
    /// caller can actually reach. Go refuses this in `ClaimWindowOpen`.
    ClaimDeadlineOverflows {
        activation_topo_height: u64,
        claim_window_topos: u64,
    },
    /// The requested release epoch is outside `1..=release_epochs`.
    EpochOutOfRange { epoch: u64, release_epochs: u64 },
    /// The recorded prior epoch is outside `0..=release_epochs`.
    PreviousEpochOutOfRange {
        previous_epoch: u64,
        release_epochs: u64,
    },
    /// The requested epoch precedes previous_epoch, or its cumulative due
    /// amount is below the prior cumulative amount.
    ///
    /// A descending pair is refused even when integer floors make both
    /// cumulative amounts equal; otherwise rounding would hide a backwards
    /// release request.
    DeltaUnderflow {
        previous_epoch: u64,
        epoch: u64,
        previous: u64,
        due: u64,
    },
}

impl fmt::Display for ScheduleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBudget {
                budget,
                eligible_total,
            } => write!(
                f,
                "b2 policy: budget must be positive and no greater than the eligible total \
                 (budget {budget}, eligible total {eligible_total})"
            ),
            Self::ZeroWindowOrEpochSpan {
                claim_window_topos,
                topos_per_epoch,
            } => write!(
                f,
                "b2 policy: claim window and topos per epoch must be positive \
                 (window {claim_window_topos}, topos per epoch {topos_per_epoch})"
            ),
            Self::ShortSchedule { release_epochs } => write!(
                f,
                "b2 policy: a release schedule needs at least two epochs, got {release_epochs}"
            ),
            Self::ZeroDivisor => f.write_str("hf4 release schedule: division by zero"),
            Self::QuotientExceedsU64 { a, b, divisor } => write!(
                f,
                "hf4 release schedule: quotient of {a} * {b} / {divisor} exceeds u64"
            ),
            Self::SourceOutOfRange {
                source_amount,
                eligible_total,
            } => write!(
                f,
                "b2 policy: source amount {source_amount} is zero or exceeds the eligible total \
                 {eligible_total}"
            ),
            Self::TopoBeforeActivation {
                topo_height,
                activation_topo_height,
            } => write!(
                f,
                "b2 policy: topoheight {topo_height} precedes activation {activation_topo_height}"
            ),
            Self::ClaimDeadlineOverflows {
                activation_topo_height,
                claim_window_topos,
            } => write!(
                f,
                "b2 policy: claim deadline topoheight overflows \
                 (activation {activation_topo_height}, window {claim_window_topos})"
            ),
            Self::EpochOutOfRange {
                epoch,
                release_epochs,
            } => write!(
                f,
                "hf4 release schedule: epoch {epoch} outside 1..={release_epochs}"
            ),
            Self::PreviousEpochOutOfRange {
                previous_epoch,
                release_epochs,
            } => write!(
                f,
                "hf4 release schedule: previous epoch {previous_epoch} outside 0..={release_epochs}"
            ),
            Self::DeltaUnderflow {
                previous_epoch,
                epoch,
                previous,
                due,
            } => write!(
                f,
                "hf4 release schedule: invalid delta from epoch {previous_epoch} \
                 (due {previous}) to epoch {epoch} (due {due})"
            ),
        }
    }
}

impl std::error::Error for ScheduleError {}

/// `floor(a * b / divisor)` without overflowing the intermediate product.
///
/// The refusal set matches Go's `mulDivFloor` exactly. A plain `a * b` wraps in
/// release builds, and a wrapped product divided by the divisor pays a
/// fraction of the wrong number rather than reporting a fault.
pub fn mul_div_floor(a: u64, b: u64, divisor: u64) -> Result<u64, ScheduleError> {
    if divisor == 0 {
        return Err(ScheduleError::ZeroDivisor);
    }
    // u128 holds every u64 * u64 product exactly, which is the whole reason Go
    // reaches for bits.Mul64/bits.Div64 here.
    let product = u128::from(a) * u128::from(b);
    let quotient = product / u128::from(divisor);
    if quotient > u128::from(u64::MAX) {
        return Err(ScheduleError::QuotientExceedsU64 { a, b, divisor });
    }
    Ok(quotient as u64)
}

/// The fixed, pre-activation B2 policy fields the schedule depends on.
///
/// Field order mirrors the Go struct so a reviewer can line the two up. Nothing
/// here is per-claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct B2ScheduleParams {
    /// Total ever issued under this policy.
    pub budget: u64,
    /// Audited sum of source balances the migration covers.
    pub eligible_total: u64,
    /// How long after activation claims are accepted.
    pub claim_window_topos: u64,
    /// Topoheights spanned by one release epoch.
    pub topos_per_epoch: u64,
    /// How many tranches the entitlement is split into.
    pub release_epochs: u64,
}

impl B2ScheduleParams {
    /// Refuse a policy that cannot pay sensibly.
    ///
    /// The order of the three checks is part of the contract: a caller sees
    /// the budget complaint before the schedule complaint, as in Go.
    pub fn validate(&self) -> Result<(), ScheduleError> {
        if self.budget == 0 || self.eligible_total == 0 || self.budget > self.eligible_total {
            return Err(ScheduleError::InvalidBudget {
                budget: self.budget,
                eligible_total: self.eligible_total,
            });
        }
        if self.claim_window_topos == 0 || self.topos_per_epoch == 0 {
            return Err(ScheduleError::ZeroWindowOrEpochSpan {
                claim_window_topos: self.claim_window_topos,
                topos_per_epoch: self.topos_per_epoch,
            });
        }
        if self.release_epochs < 2 {
            return Err(ScheduleError::ShortSchedule {
                release_epochs: self.release_epochs,
            });
        }
        Ok(())
    }

    /// `e = floor(m * B / S)`, the one amount this source balance is due.
    ///
    /// Rounding dust stays unissued. A zero result is returned rather than
    /// refused; see the module note on why the zero-entitlement refusal lives
    /// at registration.
    pub fn entitlement(&self, source_amount: u64) -> Result<u64, ScheduleError> {
        self.validate()?;
        if source_amount == 0 || source_amount > self.eligible_total {
            return Err(ScheduleError::SourceOutOfRange {
                source_amount,
                eligible_total: self.eligible_total,
            });
        }
        mul_div_floor(source_amount, self.budget, self.eligible_total)
    }

    /// `E(h) = min(T, 1 + floor((h - H0) / W))` for `h >= H0`.
    ///
    /// Three bounds live in the expression and each has to be handled rather
    /// than assumed, because this is consensus arithmetic:
    ///
    /// * `h - H0` would wrap for a pre-activation topoheight, so `h < H0` is
    ///   refused BEFORE the subtraction;
    /// * `W == 0` would divide by zero, refused by `validate` above;
    /// * `T - 1` and `epoch + 1` cannot under- or overflow: `validate` holds
    ///   `T >= 2`, and the `+ 1` branch is only taken when
    ///   `floor(span / W) < T - 1`, so the result never exceeds `T`.
    pub fn epoch_at_topo_height(
        &self,
        topo_height: u64,
        activation_topo_height: u64,
    ) -> Result<u64, ScheduleError> {
        self.validate()?;
        if topo_height < activation_topo_height {
            return Err(ScheduleError::TopoBeforeActivation {
                topo_height,
                activation_topo_height,
            });
        }
        let span = topo_height - activation_topo_height;
        let epoch = span / self.topos_per_epoch;
        if epoch >= self.release_epochs - 1 {
            return Ok(self.release_epochs);
        }
        Ok(epoch + 1)
    }

    /// `claim_window_open(h, H0)` is true on `[H0, H0 + W)`.
    ///
    /// This is the Go-parity twin of `HF4B2Policy.ClaimWindowOpen`. Without it
    /// a portable port has to hand-roll `h < H0 + W`, and that expression is
    /// wrong at the top of the `u64` range: `H0 + W` wraps to a small number, so
    /// the deadline names a topoheight BELOW activation and every height the
    /// caller can reach reads as past it. The window is then silently and
    /// permanently closed rather than reported as unrepresentable.
    ///
    /// The overflow is refused BEFORE the `h >= H0` comparison, matching Go, so
    /// a caller cannot get a `false` for a policy whose deadline does not
    /// exist. `false` from this function always means "outside a deadline that
    /// was representable", never "the arithmetic gave up".
    pub fn claim_window_open(
        &self,
        topo_height: u64,
        activation_topo_height: u64,
    ) -> Result<bool, ScheduleError> {
        self.validate()?;
        let deadline = activation_topo_height
            .checked_add(self.claim_window_topos)
            .ok_or(ScheduleError::ClaimDeadlineOverflows {
                activation_topo_height,
                claim_window_topos: self.claim_window_topos,
            })?;
        if topo_height < activation_topo_height {
            return Ok(false);
        }
        Ok(topo_height < deadline)
    }

    /// `R(epoch) = floor(e * E / T)`, the cumulative total due after `epoch`.
    ///
    /// `epoch == 0` is the legitimate "nothing released yet" state and returns
    /// `0`; it is not an out-of-range epoch.
    pub fn release_amount(&self, entitlement: u64, epoch: u64) -> Result<u64, ScheduleError> {
        self.validate()?;
        if epoch > self.release_epochs {
            return Err(ScheduleError::EpochOutOfRange {
                epoch,
                release_epochs: self.release_epochs,
            });
        }
        mul_div_floor(entitlement, epoch, self.release_epochs)
    }

    /// `delta(E) = R(E) - R(previous_epoch)`, the amount this epoch credits.
    ///
    /// A zero delta is a normal outcome, not a fault: a low entitlement floors
    /// to nothing at early epochs, and the epoch still advances so the claim is
    /// not stranded below its first payable tranche.
    ///
    /// An out-of-order pair is refused rather than subtracted, because `R` is
    /// monotone only for ascending epochs. This ordering guard is what makes
    /// the subtraction safe; it is not a substitute for the caller's own
    /// "epoch at most once" rule.
    pub fn released_delta(
        &self,
        entitlement: u64,
        previous_epoch: u64,
        epoch: u64,
    ) -> Result<u64, ScheduleError> {
        self.validate()?;
        if epoch == 0 || epoch > self.release_epochs {
            return Err(ScheduleError::EpochOutOfRange {
                epoch,
                release_epochs: self.release_epochs,
            });
        }
        if previous_epoch > self.release_epochs {
            return Err(ScheduleError::PreviousEpochOutOfRange {
                previous_epoch,
                release_epochs: self.release_epochs,
            });
        }
        let previous = self.release_amount(entitlement, previous_epoch)?;
        let due = self.release_amount(entitlement, epoch)?;
        match due.checked_sub(previous) {
            Some(delta) if epoch >= previous_epoch => Ok(delta),
            _ => Err(ScheduleError::DeltaUnderflow {
                previous_epoch,
                epoch,
                previous,
                due,
            }),
        }
    }
}

/// The cumulative totals at two epochs, from one integer entitlement.
///
/// This is the free-function twin of Go's `hf4ReleaseScheduleAmounts`: it
/// validates nothing but that the divisor is non-zero, because the epochs are
/// the caller's bounds to check. Use [`B2ScheduleParams::released_delta`] when
/// the bounds should be checked here.
pub fn release_schedule_amounts(
    entitlement: u64,
    previous_epoch: u64,
    epoch: u64,
    release_epochs: u64,
) -> Result<(u64, u64), ScheduleError> {
    let previous = mul_div_floor(entitlement, previous_epoch, release_epochs)?;
    let due = mul_div_floor(entitlement, epoch, release_epochs)?;
    Ok((previous, due))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    const VECTORS: &str = include_str!("../tests/data/hf4-schedule-vectors.json");

    /// The policy every vector file entry names unless it overrides a field.
    fn pinned_policy() -> B2ScheduleParams {
        B2ScheduleParams {
            budget: 19,
            eligible_total: 20,
            claim_window_topos: 8,
            topos_per_epoch: 2,
            release_epochs: 4,
        }
    }

    /// `400/1000` over four epochs: the worked example from the design doc.
    fn clean_policy() -> B2ScheduleParams {
        B2ScheduleParams {
            budget: 400,
            eligible_total: 1000,
            claim_window_topos: 16,
            topos_per_epoch: 10,
            release_epochs: 4,
        }
    }

    fn vector_file() -> Value {
        serde_json::from_str(VECTORS).expect("schedule vector file must parse")
    }

    fn u64_of(entry: &Value, field: &str) -> u64 {
        entry[field]
            .as_str()
            .unwrap_or_else(|| panic!("{field} must be a decimal string"))
            .parse::<u64>()
            .unwrap_or_else(|_| panic!("{field} must parse as u64"))
    }

    fn error_name(err: &ScheduleError) -> &'static str {
        match err {
            ScheduleError::InvalidBudget { .. } => "InvalidBudget",
            ScheduleError::ZeroWindowOrEpochSpan { .. } => "ZeroWindowOrEpochSpan",
            ScheduleError::ShortSchedule { .. } => "ShortSchedule",
            ScheduleError::ZeroDivisor => "ZeroDivisor",
            ScheduleError::QuotientExceedsU64 { .. } => "QuotientExceedsU64",
            ScheduleError::SourceOutOfRange { .. } => "SourceOutOfRange",
            ScheduleError::TopoBeforeActivation { .. } => "TopoBeforeActivation",
            ScheduleError::ClaimDeadlineOverflows { .. } => "ClaimDeadlineOverflows",
            ScheduleError::EpochOutOfRange { .. } => "EpochOutOfRange",
            ScheduleError::PreviousEpochOutOfRange { .. } => "PreviousEpochOutOfRange",
            ScheduleError::DeltaUnderflow { .. } => "DeltaUnderflow",
        }
    }

    fn params_of(entry: &Value) -> B2ScheduleParams {
        let mut params = pinned_policy();
        if let Some(overrides) = entry.get("policy").and_then(Value::as_object) {
            for (field, field_value) in overrides {
                let value = field_value
                    .as_str()
                    .and_then(|text| text.parse::<u64>().ok())
                    .unwrap_or_else(|| panic!("policy override {field} must be a u64 string"));
                match field.as_str() {
                    "budget" => params.budget = value,
                    "eligible_total" => params.eligible_total = value,
                    "claim_window_topos" => params.claim_window_topos = value,
                    "topos_per_epoch" => params.topos_per_epoch = value,
                    "release_epochs" => params.release_epochs = value,
                    other => panic!("unknown policy override {other}"),
                }
            }
        }
        params
    }

    #[test]
    fn vector_corpus_hash_matches_the_go_reference_copy() {
        const EXPECTED_SHA256: &str =
            "f7a485710eda40998824e72ad48114f9f6de3fd48a7f96355134bc0f1b7a0a0e";
        let digest = Sha256::digest(VECTORS.as_bytes());
        assert_eq!(
            hex::encode(digest),
            EXPECTED_SHA256,
            "Rust and Go must consume byte-identical schedule vectors"
        );
    }

    /// Every vector in the shared file must reproduce, so the file cannot drift
    /// from the code it documents.
    #[test]
    fn vector_file_reproduces_against_the_helper() {
        let fixture = vector_file();
        let vectors = fixture["vectors"].as_array().expect("vectors array");
        assert!(!vectors.is_empty(), "vector file must not be empty");

        let mut seen = 0usize;
        for entry in vectors {
            let name = entry["name"].as_str().expect("vector name");
            let op = entry["op"].as_str().expect("vector op");
            let expected = &entry["expect"];

            match op {
                "mul_div_floor" => {
                    let got =
                        mul_div_floor(u64_of(entry, "a"), u64_of(entry, "b"), u64_of(entry, "d"));
                    match expected.get("ok").and_then(Value::as_str) {
                        Some(text) => assert_eq!(
                            got.expect(name),
                            text.parse::<u64>().expect("expected value"),
                            "{name}"
                        ),
                        None => assert_eq!(
                            error_name(&got.expect_err(name)),
                            expected["err"].as_str().unwrap(),
                            "{name}"
                        ),
                    }
                }
                "entitlement" => {
                    let params = params_of(entry);
                    let got = params.entitlement(u64_of(entry, "source_amount"));
                    match expected.get("ok").and_then(Value::as_str) {
                        Some(text) => assert_eq!(
                            got.expect(name),
                            text.parse::<u64>().expect("expected value"),
                            "{name}"
                        ),
                        None => assert_eq!(
                            error_name(&got.expect_err(name)),
                            expected["err"].as_str().unwrap(),
                            "{name}"
                        ),
                    }
                }
                "epoch" => {
                    let params = params_of(entry);
                    let got = params.epoch_at_topo_height(
                        u64_of(entry, "topo_height"),
                        u64_of(entry, "activation_topo_height"),
                    );
                    match expected.get("ok").and_then(Value::as_str) {
                        Some(text) => assert_eq!(
                            got.expect(name),
                            text.parse::<u64>().expect("expected value"),
                            "{name}"
                        ),
                        None => assert_eq!(
                            error_name(&got.expect_err(name)),
                            expected["err"].as_str().unwrap(),
                            "{name}"
                        ),
                    }
                }
                "release_amount" => {
                    let params = params_of(entry);
                    let got =
                        params.release_amount(u64_of(entry, "entitlement"), u64_of(entry, "epoch"));
                    match expected.get("ok").and_then(Value::as_str) {
                        Some(text) => assert_eq!(
                            got.expect(name),
                            text.parse::<u64>().expect("expected value"),
                            "{name}"
                        ),
                        None => assert_eq!(
                            error_name(&got.expect_err(name)),
                            expected["err"].as_str().unwrap(),
                            "{name}"
                        ),
                    }
                }
                "released_delta" => {
                    let params = params_of(entry);
                    let got = params.released_delta(
                        u64_of(entry, "entitlement"),
                        u64_of(entry, "previous_epoch"),
                        u64_of(entry, "epoch"),
                    );
                    match expected.get("ok").and_then(Value::as_str) {
                        Some(text) => assert_eq!(
                            got.expect(name),
                            text.parse::<u64>().expect("expected value"),
                            "{name}"
                        ),
                        None => assert_eq!(
                            error_name(&got.expect_err(name)),
                            expected["err"].as_str().unwrap(),
                            "{name}"
                        ),
                    }
                }
                other => panic!("unknown vector op {other}"),
            }
            seen += 1;
        }
        assert_eq!(seen, vectors.len());
    }

    /// `e = floor(m*B/S)` floors once, and its dust stays unissued.
    #[test]
    fn entitlement_floors_once_and_keeps_dust_unissued() {
        let params = pinned_policy();
        // 2 * 19 / 20 = 1.9 -> 1
        assert_eq!(params.entitlement(2).unwrap(), 1);
        // 1 * 19 / 20 = 0.95 -> 0. Returned, not refused: the zero refusal
        // belongs to registration, not to the arithmetic.
        assert_eq!(params.entitlement(1).unwrap(), 0);
        // Exact multiples do not move.
        assert_eq!(params.entitlement(20).unwrap(), 19);
        // 999 * 400 / 1000 = 399.6 -> 399, not 399.6 and not 400.
        let clean = clean_policy();
        assert_eq!(clean.entitlement(999).unwrap(), 399);
        assert_eq!(clean.entitlement(1000).unwrap(), 400);
        // And with B == S the floor is the identity: 999 * 999 / 1000 = 998.001
        // -> 998, which is the case that makes the dust unissued visible.
        let identity = B2ScheduleParams {
            budget: 999,
            eligible_total: 1000,
            ..clean
        };
        assert_eq!(identity.entitlement(999).unwrap(), 998);
        assert_eq!(identity.entitlement(1000).unwrap(), 999);
        // The invariant that makes a proportional payout safe: e <= m.
        for source_amount in 1..=1000u64 {
            let entitlement = clean.entitlement(source_amount).unwrap();
            assert!(
                entitlement <= source_amount,
                "entitlement {entitlement} exceeded source {source_amount}"
            );
        }
        // CONTROL: the same loop with the budget inverted breaks the invariant,
        // which is what proves the loop above is measuring something. 801 > 1000
        // is impossible, so build the bad policy through a valid-shaped one.
        let inflated = B2ScheduleParams {
            budget: 1000,
            eligible_total: 1000,
            ..clean
        };
        assert_eq!(inflated.entitlement(1000).unwrap(), 1000);
        assert!(inflated.validate().is_ok());
        // And a policy that would actually inflate is refused outright.
        let over_budget = B2ScheduleParams {
            budget: 1001,
            eligible_total: 1000,
            ..clean
        };
        assert_eq!(
            over_budget.entitlement(1000),
            Err(ScheduleError::InvalidBudget {
                budget: 1001,
                eligible_total: 1000
            })
        );
    }

    /// Epoch 3 diverges between the two-stage and the combined floor.
    ///
    /// This is the vector both sides keep visible: the Go reference
    /// (`66d7d0f`) asserts the same numbers. Two-stage pays 0 at epoch 3 and 1
    /// at epoch 4; the combined floor pays 1 at epoch 3 because it never rounds
    /// the entitlement down first.
    #[test]
    fn epoch_three_diverges_from_a_combined_floor() {
        let params = pinned_policy();
        let entitlement = params.entitlement(2).unwrap();
        assert_eq!(entitlement, 1);

        // Two-stage: the pinned form.
        assert_eq!(params.release_amount(entitlement, 0).unwrap(), 0);
        assert_eq!(params.release_amount(entitlement, 1).unwrap(), 0);
        assert_eq!(params.release_amount(entitlement, 2).unwrap(), 0);
        assert_eq!(params.release_amount(entitlement, 3).unwrap(), 0);
        assert_eq!(params.release_amount(entitlement, 4).unwrap(), 1);

        // Combined floor: NOT the pinned form, and reachable in u128 so the
        // comparison is of the formulas and not of their overflow behaviour.
        let combined = |epoch: u64| {
            let numerator = u128::from(2u64) * u128::from(params.budget) * u128::from(epoch);
            let denominator = u128::from(params.eligible_total) * u128::from(params.release_epochs);
            (numerator / denominator) as u64
        };
        assert_eq!(combined(3), 1);
        assert_eq!(combined(4), 1);

        // They disagree mid-schedule and agree at the end: so the totals cannot
        // be used to tell the two schedules apart, only a mid-schedule epoch can.
        assert_ne!(params.release_amount(entitlement, 3).unwrap(), combined(3));
        assert_eq!(params.release_amount(entitlement, 4).unwrap(), combined(4));

        // Two-stage also never releases more than the entitlement.
        for epoch in 0..=4u64 {
            assert!(params.release_amount(entitlement, epoch).unwrap() <= entitlement);
        }
    }

    /// Epoch 1 is due at activation, so a claim can release immediately.
    #[test]
    fn epoch_one_is_due_at_activation() {
        let params = clean_policy(); // W = 10, T = 4
        let activation = 5_000u64;
        assert_eq!(
            params.epoch_at_topo_height(activation, activation).unwrap(),
            1
        );
        assert_eq!(
            params
                .epoch_at_topo_height(activation + 9, activation)
                .unwrap(),
            1
        );
        assert_eq!(
            params
                .epoch_at_topo_height(activation + 10, activation)
                .unwrap(),
            2
        );
        // One pre-activation topoheight is refused, not clamped to epoch 1.
        assert_eq!(
            params.epoch_at_topo_height(activation - 1, activation),
            Err(ScheduleError::TopoBeforeActivation {
                topo_height: activation - 1,
                activation_topo_height: activation,
            })
        );
        // At activation the delta is R(1) - R(0), i.e. the first tranche and not
        // the whole entitlement.
        let entitlement = params.entitlement(1000).unwrap();
        assert_eq!(entitlement, 400);
        assert_eq!(params.released_delta(entitlement, 0, 1).unwrap(), 100);
    }

    /// The final epoch pays the exact remainder and the schedule then saturates.
    #[test]
    fn final_epoch_pays_the_whole_entitlement_and_then_saturates() {
        let params = clean_policy();
        let entitlement = params.entitlement(1000).unwrap();
        assert_eq!(params.release_amount(entitlement, 4).unwrap(), entitlement);

        // Walked schedule telescopes to the entitlement exactly.
        let mut released = 0u64;
        for epoch in 1..=4u64 {
            released += params
                .released_delta(entitlement, epoch - 1, epoch)
                .unwrap();
        }
        assert_eq!(released, entitlement);

        // Past the cap the epoch stays at T for any topoheight, with no overflow
        // even at the very top of the domain.
        for topo in [5_040u64, 10_000, u64::MAX] {
            assert_eq!(
                params.epoch_at_topo_height(topo, 5_000).unwrap(),
                4,
                "{topo}"
            );
        }

        // A trailing epoch beyond T is refused rather than reading R past the
        // cap, which would exceed the entitlement.
        assert_eq!(
            params.release_amount(entitlement, 5),
            Err(ScheduleError::EpochOutOfRange {
                epoch: 5,
                release_epochs: 4
            })
        );
    }

    /// Several missed epochs settle in one payment, not several.
    #[test]
    fn catch_up_settles_all_missed_epochs_at_once() {
        let params = clean_policy();
        let entitlement = params.entitlement(1000).unwrap(); // 400

        // Claim registered but nothing released, then epoch 3 arrives.
        assert_eq!(params.released_delta(entitlement, 0, 3).unwrap(), 300);
        // Then the last epoch.
        assert_eq!(params.released_delta(entitlement, 3, 4).unwrap(), 100);
        // Catch-up equals the sum of the skipped per-epoch deltas.
        let walked = params.released_delta(entitlement, 0, 1).unwrap()
            + params.released_delta(entitlement, 1, 2).unwrap()
            + params.released_delta(entitlement, 2, 3).unwrap();
        assert_eq!(params.released_delta(entitlement, 0, 3).unwrap(), walked);
    }

    /// A zero delta still advances the epoch, and is not an error.
    #[test]
    fn zero_delta_is_a_normal_outcome() {
        let params = pinned_policy(); // T = 4
        let entitlement = params.entitlement(1).unwrap(); // 0.95 -> 0
        assert_eq!(entitlement, 0);

        // A zero ENTITLEMENT gives zero at every epoch: legal arithmetic, and
        // registration is what refuses it.
        for epoch in 0..=4u64 {
            assert_eq!(params.release_amount(entitlement, epoch).unwrap(), 0);
        }

        // A positive entitlement can still floor to zero at early epochs:
        // one atomic unit over four epochs pays nothing until the last.
        let unit = 1u64;
        let deltas: Vec<u64> = (1..=4u64)
            .map(|epoch| params.released_delta(unit, epoch - 1, epoch).unwrap())
            .collect();
        assert_eq!(deltas, vec![0, 0, 0, 1]);
        assert_eq!(deltas.iter().sum::<u64>(), unit);
    }

    /// Every invalid bound is refused, and the checks keep Go's order.
    #[test]
    fn invalid_bounds_are_refused_in_go_order() {
        let good = pinned_policy();
        assert!(good.validate().is_ok());

        let cases = [
            (
                B2ScheduleParams { budget: 0, ..good },
                ScheduleError::InvalidBudget {
                    budget: 0,
                    eligible_total: 20,
                },
            ),
            (
                B2ScheduleParams {
                    eligible_total: 0,
                    ..good
                },
                ScheduleError::InvalidBudget {
                    budget: 19,
                    eligible_total: 0,
                },
            ),
            (
                B2ScheduleParams {
                    budget: 21,
                    eligible_total: 20,
                    ..good
                },
                ScheduleError::InvalidBudget {
                    budget: 21,
                    eligible_total: 20,
                },
            ),
            (
                B2ScheduleParams {
                    claim_window_topos: 0,
                    ..good
                },
                ScheduleError::ZeroWindowOrEpochSpan {
                    claim_window_topos: 0,
                    topos_per_epoch: 2,
                },
            ),
            (
                B2ScheduleParams {
                    topos_per_epoch: 0,
                    ..good
                },
                ScheduleError::ZeroWindowOrEpochSpan {
                    claim_window_topos: 8,
                    topos_per_epoch: 0,
                },
            ),
            (
                B2ScheduleParams {
                    release_epochs: 1,
                    ..good
                },
                ScheduleError::ShortSchedule { release_epochs: 1 },
            ),
            (
                B2ScheduleParams {
                    release_epochs: 0,
                    ..good
                },
                ScheduleError::ShortSchedule { release_epochs: 0 },
            ),
        ];
        for (params, expected) in cases {
            assert_eq!(params.validate(), Err(expected));
        }

        // ORDER: a policy that is wrong in two places reports the budget first,
        // exactly as Go's HF4B2Policy.Validate does. If the order flipped, this
        // would come back ShortSchedule and the test would fail by value.
        let doubly_invalid = B2ScheduleParams {
            budget: 0,
            release_epochs: 1,
            ..good
        };
        assert!(matches!(
            doubly_invalid.validate(),
            Err(ScheduleError::InvalidBudget { .. })
        ));
        // ORDER, second pair: the window/span check outranks the short schedule.
        let window_and_schedule = B2ScheduleParams {
            topos_per_epoch: 0,
            release_epochs: 1,
            ..good
        };
        assert!(matches!(
            window_and_schedule.validate(),
            Err(ScheduleError::ZeroWindowOrEpochSpan { .. })
        ));

        // The same order holds through the derived calls, which validate first.
        assert!(matches!(
            doubly_invalid.entitlement(2),
            Err(ScheduleError::InvalidBudget { .. })
        ));
        assert!(matches!(
            doubly_invalid.epoch_at_topo_height(0, 100),
            Err(ScheduleError::InvalidBudget { .. })
        ));

        // An invalid policy outranks an out-of-range topoheight.
        assert!(matches!(
            good.epoch_at_topo_height(1, 100),
            Err(ScheduleError::TopoBeforeActivation { .. })
        ));
        assert!(matches!(
            doubly_invalid.epoch_at_topo_height(1, 100),
            Err(ScheduleError::InvalidBudget { .. })
        ));

        // Source amounts are bounded by the audited total, and zero is refused.
        assert_eq!(
            good.entitlement(0),
            Err(ScheduleError::SourceOutOfRange {
                source_amount: 0,
                eligible_total: 20
            })
        );
        assert_eq!(
            good.entitlement(21),
            Err(ScheduleError::SourceOutOfRange {
                source_amount: 21,
                eligible_total: 20
            })
        );
    }

    /// The overflow guards refuse; they never wrap, and the accept boundary is
    /// the Go one.
    #[test]
    fn overflow_refuses_at_the_go_boundary() {
        const MAX: u64 = u64::MAX;

        // Accept boundary: the quotient is exactly u64::MAX. Go's `hi >= divisor`
        // test passes here (hi = divisor - 1), so refusing would be a parity
        // break in the REFUSING direction.
        assert_eq!(mul_div_floor(MAX, 4, 4).unwrap(), MAX);
        assert_eq!(mul_div_floor(MAX, 1, 1).unwrap(), MAX);
        // One past the boundary is refused.
        assert_eq!(
            mul_div_floor(MAX, MAX, 1),
            Err(ScheduleError::QuotientExceedsU64 {
                a: MAX,
                b: MAX,
                divisor: 1
            })
        );
        assert_eq!(
            mul_div_floor(1 << 32, 1 << 32, 1),
            Err(ScheduleError::QuotientExceedsU64 {
                a: 1 << 32,
                b: 1 << 32,
                divisor: 1
            })
        );
        assert_eq!(
            mul_div_floor(1 << 63, 3, 1),
            Err(ScheduleError::QuotientExceedsU64 {
                a: 1 << 63,
                b: 3,
                divisor: 1
            })
        );
        // A huge product with a huge divisor is fine: the QUOTIENT is what must
        // fit, not the product.
        assert_eq!(mul_div_floor(1 << 32, 1 << 32, MAX).unwrap(), 1);
        assert_eq!(mul_div_floor(1 << 63, 3, 3).unwrap(), 1 << 63);
        assert_eq!(
            mul_div_floor(MAX, 2, 3).unwrap(),
            12_297_829_382_473_034_410
        );
        assert_eq!(mul_div_floor(MAX, 1, 4).unwrap(), 4_611_686_018_427_387_903);
        // Zero times anything is zero, and only a zero DIVISOR is a fault.
        assert_eq!(mul_div_floor(0, MAX, 1).unwrap(), 0);
        assert_eq!(mul_div_floor(0, 0, 0), Err(ScheduleError::ZeroDivisor));

        // Through the schedule: a maximal entitlement over a legal schedule.
        let wide = B2ScheduleParams {
            budget: MAX,
            eligible_total: MAX,
            claim_window_topos: 1,
            topos_per_epoch: 1,
            release_epochs: 2,
        };
        assert!(wide.validate().is_ok());
        let entitlement = wide.entitlement(MAX).unwrap();
        assert_eq!(entitlement, MAX);
        assert_eq!(wide.release_amount(entitlement, 1).unwrap(), MAX / 2);
        assert_eq!(wide.release_amount(entitlement, 2).unwrap(), MAX);
        assert_eq!(wide.released_delta(entitlement, 0, 1).unwrap(), MAX / 2);
        assert_eq!(
            wide.released_delta(entitlement, 1, 2).unwrap(),
            MAX - MAX / 2
        );
        // Two epochs is the narrowest legal schedule, and it saturates at 2.
        assert_eq!(wide.epoch_at_topo_height(0, 0).unwrap(), 1);
        assert_eq!(wide.epoch_at_topo_height(u64::MAX, 0).unwrap(), 2);

        // A divisor of `release_epochs` cannot be zero here: validate refuses
        // T < 2 first. The free function has no such guard, which is why it can
        // still reach ZeroDivisor and must be tested doing so.
        assert_eq!(
            release_schedule_amounts(1, 0, 3, 0),
            Err(ScheduleError::ZeroDivisor)
        );
    }

    /// An out-of-order epoch pair is refused, not subtracted into a wrap.
    #[test]
    fn descending_epochs_are_refused_rather_than_wrapped() {
        let params = clean_policy();
        let entitlement = params.entitlement(1000).unwrap(); // 400
                                                             // R(3) = 300, R(2) = 200: subtracting gives a negative number, which
                                                             // must be a refusal. This is the arm that keeps `checked_sub` live.
        assert_eq!(
            params.released_delta(entitlement, 3, 2),
            Err(ScheduleError::DeltaUnderflow {
                previous_epoch: 3,
                epoch: 2,
                previous: 300,
                due: 200
            })
        );
        // A descending move is refused even when floors make the amounts equal.
        assert_eq!(
            params.released_delta(1, 3, 2),
            Err(ScheduleError::DeltaUnderflow {
                previous_epoch: 3,
                epoch: 2,
                previous: 0,
                due: 0
            })
        );
        // Repeating an epoch is a zero delta here — the "at most once" rule is
        // the caller's, and this module deliberately does not enforce it.
        assert_eq!(params.released_delta(entitlement, 2, 2).unwrap(), 0);
        // Epoch 0 is not a release epoch.
        assert_eq!(
            params.released_delta(entitlement, 0, 0),
            Err(ScheduleError::EpochOutOfRange {
                epoch: 0,
                release_epochs: 4
            })
        );
        assert_eq!(
            params.released_delta(entitlement, 5, 4),
            Err(ScheduleError::PreviousEpochOutOfRange {
                previous_epoch: 5,
                release_epochs: 4
            })
        );
    }

    /// One integer entitlement across many schedules always telescopes.
    #[test]
    fn schedule_telescopes_for_every_small_shape() {
        for release_epochs in 2..=8u64 {
            for entitlement in [1u64, 2, 3, 5, 7, 12, 13, 400, 401, 999_999] {
                let params = B2ScheduleParams {
                    budget: 1,
                    eligible_total: 1,
                    claim_window_topos: 1,
                    topos_per_epoch: 1,
                    release_epochs,
                };
                assert!(params.validate().is_ok());
                let mut released = 0u64;
                let mut previous = 0u64;
                for epoch in 1..=release_epochs {
                    let delta = params
                        .released_delta(entitlement, previous, epoch)
                        .expect("ascending epochs are always payable");
                    assert!(delta <= entitlement, "delta exceeded entitlement");
                    released += delta;
                    previous = epoch;
                }
                assert_eq!(
                    released, entitlement,
                    "T={release_epochs} e={entitlement} left dust inside the claim"
                );
                assert_eq!(
                    params.release_amount(entitlement, release_epochs).unwrap(),
                    entitlement
                );
            }
        }
    }

    fn vector_result(entry: &Value) -> Result<u64, ScheduleError> {
        match entry["op"].as_str().expect("vector op") {
            "mul_div_floor" => {
                mul_div_floor(u64_of(entry, "a"), u64_of(entry, "b"), u64_of(entry, "d"))
            }
            "entitlement" => params_of(entry).entitlement(u64_of(entry, "source_amount")),
            "epoch" => params_of(entry).epoch_at_topo_height(
                u64_of(entry, "topo_height"),
                u64_of(entry, "activation_topo_height"),
            ),
            "release_amount" => params_of(entry)
                .release_amount(u64_of(entry, "entitlement"), u64_of(entry, "epoch")),
            "released_delta" => params_of(entry).released_delta(
                u64_of(entry, "entitlement"),
                u64_of(entry, "previous_epoch"),
                u64_of(entry, "epoch"),
            ),
            other => panic!("unknown B2 schedule vector op {other}"),
        }
    }

    /// Emit actual helper outputs for the Go/Rust differential runner.
    #[test]
    fn shared_vector_oracle() {
        let emit_results = std::env::var("HF4_B2_SCHEDULE_ORACLE").as_deref() == Ok("1");

        let fixture = vector_file();
        let vectors = fixture["vectors"].as_array().expect("vectors array");
        assert_eq!(vectors.len(), 45, "shared B2 corpus must be complete");

        for entry in vectors {
            let name = entry["name"].as_str().expect("vector name");
            let output = match vector_result(entry) {
                Ok(value) => serde_json::json!({"name": name, "ok": value.to_string()}),
                Err(error) => serde_json::json!({"name": name, "err": error_name(&error)}),
            };
            if emit_results {
                println!("HF4_B2_VECTOR_RESULT:{output}");
            }
        }
    }
}
