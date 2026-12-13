//! Strict-mode policies for handler errors and COVG forwarding.
//! By default the dispatcher passes handler results through unchanged. Pass a
//! [`DispatchPolicy`] to [`crate::handle_ecall_with_policy`] to enforce them.

use crate::abi::{
    Error,
    spec::{SpecFunction, lookup_function},
};

use crate::traits::{GuestAction, GuestOutcome};

/// Policy for errors missing from a FID's error table, covering handler
/// results and parameter-block / identity reads performed during dispatch
/// (pre-dispatch decode and argument-alignment checks are not routed here).
/// Every policy passes `NotSupported` through for extension probing (SBI Base
/// `SBI_ERR_NOT_SUPPORTED`; CoVE probing and READY gating in `S:89-94`).
/// READY, header/SDID, and role checks run before decoding and are not
/// subject to per-FID tables.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum ErrorPolicy {
    /// Returns the reported error unchanged (default).
    #[default]
    Permissive,
    /// Asserts via `debug_assert!` on out-of-table errors in debug builds;
    /// clamps to an in-table error in release builds.
    Strict,
    /// Clamps out-of-table handler errors to an in-table error (`FAILED`, or
    /// `AUTH`/`INVALID_PARAM` if `FAILED` is absent).
    Clamp,
}

/// Forwarding rule for a successful COVG call.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ForwardRule {
    /// Successful calls must return [`GuestAction::ForwardToHost`].
    MustForward,
    /// Completes the call locally and returns [`GuestAction::Resume`].
    LocalOnly,
    /// Either local completion or host forwarding is permitted.
    Either,
}

/// DM1 COVG forwarding table.
/// FIDs 0-3 (MMIO and shared memory) must forward to the host VMM. FIDs 4-10
/// (interrupts and attestation) may complete locally or forward to the host.
pub const COVG_FORWARD_PRACTICAL_DM1: [ForwardRule; 11] = [
    ForwardRule::MustForward, // 0: AddMmioRegion
    ForwardRule::MustForward, // 1: RemoveMmioRegion
    ForwardRule::MustForward, // 2: ShareMemoryRegion
    ForwardRule::MustForward, // 3: UnshareMemoryRegion
    ForwardRule::Either,      // 4: AllowExternalInterrupt
    ForwardRule::Either,      // 5: DenyExternalInterrupt
    ForwardRule::Either,      // 6: GetAttestationCapabilities
    ForwardRule::Either,      // 7: ExtendMeasurement
    ForwardRule::Either,      // 8: GetEvidence
    ForwardRule::Either,      // 9: RetrieveSecret
    ForwardRule::Either,      // 10: ReadMeasurement
];

/// Literal CoVE v0.7 forwarding table (`MustForward` on each success row
/// saying "This implies an exit to the host"). Enforcing it also requires
/// forwarding external-interrupt control (FIDs 4-5) and attestation calls
/// (FIDs 6-8 and 10) to the host.
pub const COVG_FORWARD_SPEC_LITERAL: [ForwardRule; 11] = [
    ForwardRule::MustForward, // 0
    ForwardRule::MustForward, // 1
    ForwardRule::MustForward, // 2
    ForwardRule::MustForward, // 3
    ForwardRule::MustForward, // 4
    ForwardRule::MustForward, // 5
    ForwardRule::MustForward, // 6
    ForwardRule::MustForward, // 7
    ForwardRule::MustForward, // 8
    ForwardRule::Either,      // 9: RetrieveSecret omits the sentence in CoVE v0.7
    ForwardRule::MustForward, // 10
];

/// Policy for validating [`GuestAction`] returned by COVG handlers.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum CovgForwardingPolicy {
    /// Does not constrain the handler's choice of [`GuestAction`] (default).
    #[default]
    Permissive,
    /// Enforces a per-FID forwarding table.
    ///
    /// Rewrites a [`ForwardRule::MustForward`] violation to
    /// [`GuestAction::ForwardToHost`] and fails a [`ForwardRule::LocalOnly`]
    /// violation with `Err(Error::Failed)` in release builds and under any
    /// non-[`Strict`](ErrorPolicy::Strict) error policy (including the
    /// default [`ErrorPolicy::Permissive`]). [`ErrorPolicy::Strict`]
    /// additionally asserts on a violation in debug builds.
    Enforce(&'static [ForwardRule; 11]),
}

/// Error and forwarding policies for the dispatcher.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DispatchPolicy {
    /// Per-FID error-vocabulary enforcement.
    pub errors: ErrorPolicy,
    /// Per-FID COVG forwarding enforcement.
    pub covg_forwarding: CovgForwardingPolicy,
}

impl DispatchPolicy {
    /// Default permissive policy (identical to `handle_ecall`).
    pub const PERMISSIVE: Self = Self {
        errors: ErrorPolicy::Permissive,
        covg_forwarding: CovgForwardingPolicy::Permissive,
    };

    /// Strict DM1 policy: `debug_assert!` on out-of-table handler errors or
    /// forwarding violations, using [`COVG_FORWARD_PRACTICAL_DM1`].
    pub const STRICT_DM1: Self = Self {
        errors: ErrorPolicy::Strict,
        covg_forwarding: CovgForwardingPolicy::Enforce(&COVG_FORWARD_PRACTICAL_DM1),
    };

    /// Clamping DM1 policy for release builds: clamp out-of-table handler
    /// errors and forwarding actions into the permitted set without panicking.
    pub const CLAMP_DM1: Self = Self {
        errors: ErrorPolicy::Clamp,
        covg_forwarding: CovgForwardingPolicy::Enforce(&COVG_FORWARD_PRACTICAL_DM1),
    };

    /// Applies the error policy to an error from `(eid, fid)`.
    pub(crate) fn enforce_handler_error(&self, eid: u64, fid: u64, error: Error) -> Error {
        if self.errors == ErrorPolicy::Permissive || error == Error::NotSupported {
            return error;
        }
        let Some(func) = lookup_function(eid, fid) else {
            return error;
        };
        if func.allows_error(error) {
            return error;
        }
        if self.errors == ErrorPolicy::Strict {
            debug_assert!(
                false,
                "handler for {} (FID {}) returned out-of-table error {:?}",
                func.name, fid, error
            );
        }
        clamp_error(func)
    }

    /// Applies the COVG forwarding policy to a successful handler outcome.
    /// A `MustForward` violation becomes `ForwardToHost`; a `LocalOnly`
    /// violation fails with `Err(Error::Failed)`.
    pub(crate) fn enforce_guest_outcome(
        &self,
        fid: u64,
        outcome: GuestOutcome,
    ) -> core::result::Result<GuestOutcome, Error> {
        let CovgForwardingPolicy::Enforce(table) = self.covg_forwarding else {
            return Ok(outcome);
        };
        let Some(rule) = table.get(fid as usize) else {
            return Ok(outcome);
        };
        match (rule, outcome.action) {
            (ForwardRule::MustForward, GuestAction::Resume) => {
                if self.errors == ErrorPolicy::Strict {
                    debug_assert!(false, "COVG FID {fid} must forward to the host, got Resume");
                }
                Ok(GuestOutcome::forward())
            }
            (ForwardRule::LocalOnly, GuestAction::ForwardToHost) => {
                if self.errors == ErrorPolicy::Strict {
                    debug_assert!(
                        false,
                        "COVG FID {fid} must be completed locally, got ForwardToHost"
                    );
                }
                Err(Error::Failed)
            }
            _ => Ok(outcome),
        }
    }
}

/// Picks an in-table fallback error for `func`.
/// Prefers `SBI_ERR_FAILED`. The CoVE v0.7 error table for `RetrieveSecret`
/// omits `FAILED`, so fall back to `SBI_ERR_AUTH`, then `SBI_ERR_INVALID_PARAM`.
fn clamp_error(func: &SpecFunction) -> Error {
    if func.allows_error(Error::Failed) {
        Error::Failed
    } else if func.allows_error(Error::Auth) {
        Error::Auth
    } else {
        Error::InvalidParam
    }
}
