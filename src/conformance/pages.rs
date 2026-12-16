//! Page state-machine checks. [`check_page_machine`] compares a TSM's
//! [`PageMachine`] implementation against [`reference_transition`], using
//! packed metadata bytes with no dependency on `opentsm`'s page state machine.

use alloc::format;

use crate::conformance::{ConformanceError, ConformanceResult};

/// The 14 page lifecycle operations checked by the oracle.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PageOp {
    /// `COVH.ConvertPages`: host memory becomes transitional.
    Convert,
    /// Global conversion fence completed: transitional becomes confidential.
    CompleteConversion,
    /// `COVH.AddTvmZeroPages`.
    AddZero,
    /// `COVH.AddTvmMeasuredPages`.
    AddMeasured,
    /// `COVH.AddTvmPageTablePages`.
    AddPageTable,
    /// `COVH.AddTvmSharedPages`.
    AddShared,
    /// `COVH.TvmInvalidatePages`.
    Block,
    /// `COVH.TvmValidatePages`.
    Unblock,
    /// `COVH.TvmRemovePages`.
    Remove,
    /// `COVH.ReclaimPages`.
    Reclaim,
    /// Allocates confidential TVM global state pages as TSM-private.
    AddTvmState,
    /// `COVH.CreateTvmVcpu`: allocates vCPU state pages as TSM-private.
    AddVcpuState,
    /// Releases all pages owned by a TVM after teardown and a per-TVM fence.
    ReleaseTvm,
    /// Wipes a dirty confidential page so it can be reused or reclaimed.
    Scrub,
}

/// All 14 page lifecycle operations in declaration order (includes internal
/// operations such as `Scrub` that are not standalone CoVE FIDs).
pub const ALL_PAGE_OPS: [PageOp; 14] = [
    PageOp::Convert,
    PageOp::CompleteConversion,
    PageOp::AddZero,
    PageOp::AddMeasured,
    PageOp::AddPageTable,
    PageOp::AddShared,
    PageOp::Block,
    PageOp::Unblock,
    PageOp::Remove,
    PageOp::Reclaim,
    PageOp::AddTvmState,
    PageOp::AddVcpuState,
    PageOp::ReleaseTvm,
    PageOp::Scrub,
];

/// Page transition errors checked by the oracle.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PageError {
    /// The page is not in a state this operation accepts.
    WrongState,
    /// The page belongs to a different TVM, or no owner was supplied.
    WrongOwner,
    /// The metadata byte is corrupt or non-canonical.
    Corrupted,
    /// The operation requires completed fence evidence of the right scope.
    NotFenced,
    /// Per-TVM fence proof is for a different TVM than the requester.
    WrongFenceDomain,
}

/// Fence evidence scope supplied to a page operation.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum EvidenceScope {
    /// No fence evidence supplied.
    None,
    /// Global conversion fence (`COVH.GlobalFence`).
    Global,
    /// Per-TVM fence (`COVH.TvmFence`) for the TVM handle.
    Tvm(u64),
}

/// The seven evidence variants checked per `(byte, requester, op)` tuple.
pub const EVIDENCE_SCOPES: [EvidenceScope; 7] = [
    EvidenceScope::None,
    EvidenceScope::Global,
    EvidenceScope::Tvm(0),
    EvidenceScope::Tvm(1),
    EvidenceScope::Tvm(2),
    EvidenceScope::Tvm(14),
    EvidenceScope::Tvm(15),
];

/// Raw-byte interface to a TSM's page state machine. Low nibble of the
/// metadata byte is the state (`0`..`9`, `10..15` corrupt); high nibble is
/// the owner (`0` = none, `1..15` = `guest_id + 1`).
pub trait PageMachine {
    /// Applies `op` to `meta` for `requester` (raw owner nibble). Returns the
    /// next packed metadata byte or a [`PageError`].
    fn transition(
        &mut self,
        meta: u8,
        op: PageOp,
        requester: u8,
        evidence: EvidenceScope,
    ) -> Result<u8, PageError>;
}

/// Reference page state machine over raw metadata bytes, written with bit
/// masks and no `opentsm` calls. Non-canonical `(state, owner)` pairs give
/// `Corrupted`; per-TVM fences must match `EvidenceScope::Tvm(req as u64)`.
pub fn reference_transition(
    raw: u8,
    op: PageOp,
    requester_raw: u8,
    evidence: EvidenceScope,
) -> Result<u8, PageError> {
    use PageError as E;
    use PageOp as O;

    let state = raw & 0x0F;
    let owner = raw >> 4;
    let req = requester_raw & 0x0F;

    // States 0..=2, 8 and 9 (`Reserved`) are unowned, states 3..=7 must
    // have an owner, and 10..=15 are corrupt.
    let canonical = match state {
        0..=2 | 8 | 9 => owner == 0,
        3..=7 => owner != 0,
        _ => false,
    };
    if !canonical {
        return Err(E::Corrupted);
    }

    let needs_owner = !matches!(
        op,
        O::Convert | O::CompleteConversion | O::Scrub | O::Reclaim
    );
    if needs_owner && req == 0 {
        return Err(E::WrongOwner);
    }

    let pack = |st: u8, ow: u8| Ok((ow << 4) | st);
    let has_global = evidence == EvidenceScope::Global;
    // The biased owner nibble `req` (`guest_id + 1`) must match the fenced TVM.
    let own_tvm_fence = match evidence {
        EvidenceScope::Tvm(h) if h == u64::from(req) => Ok(()),
        EvidenceScope::Tvm(_) => Err(E::WrongFenceDomain),
        _ => Err(E::NotFenced),
    };

    match op {
        O::Convert => match state {
            0 => pack(1, 0),
            _ => Err(E::WrongState),
        },
        O::CompleteConversion => {
            if !has_global {
                return Err(E::NotFenced);
            }
            match state {
                1 => pack(8, 0),
                _ => Err(E::WrongState),
            }
        }
        O::Scrub => match state {
            2 | 8 => pack(2, 0),
            _ => Err(E::WrongState),
        },
        O::AddZero | O::AddMeasured => match state {
            2 => pack(3, req),
            _ => Err(E::WrongState),
        },
        O::AddPageTable | O::AddTvmState | O::AddVcpuState => match state {
            2 => pack(6, req),
            _ => Err(E::WrongState),
        },
        O::AddShared => match state {
            0 => pack(5, req),
            5 if owner != req => Err(E::WrongOwner),
            _ => Err(E::WrongState),
        },
        O::Block => {
            if owner == 0 {
                return Err(E::WrongState);
            }
            if owner != req {
                return Err(E::WrongOwner);
            }
            match state {
                3 => pack(4, owner),
                5 => pack(7, owner),
                _ => Err(E::WrongState),
            }
        }
        O::Unblock => {
            if owner == 0 {
                return Err(E::WrongState);
            }
            if owner != req {
                return Err(E::WrongOwner);
            }
            match state {
                4 => pack(3, owner),
                7 => pack(5, owner),
                _ => Err(E::WrongState),
            }
        }
        O::Remove => {
            if owner == 0 {
                return Err(E::WrongState);
            }
            if owner != req {
                return Err(E::WrongOwner);
            }
            match state {
                4 | 7 => {
                    own_tvm_fence?;
                    pack(if state == 4 { 8 } else { 0 }, 0)
                }
                _ => Err(E::WrongState),
            }
        }
        O::Reclaim => match state {
            0 | 2 => pack(0, 0),
            _ => Err(E::WrongState),
        },
        O::ReleaseTvm => {
            // Teardown release uses the same owner and per-TVM fence rules
            // as `Remove`.
            if owner == 0 {
                return Err(E::WrongState);
            }
            if owner != req {
                return Err(E::WrongOwner);
            }
            match state {
                3 | 4 | 6 => {
                    own_tvm_fence?;
                    pack(8, 0)
                }
                5 | 7 => {
                    own_tvm_fence?;
                    pack(0, 0)
                }
                _ => Err(E::WrongState),
            }
        }
    }
}

/// Checks all 256 metadata bytes x 16 owner nibbles x 14 [`PageOp`]s x 7
/// evidence scopes (401,408 combinations) against [`reference_transition`].
/// Returns the combination count.
pub fn check_page_machine<M: PageMachine + ?Sized>(machine: &mut M) -> ConformanceResult<usize> {
    let mut checked = 0usize;
    for byte in 0u8..=255 {
        for req_raw in 0u8..16 {
            for op in ALL_PAGE_OPS {
                for &evidence in &EVIDENCE_SCOPES {
                    let got = machine.transition(byte, op, req_raw, evidence);
                    let expected = reference_transition(byte, op, req_raw, evidence);
                    if got != expected {
                        return Err(ConformanceError::new(
                            "pages",
                            format!(
                                "meta=0x{byte:02x} op={op:?} req={req_raw} evidence={evidence:?}: expected {expected:?}, got {got:?}"
                            ),
                        ));
                    }
                    checked += 1;
                }
            }
        }
    }
    Ok(checked)
}
