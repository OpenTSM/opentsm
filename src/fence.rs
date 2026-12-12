//! Fence state machines for global and per-TVM invalidation.
//!
//! TSMs built on [`crate::PageTable`] drive fences through
//! [`crate::TvmRegistry::begin_global_fence`],
//! [`crate::TvmRegistry::ack_local_fence`],
//! [`crate::TvmRegistry::begin_tvm_fence`],
//! [`crate::TvmRegistry::ack_vcpu_trap`], and [`crate::TvmRegistry::stop`].
//! Only one fence can be pending at a time in each domain; [`FenceProof`]
//! fields are private so handlers cannot construct one directly.

use crate::abi::{Error, Result, TsmHandle};
use crate::pages::{PageOwner, TransitionError};

/// Number of harts representable in a [`HartMask`] (hart IDs `0..64`, so
/// the largest representable hart ID is `63`).
pub const MAX_HARTS: u32 = 64;

/// Scope covered by a fence.
///
/// [`crate::pages`] accepts a global proof (`COVH.GlobalFence`) for
/// conversions and a per-TVM proof (`COVH.TvmFence`) for removals.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum FenceDomain {
    /// `COVH.GlobalFence`, used to complete `ConvertPages`.
    #[default]
    Global,
    /// `COVH.TvmFence` of a single TVM.
    Tvm(TsmHandle),
}

impl FenceDomain {
    /// Returns `true` for the global conversion fence.
    pub const fn is_global(self) -> bool {
        matches!(self, Self::Global)
    }

    /// Returns `true` for a per-TVM fence.
    pub const fn is_tvm(self) -> bool {
        matches!(self, Self::Tvm(_))
    }
}

/// Phase of a fence sequence.
#[repr(u8)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum FencePhase {
    /// No fence in progress.
    #[default]
    Idle = 0,
    /// A fence has been initiated and awaits all local completions.
    Pending = 1,
}

/// Set of harts that must acknowledge a fence.
///
/// Bit `n` selects hart `n`, for hart IDs below 64.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct HartMask(u64);

impl HartMask {
    /// No harts.
    pub const EMPTY: Self = Self(0);

    /// Creates a mask from raw bits.
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// Returns a mask containing only `hart`, or `None` if
    /// `hart >= MAX_HARTS`.
    pub const fn single(hart: u32) -> Option<Self> {
        if hart < MAX_HARTS {
            Some(Self(1u64 << hart))
        } else {
            None
        }
    }

    /// Adds `hart` to the mask, returning `None` if `hart >= MAX_HARTS` so an
    /// out-of-range hart cannot leave an empty mask that completes a fence
    /// without acknowledgment.
    pub const fn with(mut self, hart: u32) -> Option<Self> {
        if hart < MAX_HARTS {
            self.0 |= 1u64 << hart;
            Some(self)
        } else {
            None
        }
    }

    /// Inserts `hart` in place, returning `false` if `hart >= MAX_HARTS`.
    #[must_use]
    pub fn insert(&mut self, hart: u32) -> bool {
        if hart < MAX_HARTS {
            self.0 |= 1u64 << hart;
            true
        } else {
            false
        }
    }

    /// Returns `true` if `hart` is a member.
    pub const fn contains(self, hart: u32) -> bool {
        hart < MAX_HARTS && self.0 & (1u64 << hart) != 0
    }

    /// Returns `true` if every hart in `other` is also in `self`.
    pub const fn covers(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Returns `true` if no hart is selected.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns the raw bits.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns the number of selected harts.
    pub const fn count(self) -> u32 {
        self.0.count_ones()
    }
}

/// Token identifying one fence generation.
///
/// Per-hart state passes this token to [`FenceState::ack`], so a delayed
/// acknowledgment from an older fence cannot complete a newer one.
#[cfg(any(test, feature = "internals"))]
#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct FenceToken(u64);

#[cfg(any(test, feature = "internals"))]
impl FenceToken {
    /// Creates a token for `generation`, for restoring per-hart fence state
    /// or testing stale tokens.
    pub const fn from_generation(generation: u64) -> Self {
        Self(generation)
    }

    /// Returns the generation encoded in the token.
    pub const fn generation(self) -> u64 {
        self.0
    }
}

/// Proof that each hart in the mask acknowledged one fence generation.
///
/// Constructed when a fence round completes. The recorded [`FenceDomain`]
/// keeps global conversion fences separate from per-TVM removal fences.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct FenceProof {
    generation: u64,
    domain: FenceDomain,
    incarnation: Option<u64>,
    harts: HartMask,
}

impl FenceProof {
    /// Returns the completed generation.
    pub const fn generation(self) -> u64 {
        self.generation
    }

    /// Returns the domain the fence covered.
    pub const fn domain(self) -> FenceDomain {
        self.domain
    }

    /// Returns the TVM incarnation this proof belongs to, or `None` for a
    /// global fence.
    pub const fn incarnation(self) -> Option<u64> {
        self.incarnation
    }

    /// Returns the harts that acknowledged this fence.
    ///
    /// Empty when a per-TVM fence completed immediately with no running
    /// vCPUs; [`crate::TvmRegistry::ack_vcpu_trap`] runs
    /// [`crate::PageHardware::leave_tvm`] to save and clear guest registers
    /// and flush both stages of translations before recording the hart as
    /// stopped (`[D3]`).
    pub const fn harts(self) -> HartMask {
        self.harts
    }
}

/// Fence epoch of the start of a page conversion or invalidation.
///
/// Captured by [`crate::PageTable`] before `COVH.ConvertPages`.
/// Records the [`FenceDomain`] so a per-TVM ticket cannot pair with a
/// global proof.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConversionTicket {
    epoch: u64,
    domain: FenceDomain,
    incarnation: Option<u64>,
}

impl ConversionTicket {
    /// Returns the epoch the conversion started at.
    pub const fn epoch(self) -> u64 {
        self.epoch
    }

    /// Returns the domain of the fence state that issued the ticket.
    pub const fn domain(self) -> FenceDomain {
        self.domain
    }

    /// Returns the TVM incarnation this ticket belongs to, or `None` for a
    /// global ticket.
    pub const fn incarnation(self) -> Option<u64> {
        self.incarnation
    }
}

#[cfg(not(any(test, feature = "internals")))]
pub(crate) use evidence::FenceEvidence;
#[cfg(any(test, feature = "internals"))]
pub use evidence::FenceEvidence;

mod evidence {
    use super::{ConversionTicket, Error, FenceProof, Result};

    /// Conversion ticket paired with a fence proof from a newer generation.
    ///
    /// Required by [`crate::pages`] for `CompleteConversion` and for removing a
    /// blocked page, so a pre-conversion fence cannot complete it.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
    pub struct FenceEvidence {
        ticket: ConversionTicket,
        proof: FenceProof,
    }

    impl FenceEvidence {
        /// Pairs a ticket with a proof.
        ///
        /// Returns [`Error::InvalidState`] unless both share the same
        /// [`super::FenceDomain`] and TVM incarnation (where applicable) and
        /// the proof generation is newer than the ticket epoch, since an
        /// older fence may precede the conversion.
        pub fn new(ticket: ConversionTicket, proof: FenceProof) -> Result<Self> {
            if proof.domain != ticket.domain
                || proof.incarnation != ticket.incarnation
                || proof.generation <= ticket.epoch
            {
                return Err(Error::InvalidState);
            }
            Ok(Self { ticket, proof })
        }

        /// Returns the conversion ticket.
        pub const fn ticket(self) -> ConversionTicket {
            self.ticket
        }

        /// Returns the completed fence proof.
        pub const fn proof(self) -> FenceProof {
            self.proof
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct PendingFence {
    token: u64,
    remaining: u64,
    acked: u64,
}

/// A single-producer, multi-hart fence state machine.
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct FenceState {
    phase: FencePhase,
    generation: u64,
    pending: Option<PendingFence>,
    domain: FenceDomain,
    incarnation: Option<u64>,
    last_completed: Option<FenceProof>,
}

// Gated with `FenceState::new` so downstream crates without `internals` do
// not get a public `Default` constructor for global fence state.
#[cfg(any(test, feature = "internals"))]
impl Default for FenceState {
    fn default() -> Self {
        Self::new()
    }
}

impl FenceState {
    /// Creates an idle fence state for `COVH.GlobalFence`.
    #[cfg(any(test, feature = "internals"))]
    pub const fn new() -> Self {
        Self::global_idle()
    }

    pub(crate) const fn global_idle() -> Self {
        Self {
            phase: FencePhase::Idle,
            generation: 0,
            pending: None,
            domain: FenceDomain::Global,
            incarnation: None,
            last_completed: None,
        }
    }

    /// Creates an idle fence state for `COVH.TvmFence` on `tvm`,
    /// bound to the TVM's current `incarnation`
    /// ([`crate::TvmRegistry::incarnation`]).
    ///
    /// Keep one `FenceState` per TVM for its lifetime; [`crate::TvmRegistry`]
    /// stores one per slot, exposes it read-only through
    /// [`crate::TvmRegistry::fence_state`], and drives it through
    /// [`crate::TvmRegistry::begin_tvm_fence`] and
    /// [`crate::TvmRegistry::ack_vcpu_trap`]. Binding the incarnation ensures
    /// proofs from an earlier TVM that used the same [`TsmHandle`] are
    /// rejected after slot reuse.
    #[cfg(any(test, feature = "internals"))]
    pub const fn for_tvm(tvm: TsmHandle, incarnation: u64) -> Self {
        Self::tvm_idle(tvm, incarnation)
    }

    pub(crate) const fn tvm_idle(tvm: TsmHandle, incarnation: u64) -> Self {
        Self {
            phase: FencePhase::Idle,
            generation: 0,
            pending: None,
            domain: FenceDomain::Tvm(tvm),
            incarnation: Some(incarnation),
            last_completed: None,
        }
    }

    /// Returns the TVM incarnation this machine fences, or `None` for a
    /// global fence machine.
    pub const fn incarnation(&self) -> Option<u64> {
        self.incarnation
    }

    /// Returns the proof of the most recently completed fence, if any.
    ///
    /// Recorded when the last member hart acknowledges; [`crate::PageTable`]
    /// reads that proof here.
    pub const fn completed_proof(&self) -> Option<FenceProof> {
        self.last_completed
    }

    /// Returns the domain this machine fences.
    pub const fn domain(&self) -> FenceDomain {
        self.domain
    }

    /// Returns the current phase.
    pub const fn phase(&self) -> FencePhase {
        self.phase
    }

    /// Returns the last issued generation.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns `true` if a fence is pending.
    pub const fn is_pending(&self) -> bool {
        matches!(self.phase, FencePhase::Pending)
    }

    /// Returns the token of the pending fence, or `None` if idle.
    ///
    /// Harts trapping a TVM vCPU read this token and pass it to
    /// [`Self::ack_vcpu_trap`] or [`Self::ack`].
    #[cfg(any(test, feature = "internals"))]
    pub const fn pending_token(&self) -> Option<FenceToken> {
        match self.pending_generation() {
            Some(generation) => Some(FenceToken(generation)),
            None => None,
        }
    }

    pub(crate) const fn pending_generation(&self) -> Option<u64> {
        match (self.phase, self.pending) {
            (FencePhase::Pending, Some(pending)) => Some(pending.token),
            _ => None,
        }
    }

    /// Returns the mask of harts that have not acknowledged yet.
    pub const fn pending_harts(&self) -> HartMask {
        match self.pending {
            Some(pending) => HartMask::from_bits(pending.remaining),
            None => HartMask::EMPTY,
        }
    }

    /// Returns the number of harts that have not acknowledged yet.
    pub const fn remaining(&self) -> u32 {
        match self.pending {
            Some(pending) => pending.remaining.count_ones(),
            None => 0,
        }
    }

    /// Returns a ticket for a page conversion starting at the current epoch.
    ///
    /// Intended for use before `COVH.ConvertPages`, paired with a later
    /// [`FenceProof`] for [`crate::PageTable::apply`].
    #[cfg(any(test, feature = "internals"))]
    pub const fn begin_conversion(&self) -> ConversionTicket {
        self.current_ticket()
    }

    pub(crate) const fn current_ticket(&self) -> ConversionTicket {
        ConversionTicket {
            epoch: self.generation,
            domain: self.domain,
            incarnation: self.incarnation,
        }
    }

    /// Returns a ticket for `COVH.TvmInvalidatePages` or TVM stop.
    ///
    /// Same as [`Self::begin_conversion`]; capture it at invalidation or stop
    /// time so an earlier fence cannot release newly blocked pages.
    #[cfg(any(test, feature = "internals"))]
    pub const fn mark_invalidation(&self) -> ConversionTicket {
        self.current_ticket()
    }

    /// Initiates a fence that physical `hart` must acknowledge.
    ///
    /// Returns [`Error::InvalidParam`] if `hart >= MAX_HARTS`.
    #[cfg(any(test, feature = "internals"))]
    pub fn begin_on(&mut self, hart: u32) -> Result<FenceToken> {
        let mask = HartMask::single(hart).ok_or(Error::InvalidParam)?;
        self.begin_with(mask)
    }

    /// Initiates a fence that each hart in `harts` must acknowledge.
    ///
    /// Returns [`Error::AlreadyStarted`] if a fence is pending
    /// (`SBI_ERR_ALREADY_STARTED`), or [`Error::InvalidParam`] if `harts` is
    /// empty.
    ///
    /// Generation overflow past `u64::MAX` returns [`Error::Failed`] instead
    /// of wrapping to 0 and accepting stale tokens.
    #[cfg(any(test, feature = "internals"))]
    pub fn begin_with(&mut self, harts: HartMask) -> Result<FenceToken> {
        self.start(harts)?;
        Ok(FenceToken(self.generation))
    }

    pub(crate) fn start(&mut self, harts: HartMask) -> Result<()> {
        if self.is_pending() {
            return Err(Error::AlreadyStarted);
        }
        if harts.is_empty() {
            return Err(Error::InvalidParam);
        }

        self.generation = self.generation.checked_add(1).ok_or(Error::Failed)?;
        // Keep `last_completed`: pages fenced in an earlier round may still
        // complete while this fence is pending. Pages converted or blocked
        // after this point record the new generation and require a newer
        // proof.
        self.phase = FencePhase::Pending;
        self.pending = Some(PendingFence {
            token: self.generation,
            remaining: harts.bits(),
            acked: 0,
        });
        Ok(())
    }

    /// Initiates `COVH.TvmFence` (FID 16) for `tvm` on its running
    /// harts.
    ///
    /// Per `S:1549-1556`, the fence completes once vCPUs running before the
    /// call trap into the TSM. If no vCPU of `tvm` is running, advances the
    /// generation and returns `Ok(Some(proof))` immediately.
    ///
    /// Each running hart of `tvm` must flush its local G-stage TLB before
    /// the proof is used.
    #[cfg(any(test, feature = "internals"))]
    pub fn begin_tvm_fence(
        &mut self,
        tvm: TsmHandle,
        state: &impl TvmState,
    ) -> Result<Option<FenceProof>> {
        self.begin_tvm_fence_tracked(tvm, state.running_harts(tvm))
    }

    /// Shared implementation for [`Self::begin_tvm_fence`] and
    /// [`crate::TvmRegistry::begin_tvm_fence`] with an already-read run set.
    pub(crate) fn begin_tvm_fence_tracked(
        &mut self,
        tvm: TsmHandle,
        harts: Option<HartMask>,
    ) -> Result<Option<FenceProof>> {
        if self.domain != FenceDomain::Tvm(tvm) {
            return Err(Error::InvalidParam);
        }
        if self.is_pending() {
            return Err(Error::AlreadyStarted);
        }
        // Fail closed if `tvm` is unknown or the run set overflowed, so an
        // untracked TVM does not complete a fence with an empty hart set.
        let harts = harts.ok_or(Error::InvalidParam)?;
        self.generation = self.generation.checked_add(1).ok_or(Error::Failed)?;
        if harts.is_empty() {
            self.phase = FencePhase::Idle;
            self.pending = None;
            let proof = FenceProof {
                generation: self.generation,
                domain: self.domain,
                incarnation: self.incarnation,
                harts: HartMask::EMPTY,
            };
            self.last_completed = Some(proof);
            return Ok(Some(proof));
        }
        self.phase = FencePhase::Pending;
        self.pending = Some(PendingFence {
            token: self.generation,
            remaining: harts.bits(),
            acked: 0,
        });
        Ok(None)
    }

    /// Records that a vCPU of the fenced TVM trapped on `hart` after its
    /// local G-stage TLB flush. Same as [`Self::ack`].
    #[cfg(any(test, feature = "internals"))]
    pub fn ack_vcpu_trap(&mut self, token: FenceToken, hart: u32) -> Result<Option<FenceProof>> {
        self.ack(token, hart)
    }

    /// Acknowledges the pending fence from `hart`.
    ///
    /// Returns `Ok(Some(proof))` on the last hart, else `Ok(None)` (including
    /// repeat acks). Errors: [`Error::InvalidState`] if idle or `token` is
    /// stale; [`Error::InvalidParam`] if `hart` is outside the mask.
    #[cfg(any(test, feature = "internals"))]
    pub fn ack(&mut self, token: FenceToken, hart: u32) -> Result<Option<FenceProof>> {
        self.ack_generation(token.0, hart)
    }

    pub(crate) fn ack_generation(
        &mut self,
        generation: u64,
        hart: u32,
    ) -> Result<Option<FenceProof>> {
        let pending = match (self.phase, self.pending.as_mut()) {
            (FencePhase::Pending, Some(pending)) if pending.token == generation => pending,
            _ => return Err(Error::InvalidState),
        };

        if hart >= MAX_HARTS {
            return Err(Error::InvalidParam);
        }
        let bit = 1u64 << hart;
        if pending.remaining & bit == 0 {
            // Already acknowledged, or not a member.
            if pending.acked & bit != 0 {
                return Ok(None);
            }
            return Err(Error::InvalidParam);
        }

        pending.remaining &= !bit;
        pending.acked |= bit;

        if pending.remaining == 0 {
            let acked = pending.acked;
            self.phase = FencePhase::Idle;
            self.pending = None;
            let proof = FenceProof {
                generation,
                domain: self.domain,
                incarnation: self.incarnation,
                harts: HartMask::from_bits(acked),
            };
            self.last_completed = Some(proof);
            Ok(Some(proof))
        } else {
            Ok(None)
        }
    }
}

/// Read-only view of live TVMs, their fence machines, and online harts.
///
/// Implemented by [`crate::TvmRegistry`]. Fence and page state machines
/// fail closed when a lookup returns `None`.
pub trait TvmState {
    /// Resolves a [`PageOwner`] nibble to its live [`TsmHandle`], or `None`
    /// if `owner` is unowned or does not name a live TVM.
    fn handle_for(&self, owner: PageOwner) -> Option<TsmHandle>;

    /// Returns `true` if `tvm` is locked in `Destroying` (`S:1198-1199`).
    fn is_destroying(&self, tvm: TsmHandle) -> bool;

    /// Returns `true` if `tvm` has been finalized (`COVH.FinalizeTvm` or
    /// `COVH.PromoteToTvm`).
    ///
    /// Required rather than defaulted: `false` allows `AddMeasured`, so a
    /// silent default would leave measured-page gating unanswered.
    fn is_finalized(&self, tvm: TsmHandle) -> bool;

    /// Returns the harts currently running vCPUs of `tvm`, or `None` if
    /// `tvm` is unknown or the run set overflowed.
    fn running_harts(&self, tvm: TsmHandle) -> Option<HartMask>;

    /// Borrows the live per-TVM [`FenceState`] of `tvm`, if registered.
    fn fence_state(&self, tvm: TsmHandle) -> Option<&FenceState>;

    /// Borrows the global conversion [`FenceState`], if tracked.
    fn global_fence(&self) -> Option<&FenceState>;

    /// Returns the mask of online harts, if tracked.
    fn online_harts(&self) -> Option<HartMask>;
}

#[cfg(not(any(test, feature = "internals")))]
pub(crate) use stop::begin_tvm_stop;
#[cfg(any(test, feature = "internals"))]
pub use stop::{StopTicket, begin_tvm_stop};

mod stop {
    use super::*;

    /// Ticket created by [`begin_tvm_stop`] after a TVM is locked in
    /// `Destroying` with zero running vCPUs.
    ///
    /// Not `Copy` or `Clone`, so a ticket cannot be replayed.
    #[derive(Debug, PartialEq, Eq)]
    pub struct StopTicket {
        tvm: TsmHandle,
        ticket: ConversionTicket,
        incarnation: u64,
    }

    /// Checks that `tvm` is locked in `Destroying`, has no running vCPUs, and
    /// has no pending fence, then captures the per-TVM fence epoch for the
    /// teardown G-stage TLB flush.
    pub fn begin_tvm_stop(
        fence: &FenceState,
        tvm: TsmHandle,
        state: &impl TvmState,
    ) -> core::result::Result<StopTicket, TransitionError> {
        if fence.domain() != FenceDomain::Tvm(tvm) {
            return Err(TransitionError::WrongFenceDomain);
        }
        let Some(incarnation) = fence.incarnation() else {
            return Err(TransitionError::WrongState);
        };
        let live = state.fence_state(tvm).ok_or(TransitionError::WrongState)?;
        if !state.is_destroying(tvm)
            || fence.is_pending()
            || live.is_pending()
            || live.incarnation() != Some(incarnation)
            || fence.generation() != live.generation()
        {
            return Err(TransitionError::WrongState);
        }
        match state.running_harts(tvm) {
            Some(mask) if mask.is_empty() => {}
            _ => return Err(TransitionError::WrongState),
        }
        Ok(StopTicket {
            tvm,
            ticket: fence.current_ticket(),
            incarnation,
        })
    }

    impl StopTicket {
        /// Returns the per-TVM fence epoch captured when the stop was observed.
        #[cfg(any(test, feature = "internals"))]
        pub const fn epoch(&self) -> u64 {
            self.ticket.epoch()
        }

        /// Completes teardown with a per-TVM fence proof newer than the stop
        /// observation. Consumes `self` to yield at most one permit.
        pub fn complete(
            self,
            proof: FenceProof,
            state: &impl TvmState,
        ) -> core::result::Result<TvmStopPermit, TransitionError> {
            let live = state
                .fence_state(self.tvm)
                .ok_or(TransitionError::WrongState)?;
            if !state.is_destroying(self.tvm) || live.incarnation() != Some(self.incarnation) {
                return Err(TransitionError::WrongState);
            }
            if proof.domain() != FenceDomain::Tvm(self.tvm) {
                return Err(TransitionError::WrongFenceDomain);
            }
            if proof.incarnation() != Some(self.incarnation)
                || proof.generation() <= self.ticket.epoch()
                || !live.completed_proof().is_some_and(|p| {
                    p.incarnation() == Some(self.incarnation)
                        && p.generation() >= proof.generation()
                })
            {
                return Err(TransitionError::EpochMismatch);
            }
            let evidence = FenceEvidence::new(self.ticket, proof)
                .map_err(|_| TransitionError::EpochMismatch)?;
            Ok(TvmStopPermit {
                tvm: self.tvm,
                incarnation: self.incarnation,
                evidence,
            })
        }
    }
}

/// Permit proving a TVM is locked in `Destroying`, has zero running vCPUs,
/// and has completed a post-stop per-TVM fence round (`S:1198-1204`).
///
/// Because no vCPUs are running when the post-stop fence starts, that round
/// completes on an empty hart set without waiting for any hart. Translation
/// safety therefore relies on [`crate::TvmRegistry::ack_vcpu_trap`] running
/// [`crate::PageHardware::leave_tvm`] on every vCPU exit.
///
/// Not `Copy` or `Clone`: one permit authorizes one teardown while the TVM
/// stays in `Destroying` at the same incarnation.
#[derive(Debug, PartialEq, Eq)]
pub struct TvmStopPermit {
    tvm: TsmHandle,
    incarnation: u64,
    evidence: FenceEvidence,
}

impl TvmStopPermit {
    /// Returns the TVM handle this permit authorizes destroying.
    pub const fn tvm(&self) -> TsmHandle {
        self.tvm
    }

    /// Returns the post-stop per-TVM fence evidence backing this permit.
    pub(crate) const fn evidence(&self) -> FenceEvidence {
        self.evidence
    }

    /// Re-validates this permit against a live [`TvmState`] for `tvm`.
    pub fn verify(
        &self,
        tvm: TsmHandle,
        state: &impl TvmState,
    ) -> core::result::Result<(), TransitionError> {
        if self.tvm != tvm {
            return Err(TransitionError::WrongFenceDomain);
        }
        let incarnation = state
            .fence_state(tvm)
            .ok_or(TransitionError::WrongState)?
            .incarnation();
        if !state.is_destroying(tvm) || incarnation != Some(self.incarnation) {
            return Err(TransitionError::WrongState);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generation_overflow() {
        let mut fence = FenceState {
            generation: u64::MAX,
            ..FenceState::new()
        };
        assert_eq!(fence.begin_on(0), Err(Error::Failed));
        assert_eq!(fence.generation(), u64::MAX);

        let mut tvm_fence = FenceState {
            generation: u64::MAX,
            ..FenceState::for_tvm(TsmHandle::new(1), 1)
        };
        let mut reg = crate::TvmRegistry::<1>::new();
        assert!(reg.create(TsmHandle::new(1)).is_some());
        assert_eq!(
            tvm_fence.begin_tvm_fence(TsmHandle::new(1), &reg),
            Err(Error::Failed)
        );
    }

    #[test]
    fn test_pending_harts() {
        let mut fence = FenceState::new();
        assert!(fence.pending_harts().is_empty());
        let harts = HartMask::from_bits(0b101);
        let token = fence.begin_with(harts).unwrap();
        assert_eq!(fence.pending_harts().bits(), 0b101);
        assert!(fence.ack(token, 0).unwrap().is_none());
        assert_eq!(fence.pending_harts().bits(), 0b100);
        let proof = fence.ack(token, 2).unwrap();
        assert!(proof.is_some());
        assert!(fence.pending_harts().is_empty());
    }
}
