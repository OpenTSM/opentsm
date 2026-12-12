//! Per-page ownership and state machine.
//!
//! One byte per 4 KiB page: low nibble is [`PageState`], high nibble is
//! `guest_id + 1`, so a zero byte decodes to unowned `NonConfidential`.
//!
//! [`PageOp::Convert`] moves a page to [`PageState::InTransition`], and
//! [`PageOp::CompleteConversion`] requires a completed global fence.
//! Removing a blocked page requires per-TVM fence evidence.
//!
//! `transition` and `transition_strict` bind the per-TVM fence to the
//! page owner via [`TvmState`] (or an owner lookup closure for `transition`).
//! `transition_raw` checks fence scope without an owner lookup.

use core::fmt;
use core::mem::size_of;
use core::ops::Range;

use crate::abi::{Error, GuestPhysAddr, HostPhysAddr, PAGE_SIZE_4K, Result, TsmHandle};

use crate::fence::{
    ConversionTicket, FenceDomain, FenceEvidence, FenceState, TvmState, TvmStopPermit,
};
use crate::platform::{PageHardware, PageKind};
use crate::registry::TvmRegistry;

/// Lifecycle state of one physical page.
///
/// Discriminants are stored in the low nibble of the metadata byte.
#[repr(u8)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum PageState {
    /// Host-owned, not confidential. The zero-initialized default.
    #[default]
    NonConfidential = 0,
    /// Conversion accepted, but the fence sequence has not completed.
    InTransition = 1,
    /// Confidential, scrubbed, and not assigned to any TVM.
    ConfidentialUnassigned = 2,
    /// Confidential and mapped into the owning TVM.
    ConfidentialMapped = 3,
    /// Invalidated, awaiting a fence before it may be removed.
    ConfidentialBlocked = 4,
    /// Non-confidential memory mapped into a TVM.
    Shared = 5,
    /// Used by the TSM for a TVM (G-stage root, page-table pool, vCPU state).
    /// Not mapped into the TVM itself.
    TsmPrivate = 6,
    /// A shared page that has been invalidated and awaits removal.
    SharedBlocked = 7,
    /// Confidential and not assigned to any TVM, but not yet scrubbed.
    /// [`PageOp::Scrub`] wipes it and moves it to `ConfidentialUnassigned`.
    ConfidentialDirty = 8,
    /// Reserved at boot via [`PageTable::reserve`] for TSM memory,
    /// memory-map holes, or MMIO. Refuses every [`PageOp`].
    Reserved = 9,
    /// Unknown metadata byte. Operations refuse it, since resetting it to
    /// `NonConfidential` would be fail-open.
    Corrupted = 10,
}

impl PageState {
    /// Decodes the low nibble of a metadata byte.
    pub const fn from_nibble(nibble: u8) -> Self {
        match nibble & 0x0F {
            0 => Self::NonConfidential,
            1 => Self::InTransition,
            2 => Self::ConfidentialUnassigned,
            3 => Self::ConfidentialMapped,
            4 => Self::ConfidentialBlocked,
            5 => Self::Shared,
            6 => Self::TsmPrivate,
            7 => Self::SharedBlocked,
            8 => Self::ConfidentialDirty,
            9 => Self::Reserved,
            _ => Self::Corrupted,
        }
    }

    /// Returns `true` if the page is claimed by a TVM, `Reserved`, or
    /// `Corrupted`.
    ///
    /// `Shared` counts as claimed. `InTransition` does not, since the host
    /// still owns the page until the fence completes. `Reclaim` additionally
    /// refuses `InTransition` and `ConfidentialDirty`.
    pub const fn is_claimed(self) -> bool {
        matches!(
            self,
            Self::ConfidentialMapped
                | Self::ConfidentialBlocked
                | Self::Shared
                | Self::SharedBlocked
                | Self::TsmPrivate
                | Self::Reserved
                | Self::Corrupted
        )
    }

    /// Returns `true` if this state is one of the two pending-unmap states.
    pub const fn is_blocked(self) -> bool {
        matches!(self, Self::ConfidentialBlocked | Self::SharedBlocked)
    }
}

/// An operation that moves a page between states.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PageOp {
    /// `COVH.ConvertPages`: host memory becomes transitional.
    Convert,
    /// The global/local fence completed: transitional becomes confidential.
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
    /// `COVH.CreateTvm`: allocates confidential TVM global state pages
    /// (`tvm_state_pages`, `S:1004-1020`) as TSM-private pages of this TVM
    /// so the host cannot reclaim them while in use (duty `[D6]`).
    AddTvmState,
    /// `COVH.CreateTvmVcpu`: allocates confidential vCPU state pages
    /// (`tvm_vcpu_state_pages`, `S:1397-1405`) as TSM-private pages so the
    /// host cannot reclaim saved vCPU state (duty `[D6]`).
    AddVcpuState,
    /// `COVH.DestroyTvm` (`S:1191-1201`): releases pages owned by the TVM.
    /// Confidential pages become `ConfidentialDirty`, shared pages
    /// become `NonConfidential`. Requires stopped vCPUs and a TLB flush.
    ReleaseTvm,
    /// Wipes a `ConfidentialDirty` page so it becomes `ConfidentialUnassigned`.
    ///
    /// [`PageTable::apply`] zeroes each page through
    /// [`PageHardware::zero_page`] before applying this transition
    /// (`S:378-379`, `S:593-597`).
    Scrub,
}

/// One contiguous range of pages to transition in [`PageTable::apply`].
///
/// `gpa` and `src` give the guest mapping and host source address passed to
/// [`PageHardware`] callbacks. Host-only operations need neither.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PageChange {
    /// Operation applied to every page in the range.
    pub op: PageOp,
    /// First host physical page of the range.
    pub addr: HostPhysAddr,
    /// Guest physical address mapped to `addr` (unused by host-only ops).
    pub gpa: GuestPhysAddr,
    /// Number of contiguous 4 KiB pages.
    pub count: usize,
    /// First host source page for [`PageOp::AddMeasured`], or `None`.
    pub src: Option<HostPhysAddr>,
}

impl PageChange {
    /// Creates a change with no guest address or source page (`Convert`,
    /// `CompleteConversion`, `Scrub`, `Reclaim`, `AddPageTable`,
    /// `AddTvmState`, `AddVcpuState`, or `ReleaseTvm`).
    ///
    /// `AddPageTable`, `AddTvmState`, `AddVcpuState`, and `ReleaseTvm` still
    /// require `tvm: Some(handle)` in [`PageTable::apply`].
    pub const fn host(op: PageOp, addr: HostPhysAddr, count: usize) -> Self {
        Self {
            op,
            addr,
            gpa: GuestPhysAddr::new(0),
            count,
            src: None,
        }
    }

    /// Creates a guest mapping change for `count` pages starting at `addr`
    /// and `gpa`.
    ///
    /// For [`PageOp::AddMeasured`], use [`Self::measured`] instead;
    /// [`PageTable::apply`] rejects a missing `src` with
    /// [`TransitionError::Hardware`].
    pub const fn new(op: PageOp, addr: HostPhysAddr, gpa: GuestPhysAddr, count: usize) -> Self {
        Self {
            op,
            addr,
            gpa,
            count,
            src: None,
        }
    }

    /// Creates a [`PageOp::AddMeasured`] change copying `count` pages from
    /// `src` to `addr` and mapping them at `gpa`.
    pub const fn measured(
        addr: HostPhysAddr,
        src: HostPhysAddr,
        gpa: GuestPhysAddr,
        count: usize,
    ) -> Self {
        Self {
            op: PageOp::AddMeasured,
            addr,
            gpa,
            count,
            src: Some(src),
        }
    }
}

/// Reason a page transition was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum TransitionError {
    /// The page is not in a state this operation accepts.
    WrongState,
    /// The page belongs to a different TVM, or the operation needs an owner
    /// and none was supplied.
    WrongOwner,
    /// The metadata byte is corrupt.
    Corrupted,
    /// The address is not 4 KiB-aligned.
    Misaligned,
    /// The range calculation overflowed.
    Overflow,
    /// Two ranges in the same batch overlap, or an IMSIC interrupt-file
    /// window is already registered.
    OverlappingRanges,
    /// The address lies outside the tracked RAM window.
    NotTracked,
    /// The operation requires a completed fence and none was supplied.
    NotFenced,
    /// Fence proof has the wrong domain or wrong TVM (strict mode).
    WrongFenceDomain,
    /// The fence proof does not postdate the page's recorded conversion or
    /// invalidation ticket (strict mode).
    EpochMismatch,
    /// A [`PageHardware`] callback failed, or a [`PageOp::AddMeasured`]
    /// [`PageChange`] omitted its `src` source page.
    Hardware(Error),
}

impl fmt::Display for TransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::WrongState => "page is in the wrong state",
            Self::WrongOwner => "page is owned by another TVM",
            Self::Corrupted => "page metadata is corrupt",
            Self::Misaligned => "address is not 4 KiB-aligned",
            Self::Overflow => "range overflowed",
            Self::OverlappingRanges => {
                "batch ranges overlap or an interrupt-file window is registered"
            }
            Self::NotTracked => "address is not tracked",
            Self::NotFenced => "operation requires a completed fence",
            Self::WrongFenceDomain => "fence proof belongs to a different domain or TVM",
            Self::EpochMismatch => "fence proof does not cover this page's latest epoch",
            Self::Hardware(_) => "hardware callback failed",
        };
        f.write_str(text)
    }
}

impl core::error::Error for TransitionError {}

/// Owning TVM of a page, or none.
///
/// Stored as `guest_id + 1` so a zero byte decodes to unowned.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PageOwner(u8);

impl PageOwner {
    /// No owner.
    pub const NONE: Self = Self(0);

    /// Largest guest ID representable in the high nibble.
    pub const MAX_GUEST_ID: u8 = 14;

    /// Creates an owner for `guest_id`, or `None` if the ID does not fit.
    pub const fn new(guest_id: u8) -> Option<Self> {
        if guest_id <= Self::MAX_GUEST_ID {
            Some(Self(guest_id + 1))
        } else {
            None
        }
    }

    /// Reconstructs an owner from its raw nibble.
    pub const fn from_raw(raw: u8) -> Self {
        Self(raw & 0x0F)
    }

    /// Returns the guest ID, or `None` for [`Self::NONE`].
    pub const fn guest_id(self) -> Option<u8> {
        if self.0 == 0 { None } else { Some(self.0 - 1) }
    }

    /// Returns the raw nibble.
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Returns `true` if no TVM owns the page.
    pub const fn is_none(self) -> bool {
        self.0 == 0
    }
}

/// Packed metadata byte of one page.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PageMeta(u8);

impl PageMeta {
    /// Packs a state and an owner.
    pub const fn new(state: PageState, owner: PageOwner) -> Self {
        Self(((owner.raw() & 0x0F) << 4) | ((state as u8) & 0x0F))
    }

    /// Reconstructs metadata from a byte.
    pub const fn from_byte(byte: u8) -> Self {
        Self(byte)
    }

    /// Returns the packed byte.
    pub const fn to_byte(self) -> u8 {
        self.0
    }

    /// Returns the page state.
    pub const fn state(self) -> PageState {
        PageState::from_nibble(self.0)
    }

    /// Returns the page owner.
    pub const fn owner(self) -> PageOwner {
        PageOwner::from_raw(self.0 >> 4)
    }

    /// Returns `true` if the owner nibble matches the state nibble.
    ///
    /// `NonConfidential`, `InTransition`, `ConfidentialUnassigned`,
    /// `ConfidentialDirty` and `Reserved` require [`PageOwner::NONE`].
    /// TVM-owned states (including `TsmPrivate`) require a valid guest ID.
    pub const fn has_consistent_owner(self) -> bool {
        match self.state() {
            PageState::NonConfidential
            | PageState::InTransition
            | PageState::ConfidentialUnassigned
            | PageState::ConfidentialDirty
            | PageState::Reserved => self.owner().is_none(),
            PageState::ConfidentialMapped
            | PageState::ConfidentialBlocked
            | PageState::Shared
            | PageState::SharedBlocked
            | PageState::TsmPrivate => !self.owner().is_none(),
            PageState::Corrupted => false,
        }
    }

    /// Returns `true` if the metadata byte is corrupt or non-canonical.
    ///
    /// Unknown state nibbles and mismatched owner nibbles are treated as
    /// corrupt so operations fail closed.
    pub const fn is_corrupted(self) -> bool {
        matches!(self.state(), PageState::Corrupted) || !self.has_consistent_owner()
    }
}

/// Applies one page operation with owner-bound fence validation.
///
/// Resolves `requester` through `handle_for` (e.g. [`GuestIdOwnerMap::handle_for`]
/// or `|owner| registry.handle_for(owner)`). `Remove` and `ReleaseTvm`
/// require `FenceDomain::Tvm(handle)` to match `handle_for(requester)`.
/// Use `transition_strict` for epoch checks.
#[cfg(any(test, feature = "internals"))]
pub fn transition(
    meta: PageMeta,
    op: PageOp,
    requester: PageOwner,
    fence: Option<FenceEvidence>,
    handle_for: &impl Fn(PageOwner) -> Option<TsmHandle>,
) -> core::result::Result<PageMeta, TransitionError> {
    transition_bound(meta, op, requester, fence, handle_for)
}

/// Low-level byte-table transition with fence scope check only.
///
/// Checks `owner == requester` and fence scope (`Global` vs `Tvm`), without
/// binding the `TsmHandle` to `requester`. Prefer `transition` or
/// `transition_strict` in handlers.
///
/// IMSIC guest interrupt files (`COVI.ConvertAiaImsic` / `ReclaimTvmAiaImsic`,
/// `S:1783-1818`) use the same conversion lifecycle: `Convert` plus
/// `CompleteConversion`, then `Scrub` and `Reclaim` back to `NonConfidential`.
/// [`PageMeta`] has no bound-IMSIC state; with `covi`,
/// `PageTable::interrupt_files` and `PageTable::bind_interrupt_file` track
/// registered interrupt files and their owning TVM, and [`PageTable::apply`]
/// rejects `Reclaim` and RAM allocation operations (`AddZero`, `AddMeasured`,
/// `AddPageTable`, and so on) while a file is assigned or bound to a TVM
/// (`S:1807-1808`).
#[cfg(any(test, feature = "internals"))]
pub fn transition_raw(
    meta: PageMeta,
    op: PageOp,
    requester: PageOwner,
    fence: Option<FenceEvidence>,
) -> core::result::Result<PageMeta, TransitionError> {
    raw_transition(meta, op, requester, fence)
}

fn raw_transition(
    meta: PageMeta,
    op: PageOp,
    requester: PageOwner,
    fence: Option<FenceEvidence>,
) -> core::result::Result<PageMeta, TransitionError> {
    use PageOp as O;
    use PageState as S;

    let state = meta.state();
    let owner = meta.owner();

    if meta.is_corrupted() {
        return Err(TransitionError::Corrupted);
    }

    // TVM page operations need a concrete owner. Host-only operations
    // (`Convert`, `CompleteConversion`, `Scrub`, `Reclaim`) do not.
    let needs_owner = matches!(
        op,
        O::AddZero
            | O::AddMeasured
            | O::AddPageTable
            | O::AddShared
            | O::Block
            | O::Unblock
            | O::Remove
            | O::AddTvmState
            | O::AddVcpuState
            | O::ReleaseTvm
    );
    if needs_owner && requester.is_none() {
        return Err(TransitionError::WrongOwner);
    }

    match op {
        O::Convert => match state {
            S::NonConfidential => Ok(PageMeta::new(S::InTransition, PageOwner::NONE)),
            _ => Err(TransitionError::WrongState),
        },

        O::CompleteConversion => {
            // Conversion completes only after a global fence
            // (`COVH.GlobalFence`) started after `ConvertPages`.
            match fence {
                Some(ev) if ev.proof().domain().is_global() => {}
                _ => return Err(TransitionError::NotFenced),
            }
            match state {
                // Host data may still sit in the page; scrub it before reuse.
                S::InTransition => Ok(PageMeta::new(S::ConfidentialDirty, PageOwner::NONE)),
                _ => Err(TransitionError::WrongState),
            }
        }

        O::Scrub => match state {
            // Interrupted-copy recovery goes through ConfidentialDirty;
            // re-scrubbing ConfidentialUnassigned is simply idempotent.
            S::ConfidentialDirty | S::ConfidentialUnassigned => {
                Ok(PageMeta::new(S::ConfidentialUnassigned, PageOwner::NONE))
            }
            _ => Err(TransitionError::WrongState),
        },

        O::AddZero | O::AddMeasured => match state {
            S::ConfidentialUnassigned => Ok(PageMeta::new(S::ConfidentialMapped, requester)),
            _ => Err(TransitionError::WrongState),
        },

        O::AddPageTable | O::AddTvmState | O::AddVcpuState => match state {
            S::ConfidentialUnassigned => Ok(PageMeta::new(S::TsmPrivate, requester)),
            _ => Err(TransitionError::WrongState),
        },

        O::AddShared => match state {
            S::NonConfidential => Ok(PageMeta::new(S::Shared, requester)),
            // `PageMeta` holds no mapping refcount. Refuse a second mapping
            // so removing one alias cannot free a still-mapped page.
            S::Shared if owner != requester => Err(TransitionError::WrongOwner),
            _ => Err(TransitionError::WrongState),
        },

        O::Block => {
            // An unowned page returns `WrongState`; a page claimed by a
            // different TVM returns `WrongOwner`.
            if owner.is_none() {
                return Err(TransitionError::WrongState);
            }
            if owner != requester {
                return Err(TransitionError::WrongOwner);
            }
            // The page must be currently mapped, so invalidating an already
            // blocked page is refused.
            match state {
                S::ConfidentialMapped => Ok(PageMeta::new(S::ConfidentialBlocked, owner)),
                S::Shared => Ok(PageMeta::new(S::SharedBlocked, owner)),
                _ => Err(TransitionError::WrongState),
            }
        }

        O::Unblock => {
            if owner.is_none() {
                return Err(TransitionError::WrongState);
            }
            if owner != requester {
                return Err(TransitionError::WrongOwner);
            }
            // The page must be invalidated first. Validating a live page is
            // refused instead of treated as a no-op.
            match state {
                S::ConfidentialBlocked => Ok(PageMeta::new(S::ConfidentialMapped, owner)),
                S::SharedBlocked => Ok(PageMeta::new(S::Shared, owner)),
                _ => Err(TransitionError::WrongState),
            }
        }

        O::Remove => {
            if owner.is_none() {
                return Err(TransitionError::WrongState);
            }
            if owner != requester {
                return Err(TransitionError::WrongOwner);
            }
            match state {
                S::ConfidentialBlocked | S::SharedBlocked => {
                    // Removal requires a per-TVM fence
                    // (`COVH.TvmFence`), not the global fence.
                    // `PageOwner` has no full handle; `transition` checks it.
                    match fence {
                        Some(ev) if ev.proof().domain().is_tvm() => {}
                        _ => return Err(TransitionError::NotFenced),
                    }
                    if matches!(state, S::ConfidentialBlocked) {
                        // Confidential pages hold guest data until scrubbed.
                        Ok(PageMeta::new(S::ConfidentialDirty, PageOwner::NONE))
                    } else {
                        // Shared pages return to the host directly, since
                        // `Reclaim` has no transition out of `Shared`.
                        Ok(PageMeta::new(S::NonConfidential, PageOwner::NONE))
                    }
                }
                _ => Err(TransitionError::WrongState),
            }
        }

        O::Reclaim => match state {
            S::NonConfidential | S::ConfidentialUnassigned => {
                Ok(PageMeta::new(S::NonConfidential, PageOwner::NONE))
            }
            // S:922-924: pages assigned to an active TVM, shared pages, and
            // `TsmPrivate` G-stage root/page-table pages (plus reserved or
            // corrupted pages) cannot be reclaimed. A converting page still
            // has TLB invalidation in progress (reclaiming races the fence),
            // and confidential pages must be scrubbed first (`S:593-597`).
            _ => Err(TransitionError::WrongState),
        },

        O::ReleaseTvm => {
            if owner.is_none() {
                return Err(TransitionError::WrongState);
            }
            if owner != requester {
                return Err(TransitionError::WrongOwner);
            }
            match state {
                S::ConfidentialMapped | S::ConfidentialBlocked | S::TsmPrivate => {
                    // Releasing TVM pages requires a per-TVM fence.
                    // `transition_strict` also checks `TvmStopPermit`.
                    match fence {
                        Some(ev) if ev.proof().domain().is_tvm() => {}
                        _ => return Err(TransitionError::NotFenced),
                    }
                    Ok(PageMeta::new(S::ConfidentialDirty, PageOwner::NONE))
                }
                S::Shared | S::SharedBlocked => {
                    match fence {
                        Some(ev) if ev.proof().domain().is_tvm() => {}
                        _ => return Err(TransitionError::NotFenced),
                    }
                    Ok(PageMeta::new(S::NonConfidential, PageOwner::NONE))
                }
                _ => Err(TransitionError::WrongState),
            }
        }
    }
}

/// Owner lookup assuming `TsmHandle == guest_id + 1`, matching [`PageOwner`].
/// Available only for tests and `internals` (permissive transitions); TSMs
/// must track ownership through [`crate::TvmRegistry`].
#[cfg(any(test, feature = "internals"))]
#[derive(Copy, Clone, Debug, Default)]
pub struct GuestIdOwnerMap;

#[cfg(any(test, feature = "internals"))]
impl GuestIdOwnerMap {
    /// Resolves `owner` to `TsmHandle::new(guest_id + 1)`, or `None` if
    /// `owner` is unowned.
    pub fn handle_for(owner: PageOwner) -> Option<TsmHandle> {
        let g = owner.guest_id()?;
        Some(TsmHandle::new(u64::from(g) + 1))
    }
}

mod epoch_store_seal {
    /// Seals [`super::PageEpochStore`] to the built-in stores.
    pub trait Sealed {}
}

#[cfg(feature = "internals")]
#[doc(hidden)]
pub use epoch_store_seal::Sealed as PageEpochStoreSeal;

/// Sidecar store binding physical pages to fence epochs.
///
/// [`PageMeta`] has no room for a 64-bit fence epoch. [`PageTable`] uses this
/// sidecar to bind pages to fence tickets.
///
/// This trait is sealed: only the built-in [`FixedPageEpochStore`] and
/// `HashedPageEpochStore` (with `hashed-epochs`) are supported, so a custom
/// store cannot hand `PageTable` stale tickets that skip a required fence.
pub trait PageEpochStore: epoch_store_seal::Sealed {
    /// Returns the conversion ticket recorded for `page`, if any.
    fn conversion_ticket(&self, page: HostPhysAddr) -> Option<ConversionTicket>;

    /// Returns the latest invalidation ticket recorded for `page`, if any.
    fn invalidation_ticket(&self, page: HostPhysAddr) -> Option<ConversionTicket>;

    /// Clears any epoch entry for `page` and frees its slot when `page`
    /// leaves `InTransition` or a blocked state (`CompleteConversion`,
    /// `Unblock`, `Remove`, `Reclaim`, `ReleaseTvm`).
    fn clear(&mut self, page: HostPhysAddr);

    /// Records a conversion ticket without evicting another page's entry.
    ///
    /// Returns `false` if the store is full, so [`PageTable::apply`] fails
    /// with [`TransitionError::NotTracked`] instead of stranding a converting
    /// page.
    #[must_use]
    fn try_record_conversion(&mut self, page: HostPhysAddr, ticket: ConversionTicket) -> bool;

    /// Records an invalidation ticket without evicting another page's entry.
    ///
    /// Returns `false` if the store is full.
    #[must_use]
    fn try_record_invalidation(&mut self, page: HostPhysAddr, ticket: ConversionTicket) -> bool;

    /// Number of additional distinct pages that `try_record_conversion` and
    /// `try_record_invalidation` are guaranteed to accept without eviction.
    ///
    /// [`PageTable::apply`] relies on this exact count to preflight epoch
    /// capacity before any hardware callback or state transition runs.
    fn available_slots(&self) -> usize;
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct PageEpochEntry {
    page: u64,
    occupied: bool,
    conversion: Option<ConversionTicket>,
    invalidation: Option<ConversionTicket>,
}

/// Fixed-capacity [`PageEpochStore`] without heap allocation. Insertions
/// beyond capacity `N` fail closed (`false` / `NotTracked`).
#[derive(Copy, Clone, Debug)]
pub struct FixedPageEpochStore<const N: usize> {
    entries: [PageEpochEntry; N],
    used: usize,
}

impl<const N: usize> Default for FixedPageEpochStore<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FixedPageEpochStore<N> {
    /// Creates an empty epoch store.
    ///
    /// Size `N` for the peak number of `InTransition` or blocked pages.
    /// Insertions beyond `N` fail closed (`NotTracked` in `PageTable::apply`).
    pub const fn new() -> Self {
        Self {
            entries: [PageEpochEntry {
                page: 0,
                occupied: false,
                conversion: None,
                invalidation: None,
            }; N],
            used: 0,
        }
    }

    fn index_of(&self, page: HostPhysAddr) -> Option<usize> {
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.occupied && entry.page == page.get() {
                return Some(idx);
            }
        }
        None
    }

    fn insert_without_evicting(&mut self, page: HostPhysAddr) -> Option<&mut PageEpochEntry> {
        let mut free = None;
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.occupied && entry.page == page.get() {
                return self.entries.get_mut(idx);
            }
            if !entry.occupied && free.is_none() {
                free = Some(idx);
            }
        }
        let entry = &mut self.entries[free?];
        self.used += 1;
        *entry = PageEpochEntry {
            page: page.get(),
            occupied: true,
            conversion: None,
            invalidation: None,
        };
        Some(entry)
    }
}

impl<const N: usize> epoch_store_seal::Sealed for FixedPageEpochStore<N> {}

impl<const N: usize> PageEpochStore for FixedPageEpochStore<N> {
    fn conversion_ticket(&self, page: HostPhysAddr) -> Option<ConversionTicket> {
        let idx = self.index_of(page)?;
        self.entries[idx].conversion
    }

    fn invalidation_ticket(&self, page: HostPhysAddr) -> Option<ConversionTicket> {
        let idx = self.index_of(page)?;
        self.entries[idx].invalidation
    }

    fn clear(&mut self, page: HostPhysAddr) {
        if let Some(idx) = self.index_of(page) {
            if self.entries[idx].occupied {
                self.used -= 1;
            }
            self.entries[idx] = PageEpochEntry {
                page: 0,
                occupied: false,
                conversion: None,
                invalidation: None,
            };
        }
    }

    fn try_record_conversion(&mut self, page: HostPhysAddr, ticket: ConversionTicket) -> bool {
        match self.insert_without_evicting(page) {
            Some(entry) => {
                entry.conversion = Some(ticket);
                true
            }
            None => false,
        }
    }

    fn try_record_invalidation(&mut self, page: HostPhysAddr, ticket: ConversionTicket) -> bool {
        match self.insert_without_evicting(page) {
            Some(entry) => {
                entry.invalidation = Some(ticket);
                true
            }
            None => false,
        }
    }

    fn available_slots(&self) -> usize {
        N - self.used
    }
}

/// Authorization inputs for `transition_strict`.
///
/// `op_ticket` is used by `Convert` and `Block`, `evidence` by
/// `CompleteConversion` and `Remove`, and `stop_permit` by `ReleaseTvm`.
#[cfg(any(test, feature = "internals"))]
#[derive(Copy, Clone, Debug, Default)]
pub struct TransitionAuth<'a> {
    /// Completed fence evidence paired with its starting ticket.
    pub evidence: Option<FenceEvidence>,
    /// Epoch ticket captured when `Convert` or `Block` began.
    pub op_ticket: Option<ConversionTicket>,
    /// Unforgeable post-stop teardown permit.
    pub stop_permit: Option<&'a TvmStopPermit>,
}

#[cfg(any(test, feature = "internals"))]
impl<'a> TransitionAuth<'a> {
    /// No credentials (attach / operations without fence evidence).
    pub const fn none() -> Self {
        Self {
            evidence: None,
            op_ticket: None,
            stop_permit: None,
        }
    }

    /// Authorization carrying completed fence `evidence`.
    pub const fn with_evidence(evidence: FenceEvidence) -> Self {
        Self {
            evidence: Some(evidence),
            op_ticket: None,
            stop_permit: None,
        }
    }

    /// Authorization carrying the operation's starting `ticket`.
    pub const fn with_ticket(ticket: ConversionTicket) -> Self {
        Self {
            evidence: None,
            op_ticket: Some(ticket),
            stop_permit: None,
        }
    }

    /// Authorization carrying a post-stop teardown `permit`.
    pub const fn with_permit(permit: &'a TvmStopPermit) -> Self {
        Self {
            evidence: None,
            op_ticket: None,
            stop_permit: Some(permit),
        }
    }
}

/// Owner-bound variant of `transition` with per-page epoch checks.
///
/// `Convert` and `Block` require `auth.op_ticket` at the current global or
/// per-TVM fence generation of `owners` and record it in `epochs`.
/// `CompleteConversion` checks `auth.evidence` against the conversion
/// ticket, the online harts of `owners`, and the latest global proof held
/// by `owners`; `Remove` requires the latest per-TVM proof held by
/// `owners` to come from a fence initiated after `Block`.
///
/// `ReleaseTvm` requires a [`crate::fence::TvmStopPermit`] for `requester`.
/// Epoch entries change after checks pass and are cleared when the page
/// leaves `InTransition` or a blocked state (`CompleteConversion`,
/// `Unblock`, `Remove`, `Reclaim`, `ReleaseTvm`).
///
/// Reclaiming a `NonConfidential` page is a no-op, and a
/// `ConfidentialUnassigned` page returns to `NonConfidential`; claimed,
/// `InTransition`, and unscrubbed `ConfidentialDirty` pages are refused.
#[cfg(any(test, feature = "internals"))]
pub fn transition_strict(
    meta: PageMeta,
    op: PageOp,
    requester: PageOwner,
    page: HostPhysAddr,
    auth: TransitionAuth<'_>,
    owners: &impl TvmState,
    epochs: &mut impl PageEpochStore,
) -> core::result::Result<PageMeta, TransitionError> {
    strict_transition(
        meta,
        op,
        requester,
        page,
        Auth {
            evidence: auth.evidence,
            op_ticket: auth.op_ticket,
            stop_permit: auth.stop_permit,
        },
        owners,
        epochs,
    )
}

#[derive(Copy, Clone, Default)]
struct Auth<'a> {
    evidence: Option<FenceEvidence>,
    op_ticket: Option<ConversionTicket>,
    stop_permit: Option<&'a TvmStopPermit>,
}

fn transition_bound(
    meta: PageMeta,
    op: PageOp,
    requester: PageOwner,
    fence: Option<FenceEvidence>,
    handle_for: &impl Fn(PageOwner) -> Option<TsmHandle>,
) -> core::result::Result<PageMeta, TransitionError> {
    let next = raw_transition(meta, op, requester, fence)?;
    let needs_owner = !matches!(
        op,
        PageOp::Convert | PageOp::CompleteConversion | PageOp::Scrub | PageOp::Reclaim
    );
    if needs_owner {
        let Some(tvm) = handle_for(requester) else {
            return Err(TransitionError::WrongOwner);
        };
        if matches!(op, PageOp::Remove | PageOp::ReleaseTvm) {
            let Some(ev) = fence else {
                return Err(TransitionError::NotFenced);
            };
            if ev.proof().domain() != FenceDomain::Tvm(tvm) {
                return Err(TransitionError::WrongFenceDomain);
            }
        }
    }
    Ok(next)
}

fn strict_transition(
    meta: PageMeta,
    op: PageOp,
    requester: PageOwner,
    page: HostPhysAddr,
    auth: Auth<'_>,
    owners: &impl TvmState,
    epochs: &mut impl PageEpochStore,
) -> core::result::Result<PageMeta, TransitionError> {
    let Auth {
        evidence,
        op_ticket,
        stop_permit,
    } = auth;
    if !page.is_aligned(PAGE_SIZE_4K) {
        return Err(TransitionError::Misaligned);
    }
    if meta.is_corrupted() {
        return Err(TransitionError::Corrupted);
    }

    // Return `WrongFenceDomain` if evidence has the wrong scope
    // (`Global` vs `Tvm`).
    if let Some(ev) = evidence {
        let domain = ev.proof().domain();
        match op {
            PageOp::CompleteConversion if !domain.is_global() => {
                return Err(TransitionError::WrongFenceDomain);
            }
            PageOp::Remove if !domain.is_tvm() => {
                return Err(TransitionError::WrongFenceDomain);
            }
            _ => {}
        }
    }

    let permit_evidence = stop_permit.map(|p| p.evidence());
    let base_evidence = match op {
        PageOp::ReleaseTvm => permit_evidence,
        _ => evidence,
    };

    let needs_owner = !matches!(
        op,
        PageOp::Convert | PageOp::CompleteConversion | PageOp::Scrub | PageOp::Reclaim
    );
    let tvm = if needs_owner {
        owners.handle_for(requester)
    } else {
        None
    };
    // A TVM locked in `Destroying` only releases its pages; no new mappings,
    // invalidations, or removals may start (`S:1198-1199`).
    if let Some(tvm) = tvm {
        if !matches!(op, PageOp::ReleaseTvm) && owners.is_destroying(tvm) {
            return Err(TransitionError::WrongState);
        }
        let finalized = owners.is_finalized(tvm);
        match op {
            // S:1294, S:1404-1405: measured pages and vCPU state pages are
            // added only before finalization (unlike page-table pages, S:1257).
            PageOp::AddMeasured | PageOp::AddVcpuState if finalized => {
                return Err(TransitionError::WrongState);
            }
            // S:1340, S:1374: zero and shared pages only after finalization.
            PageOp::AddZero | PageOp::AddShared if !finalized => {
                return Err(TransitionError::WrongState);
            }
            _ => {}
        }
    }

    // Check state and fence domain first, before mutating epoch state.
    let next = transition_bound(meta, op, requester, base_evidence, &|o| {
        owners.handle_for(o)
    })?;
    if needs_owner && tvm.is_none() {
        return Err(TransitionError::WrongOwner);
    }
    let tvm_fence = tvm.and_then(|tvm| owners.fence_state(tvm));
    let incarnation = tvm_fence.and_then(|fence| fence.incarnation());

    match op {
        PageOp::Convert => {
            let ticket = op_ticket.ok_or(TransitionError::NotFenced)?;
            if !ticket.domain().is_global() {
                return Err(TransitionError::WrongFenceDomain);
            }
            let generation = owners
                .global_fence()
                .ok_or(TransitionError::EpochMismatch)?
                .generation();
            if ticket.epoch() != generation {
                return Err(TransitionError::EpochMismatch);
            }
            if !epochs.try_record_conversion(page, ticket) {
                return Err(TransitionError::NotTracked);
            }
        }
        PageOp::CompleteConversion => {
            let ev = evidence.ok_or(TransitionError::NotFenced)?;
            if epochs.conversion_ticket(page) != Some(ev.ticket()) {
                return Err(TransitionError::EpochMismatch);
            }
            let online = owners
                .online_harts()
                .filter(|mask| !mask.is_empty())
                .ok_or(TransitionError::NotFenced)?;
            // The registry's own completed global fence must have reached
            // this proof's generation and covered every online hart. Checking
            // the registry proof (not only the caller's proof) also rejects
            // stray proofs that claim harts the registry never fenced.
            let fenced = owners
                .global_fence()
                .and_then(|fence| fence.completed_proof())
                .is_some_and(|p| {
                    p.generation() >= ev.proof().generation() && p.harts().covers(online)
                });
            if !fenced {
                return Err(TransitionError::EpochMismatch);
            }
            epochs.clear(page);
        }
        PageOp::Block => {
            let tvm = tvm.ok_or(TransitionError::WrongOwner)?;
            let ticket = op_ticket.ok_or(TransitionError::NotFenced)?;
            if ticket.domain() != FenceDomain::Tvm(tvm) {
                return Err(TransitionError::WrongFenceDomain);
            }
            if ticket.incarnation().is_none() || ticket.incarnation() != incarnation {
                return Err(TransitionError::EpochMismatch);
            }
            let generation = tvm_fence
                .ok_or(TransitionError::EpochMismatch)?
                .generation();
            if ticket.epoch() != generation {
                return Err(TransitionError::EpochMismatch);
            }
            if !epochs.try_record_invalidation(page, ticket) {
                return Err(TransitionError::NotTracked);
            }
        }
        PageOp::Remove => {
            let tvm = tvm.ok_or(TransitionError::WrongOwner)?;
            let ev = evidence.ok_or(TransitionError::NotFenced)?;
            if ev.proof().domain() != FenceDomain::Tvm(tvm)
                || ev.ticket().domain() != FenceDomain::Tvm(tvm)
            {
                return Err(TransitionError::WrongFenceDomain);
            }
            let inv = epochs
                .invalidation_ticket(page)
                .ok_or(TransitionError::EpochMismatch)?;
            // `Block` only records a ticket at the live generation `g`, so
            // any proof with `generation > g` must come from a fence
            // initiated after `Block`. Checking `tvm_fence's` completed proof
            // below is redundant on `apply's` path (`ev` comes from that fence)
            // but binds external `transition_strict` callers to the TVM's
            // current fence instance and generation.
            if inv.domain() != FenceDomain::Tvm(tvm)
                || ev.proof().incarnation().is_none()
                || ev.proof().incarnation() != incarnation
                || ev.ticket().incarnation() != incarnation
                || inv.incarnation() != incarnation
                || ev.ticket().epoch() < inv.epoch()
                || ev.proof().generation() <= inv.epoch()
                || !tvm_fence
                    .and_then(|fence| fence.completed_proof())
                    .is_some_and(|p| {
                        p.incarnation() == incarnation && p.generation() >= ev.proof().generation()
                    })
            {
                return Err(TransitionError::EpochMismatch);
            }
            epochs.clear(page);
        }
        PageOp::ReleaseTvm => {
            let tvm = tvm.ok_or(TransitionError::WrongOwner)?;
            let permit = stop_permit.ok_or(TransitionError::NotFenced)?;
            // Re-check the destroy gate so a permit from an earlier TVM
            // instance cannot release pages of a recycled `TsmHandle`.
            permit.verify(tvm, owners)?;
            epochs.clear(page);
        }
        PageOp::Unblock | PageOp::Reclaim => {
            epochs.clear(page);
        }
        _ => {}
    }

    Ok(next)
}

const _: () = assert!(size_of::<PageMeta>() == 1);

#[cfg(feature = "hashed-epochs")]
#[derive(Copy, Clone, Debug, Default)]
struct HashedEpochEntry {
    page: u64,
    // 0 = empty, 1 = occupied. Deletion backshifts the probe cluster so
    // tombstones never accumulate across repeated insert/clear cycles.
    state: u8,
    conversion: Option<ConversionTicket>,
    invalidation: Option<ConversionTicket>,
}

/// Open-addressed [`PageEpochStore`] without heap allocation, with `O(1)`
/// average lookup for large RAM ranges.
///
/// Choose a power-of-two `N` above the peak number of `InTransition` or
/// blocked pages; `try_record_*` returns `false` if full.
#[cfg(feature = "hashed-epochs")]
pub struct HashedPageEpochStore<const N: usize> {
    entries: [HashedEpochEntry; N],
    mask: usize,
    used: usize,
}

#[cfg(feature = "hashed-epochs")]
impl<const N: usize> Default for HashedPageEpochStore<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "hashed-epochs")]
impl<const N: usize> HashedPageEpochStore<N> {
    /// Creates an empty hashed epoch store.
    pub const fn new() -> Self {
        Self {
            entries: [HashedEpochEntry {
                page: 0,
                state: 0,
                conversion: None,
                invalidation: None,
            }; N],
            mask: N.saturating_sub(1),
            used: 0,
        }
    }

    #[inline]
    fn start(&self, page: HostPhysAddr) -> usize {
        if N <= 1 {
            return 0;
        }
        // Multiplicative hashing mixes page-number strides into the high
        // bits of the 64-bit product; the low bits keep the input stride.
        let h = (page.get() >> 12).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        if N.is_power_of_two() {
            let shift = 64 - N.trailing_zeros();
            (h >> shift) as usize & self.mask
        } else {
            ((u128::from(h) * N as u128) >> 64) as usize
        }
    }

    #[inline]
    fn step(&self, idx: usize) -> usize {
        if N.is_power_of_two() {
            (idx + 1) & self.mask
        } else {
            (idx + 1) % N
        }
    }

    #[inline]
    fn cyclic_dist(&self, from: usize, to: usize) -> usize {
        if N.is_power_of_two() {
            to.wrapping_sub(from) & self.mask
        } else if to >= from {
            to - from
        } else {
            N - (from - to)
        }
    }

    /// Returns the longest probe distance of any occupied slot from its home
    /// slot, or `0` when the store is empty.
    #[cfg(any(test, feature = "internals"))]
    pub fn max_probe_length(&self) -> usize {
        let mut longest = 0;
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.state == 1 {
                let home = self.start(HostPhysAddr::new(entry.page));
                longest = longest.max(self.cyclic_dist(home, idx));
            }
        }
        longest
    }

    fn find_index(&self, page: HostPhysAddr) -> Option<usize> {
        if N == 0 {
            return None;
        }
        let mut idx = self.start(page);
        for _ in 0..N {
            let entry = &self.entries[idx];
            match entry.state {
                0 => return None,
                1 if entry.page == page.get() => return Some(idx),
                _ => idx = self.step(idx),
            }
        }
        None
    }

    fn insert_index(&mut self, page: HostPhysAddr) -> Option<usize> {
        if N == 0 {
            return None;
        }
        let mut idx = self.start(page);
        for _ in 0..N {
            let entry = &self.entries[idx];
            match entry.state {
                0 => {
                    self.entries[idx].page = page.get();
                    self.entries[idx].state = 1;
                    self.used += 1;
                    return Some(idx);
                }
                1 if entry.page == page.get() => return Some(idx),
                _ => idx = self.step(idx),
            }
        }
        None
    }

    fn remove_index(&mut self, idx: usize) {
        // Backshift later entries in this probe cluster whose home slot
        // probes through the hole, leaving a truly empty slot.
        let mut hole = idx;
        let mut probe = self.step(idx);
        for _ in 0..N {
            if probe == idx || self.entries[probe].state == 0 {
                break;
            }
            let home = self.start(HostPhysAddr::new(self.entries[probe].page));
            if self.cyclic_dist(home, hole) < self.cyclic_dist(home, probe) {
                self.entries[hole] = self.entries[probe];
                hole = probe;
            }
            probe = self.step(probe);
        }
        self.entries[hole] = HashedEpochEntry::default();
        self.used -= 1;
    }
}

#[cfg(feature = "hashed-epochs")]
impl<const N: usize> epoch_store_seal::Sealed for HashedPageEpochStore<N> {}

#[cfg(feature = "hashed-epochs")]
impl<const N: usize> PageEpochStore for HashedPageEpochStore<N> {
    fn conversion_ticket(&self, page: HostPhysAddr) -> Option<ConversionTicket> {
        match self.find_index(page) {
            Some(idx) => self.entries[idx].conversion,
            None => None,
        }
    }

    fn invalidation_ticket(&self, page: HostPhysAddr) -> Option<ConversionTicket> {
        match self.find_index(page) {
            Some(idx) => self.entries[idx].invalidation,
            None => None,
        }
    }

    fn clear(&mut self, page: HostPhysAddr) {
        if let Some(idx) = self.find_index(page) {
            self.remove_index(idx);
        }
    }

    fn try_record_conversion(&mut self, page: HostPhysAddr, ticket: ConversionTicket) -> bool {
        match self.insert_index(page) {
            Some(idx) => {
                self.entries[idx].conversion = Some(ticket);
                true
            }
            None => false,
        }
    }

    fn try_record_invalidation(&mut self, page: HostPhysAddr, ticket: ConversionTicket) -> bool {
        match self.insert_index(page) {
            Some(idx) => {
                self.entries[idx].invalidation = Some(ticket);
                true
            }
            None => false,
        }
    }

    fn available_slots(&self) -> usize {
        N - self.used
    }
}

#[derive(Copy, Clone)]
struct Requester {
    tvm: Option<TsmHandle>,
    owner: PageOwner,
}

/// Read-only view of a [`PageEpochStore`] for the validation pass of
/// [`PageTable::apply`]. Ticket reads see the live store; writes do nothing.
struct DryRun<'a, E>(&'a E);

impl<E> epoch_store_seal::Sealed for DryRun<'_, E> {}

impl<E: PageEpochStore> PageEpochStore for DryRun<'_, E> {
    fn clear(&mut self, _page: HostPhysAddr) {}

    fn available_slots(&self) -> usize {
        self.0.available_slots()
    }

    fn conversion_ticket(&self, page: HostPhysAddr) -> Option<ConversionTicket> {
        self.0.conversion_ticket(page)
    }

    fn invalidation_ticket(&self, page: HostPhysAddr) -> Option<ConversionTicket> {
        self.0.invalidation_ticket(page)
    }

    fn try_record_conversion(&mut self, _page: HostPhysAddr, _ticket: ConversionTicket) -> bool {
        true
    }

    fn try_record_invalidation(&mut self, _page: HostPhysAddr, _ticket: ConversionTicket) -> bool {
        true
    }
}

const fn op_records_epoch(op: PageOp) -> bool {
    matches!(op, PageOp::Convert | PageOp::Block)
}

const fn op_clears_epoch(op: PageOp) -> bool {
    matches!(
        op,
        PageOp::CompleteConversion
            | PageOp::Unblock
            | PageOp::Remove
            | PageOp::ReleaseTvm
            | PageOp::Reclaim
    )
}

/// Single owner of the TVM registry, page epoch store, and page metadata
/// table covering 4 KiB pages starting at `base`.
///
/// Every page change goes through [`Self::apply`], which derives each
/// page's metadata index, owner nibble, and fence ticket or proof from this
/// one value. Callers cannot pair one page's address with another page's
/// metadata byte, nor skip the leftover-page scan in [`Self::remove`] or
/// [`Self::rollback_create`].
///
/// Hold the lock guarding this value for each `apply`,
/// `bind_interrupt_file`, `remove`, or `rollback_create` call.
/// [`Self::apply`] drives the paired host/device
/// access and G-stage mapping changes through [`PageHardware`] under the
/// same borrow. Release the lock while waiting for other harts to
/// acknowledge fences.
#[derive(Debug)]
pub struct PageTable<'a, const TVMS: usize, E: PageEpochStore> {
    registry: TvmRegistry<TVMS>,
    epochs: E,
    table: &'a mut [u8],
    base: HostPhysAddr,
    /// Registered IMSIC interrupt-file window as a `(start_idx, end_idx)`
    /// page-index pair; `(0, 0)` means no window is registered.
    #[cfg(feature = "covi")]
    interrupt_files: (u32, u32),
}

impl<'a, const TVMS: usize, E: PageEpochStore> PageTable<'a, TVMS, E> {
    /// Creates a page table over `table`, where byte `i` describes the
    /// 4 KiB page at `base + i * 4096`.
    ///
    /// Returns [`Error::InvalidParam`] if `base` is not 4 KiB-aligned or the
    /// covered address window overflows `u64`.
    pub fn new(
        registry: TvmRegistry<TVMS>,
        base: HostPhysAddr,
        table: &'a mut [u8],
        epochs: E,
    ) -> Result<Self> {
        if !base.is_aligned(PAGE_SIZE_4K)
            || (table.len() as u64)
                .checked_mul(PAGE_SIZE_4K)
                .and_then(|span| base.get().checked_add(span))
                .is_none()
        {
            return Err(Error::InvalidParam);
        }
        Ok(Self {
            registry,
            epochs,
            table,
            base,
            #[cfg(feature = "covi")]
            interrupt_files: (0, 0),
        })
    }

    /// Borrows the TVM registry.
    pub const fn registry(&self) -> &TvmRegistry<TVMS> {
        &self.registry
    }

    /// Mutably borrows the TVM registry for TVM lifecycle and fence calls.
    pub const fn registry_mut(&mut self) -> &mut TvmRegistry<TVMS> {
        &mut self.registry
    }

    /// Borrows the page epoch store.
    pub const fn epochs(&self) -> &E {
        &self.epochs
    }

    /// Reads the metadata of the 4 KiB page at `addr`, if tracked.
    pub fn meta(&self, addr: HostPhysAddr) -> Option<PageMeta> {
        let span = self.indices(addr, 1).ok()?;
        Some(PageMeta::from_byte(self.table[span.start]))
    }

    /// Runs `copy` if every page of `[addr, addr + len)` is host RAM.
    ///
    /// Keeps `self` borrowed across the check and the copy, so no page in
    /// the range can become confidential or shared before `copy` returns.
    /// Returns [`Error::InvalidAddress`] without calling `copy` otherwise.
    /// An empty range needs no pages.
    pub fn access_host(&self, addr: HostPhysAddr, len: usize, copy: impl FnOnce()) -> Result<()> {
        if !self.is_host_ram(addr, len) {
            return Err(Error::InvalidAddress);
        }
        copy();
        Ok(())
    }

    fn is_host_ram(&self, addr: HostPhysAddr, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        let offset = addr.get() % PAGE_SIZE_4K;
        let Some(end) = len.checked_add(offset as usize) else {
            return false;
        };
        let first = HostPhysAddr::new(addr.get() - offset);
        self.indices(first, end.div_ceil(PAGE_SIZE_4K as usize))
            .is_ok_and(|span| {
                span.into_iter()
                    .all(|index| self.check_host_page(index).is_ok())
            })
    }

    /// Marks `count` pristine `NonConfidential` pages starting at `addr` as
    /// [`PageState::Reserved`] for non-host-RAM pages: TSM,
    /// RDSM, and other supervisor-domain memory, memory-map holes, MMIO and
    /// device registers, or S-level IMSIC interrupt files (`[D6]`).
    ///
    /// Call this at boot before any conversion or TVM starts. Reserved pages
    /// refuse every [`PageOp`] and `bind_interrupt_file`. Changes
    /// nothing and returns an error if `addr` is misaligned, the range leaves
    /// the tracked window, or any page in the range is corrupt or no longer
    /// unowned `NonConfidential`.
    pub fn reserve(
        &mut self,
        addr: HostPhysAddr,
        count: usize,
    ) -> core::result::Result<(), TransitionError> {
        let span = self.indices(addr, count)?;
        for index in span.clone() {
            let meta = PageMeta::from_byte(self.table[index]);
            if meta.is_corrupted() {
                return Err(TransitionError::Corrupted);
            }
            if meta.state() != PageState::NonConfidential {
                return Err(TransitionError::WrongState);
            }
        }
        let reserved = PageMeta::new(PageState::Reserved, PageOwner::NONE).to_byte();
        for index in span {
            self.table[index] = reserved;
        }
        Ok(())
    }

    /// Registers one contiguous window of `count` 4 KiB IMSIC
    /// interrupt-file pages starting at `addr` at boot, before any
    /// conversion or TVM starts (`covi`).
    ///
    /// One window can cover the guest interrupt files of every hart.
    /// Reserve each hart's S-level interrupt file with [`Self::reserve`]
    /// (`[D6]`) so it stays [`PageState::Reserved`] and can never be converted
    /// or bound. Each page must lie in the tracked window and currently be
    /// unowned [`PageState::NonConfidential`] or [`PageState::Reserved`];
    /// [`Self::is_interrupt_file`] keeps RAM allocation operations off the
    /// window.
    ///
    /// Changes nothing and returns an error if `addr` is misaligned, the
    /// range leaves the tracked window, a window is already registered,
    /// exceeds index capacity, or any page in the range is corrupt or no
    /// longer unowned `NonConfidential`/`Reserved`.
    #[cfg(feature = "covi")]
    pub fn interrupt_files(
        &mut self,
        addr: HostPhysAddr,
        count: usize,
    ) -> core::result::Result<(), TransitionError> {
        let span = self.indices(addr, count)?;
        if span.is_empty() {
            return Ok(());
        }
        let end = u32::try_from(span.end).map_err(|_| TransitionError::Overflow)?;
        let start = u32::try_from(span.start).map_err(|_| TransitionError::Overflow)?;
        let (s, e) = self.interrupt_files;
        if s != e {
            return Err(TransitionError::OverlappingRanges);
        }
        for index in span.clone() {
            let meta = PageMeta::from_byte(self.table[index]);
            if meta.is_corrupted() {
                return Err(TransitionError::Corrupted);
            }
            if !matches!(
                meta.state(),
                PageState::NonConfidential | PageState::Reserved
            ) {
                return Err(TransitionError::WrongState);
            }
        }
        self.interrupt_files = (start, end);
        Ok(())
    }

    /// Returns `true` if the 4 KiB page at `addr` lies in the window
    /// registered via [`Self::interrupt_files`] (`covi`).
    #[cfg(feature = "covi")]
    pub fn is_interrupt_file(&self, addr: HostPhysAddr) -> bool {
        let Ok(span) = self.indices(addr, 1) else {
            return false;
        };
        let (start, end) = self.interrupt_files;
        (start as usize) <= span.start && span.start < end as usize
    }

    /// Assigns a converted, scrubbed interrupt file at `file` to `tvm` at
    /// its guest interrupt-file address `gpa` (`covi`), driving
    /// [`PageHardware::map_page`] with [`PageKind::InterruptFile`] under the
    /// same `&mut self` borrow.
    ///
    /// `tvm` must be finalized (so its vCPU interrupt addresses can no
    /// longer change), and `file` must be 4 KiB-aligned, registered via
    /// [`Self::interrupt_files`], and currently unowned
    /// [`PageState::ConfidentialUnassigned`] (after `Convert`,
    /// `CompleteConversion`, and `Scrub`, whose `zero_page` callback resets
    /// the IMSIC state). `Reserved` pages, such as S-level interrupt files
    /// reserved at boot (`[D6]`), are refused. On success the page becomes
    /// [`PageState::ConfidentialMapped`] owned by `tvm`, so it cannot be
    /// bound to another TVM or reclaimed until unbound (`Block`, per-TVM
    /// fence, `Remove`) or released at TVM teardown (`ReleaseTvm`), then
    /// scrubbed and reclaimed. If `map_page` fails, the page stays
    /// `ConfidentialUnassigned` and unowned. RAM allocation operations
    /// refuse registered interrupt files; use this method instead.
    #[cfg(feature = "covi")]
    pub fn bind_interrupt_file(
        &mut self,
        hw: &mut impl PageHardware,
        tvm: TsmHandle,
        file: HostPhysAddr,
        gpa: GuestPhysAddr,
    ) -> core::result::Result<(), TransitionError> {
        if !gpa.is_aligned(PAGE_SIZE_4K) {
            return Err(TransitionError::Misaligned);
        }
        gpa.get()
            .checked_add(PAGE_SIZE_4K)
            .ok_or(TransitionError::Overflow)?;
        let span = self.indices(file, 1)?;
        if !self.is_interrupt_file(file) {
            return Err(TransitionError::WrongState);
        }
        let owner = self
            .registry
            .owner_for(tvm)
            .ok_or(TransitionError::WrongOwner)?;
        if TvmState::is_destroying(&self.registry, tvm) || !self.registry.is_finalized(tvm) {
            return Err(TransitionError::WrongState);
        }
        let index = span.start;
        let meta = PageMeta::from_byte(self.table[index]);
        if meta.is_corrupted() {
            return Err(TransitionError::Corrupted);
        }
        if !meta.owner().is_none() && meta.owner() != owner {
            return Err(TransitionError::WrongOwner);
        }
        if meta.state() != PageState::ConfidentialUnassigned {
            return Err(TransitionError::WrongState);
        }
        hw.map_page(tvm, PageOp::AddZero, PageKind::InterruptFile, file, gpa)
            .map_err(TransitionError::Hardware)?;
        self.table[index] = PageMeta::new(PageState::ConfidentialMapped, owner).to_byte();
        Ok(())
    }

    fn page_kind(&self, index: usize) -> PageKind {
        #[cfg(feature = "covi")]
        if self.is_interrupt_file(self.address(index)) {
            return PageKind::InterruptFile;
        }
        let state = PageMeta::from_byte(self.table[index]).state();
        if matches!(state, PageState::Shared | PageState::SharedBlocked) {
            PageKind::Shared
        } else {
            PageKind::Confidential
        }
    }

    /// Applies `changes` for `tvm`, driving [`PageHardware`] callbacks
    /// under the same `&mut self` borrow.
    ///
    /// Ranges must not overlap, and no `AddMeasured` source range may
    /// overlap another range in the same batch. Pass 1 checks bounds,
    /// alignment, state, owner, fence evidence, `AddMeasured` source pages
    /// (which must be tracked `NonConfidential` or `Shared` pages), and
    /// exact epoch capacity (including slots freed by other ranges in the
    /// same call) without mutating metadata, epochs, or hardware. If
    /// Pass 1 fails, nothing changes.
    ///
    /// Pass 2 runs ranges that free an epoch slot (`CompleteConversion`,
    /// `Unblock`, `Remove`, `Reclaim`, `ReleaseTvm`) first, then the
    /// remaining ranges in caller order. Within each range it takes one
    /// page at a time: the [`PageHardware`] callback first, then the state
    /// transition and epoch update. If a callback fails, `apply` stops
    /// there: earlier pages are committed, that page and all later ones have
    /// not been processed, and every page still matches its G-stage entry.
    /// Range-level host-access calls and `AddMeasured` behave differently:
    ///
    /// - `AddMeasured`: if `copy_and_measure` or `map_page` fails on a
    ///   page, that page may hold host data and the measurement may cover
    ///   pages the TVM does not own. The page becomes `ConfidentialDirty`
    ///   (unowned) and `apply` calls [`TvmRegistry::begin_destroy`], so the
    ///   TVM can only be torn down, never finalized or entered.
    /// - `Convert` calls `remove_host_access` once before the first page
    ///   of its range; if it fails, that range does not start and its
    ///   pages keep their previous state.
    /// - `Reclaim` calls `restore_host_access` once after every page of
    ///   its range has committed. If `restore_host_access` fails, the
    ///   pages remain committed as `NonConfidential` (they are not rolled
    ///   back), but host access stays blocked until a retry of `Reclaim`
    ///   succeeds.
    ///
    /// Applies ranges against the TVM resolved through [`TvmRegistry`]
    /// (unregistered handles and cross-TVM fences are rejected). `Convert`
    /// and `Block` record a global or per-TVM fence ticket in the epoch
    /// store; `CompleteConversion` and `Remove` require a newer completed
    /// proof covering all registered online harts (global) or the TVM's
    /// harts (per-TVM), and `register_hart` / `ack_local_fence` call
    /// [`PageHardware::refresh_hart`] before recording hart state.
    pub fn apply(
        &mut self,
        hw: &mut impl PageHardware,
        tvm: Option<TsmHandle>,
        changes: &[PageChange],
        permit: Option<&TvmStopPermit>,
    ) -> core::result::Result<(), TransitionError> {
        let req = Requester {
            tvm,
            owner: match tvm {
                Some(handle) => self
                    .registry
                    .owner_for(handle)
                    .ok_or(TransitionError::WrongOwner)?,
                None => PageOwner::NONE,
            },
        };
        let mut added = 0usize;
        let mut freed = 0usize;
        for (i, change) in changes.iter().enumerate() {
            let span = self.indices(change.addr, change.count)?;
            for other in &changes[..i] {
                let prev = self.indices(other.addr, other.count)?;
                if span.start < prev.end && prev.start < span.end {
                    return Err(TransitionError::OverlappingRanges);
                }
            }
            if let Some(src_addr) = change.src {
                // An AddMeasured source must stay NonConfidential or Shared
                // until copy_and_measure reads it, so no other range in the
                // same batch may transition it.
                let src = self.indices(src_addr, change.count)?;
                for (j, other) in changes.iter().enumerate() {
                    if j == i {
                        continue;
                    }
                    let dst = self.indices(other.addr, other.count)?;
                    if src.start < dst.end && dst.start < src.end {
                        return Err(TransitionError::OverlappingRanges);
                    }
                }
            }
            if !span.is_empty() {
                #[cfg(feature = "covi")]
                if matches!(
                    change.op,
                    PageOp::AddZero
                        | PageOp::AddMeasured
                        | PageOp::AddShared
                        | PageOp::AddPageTable
                        | PageOp::AddTvmState
                        | PageOp::AddVcpuState
                ) && span
                    .clone()
                    .any(|index| self.is_interrupt_file(self.address(index)))
                {
                    return Err(TransitionError::WrongState);
                }
                Self::validate_change(change, span.len())?;
                self.validate_measured_source(change, span.len())?;
            }
            for index in span {
                let page = self.address(index);
                Self::step(
                    &self.registry,
                    req,
                    change.op,
                    page,
                    self.table[index],
                    permit,
                    &mut DryRun(&self.epochs),
                )?;
                let occupied = self.epochs.conversion_ticket(page).is_some()
                    || self.epochs.invalidation_ticket(page).is_some();
                match (
                    op_records_epoch(change.op),
                    op_clears_epoch(change.op),
                    occupied,
                ) {
                    (true, _, false) => added += 1,
                    (false, true, true) => freed += 1,
                    _ => {}
                }
            }
        }
        if added > self.epochs.available_slots().saturating_add(freed) {
            return Err(TransitionError::NotTracked);
        }

        // Ranges are disjoint and no transition mutates the registry, so
        // every page's preconditions here match pass 1. Clearing ranges run
        // first so their freed epoch slots are available to recording ones.
        // A step failure here means the `PageEpochStore` capacity contract
        // was violated, so trap instead of returning `Err`.
        for clears in [true, false] {
            for change in changes {
                if op_clears_epoch(change.op) != clears {
                    continue;
                }
                let span = self.indices(change.addr, change.count)?;
                if span.is_empty() {
                    continue;
                }
                if change.op == PageOp::Convert {
                    let len = (span.len() as u64) * PAGE_SIZE_4K;
                    hw.remove_host_access(change.addr, len)
                        .map_err(TransitionError::Hardware)?;
                }
                for (offset, index) in span.clone().enumerate() {
                    if let Err(err) = self.page_hw(hw, req, change, index, offset) {
                        if change.op == PageOp::AddMeasured {
                            // copy_and_measure may already have copied host
                            // data or extended the TVM measurement.
                            self.table[index] =
                                PageMeta::new(PageState::ConfidentialDirty, PageOwner::NONE)
                                    .to_byte();
                            if let Some(handle) = req.tvm {
                                let res = self.registry.begin_destroy(handle);
                                debug_assert!(res.is_ok());
                            }
                        }
                        return Err(err);
                    }
                    let page = self.address(index);
                    let next = Self::step(
                        &self.registry,
                        req,
                        change.op,
                        page,
                        self.table[index],
                        permit,
                        &mut self.epochs,
                    )
                    .expect("preconditions and epoch capacity checked in pass 1");
                    self.table[index] = next.to_byte();
                }
                if change.op == PageOp::Reclaim {
                    let len = (span.len() as u64) * PAGE_SIZE_4K;
                    hw.restore_host_access(change.addr, len)
                        .map_err(TransitionError::Hardware)?;
                }
            }
        }
        Ok(())
    }

    fn validate_change(
        change: &PageChange,
        count: usize,
    ) -> core::result::Result<(), TransitionError> {
        let len = (count as u64)
            .checked_mul(PAGE_SIZE_4K)
            .ok_or(TransitionError::Overflow)?;
        if change.op == PageOp::AddMeasured {
            let src = change
                .src
                .ok_or(TransitionError::Hardware(Error::InvalidParam))?;
            if !src.is_aligned(PAGE_SIZE_4K) {
                return Err(TransitionError::Misaligned);
            }
            src.get()
                .checked_add(len)
                .ok_or(TransitionError::Overflow)?;
        }
        if matches!(
            change.op,
            PageOp::AddZero
                | PageOp::AddMeasured
                | PageOp::AddShared
                | PageOp::Unblock
                | PageOp::Block
                | PageOp::Remove
        ) {
            if !change.gpa.is_aligned(PAGE_SIZE_4K) {
                return Err(TransitionError::Misaligned);
            }
            change
                .gpa
                .get()
                .checked_add(len)
                .ok_or(TransitionError::Overflow)?;
        }
        Ok(())
    }

    fn validate_measured_source(
        &self,
        change: &PageChange,
        count: usize,
    ) -> core::result::Result<(), TransitionError> {
        if change.op != PageOp::AddMeasured {
            return Ok(());
        }
        let src = change
            .src
            .ok_or(TransitionError::Hardware(Error::InvalidParam))?;
        for index in self.indices(src, count)? {
            match self.check_host_page(index) {
                Ok(()) => {}
                // A measured source may also be a non-confidential page
                // currently shared with a TVM.
                Err(TransitionError::WrongState)
                    if PageMeta::from_byte(self.table[index]).state() == PageState::Shared => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    fn check_host_page(&self, index: usize) -> core::result::Result<(), TransitionError> {
        #[cfg(feature = "covi")]
        if self.is_interrupt_file(self.address(index)) {
            return Err(TransitionError::WrongState);
        }
        let meta = PageMeta::from_byte(self.table[index]);
        if meta.is_corrupted() {
            return Err(TransitionError::Corrupted);
        }
        if meta.state() != PageState::NonConfidential {
            return Err(TransitionError::WrongState);
        }
        Ok(())
    }

    fn page_hw(
        &self,
        hw: &mut impl PageHardware,
        req: Requester,
        change: &PageChange,
        index: usize,
        offset: usize,
    ) -> core::result::Result<(), TransitionError> {
        let addr = self.address(index);
        let step = (offset as u64) * PAGE_SIZE_4K;
        match change.op {
            PageOp::Scrub => hw
                .zero_page(addr, self.page_kind(index))
                .map_err(TransitionError::Hardware),
            PageOp::AddMeasured => {
                let tvm = req.tvm.ok_or(TransitionError::WrongOwner)?;
                let src = change
                    .src
                    .ok_or(TransitionError::Hardware(Error::InvalidParam))?;
                let src_page = HostPhysAddr::new(src.get() + step);
                let gpa = GuestPhysAddr::new(change.gpa.get() + step);
                hw.copy_and_measure(tvm, src_page, addr, gpa)
                    .map_err(TransitionError::Hardware)?;
                hw.map_page(tvm, change.op, self.page_kind(index), addr, gpa)
                    .map_err(TransitionError::Hardware)
            }
            PageOp::AddZero | PageOp::AddShared | PageOp::Unblock => {
                let tvm = req.tvm.ok_or(TransitionError::WrongOwner)?;
                let gpa = GuestPhysAddr::new(change.gpa.get() + step);
                // Before step commits AddShared, the byte is NonConfidential.
                let kind = if change.op == PageOp::AddShared {
                    PageKind::Shared
                } else {
                    self.page_kind(index)
                };
                hw.map_page(tvm, change.op, kind, addr, gpa)
                    .map_err(TransitionError::Hardware)
            }
            PageOp::Block | PageOp::Remove => {
                let tvm = req.tvm.ok_or(TransitionError::WrongOwner)?;
                let gpa = GuestPhysAddr::new(change.gpa.get() + step);
                hw.unmap_page(tvm, change.op, self.page_kind(index), addr, gpa)
                    .map_err(TransitionError::Hardware)
            }
            _ => Ok(()),
        }
    }

    /// Removes a destroyed TVM after verifying `permit` and scanning the
    /// whole metadata table for leftover pages owned by its slot.
    ///
    /// Returns [`Error::InvalidState`] while any byte in the table still
    /// carries the slot's [`PageOwner`] nibble (even if corrupted).
    pub fn remove(&mut self, tvm: TsmHandle, permit: &TvmStopPermit) -> Result<()> {
        self.registry.remove(tvm, permit, self.table)
    }

    /// Rolls back a TVM slot whose initialization failed, after scanning
    /// the whole metadata table for leftover pages owned by its slot.
    pub fn rollback_create(&mut self, tvm: TsmHandle) -> Result<()> {
        self.registry.rollback_create(tvm, self.table)
    }

    fn step(
        registry: &TvmRegistry<TVMS>,
        req: Requester,
        op: PageOp,
        page: HostPhysAddr,
        byte: u8,
        permit: Option<&TvmStopPermit>,
        epochs: &mut impl PageEpochStore,
    ) -> core::result::Result<PageMeta, TransitionError> {
        use TransitionError::*;
        let Requester { tvm, owner } = req;
        let tvm_fence = || tvm.and_then(|h| registry.fence_state(h)).ok_or(WrongOwner);
        let evidence = |ticket: Option<ConversionTicket>, fence: &FenceState| {
            let (ticket, proof) = ticket.zip(fence.completed_proof()).ok_or(NotFenced)?;
            FenceEvidence::new(ticket, proof)
                .map(Some)
                .map_err(|_| EpochMismatch)
        };
        let (ev, ticket) = match op {
            PageOp::Convert => (None, Some(registry.global_fence().current_ticket())),
            PageOp::Block => (None, Some(tvm_fence()?.current_ticket())),
            PageOp::CompleteConversion => (
                evidence(epochs.conversion_ticket(page), registry.global_fence())?,
                None,
            ),
            PageOp::Remove => (
                evidence(epochs.invalidation_ticket(page), tvm_fence()?)?,
                None,
            ),
            _ => (None, None),
        };
        strict_transition(
            PageMeta::from_byte(byte),
            op,
            owner,
            page,
            Auth {
                evidence: ev,
                op_ticket: ticket,
                stop_permit: permit,
            },
            registry,
            epochs,
        )
    }

    fn indices(
        &self,
        first: HostPhysAddr,
        count: usize,
    ) -> core::result::Result<Range<usize>, TransitionError> {
        if !first.is_aligned(PAGE_SIZE_4K) {
            return Err(TransitionError::Misaligned);
        }
        let offset = first
            .get()
            .checked_sub(self.base.get())
            .ok_or(TransitionError::NotTracked)?;
        let start =
            usize::try_from(offset / PAGE_SIZE_4K).map_err(|_| TransitionError::NotTracked)?;
        let end = start
            .checked_add(count)
            .filter(|&end| end <= self.table.len())
            .ok_or(TransitionError::NotTracked)?;
        Ok(start..end)
    }

    fn address(&self, index: usize) -> HostPhysAddr {
        HostPhysAddr::new(self.base.get() + (index as u64) * PAGE_SIZE_4K)
    }
}
