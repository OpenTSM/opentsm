//! Fixed-capacity TVM registry for handles, page owners, fence states,
//! running harts, and teardown state.
//!
//! [`TvmRegistry`] implements [`TvmState`] in one table (`N <= 15`, limited
//! by the 4-bit [`PageOwner`] nibble) to keep TVM state consistent, and is
//! the single source of truth for vCPU entry: [`TvmRegistry::enter`]
//! refuses entry while the TVM is `Destroying`, its per-TVM [`FenceState`]
//! has a fence pending, the hart is occupied, or the vCPU is already active
//! on another hart.

use crate::abi::{Error, Result, TsmHandle, VcpuId};
use crate::fence::{FenceState, HartMask, MAX_HARTS, TvmState, TvmStopPermit, begin_tvm_stop};
use crate::pages::{PageMeta, PageOwner};
use crate::platform::PageHardware;

// Kani proofs bound the machine to three harts so active-vCPU tracking fits
// in CI memory; production builds track all `MAX_HARTS` harts.
#[cfg(kani)]
const TRACKED_HARTS: usize = 3;
#[cfg(not(kani))]
const TRACKED_HARTS: usize = MAX_HARTS as usize;

#[derive(Debug)]
struct TvmSlot {
    handle: TsmHandle,
    owner: PageOwner,
    destroying: bool,
    finalized: bool,
    running_harts: HartMask,
    fence: FenceState,
}

/// Fixed-capacity registry of live and destroying TVMs, their fence states,
/// and the platform's global conversion fence.
#[derive(Debug)]
pub struct TvmRegistry<const N: usize> {
    slots: [Option<TvmSlot>; N],
    global_fence: FenceState,
    online_harts: HartMask,
    hart_vcpus: [Option<(PageOwner, VcpuId)>; TRACKED_HARTS],
    // Monotonic across all slots, so a reused slot or handle never repeats
    // an incarnation seen by an older ticket, proof, or permit.
    next_incarnation: u64,
}

impl<const N: usize> Default for TvmRegistry<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> TvmRegistry<N> {
    /// Creates an empty registry.
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; N],
            global_fence: FenceState::global_idle(),
            online_harts: HartMask::EMPTY,
            hart_vcpus: [None; TRACKED_HARTS],
            next_incarnation: 1,
        }
    }

    fn find(&self, handle: TsmHandle) -> Option<usize> {
        for (idx, slot) in self.slots.iter().enumerate() {
            let Some(s) = slot else {
                continue;
            };
            if s.handle == handle {
                return Some(idx);
            }
        }
        None
    }

    fn owner_in_use(&self, owner: PageOwner) -> bool {
        self.slots.iter().flatten().any(|slot| slot.owner == owner)
    }

    /// Registers a new TVM `handle` and assigns a free [`PageOwner`] nibble
    /// (`guest_id` `0..=14`).
    ///
    /// Returns `None` if `handle` is already registered, all `N` slots are
    /// full, or all 15 owner nibbles are in use.
    pub fn create(&mut self, handle: TsmHandle) -> Option<PageOwner> {
        if self.find(handle).is_some() {
            return None;
        }
        let free_idx = self.slots.iter().position(|s| s.is_none())?;
        let mut guest_id = 0u8;
        let owner = loop {
            let candidate = PageOwner::new(guest_id)?;
            if !self.owner_in_use(candidate) {
                break candidate;
            }
            guest_id = guest_id.checked_add(1)?;
        };
        let incarnation = self.next_incarnation;
        self.next_incarnation = self.next_incarnation.checked_add(1)?;
        self.slots[free_idx] = Some(TvmSlot {
            handle,
            owner,
            destroying: false,
            finalized: false,
            running_harts: HartMask::EMPTY,
            fence: FenceState::tvm_idle(handle, incarnation),
        });
        Some(owner)
    }

    /// Returns the [`PageOwner`] assigned to `handle`, if registered.
    pub fn owner_for(&self, handle: TsmHandle) -> Option<PageOwner> {
        let idx = self.find(handle)?;
        Some(self.slots[idx].as_ref()?.owner)
    }

    /// Returns the monotonic incarnation of `handle`, if registered.
    ///
    /// Each [`Self::create`] assigns a fresh incarnation, even when `handle`
    /// reuses a [`TsmHandle`] or [`PageOwner`] from a destroyed TVM.
    pub fn incarnation(&self, handle: TsmHandle) -> Option<u64> {
        self.fence_state(handle)?.incarnation()
    }

    /// Marks `handle` as finalized (`COVH.FinalizeTvm` or `COVH.PromoteToTvm`).
    ///
    /// Finalization is one-way. Before it, [`Self::enter`] refuses vCPU
    /// entry and [`crate::PageTable::apply`] accepts `AddMeasured` and
    /// `AddVcpuState` but refuses `AddZero` and `AddShared`. After it, vCPUs
    /// may enter and `AddZero` and `AddShared` are accepted, while
    /// `AddMeasured` and `AddVcpuState` are refused (`S:1104-1105`,
    /// `S:1294`, `S:1340`, `S:1374`, `S:1404-1405`).
    ///
    /// Returns [`Error::InvalidParam`] if `handle` is unknown, or
    /// [`Error::InvalidState`] if `handle` is already finalized or
    /// `Destroying`.
    pub fn set_finalized(&mut self, handle: TsmHandle) -> Result<()> {
        let idx = self.find(handle).ok_or(Error::InvalidParam)?;
        let slot = self.slots[idx].as_mut().ok_or(Error::InvalidParam)?;
        if slot.destroying || slot.finalized {
            return Err(Error::InvalidState);
        }
        slot.finalized = true;
        Ok(())
    }

    /// Returns `true` if `handle` is registered and finalized.
    pub fn is_finalized(&self, handle: TsmHandle) -> bool {
        self.find(handle)
            .and_then(|idx| self.slots[idx].as_ref())
            .is_some_and(|slot| slot.finalized)
    }

    /// Borrows the live per-TVM [`FenceState`] of `handle`, if registered.
    ///
    /// The state is created once in [`Self::create`] and lives in the slot
    /// until teardown removes it, so callers always observe the same fence
    /// generation that [`Self::enter`] and page transitions check.
    pub fn fence_state(&self, handle: TsmHandle) -> Option<&FenceState> {
        let idx = self.find(handle)?;
        Some(&self.slots[idx].as_ref()?.fence)
    }

    // Per-TVM fences start only via `begin_tvm_fence` (which snapshots the
    // TVM running harts) and are acknowledged via `ack_vcpu_trap`.
    fn fence_state_mut(&mut self, handle: TsmHandle) -> Option<&mut FenceState> {
        let idx = self.find(handle)?;
        Some(&mut self.slots[idx].as_mut()?.fence)
    }

    /// Borrows the global conversion [`FenceState`].
    pub const fn global_fence(&self) -> &FenceState {
        &self.global_fence
    }

    /// Mutably borrows the global conversion [`FenceState`].
    #[cfg(any(test, feature = "internals"))]
    pub const fn global_fence_mut(&mut self) -> &mut FenceState {
        &mut self.global_fence
    }

    /// Initiates `COVH.GlobalFence` (FID 3) on all registered online
    /// harts.
    ///
    /// Returns [`Error::InvalidState`] if no online harts are registered, or
    /// [`Error::AlreadyStarted`] if a global fence is already pending.
    pub fn begin_global_fence(&mut self) -> Result<()> {
        if self.global_fence.is_pending() {
            return Err(Error::AlreadyStarted);
        }
        if self.online_harts.is_empty() {
            return Err(Error::InvalidState);
        }
        self.global_fence.start(self.online_harts)
    }

    /// Refreshes `hart` via [`PageHardware::refresh_hart`] and acknowledges
    /// the pending global conversion fence (`COVH.LocalFence`, FID 4).
    ///
    /// The refresh and acknowledgment run under the same `&mut self`
    /// borrow as [`Self::begin_global_fence`], so no new global fence can
    /// start between them. If `refresh_hart` fails, the fence stays
    /// unacknowledged on `hart`.
    ///
    /// Returns [`Error::InvalidState`] if no global fence is pending, or
    /// [`Error::InvalidParam`] if `hart` is not part of the pending fence.
    pub fn ack_local_fence(&mut self, hart: u32, hw: &mut impl PageHardware) -> Result<()> {
        let generation = self
            .global_fence
            .pending_generation()
            .ok_or(Error::InvalidState)?;
        if self.global_fence.pending_harts().contains(hart) {
            hw.refresh_hart(hart)?;
        }
        self.global_fence
            .ack_generation(generation, hart)
            .map(|_| ())
    }

    /// Initiates `COVH.TvmFence` (FID 16) on `handle`'s currently
    /// running harts.
    ///
    /// Once every running vCPU has exited through [`Self::ack_vcpu_trap`],
    /// the completed proof is stored in the slot's [`FenceState`] and read
    /// internally by [`crate::PageTable::apply`].
    pub fn begin_tvm_fence(&mut self, handle: TsmHandle) -> Result<()> {
        let harts = self.running_harts(handle);
        let fence = self.fence_state_mut(handle).ok_or(Error::InvalidParam)?;
        fence.begin_tvm_fence_tracked(handle, harts).map(|_| ())
    }

    /// Records a vCPU exit of `handle` on `hart`: runs
    /// [`PageHardware::leave_tvm`], clears `hart` from `handle`'s running set,
    /// and acknowledges the pending TVM fence, if any.
    ///
    /// Handle the guest's exit request and finish all guest-memory reads and
    /// writes first; once `leave_tvm` clears `hgatp` and flushes translations,
    /// another hart may fence, remove, and reclaim those pages. The leave and
    /// acknowledgment run under the same `&mut self` borrow.
    ///
    /// [`PageHardware::leave_tvm`] cannot return an error. If a platform
    /// cannot complete it on `hart`, the TSM must never return `hart` to the
    /// host, because guest registers and translations would remain live.
    pub fn ack_vcpu_trap(
        &mut self,
        handle: TsmHandle,
        hart: u32,
        hw: &mut impl PageHardware,
    ) -> Result<()> {
        if hart >= MAX_HARTS {
            return Err(Error::InvalidParam);
        }
        let idx = self.find(handle).ok_or(Error::InvalidParam)?;
        let slot = self.slots[idx].as_ref().ok_or(Error::InvalidParam)?;
        if (hart as usize) < TRACKED_HARTS
            && self.hart_vcpus[hart as usize].is_some_and(|(owner, _)| owner != slot.owner)
        {
            return Err(Error::InvalidParam);
        }
        let bit = 1u64 << hart;
        let was_running = slot.running_harts.bits() & bit != 0;
        let pending = slot
            .fence
            .pending_generation()
            .is_some_and(|_| slot.fence.pending_harts().bits() & bit != 0);
        if !was_running && !pending {
            return Err(Error::InvalidParam);
        }
        hw.leave_tvm(hart);
        let slot = self.slots[idx].as_mut().ok_or(Error::InvalidParam)?;
        slot.running_harts = HartMask::from_bits(slot.running_harts.bits() & !bit);
        if (hart as usize) < TRACKED_HARTS
            && self.hart_vcpus[hart as usize].is_some_and(|(owner, _)| owner == slot.owner)
        {
            self.hart_vcpus[hart as usize] = None;
        }
        match slot.fence.pending_generation() {
            Some(generation) => slot.fence.ack_generation(generation, hart).map(|_| ()),
            None => Ok(()),
        }
    }

    /// Completes the post-`begin_destroy` stop sequence for `handle` and
    /// returns the permit authorizing `PageOp::ReleaseTvm`.
    ///
    /// All vCPUs of `handle` must already have exited through
    /// [`Self::ack_vcpu_trap`] (which runs [`PageHardware::leave_tvm`]).
    /// Requires `handle` to be in `Destroying` with no running vCPUs and no
    /// pending TVM fence. Once the post-stop fence completes, drops all
    /// G-stage mappings of `handle` through [`PageHardware::unmap_tvm`]
    /// before issuing the permit.
    ///
    /// Returns [`Error::InvalidParam`] if `handle` is unknown,
    /// [`Error::InvalidState`] if `handle` is not stopped and destroying, or a
    /// hardware error if [`PageHardware::unmap_tvm`] fails.
    pub fn stop(&mut self, handle: TsmHandle, hw: &mut impl PageHardware) -> Result<TvmStopPermit> {
        let ticket = {
            let fence = self.fence_state(handle).ok_or(Error::InvalidParam)?;
            begin_tvm_stop(fence, handle, self).map_err(|_| Error::InvalidState)?
        };
        self.begin_tvm_fence(handle)?;
        let proof = self
            .fence_state(handle)
            .and_then(FenceState::completed_proof)
            .ok_or(Error::InvalidState)?;
        hw.unmap_tvm(handle)?;
        ticket
            .complete(proof, self)
            .map_err(|_| Error::InvalidState)
    }

    /// Refreshes physical `hart` via [`PageHardware::refresh_hart`] and then
    /// marks it online so vCPUs may enter on it and `CompleteConversion`
    /// requires global fence proofs to cover it.
    ///
    /// Refreshing before marking the hart online ensures a hotplugged hart
    /// uses current access rights before it can run or acknowledge fences.
    /// If `refresh_hart` fails, `hart` stays offline.
    ///
    /// Returns [`Error::InvalidParam`] if `hart >= MAX_HARTS`.
    pub fn register_hart(&mut self, hart: u32, hw: &mut impl PageHardware) -> Result<()> {
        if hart >= MAX_HARTS {
            return Err(Error::InvalidParam);
        }
        hw.refresh_hart(hart)?;
        let _ = self.online_harts.insert(hart);
        Ok(())
    }

    /// Marks physical `hart` offline so no new vCPU can enter on it and later
    /// global fences do not wait for it.
    ///
    /// Call this only for a hart that cannot run the host again before its
    /// next [`Self::register_hart`]; the host's word is not enough (integrator
    /// duty `[D1]`).
    ///
    /// Returns [`Error::InvalidParam`] if `hart >= MAX_HARTS`, or
    /// [`Error::InvalidState`] without changing the mask if a global fence is
    /// pending or `hart` is currently running a vCPU.
    pub fn offline_hart(&mut self, hart: u32) -> Result<()> {
        let bit = HartMask::single(hart).ok_or(Error::InvalidParam)?;
        self.remove_online_harts(bit.bits())
    }

    /// Replaces the set of online harts checked by `CompleteConversion`
    /// without calling [`PageHardware::refresh_hart`].
    ///
    /// Available only to tests and low-level verification (`internals`).
    /// Production code must bring harts online through
    /// [`Self::register_hart`] and take them offline through
    /// [`Self::offline_hart`].
    #[cfg(any(test, feature = "internals"))]
    pub fn set_online_harts(&mut self, mask: HartMask) -> Result<()> {
        self.remove_online_harts(!mask.bits())?;
        self.online_harts = mask;
        Ok(())
    }

    fn remove_online_harts(&mut self, removed: u64) -> Result<()> {
        if self.global_fence.is_pending() {
            return Err(Error::InvalidState);
        }
        let running = self
            .slots
            .iter()
            .flatten()
            .fold(0u64, |acc, slot| acc | slot.running_harts.bits());
        if running & removed != 0 {
            return Err(Error::InvalidState);
        }
        self.online_harts = HartMask::from_bits(self.online_harts.bits() & !removed);
        Ok(())
    }

    /// Returns the mask of harts registered as online (empty until harts are
    /// registered with [`Self::register_hart`]).
    pub const fn online_harts(&self) -> HartMask {
        self.online_harts
    }

    /// Marks `handle` as `Destroying` so no vCPU can enter it (`S:1198-1199`).
    ///
    /// `Destroying` is one-way: the slot leaves the registry only via
    /// [`crate::PageTable::remove`]. Calling `begin_destroy` again on a
    /// destroying TVM returns `Ok(())` so a retried teardown can continue.
    /// Returns [`Error::InvalidParam`] if `handle` is unknown.
    pub fn begin_destroy(&mut self, handle: TsmHandle) -> Result<()> {
        let Some(idx) = self.find(handle) else {
            return Err(Error::InvalidParam);
        };
        let Some(slot) = self.slots[idx].as_mut() else {
            return Err(Error::InvalidParam);
        };
        slot.destroying = true;
        Ok(())
    }

    // `PageMeta::owner()` reads the owner nibble even when the rest of the
    // byte is corrupted, so corrupted entries cannot hide leftover pages.
    fn slot_unowned(&self, idx: usize, table: &[u8]) -> bool {
        let Some(slot) = &self.slots[idx] else {
            return false;
        };
        !table
            .iter()
            .any(|&byte| PageMeta::from_byte(byte).owner() == slot.owner)
    }

    /// Rolls back a new TVM slot that failed initialization, after scanning
    /// `table` for pages it owns.
    ///
    /// Called by [`crate::PageTable`] with the full metadata table.
    ///
    /// Returns [`Error::InvalidParam`] if `handle` is unknown, or
    /// [`Error::InvalidState`] if it is `Destroying`, has running vCPUs, or
    /// any byte in `table` carries this slot's [`PageOwner`] nibble
    /// (including corrupted metadata bytes).
    pub(crate) fn rollback_create(&mut self, handle: TsmHandle, table: &[u8]) -> Result<()> {
        let Some(idx) = self.find(handle) else {
            return Err(Error::InvalidParam);
        };
        let Some(slot) = &self.slots[idx] else {
            return Err(Error::InvalidParam);
        };
        if !slot.running_harts.is_empty() || slot.destroying || !self.slot_unowned(idx, table) {
            return Err(Error::InvalidState);
        }
        self.slots[idx] = None;
        Ok(())
    }

    /// Gates entry of `vcpu` of `handle` onto physical `hart`
    /// (`COVH.RunTvmVcpu`, `S:2614-2618`).
    ///
    /// This is the single entry gate for TVMs in the registry. Returns
    /// [`Error::InvalidParam`] if `handle` is unknown or `hart >= MAX_HARTS`,
    /// and [`Error::InvalidState`] if `hart` is offline or already running a
    /// vCPU, the TVM is not finalized ([`Self::set_finalized`]), the TVM is
    /// `Destroying`, its per-TVM fence is pending, or `vcpu` of `handle` is
    /// already active on any hart.
    ///
    /// Run the vCPU only after `enter` returns `Ok(())`. After handling the
    /// guest's exit request completely, record the exit with
    /// [`Self::ack_vcpu_trap`], which is the only production way to clear the
    /// hart and free `vcpu` to enter again (`[D3]`).
    pub fn enter(&mut self, handle: TsmHandle, vcpu: VcpuId, hart: u32) -> Result<()> {
        if hart >= MAX_HARTS {
            return Err(Error::InvalidParam);
        }
        let bit = 1u64 << hart;
        if self.online_harts.bits() & bit == 0 {
            return Err(Error::InvalidState);
        }
        if ((hart as usize) < TRACKED_HARTS && self.hart_vcpus[hart as usize].is_some())
            || self
                .slots
                .iter()
                .flatten()
                .any(|other| other.running_harts.bits() & bit != 0)
        {
            return Err(Error::InvalidState);
        }
        let idx = self.find(handle).ok_or(Error::InvalidParam)?;
        let slot = self.slots[idx].as_ref().ok_or(Error::InvalidParam)?;
        if slot.destroying || !slot.finalized || slot.fence.is_pending() {
            return Err(Error::InvalidState);
        }
        let active = (slot.owner, vcpu);
        if self
            .hart_vcpus
            .iter()
            .flatten()
            .any(|&running| running == active)
        {
            return Err(Error::InvalidState);
        }
        let slot = self.slots[idx].as_mut().ok_or(Error::InvalidParam)?;
        let _ = slot.running_harts.insert(hart);
        if (hart as usize) < TRACKED_HARTS {
            self.hart_vcpus[hart as usize] = Some(active);
        }
        Ok(())
    }

    /// Removes a destroyed TVM slot after scanning `table` for pages it owns.
    ///
    /// Called by [`crate::PageTable::remove`] after releasing all pages of
    /// this TVM via [`crate::PageTable::apply`]. Returns
    /// [`Error::InvalidParam`] if `handle` is unknown, or
    /// [`Error::InvalidState`] if the permit is invalid, `handle` is not in
    /// `Destroying`, still has running harts, or any byte in `table` carries
    /// this slot's [`PageOwner`] nibble (including corrupted bytes).
    pub(crate) fn remove(
        &mut self,
        handle: TsmHandle,
        permit: &TvmStopPermit,
        table: &[u8],
    ) -> Result<()> {
        let Some(idx) = self.find(handle) else {
            return Err(Error::InvalidParam);
        };
        if permit.verify(handle, self).is_err() {
            return Err(Error::InvalidState);
        }
        let Some(slot) = self.slots[idx].as_ref() else {
            return Err(Error::InvalidParam);
        };
        if !slot.destroying || !slot.running_harts.is_empty() || !self.slot_unowned(idx, table) {
            return Err(Error::InvalidState);
        }
        self.slots[idx] = None;
        Ok(())
    }
}

impl<const N: usize> TvmState for TvmRegistry<N> {
    fn handle_for(&self, owner: PageOwner) -> Option<TsmHandle> {
        if owner.is_none() {
            return None;
        }
        self.slots
            .iter()
            .flatten()
            .find(|slot| slot.owner == owner)
            .map(|slot| slot.handle)
    }

    fn is_destroying(&self, tvm: TsmHandle) -> bool {
        self.find(tvm)
            .and_then(|idx| self.slots[idx].as_ref())
            .is_some_and(|slot| slot.destroying)
    }

    fn is_finalized(&self, tvm: TsmHandle) -> bool {
        self.is_finalized(tvm)
    }

    fn running_harts(&self, tvm: TsmHandle) -> Option<HartMask> {
        let idx = self.find(tvm)?;
        Some(self.slots[idx].as_ref()?.running_harts)
    }

    fn fence_state(&self, tvm: TsmHandle) -> Option<&FenceState> {
        self.fence_state(tvm)
    }

    fn global_fence(&self) -> Option<&FenceState> {
        Some(&self.global_fence)
    }

    fn online_harts(&self) -> Option<HartMask> {
        Some(self.online_harts)
    }
}
