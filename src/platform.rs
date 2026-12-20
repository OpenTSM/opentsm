//! Platform capabilities a TSM needs.
//! Host addresses are untrusted, so memory accessors must validate each range
//! and return [`crate::abi::Error::InvalidAddress`] instead of faulting.

use crate::abi::{GuestPhysAddr, HostPhysAddr, Result, TsmHandle};
use crate::pages::PageOp;

/// Size of the largest parameter block `dispatch::read_wire` copies:
/// `TvmAiaParams` (32 B) with `covi`, otherwise `TvmCreateParams` (16 B).
#[cfg(feature = "covi")]
pub(crate) const MAX_WIRE_SIZE: usize = crate::abi::TvmAiaParams::SIZE;
#[cfg(all(not(feature = "covi"), feature = "covh-multistep"))]
pub(crate) const MAX_WIRE_SIZE: usize = crate::abi::TvmCreateParams::SIZE;
#[cfg(all(feature = "covi", feature = "covh-multistep"))]
const _: () = assert!(crate::abi::TvmCreateParams::SIZE <= MAX_WIRE_SIZE);

/// Access to non-confidential host physical memory.
///
/// Implementations of `read_host` and `write_host` must make their copy
/// inside [`crate::PageTable::access_host`], which keeps the page table
/// borrowed across the check and the copy and returns
/// [`crate::abi::Error::InvalidAddress`] unless every page is host RAM.
/// Fixed-window test mocks and static-partitioning (DM3) deployments whose
/// confidential memory is fixed at boot may instead validate against a
/// fixed host-RAM range; see the `HostMemory` contract in Section 9.6 of
/// `docs/architecture.md`.
pub trait HostMemory {
    /// Copies `dst.len()` bytes from host physical address `addr`.
    fn read_host(&mut self, addr: HostPhysAddr, dst: &mut [u8]) -> Result<()>;

    /// Copies `src` to host physical address `addr`.
    fn write_host(&mut self, addr: HostPhysAddr, src: &[u8]) -> Result<()>;
}

/// Kind of guest page passed to [`PageHardware`] mapping and zeroing callbacks.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PageKind {
    /// Private confidential guest RAM.
    Confidential,
    /// RAM in a region the guest shared with the host.
    Shared,
    /// An IMSIC guest interrupt file (`covi`).
    InterruptFile,
}

/// Hardware effects driven by [`crate::PageTable`] and [`crate::TvmRegistry`]
/// (the authoritative callback contract audited alongside duties D1-D8).
///
/// The framework calls these methods in the required order while holding the
/// page table or registry lock. None of these methods may block waiting for
/// another hart, because that hart may be waiting for the same lock.
///
/// A `gpa` outside the configured G-stage mode's translatable range (2^41 or
/// above for Sv39x4) has no PTE; `map_page` and `unmap_page` must fail on it.
pub trait PageHardware {
    /// Blocks device DMA (IOMMU, after `IOTINVAL` and `IOFENCE.C` completion)
    /// to `[addr, addr + len)` and updates the isolation state (PMP/MPT) so no
    /// host hart can access the range once that hart runs `refresh_hart`
    /// (enforced by the global fence before `CompleteConversion`). Does not
    /// wait for remote harts (`S:892-897`). Called once per range before the
    /// first `Convert` page commits; on failure that range does not start.
    fn remove_host_access(&mut self, addr: HostPhysAddr, len: u64) -> Result<()>;

    /// Restores device DMA access to `[addr, addr + len)` and updates the
    /// isolation state so host hart access takes effect on `refresh_hart`,
    /// without waiting for remote harts (`S:923-925`). Called once per range
    /// after the last `Reclaim` page commits; on failure those pages stay
    /// committed `NonConfidential` and host access remains blocked.
    fn restore_host_access(&mut self, addr: HostPhysAddr, len: u64) -> Result<()>;

    /// Applies current PMP/MPT access rights on `hart` (`MFENCE.PA` after an
    /// M-mode MPT change) and flushes all cached translations covering every
    /// address and VMID (for example `sfence.vma x0, x0` and
    /// `hfence.gvma x0, x0`, `S:967-969`). Called by `register_hart` and
    /// `ack_local_fence` before recording the hart's state.
    fn refresh_hart(&mut self, hart: u32) -> Result<()>;

    /// Saves and clears guest state on `hart` and flushes both stages of
    /// guest translations on vCPU exit. Cannot fail.
    ///
    /// Called by [`crate::TvmRegistry::ack_vcpu_trap`] after the handler has
    /// finished all guest-memory reads and writes for the exit, before the
    /// hart's running state and any pending per-TVM fence are cleared.
    ///
    /// On return:
    /// 1. Every register the guest can read or write, including all `vs*`
    ///    CSRs (such as `vsepc`, `vstvec`, `vsscratch`, `vsstatus`,
    ///    `vscause`, `vstval`, `vsie`, and `vsip`), GPRs, floating-point,
    ///    vector, and performance-counter state, is saved in reserved or
    ///    claimed confidential memory (`[D6]`) and cleared on `hart` before any
    ///    other context uses it. The host may still read `vstimecmp` via
    ///    NACL.
    /// 2. No guest instruction (for example, after `FENCE.I`) and no guest
    ///    translation of either stage remain cached on `hart`, and `hgatp`
    ///    points to no TVM. For example: clear `vsatp`, execute
    ///    `hfence.vvma x0, x0` while the TVM's VMID is still in `hgatp`, then
    ///    clear `hgatp` (or switch to the host's `hgatp` with a VMID no TVM
    ///    uses) and execute `hfence.gvma x0, x0`. Clearing `hgatp` before
    ///    `hfence.vvma` misses the TVM's VMID, and leaving `vsatp` loaded can
    ///    re-cache VS-stage entries under the next VMID.
    fn leave_tvm(&mut self, hart: u32);

    /// Zeroes the 4 KiB confidential RAM page at `addr`, or resets an IMSIC
    /// interrupt file when `kind` is [`PageKind::InterruptFile`].
    ///
    /// For RAM pages every byte is zero for every later reader, not only in
    /// the cache (including shared caches; flush/invalidate as the platform
    /// requires) (`S:378-379`, `S:593-597`). For an interrupt file (registered
    /// via `crate::PageTable::interrupt_files` under `covi`) the IMSIC
    /// register state is reset instead, which fails on any hart but its own
    /// (`[D5]`).
    fn zero_page(&mut self, addr: HostPhysAddr, kind: PageKind) -> Result<()>;

    /// Copies one 4 KiB page from `src` to the confidential destination `dst`
    /// and extends `tvm`'s initial measurement over the confidential copy and
    /// `gpa`, never the host source buffer (which the host could change
    /// between measurement and copy, `S:1296-1299`). Called before each
    /// `AddMeasured` page commits (followed by `map_page`).
    ///
    /// [`crate::PageTable`] has verified that `src` lies in the tracked RAM
    /// window and is host-readable, non-confidential memory
    /// (`NonConfidential` or `Shared`). Implementations must still validate
    /// both physical addresses against the memory map before accessing them.
    /// If an implementation extends TVM measurement state that it cannot roll
    /// back on error, the caller must recreate the TVM rather than retrying
    /// `AddMeasured`.
    fn copy_and_measure(
        &mut self,
        tvm: TsmHandle,
        src: HostPhysAddr,
        dst: HostPhysAddr,
        gpa: GuestPhysAddr,
    ) -> Result<()>;

    /// Maps one guest page for `tvm` before `AddZero`, `AddMeasured`,
    /// `AddShared`, or `Unblock` commits each page in `PageTable::apply` (a
    /// failure leaves the prior metadata unchanged, except `AddMeasured`,
    /// which marks the page `ConfidentialDirty` and the TVM `Destroying`),
    /// or while `PageTable::bind_interrupt_file` binds an interrupt file
    /// (`covi`).
    ///
    /// Fails unless `gpa` lies in a region of `kind` (a confidential region
    /// for `Confidential`, a guest-shared region for `Shared`). A vCPU's
    /// interrupt address (`COVI.SetTvmAiaCpuImsicAddr`) is a region of its
    /// own, only for `InterruptFile`. For `Unblock`, the PTE at `gpa` must
    /// hold `addr` as blocked; for any other operation, the PTE at `gpa`
    /// must be empty (`S:1289-1292`, `S:1332-1335`, `S:1367-1370`,
    /// `S:1622-1624`). After an error, nothing has changed.
    fn map_page(
        &mut self,
        tvm: TsmHandle,
        op: PageOp,
        kind: PageKind,
        addr: HostPhysAddr,
        gpa: GuestPhysAddr,
    ) -> Result<()>;

    /// Blocks or removes the G-stage entry at `gpa` for `tvm` before `Block`
    /// or `Remove` commits (cached translations may remain until fenced).
    ///
    /// Fails unless the PTE at `gpa` currently holds `addr`, mapped or
    /// blocked. `Block` keeps the PTE as blocked; `Remove` empties it.
    /// `Remove` also fails while `gpa` lies in a region of `kind` (it is
    /// allowed only when the page's kind differs from what the guest's
    /// region map currently says for `gpa`), except for `InterruptFile`,
    /// which the host may unbind at any time on its own hart (`[D5]`)
    /// (`S:1578-1589`, `S:1652-1656`). After an error, nothing has changed.
    fn unmap_page(
        &mut self,
        tvm: TsmHandle,
        op: PageOp,
        kind: PageKind,
        addr: HostPhysAddr,
        gpa: GuestPhysAddr,
    ) -> Result<()>;

    /// Drops all G-stage mappings of `tvm` during teardown.
    ///
    /// Called by [`crate::TvmRegistry::stop`] after all vCPUs of `tvm` have
    /// exited and flushed their translations per `[D3]` and the post-stop
    /// fence has completed (`S:1188-1199`), before returning `TvmStopPermit`
    /// (which gates `ReleaseTvm`). Must be idempotent so a retried stop
    /// succeeds.
    fn unmap_tvm(&mut self, tvm: TsmHandle) -> Result<()>;
}

/// No-op [`PageHardware`] for pure state-machine tests that do not touch
/// hardware.
#[cfg(any(test, feature = "mock", feature = "internals"))]
#[derive(Copy, Clone, Debug, Default)]
pub struct NullPageHardware;

#[cfg(any(test, feature = "mock", feature = "internals"))]
impl PageHardware for NullPageHardware {
    fn remove_host_access(&mut self, _addr: HostPhysAddr, _len: u64) -> Result<()> {
        Ok(())
    }

    fn restore_host_access(&mut self, _addr: HostPhysAddr, _len: u64) -> Result<()> {
        Ok(())
    }

    fn refresh_hart(&mut self, _hart: u32) -> Result<()> {
        Ok(())
    }

    fn leave_tvm(&mut self, _hart: u32) {}

    fn zero_page(&mut self, _addr: HostPhysAddr, _kind: PageKind) -> Result<()> {
        Ok(())
    }

    fn copy_and_measure(
        &mut self,
        _tvm: TsmHandle,
        _src: HostPhysAddr,
        _dst: HostPhysAddr,
        _gpa: GuestPhysAddr,
    ) -> Result<()> {
        Ok(())
    }

    fn map_page(
        &mut self,
        _tvm: TsmHandle,
        _op: PageOp,
        _kind: PageKind,
        _addr: HostPhysAddr,
        _gpa: GuestPhysAddr,
    ) -> Result<()> {
        Ok(())
    }

    fn unmap_page(
        &mut self,
        _tvm: TsmHandle,
        _op: PageOp,
        _kind: PageKind,
        _addr: HostPhysAddr,
        _gpa: GuestPhysAddr,
    ) -> Result<()> {
        Ok(())
    }

    fn unmap_tvm(&mut self, _tvm: TsmHandle) -> Result<()> {
        Ok(())
    }
}

/// Host physical-memory access required by the dispatcher.
pub trait Platform {
    /// Host physical-memory access.
    type Memory: HostMemory;

    /// Returns the host-memory accessor.
    fn memory(&mut self) -> &mut Self::Memory;
}
