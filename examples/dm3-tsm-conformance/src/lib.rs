//! Minimal DM3 (static partitioning) wiring example built on `opentsm/dm3`.
//!
//! Shows how a statically partitioned TSM wires `Tsm`, `CoveHost`,
//! `CoveGuest`, `Platform`, and `TvmRegistry` to `opentsm::handle_ecall` and
//! `opentsm::handle_guest_ecall`, with `TvmRegistry` enforcing vCPU entry,
//! per-TVM fences, and one-way teardown.
//!
//! # Integrator stubs
//!
//! G-stage page tables, TAP cryptography, measurement, and secret
//! provisioning are platform/integrator responsibilities and are stubbed out
//! here. Unimplemented attestation hooks fail closed with
//! `Error::NotSupported`, and `TsmInfo::tsm_capabilities` does not advertise
//! `ATTESTATION_LOCAL`. A production DM3 TSM must verify the TAP and measure
//! the guest image in `promote_to_tvm`, build G-stage mappings from its
//! static partition table, scrub confidential pages before release, and
//! switch vCPU context in `run_tvm_vcpu`.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::rc::Rc;
use core::cell::RefCell;

use opentsm::abi::{
    Error, GuestPhysAddr, HostPhysAddr, Result, TVM_IDENTITY_SIZE, TsmCapabilities, TsmHandle,
    TsmInfo, TsmState, VcpuId,
};
use opentsm::{
    CoveGuest, CoveHost, FixedPageEpochStore, HostMemory, PageChange, PageHardware, PageKind,
    PageOp, PageTable, Platform, Tsm, TvmRegistry,
};

/// Host physical base of the in-memory scratch window.
pub const HOST_BASE: u64 = 0x8000_0000;
/// Guest physical base of the static TVM partition, inside the tracked window.
pub const GUEST_BASE: u64 = HOST_BASE + 0x1_0000;
const TRACKED_PAGES: usize = 32;
const GUEST_PAGES: usize = 16;

/// Shared page table for the single-hart example. Multi-hart integrations use
/// `Arc<Mutex<...>>` or a spinlock with local interrupts masked (docs/architecture.md, Section 9.4).
pub type SharedPages = Rc<RefCell<PageTable<'static, 2, FixedPageEpochStore<16>>>>;

/// Host memory window that counts host reads for fail-closed tests.
pub struct HostWindow {
    pub bytes: [u8; 4096],
    pub host_reads: usize,
    pages: SharedPages,
}

impl HostWindow {
    fn new(pages: SharedPages) -> Self {
        Self {
            bytes: [0; 4096],
            host_reads: 0,
            pages,
        }
    }

    fn window_offset(&self, addr: HostPhysAddr, len: usize) -> Result<usize> {
        let off = addr
            .get()
            .checked_sub(HOST_BASE)
            .ok_or(Error::InvalidAddress)?;
        let off = usize::try_from(off).map_err(|_| Error::InvalidAddress)?;
        if off
            .checked_add(len)
            .is_none_or(|end| end > self.bytes.len())
        {
            return Err(Error::InvalidAddress);
        }
        Ok(off)
    }
}

impl HostMemory for HostWindow {
    fn read_host(&mut self, addr: HostPhysAddr, dst: &mut [u8]) -> Result<()> {
        let off = self.window_offset(addr, dst.len())?;
        let bytes = &self.bytes;
        let host_reads = &mut self.host_reads;
        self.pages.borrow().access_host(addr, dst.len(), || {
            *host_reads += 1;
            dst.copy_from_slice(&bytes[off..off + dst.len()]);
        })
    }

    fn write_host(&mut self, addr: HostPhysAddr, src: &[u8]) -> Result<()> {
        let off = self.window_offset(addr, src.len())?;
        let bytes = &mut self.bytes;
        self.pages.borrow().access_host(addr, src.len(), || {
            bytes[off..off + src.len()].copy_from_slice(src);
        })
    }
}

/// Hardware-effect stub for the static partition. A production TSM programs
/// PMP/MPT, IOMMU, and G-stage page tables here.
#[derive(Default)]
pub struct StubHardware;

impl PageHardware for StubHardware {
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

/// In-memory platform wiring for the DM3 example.
pub struct StaticPlatform {
    pub host: HostWindow,
}

impl StaticPlatform {
    fn new(pages: SharedPages) -> Self {
        Self {
            host: HostWindow::new(pages),
        }
    }
}

impl Platform for StaticPlatform {
    type Memory = HostWindow;

    fn memory(&mut self) -> &mut HostWindow {
        &mut self.host
    }
}

/// Thin DM3 TSM wiring the dispatcher traits to `TvmRegistry`.
pub struct Dm3Tsm {
    pub info: TsmInfo,
    pub platform: StaticPlatform,
    pub hw: StubHardware,
    pub pages: SharedPages,
}

impl Dm3Tsm {
    pub fn new() -> Self {
        let mut hw = StubHardware;
        let mut registry = TvmRegistry::new();
        registry
            .register_hart(0, &mut hw)
            .expect("hart 0 fits in the 64-hart mask");
        let table = Box::leak(Box::new([0u8; TRACKED_PAGES]));
        let pages = Rc::new(RefCell::new(
            PageTable::new(
                registry,
                HostPhysAddr::new(HOST_BASE),
                table,
                FixedPageEpochStore::new(),
            )
            .expect("HOST_BASE is 4 KiB aligned"),
        ));
        Self {
            info: TsmInfo {
                tsm_state: TsmState::Ready,
                tsm_impl_id: 3,
                tsm_version: TsmInfo::version(0, 1),
                // Attestation hooks are unimplemented stubs returning
                // `NotSupported`, so do not advertise `ATTESTATION_LOCAL`.
                tsm_capabilities: TsmCapabilities::from_bits(
                    opentsm::compiled_capabilities().bits()
                        & !TsmCapabilities::ATTESTATION_LOCAL.bits(),
                ),
                tvm_state_pages: 0,
                tvm_max_vcpus: 1,
                tvm_vcpu_state_pages: 0,
            },
            platform: StaticPlatform::new(Rc::clone(&pages)),
            hw,
            pages,
        }
    }
}

impl Default for Dm3Tsm {
    fn default() -> Self {
        Self::new()
    }
}

impl Tsm for Dm3Tsm {
    type Platform = StaticPlatform;
    fn info(&self) -> TsmInfo {
        self.info
    }
    fn platform(&mut self) -> &mut StaticPlatform {
        &mut self.platform
    }
}

impl CoveHost for Dm3Tsm {
    fn promote_to_tvm(
        &mut self,
        _fdt_addr: GuestPhysAddr,
        tap_addr: GuestPhysAddr,
        _entry_sepc: u64,
        _identity: Option<&[u8; TVM_IDENTITY_SIZE]>,
    ) -> Result<TsmHandle> {
        // Integrator stub: local attestation is not implemented, so refuse
        // TAP requests instead of promoting without authentication.
        if tap_addr.get() != 0 {
            return Err(Error::Auth);
        }
        // Measure the static partition here before registering the handle.
        let handle = TsmHandle::new(1);
        {
            let mut pages = self.pages.borrow_mut();
            pages.registry_mut().create(handle).ok_or(Error::Failed)?;
            // Single-step promotion creates an already-finalized TVM.
            pages
                .registry_mut()
                .set_finalized(handle)
                .map_err(|_| Error::Failed)?;
        }
        Ok(handle)
    }

    fn run_tvm_vcpu(&mut self, tvm: TsmHandle, vcpu: VcpuId) -> Result<u64> {
        {
            let mut pages = self.pages.borrow_mut();
            if pages.registry().owner_for(tvm).is_none() || vcpu.get() != 0 {
                return Err(Error::InvalidParam);
            }
            if pages.registry_mut().enter(tvm, vcpu, 0).is_err() {
                return Err(Error::InvalidParam);
            }
        }
        // Integrator stub: enter the guest vCPU here, then trap back.
        self.pages
            .borrow_mut()
            .registry_mut()
            .ack_vcpu_trap(tvm, 0, &mut self.hw)
            .map_err(|_| Error::Failed)?;
        Ok(0)
    }

    fn destroy_tvm(&mut self, tvm: TsmHandle) -> Result<()> {
        let mut pages = self.pages.borrow_mut();
        let owner = pages.registry().owner_for(tvm).ok_or(Error::InvalidParam)?;
        if pages.registry_mut().begin_destroy(tvm).is_err() {
            return Err(Error::InvalidParam);
        }
        let permit = pages
            .registry_mut()
            .stop(tvm, &mut self.hw)
            .map_err(|_| Error::Failed)?;
        let mut ranges =
            [PageChange::host(PageOp::ReleaseTvm, HostPhysAddr::new(GUEST_BASE), 1); GUEST_PAGES];
        let mut n = 0;
        for idx in 0..GUEST_PAGES {
            let addr = HostPhysAddr::new(GUEST_BASE + (idx as u64) * 4096);
            if pages.meta(addr).is_some_and(|m| m.owner() == owner) {
                ranges[n] = PageChange::host(PageOp::ReleaseTvm, addr, 1);
                n += 1;
            }
        }
        pages
            .apply(&mut self.hw, Some(tvm), &ranges[..n], Some(&permit))
            .map_err(|_| Error::Failed)?;
        pages.remove(tvm, &permit).map_err(|_| Error::Failed)
    }
}

// Attestation handlers keep their default `NotSupported` stubs.
impl CoveGuest for Dm3Tsm {}
