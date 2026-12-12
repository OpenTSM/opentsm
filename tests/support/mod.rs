//! Shared G-stage and memory model for `PageHardware` contract tests.

#![allow(dead_code, reason = "each test binary uses a subset of helpers")]

use std::collections::BTreeMap;
use std::thread;

use opentsm::abi::{Error, GuestPhysAddr, HostPhysAddr, Result, TsmHandle, VcpuId};
use opentsm::{
    ConversionTicket, FenceEvidence, FenceState, NullPageHardware, PageChange, PageEpochStore,
    PageHardware, PageKind, PageMeta, PageOp, PageTable, TvmRegistry, TvmState,
};

pub(crate) const BASE: u64 = 0x4000_0000;
// Host source pages hpa(7) and hpa(8) stay NonConfidential inside the window.
pub(crate) const SRC: u64 = BASE + 7 * 4096;

pub(crate) fn gpa(i: u64) -> GuestPhysAddr {
    GuestPhysAddr::new(0x1_0000 + i * 4096)
}

pub(crate) fn hpa(i: u64) -> HostPhysAddr {
    HostPhysAddr::new(BASE + i * 4096)
}

/// Completes a fence on hart 0 and pairs its proof with `ticket`.
pub(crate) fn finish_single_hart_fence(
    fence: &mut FenceState,
    ticket: ConversionTicket,
) -> FenceEvidence {
    let tok = fence.begin_on(0).unwrap();
    let proof = fence.ack(tok, 0).unwrap().unwrap();
    FenceEvidence::new(ticket, proof).unwrap()
}

/// Converts `count` pages at `addr`, completes the global fence on hart 0,
/// and scrubs them to `ConfidentialUnassigned`.
pub(crate) fn convert_and_scrub<const TVMS: usize, E: PageEpochStore>(
    pt: &mut PageTable<'_, TVMS, E>,
    hw: &mut impl PageHardware,
    addr: HostPhysAddr,
    count: usize,
) {
    pt.apply(
        hw,
        None,
        &[PageChange::host(PageOp::Convert, addr, count)],
        None,
    )
    .unwrap();
    pt.registry_mut().begin_global_fence().unwrap();
    pt.registry_mut().ack_local_fence(0, hw).unwrap();
    pt.apply(
        hw,
        None,
        &[PageChange::host(PageOp::CompleteConversion, addr, count)],
        None,
    )
    .unwrap();
    pt.apply(
        hw,
        None,
        &[PageChange::host(PageOp::Scrub, addr, count)],
        None,
    )
    .unwrap();
}

/// Completes a TVM fence (trapping out any running vCPUs) and pairs its proof
/// with `ticket`.
pub(crate) fn finish_registry_tvm_fence<const N: usize>(
    registry: &mut TvmRegistry<N>,
    handle: TsmHandle,
    ticket: ConversionTicket,
) -> FenceEvidence {
    registry.begin_tvm_fence(handle).unwrap();
    if registry.fence_state(handle).unwrap().is_pending() {
        let harts = registry.running_harts(handle).unwrap();
        for hart in 0..opentsm::MAX_HARTS {
            if harts.bits() & (1u64 << hart) != 0 {
                registry
                    .ack_vcpu_trap(handle, hart, &mut NullPageHardware)
                    .unwrap();
            }
        }
    }
    let proof = registry
        .fence_state(handle)
        .unwrap()
        .completed_proof()
        .expect("fence completes once running vCPUs trap");
    FenceEvidence::new(ticket, proof).unwrap()
}

pub(crate) fn snapshot<const TVMS: usize, E: PageEpochStore>(
    pt: &PageTable<'_, TVMS, E>,
) -> Vec<u8> {
    (0u64..)
        .map_while(|i| pt.meta(hpa(i)))
        .map(PageMeta::to_byte)
        .collect()
}

pub(crate) type RegionMap = BTreeMap<TsmHandle, Vec<(u64, u64)>>;

/// SplitMix64 PRNG for reproducible randomized tests without external crates.
/// Mirrors `opentsm::conformance::SplitMix64`.
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(crate) fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

pub(crate) struct SimHardware {
    pub(crate) mem: BTreeMap<u64, u8>,
    pub(crate) host_access: BTreeMap<u64, bool>,
    pub(crate) gstage: BTreeMap<(TsmHandle, u64), u64>,
    pub(crate) measured: BTreeMap<(TsmHandle, u64, u64), u8>,
    pub(crate) confidential_regions: RegionMap,
    pub(crate) shared_regions: RegionMap,
    pub(crate) blocked: BTreeMap<(TsmHandle, u64), (u64, PageKind)>,
    pub(crate) foreign_copy_attempts: usize,
    imsic_gpas: BTreeMap<(TsmHandle, VcpuId), u64>,
    pub(crate) imsic_state: BTreeMap<u64, u8>,
}

impl SimHardware {
    pub(crate) fn new(pages: u64) -> Self {
        let mut mem = BTreeMap::new();
        let mut host_access = BTreeMap::new();
        for i in 0..pages {
            mem.insert(hpa(i).get(), 0xAA);
            host_access.insert(hpa(i).get(), true);
        }
        mem.insert(SRC, 0x42);
        mem.insert(SRC + 4096, 0x99);
        host_access.insert(SRC, true);
        host_access.insert(SRC + 4096, true);
        Self {
            mem,
            host_access,
            gstage: BTreeMap::new(),
            measured: BTreeMap::new(),
            confidential_regions: BTreeMap::new(),
            shared_regions: BTreeMap::new(),
            blocked: BTreeMap::new(),
            foreign_copy_attempts: 0,
            imsic_gpas: BTreeMap::new(),
            imsic_state: BTreeMap::new(),
        }
    }

    pub(crate) fn declare_confidential(&mut self, tvm: TsmHandle, start: u64, len: u64) {
        self.confidential_regions
            .entry(tvm)
            .or_default()
            .push((start, start + len));
    }

    pub(crate) fn declare_shared(&mut self, tvm: TsmHandle, start: u64, len: u64) {
        self.shared_regions
            .entry(tvm)
            .or_default()
            .push((start, start + len));
    }

    // Models COVG.UnshareMemoryRegion: revoke [start, start + len) from the
    // guest's shared-region map immediately.
    pub(crate) fn revoke_shared(&mut self, tvm: TsmHandle, start: u64, len: u64) {
        let end = start + len;
        let Some(regions) = self.shared_regions.get_mut(&tvm) else {
            return;
        };
        let mut kept = Vec::new();
        for &(s, e) in regions.iter() {
            if e <= start || s >= end {
                kept.push((s, e));
                continue;
            }
            if s < start {
                kept.push((s, start));
            }
            if e > end {
                kept.push((end, e));
            }
        }
        *regions = kept;
    }

    // Models COVI.SetTvmAiaCpuImsicAddr for a vCPU.
    pub(crate) fn set_vcpu_imsic_addr(&mut self, tvm: TsmHandle, vcpu: VcpuId, gpa: GuestPhysAddr) {
        self.imsic_gpas.insert((tvm, vcpu), gpa.get());
    }

    fn is_imsic_gpa(&self, tvm: TsmHandle, gpa: u64) -> bool {
        self.imsic_gpas
            .iter()
            .any(|(&(t, _), &g)| t == tvm && g == gpa)
    }

    pub(crate) fn in_region(map: &RegionMap, tvm: TsmHandle, gpa: u64) -> bool {
        map.get(&tvm).is_some_and(|regions| {
            regions
                .iter()
                .any(|&(start, end)| start <= gpa && gpa < end)
        })
    }

    fn region_kind(&self, tvm: TsmHandle, gpa: u64) -> Option<PageKind> {
        if self.is_imsic_gpa(tvm, gpa) {
            Some(PageKind::InterruptFile)
        } else if Self::in_region(&self.shared_regions, tvm, gpa) {
            Some(PageKind::Shared)
        } else if Self::in_region(&self.confidential_regions, tvm, gpa) {
            Some(PageKind::Confidential)
        } else {
            None
        }
    }

    pub(crate) fn host_write(&mut self, addr: u64, value: u8) {
        if self.host_access.get(&addr).copied().unwrap_or(false) {
            self.mem.insert(addr, value);
        }
    }

    pub(crate) fn check_invariants(&self) {
        for (&(tvm, gpa), &addr) in &self.gstage {
            if self.is_imsic_gpa(tvm, gpa) {
                assert_eq!(
                    self.host_access.get(&addr),
                    Some(&false),
                    "mapped interrupt file {addr:#x} is host-accessible"
                );
                continue;
            }
            if Self::in_region(&self.shared_regions, tvm, gpa) {
                assert_eq!(
                    self.host_access.get(&addr),
                    Some(&true),
                    "shared page {addr:#x} lost host access"
                );
                continue;
            }
            assert_eq!(
                self.host_access.get(&addr),
                Some(&false),
                "mapped page {addr:#x} is still host-accessible"
            );
            let content = self.mem.get(&addr).copied();
            assert_eq!(
                self.measured.get(&(tvm, addr, gpa)).copied(),
                content,
                "mapped page {addr:#x} does not hold its measured contents"
            );
        }
    }
}

impl PageHardware for SimHardware {
    fn remove_host_access(&mut self, addr: HostPhysAddr, len: u64) -> Result<()> {
        for off in (0..len).step_by(4096) {
            self.host_access.insert(addr.get() + off, false);
        }
        thread::yield_now();
        Ok(())
    }

    fn restore_host_access(&mut self, addr: HostPhysAddr, len: u64) -> Result<()> {
        for off in (0..len).step_by(4096) {
            self.host_access.insert(addr.get() + off, true);
        }
        Ok(())
    }

    fn refresh_hart(&mut self, _hart: u32) -> Result<()> {
        thread::yield_now();
        Ok(())
    }

    fn leave_tvm(&mut self, _hart: u32) {
        thread::yield_now();
    }

    fn zero_page(&mut self, addr: HostPhysAddr, kind: PageKind) -> Result<()> {
        assert_eq!(self.host_access.get(&addr.get()), Some(&false));
        if kind == PageKind::InterruptFile {
            self.imsic_state.insert(addr.get(), 0);
        } else {
            self.mem.insert(addr.get(), 0);
        }
        thread::yield_now();
        Ok(())
    }

    fn copy_and_measure(
        &mut self,
        tvm: TsmHandle,
        src: HostPhysAddr,
        dst: HostPhysAddr,
        gpa: GuestPhysAddr,
    ) -> Result<()> {
        if self.host_access.get(&dst.get()) != Some(&false) {
            self.foreign_copy_attempts += 1;
            return Err(Error::Denied);
        }
        assert_eq!(
            self.host_access.get(&src.get()),
            Some(&true),
            "copy_and_measure source {:#x} is not host-readable",
            src.get()
        );
        let byte = self.mem.get(&src.get()).copied().unwrap_or(0);
        thread::yield_now();
        self.mem.insert(dst.get(), byte);
        self.measured.insert((tvm, dst.get(), gpa.get()), byte);
        Ok(())
    }

    fn map_page(
        &mut self,
        tvm: TsmHandle,
        op: PageOp,
        kind: PageKind,
        addr: HostPhysAddr,
        gpa: GuestPhysAddr,
    ) -> Result<()> {
        if self.region_kind(tvm, gpa.get()) != Some(kind) {
            return Err(Error::Denied);
        }
        let key = (tvm, gpa.get());
        if op == PageOp::Unblock {
            if self.blocked.get(&key) != Some(&(addr.get(), kind)) || self.gstage.contains_key(&key)
            {
                return Err(Error::Denied);
            }
        } else {
            let valid_op = match kind {
                PageKind::Confidential => matches!(op, PageOp::AddZero | PageOp::AddMeasured),
                PageKind::Shared => op == PageOp::AddShared,
                PageKind::InterruptFile => op == PageOp::AddZero,
            };
            if !valid_op {
                return Err(Error::InvalidParam);
            }
            if self.blocked.contains_key(&key) || self.gstage.contains_key(&key) {
                return Err(Error::InvalidState);
            }
        }
        let is_shared = kind == PageKind::Shared;
        assert_eq!(self.host_access.get(&addr.get()), Some(&is_shared));
        match kind {
            PageKind::InterruptFile => assert_eq!(self.imsic_state.get(&addr.get()), Some(&0)),
            PageKind::Shared => {}
            PageKind::Confidential => match op {
                PageOp::AddMeasured => assert_eq!(
                    self.measured.get(&(tvm, addr.get(), gpa.get())),
                    self.mem.get(&addr.get())
                ),
                PageOp::AddZero => {
                    assert_eq!(self.mem.get(&addr.get()), Some(&0));
                    self.measured.insert((tvm, addr.get(), gpa.get()), 0);
                }
                _ => {}
            },
        }
        self.blocked.remove(&key);
        self.gstage.insert(key, addr.get());
        Ok(())
    }

    fn unmap_page(
        &mut self,
        tvm: TsmHandle,
        op: PageOp,
        kind: PageKind,
        addr: HostPhysAddr,
        gpa: GuestPhysAddr,
    ) -> Result<()> {
        if !matches!(op, PageOp::Block | PageOp::Remove) {
            return Err(Error::InvalidParam);
        }
        // Remove is allowed only when the page's kind differs from what the
        // guest's region map currently says for gpa, except interrupt files.
        if op == PageOp::Remove
            && kind != PageKind::InterruptFile
            && self.region_kind(tvm, gpa.get()) == Some(kind)
        {
            return Err(Error::Denied);
        }
        let key = (tvm, gpa.get());
        let mapped = self.gstage.get(&key) == Some(&addr.get());
        let blocked = self
            .blocked
            .get(&key)
            .is_some_and(|&(hpa, _)| hpa == addr.get());
        if !mapped && !blocked {
            return Err(Error::Denied);
        }
        match op {
            PageOp::Block => {
                self.gstage.remove(&key);
                self.blocked.insert(key, (addr.get(), kind));
            }
            PageOp::Remove => {
                self.gstage.remove(&key);
                self.blocked.remove(&key);
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    fn unmap_tvm(&mut self, tvm: TsmHandle) -> Result<()> {
        self.gstage.retain(|&(t, _), _| t != tvm);
        Ok(())
    }
}
