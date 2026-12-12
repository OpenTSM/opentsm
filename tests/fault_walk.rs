//! Random multi-page batches with fault-injecting `PageHardware`.
//!
//! After every step, checks that each page's metadata matches its G-stage
//! PTE or blocked entry, and that every clean unowned or TSM-private page
//! still holds only zeros.

use std::collections::BTreeSet;

use opentsm::abi::{Error, GuestPhysAddr, HostPhysAddr, Result, TsmHandle, VcpuId};
use opentsm::{
    FixedPageEpochStore, PageChange, PageHardware, PageKind, PageOp, PageOwner, PageState,
    PageTable, TvmRegistry, TvmState,
};

mod support;

use support::{Rng, SimHardware, gpa, hpa};

const PAGES: usize = 12;
const CONF_GPAS: u64 = 6;
const SHARED_GPAS: u64 = 2;
const GPAS: u64 = CONF_GPAS + SHARED_GPAS;
const STEPS: usize = 4_000;
const SEEDS: [u64; 6] = [1, 7, 42, 199, 8_191, 99_991];

struct FaultHardware {
    sim: SimHardware,
    has_root: bool,
    rng: Rng,
    // Pages whose Reclaim committed while restore_host_access failed:
    // NonConfidential in PageTable, but still blocked from the host.
    pending_restore: BTreeSet<u64>,
}

fn range_pages(addr: HostPhysAddr, len: u64) -> impl Iterator<Item = u64> {
    (0..len / 4096).map(move |i| addr.get() + i * 4096)
}

impl FaultHardware {
    fn maybe_fail(&mut self) -> Result<()> {
        if self.rng.below(12) == 0 {
            return Err(Error::Io);
        }
        Ok(())
    }
}

impl PageHardware for FaultHardware {
    fn remove_host_access(&mut self, addr: HostPhysAddr, len: u64) -> Result<()> {
        self.maybe_fail()?;
        self.sim.remove_host_access(addr, len)?;
        for p in range_pages(addr, len) {
            self.pending_restore.remove(&p);
        }
        Ok(())
    }

    fn restore_host_access(&mut self, addr: HostPhysAddr, len: u64) -> Result<()> {
        if let Err(err) = self.maybe_fail() {
            self.pending_restore.extend(
                range_pages(addr, len).filter(|p| self.sim.host_access.get(p) == Some(&false)),
            );
            return Err(err);
        }
        self.sim.restore_host_access(addr, len)?;
        for p in range_pages(addr, len) {
            self.pending_restore.remove(&p);
        }
        Ok(())
    }

    fn refresh_hart(&mut self, hart: u32) -> Result<()> {
        self.sim.refresh_hart(hart)
    }

    fn leave_tvm(&mut self, hart: u32) {
        self.sim.leave_tvm(hart);
    }

    fn zero_page(&mut self, addr: HostPhysAddr, kind: PageKind) -> Result<()> {
        self.maybe_fail()?;
        self.sim.zero_page(addr, kind)
    }

    fn copy_and_measure(
        &mut self,
        tvm: TsmHandle,
        src: HostPhysAddr,
        dst: HostPhysAddr,
        gpa: GuestPhysAddr,
    ) -> Result<()> {
        // Copy first, then fail: the destination now holds host data even
        // though the callback reports an error.
        self.sim.copy_and_measure(tvm, src, dst, gpa)?;
        self.maybe_fail()
    }

    fn map_page(
        &mut self,
        tvm: TsmHandle,
        op: PageOp,
        kind: PageKind,
        addr: HostPhysAddr,
        gpa: GuestPhysAddr,
    ) -> Result<()> {
        self.maybe_fail()?;
        if !self.has_root {
            return Err(Error::InvalidState);
        }
        self.sim.map_page(tvm, op, kind, addr, gpa)
    }

    fn unmap_page(
        &mut self,
        tvm: TsmHandle,
        op: PageOp,
        kind: PageKind,
        addr: HostPhysAddr,
        gpa: GuestPhysAddr,
    ) -> Result<()> {
        self.maybe_fail()?;
        self.sim.unmap_page(tvm, op, kind, addr, gpa)
    }

    fn unmap_tvm(&mut self, tvm: TsmHandle) -> Result<()> {
        self.sim.unmap_tvm(tvm)
    }
}

struct World {
    pt: PageTable<'static, 1, FixedPageEpochStore<16>>,
    hw: FaultHardware,
    tvm: Option<TsmHandle>,
    rng: Rng,
}

impl World {
    fn new(seed: u64) -> Self {
        let mut reg = TvmRegistry::new();
        let mut sim = SimHardware::new(PAGES as u64);
        reg.register_hart(0, &mut sim).unwrap();
        let table = Box::leak(vec![0u8; PAGES].into_boxed_slice());
        Self {
            pt: PageTable::new(reg, hpa(0), table, FixedPageEpochStore::new()).unwrap(),
            hw: FaultHardware {
                sim,
                has_root: true,
                rng: Rng(seed ^ 0xA5A5_5A5A),
                pending_restore: BTreeSet::new(),
            },
            tvm: None,
            rng: Rng(seed),
        }
    }

    fn spawn_tvm(&mut self) {
        let tvm = TsmHandle::new(1);
        self.pt.registry_mut().create(tvm).unwrap();
        self.hw
            .sim
            .declare_confidential(tvm, gpa(0).get(), CONF_GPAS * 4096);
        self.hw
            .sim
            .declare_shared(tvm, gpa(CONF_GPAS).get(), SHARED_GPAS * 4096);
        self.hw.has_root = true;
        self.tvm = Some(tvm);
    }

    fn teardown_tvm(&mut self) {
        let Some(tvm) = self.tvm.take() else {
            return;
        };
        let owner = self.pt.registry().owner_for(tvm).unwrap();
        let _ = self.pt.registry_mut().begin_destroy(tvm);
        let permit = self.pt.registry_mut().stop(tvm, &mut self.hw).unwrap();
        let ranges: Vec<_> = (0..PAGES)
            .filter(|&i| {
                self.pt
                    .meta(hpa(i as u64))
                    .is_some_and(|m| m.owner() == owner)
            })
            .map(|i| PageChange::host(PageOp::ReleaseTvm, hpa(i as u64), 1))
            .collect();
        self.pt
            .apply(&mut self.hw, Some(tvm), &ranges, Some(&permit))
            .unwrap();
        self.pt.remove(tvm, &permit).unwrap();
        self.hw.sim.blocked.retain(|&(t, _), _| t != tvm);
        self.hw.sim.confidential_regions.remove(&tvm);
        self.hw.sim.shared_regions.remove(&tvm);
    }

    fn check(&self, step: usize) {
        self.hw.sim.check_invariants();
        let owner = self
            .tvm
            .and_then(|t| self.pt.registry().owner_for(t))
            .unwrap_or(PageOwner::NONE);
        let mapped: BTreeSet<u64> = self.hw.sim.gstage.values().copied().collect();
        let blocked: BTreeSet<u64> = self.hw.sim.blocked.values().map(|&(a, _)| a).collect();
        for i in 0..PAGES {
            let addr = hpa(i as u64).get();
            let meta = self.pt.meta(hpa(i as u64)).unwrap();
            let (want_mapped, want_blocked, want_owner) = match meta.state() {
                PageState::ConfidentialMapped | PageState::Shared => (true, false, owner),
                PageState::ConfidentialBlocked | PageState::SharedBlocked => (false, true, owner),
                PageState::TsmPrivate => (false, false, owner),
                _ => (false, false, PageOwner::NONE),
            };
            assert_eq!(
                mapped.contains(&addr),
                want_mapped,
                "step {step} page {i} PTE"
            );
            assert_eq!(
                blocked.contains(&addr),
                want_blocked,
                "step {step} page {i} blocked"
            );
            assert_eq!(meta.owner(), want_owner, "step {step} page {i} owner");
            if !matches!(
                meta.state(),
                PageState::NonConfidential | PageState::Shared | PageState::SharedBlocked
            ) {
                assert_eq!(
                    self.hw.sim.host_access.get(&addr),
                    Some(&false),
                    "step {step} confidential page {i} ({:?}) is host-accessible",
                    meta.state()
                );
            }
            if matches!(
                meta.state(),
                PageState::ConfidentialUnassigned | PageState::TsmPrivate
            ) {
                assert_eq!(
                    self.hw.sim.mem.get(&addr),
                    Some(&0),
                    "step {step} clean page {i} ({:?}) is not zero",
                    meta.state()
                );
            }
        }
    }

    fn run(&mut self) {
        for step in 0..STEPS {
            if self.tvm.is_none() {
                self.spawn_tvm();
            }
            let tvm = self.tvm.unwrap();
            if self.pt.registry().is_finalized(tvm) && self.rng.below(8) == 0 {
                let _ = self.pt.registry_mut().enter(tvm, VcpuId::new(0), 0);
                let _ = self.pt.registry_mut().begin_tvm_fence(tvm);
                let _ = self.pt.registry_mut().ack_vcpu_trap(tvm, 0, &mut self.hw);
            }
            if self.rng.below(6) == 0
                && let Ok(tok) = self.pt.registry_mut().global_fence_mut().begin_on(0)
            {
                let _ = self.pt.registry_mut().global_fence_mut().ack(tok, 0);
            }
            // Host dirties non-confidential pages so any dirty leak shows up.
            for i in 0..PAGES {
                if self.pt.meta(hpa(i as u64)).unwrap().state() == PageState::NonConfidential {
                    self.hw.sim.host_write(hpa(i as u64).get(), 0x5A);
                }
            }
            self.hw.has_root = self.rng.below(10) != 0;
            let mut used = BTreeSet::new();
            let mut batch = Vec::new();
            for _ in 0..1 + self.rng.below(3) {
                let start = self.rng.below(PAGES);
                let count = 1 + self.rng.below(4);
                if start + count > PAGES || (start..start + count).any(|p| used.contains(&p)) {
                    continue;
                }
                used.extend(start..start + count);
                let op = match self.rng.below(11) {
                    0 => PageOp::Convert,
                    1 => PageOp::CompleteConversion,
                    2 => PageOp::Scrub,
                    3 => PageOp::Reclaim,
                    4 => PageOp::AddMeasured,
                    5 => PageOp::AddZero,
                    6 => PageOp::AddShared,
                    7 => PageOp::AddPageTable,
                    8 => PageOp::Block,
                    9 => PageOp::Unblock,
                    _ => PageOp::Remove,
                };
                let g = if self.rng.below(12) == 0 {
                    GPAS + 4 // Outside every declared region.
                } else {
                    self.rng.below(GPAS as usize) as u64
                };
                if op == PageOp::AddMeasured {
                    // Keep src disjoint from every destination range so it
                    // stays host-readable for the whole batch.
                    let src = (0..=PAGES - count).find(|&s| {
                        !(s..s + count).any(|p| used.contains(&p))
                            && (s..s + count).all(|p| {
                                self.pt.meta(hpa(p as u64)).unwrap().state()
                                    == PageState::NonConfidential
                                    && !self.hw.pending_restore.contains(&hpa(p as u64).get())
                            })
                    });
                    let Some(src) = src else { continue };
                    batch.push(PageChange::measured(
                        hpa(start as u64),
                        hpa(src as u64),
                        gpa(g),
                        count,
                    ));
                } else {
                    batch.push(PageChange::new(op, hpa(start as u64), gpa(g), count));
                }
            }
            let who = if self.rng.below(8) == 0 {
                None
            } else {
                Some(tvm)
            };
            let _ = self.pt.apply(&mut self.hw, who, &batch, None);
            if self.pt.registry().is_destroying(tvm) || self.rng.below(40) == 0 {
                self.teardown_tvm();
            }
            self.check(step);
        }
    }
}

#[test]
fn test_fault_walk_batches_match_gstage_and_zeros() {
    for seed in SEEDS {
        World::new(seed).run();
    }
}
