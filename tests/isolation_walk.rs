//! Independent random-walk isolation test over `opentsm` page and fence APIs.
//!
//! Drives a simulated machine (G-stage PTEs, per-hart guest and host TLBs,
//! and page data tags) with random host, guest, and TSM actions, without a
//! second copy of the transition rules. After every step it checks only what
//! must never happen: a TVM or the host reaching a page it no longer owns, a
//! TVM receiving a page with stale host or guest data, or the host reading
//! TVM data from a non-confidential page.

use opentsm::abi::{GuestPhysAddr, TsmHandle, VcpuId};
use opentsm::{
    HartMask, HashedPageEpochStore, NullPageHardware, PageChange, PageEpochStore, PageOp,
    PageOwner, PageState, PageTable, StopTicket, TvmRegistry, TvmStopPermit, begin_tvm_stop,
};
use std::collections::{BTreeMap, BTreeSet};

mod support;

use support::{Rng, hpa};

const HARTS: usize = 3;
const PAGES: usize = 5;
const GPAS: usize = 3;
const HANDLES: usize = 3; // More handles than registry slots, forcing slot reuse.
const STEPS_PER_SEED: usize = 25_000;
const SEEDS: [u64; 6] = [1, 7919, 15_859, 23_807, 31_759, 39_713];
const HOST_DATA: u64 = u64::MAX;

fn handle(tvm: usize) -> TsmHandle {
    TsmHandle::new(0x1000 + tvm as u64)
}

fn is_tvm_data(tag: u64) -> bool {
    tag != 0 && tag != HOST_DATA
}

struct World {
    pages: PageTable<'static, 2, HashedPageEpochStore<8>>,
    // (TVM incarnation, guest page) -> physical page for present G-stage PTEs.
    pte: BTreeMap<(u64, usize), usize>,
    // Invalidated G-stage mappings waiting for a fence before Remove/Unblock.
    blocked: BTreeMap<(u64, usize), usize>,
    guest_tlb: [BTreeSet<(u64, usize, usize)>; HARTS],
    host_tlb: [BTreeSet<usize>; HARTS],
    running: [Option<TsmHandle>; HARTS],
    // Data tag in each page: 0 = wiped, HOST_DATA = host data, else TVM incarnation.
    data: [u64; PAGES],
    stop: BTreeMap<usize, StopTicket>,
    done: BTreeMap<&'static str, u64>,
}

impl World {
    fn new() -> Self {
        let mut reg = TvmRegistry::new();
        reg.set_online_harts(HartMask::from_bits((1 << HARTS) - 1))
            .unwrap();
        let table = Box::leak(vec![0u8; PAGES].into_boxed_slice());
        Self {
            pages: PageTable::new(reg, hpa(0), table, HashedPageEpochStore::new()).unwrap(),
            pte: BTreeMap::new(),
            blocked: BTreeMap::new(),
            guest_tlb: Default::default(),
            host_tlb: Default::default(),
            running: [None; HARTS],
            data: [0; PAGES],
            stop: BTreeMap::new(),
            done: BTreeMap::new(),
        }
    }

    fn apply(
        &mut self,
        name: &'static str,
        page: usize,
        op: PageOp,
        tvm: Option<TsmHandle>,
        permit: Option<&TvmStopPermit>,
    ) -> bool {
        let gpa = GuestPhysAddr::new(0);
        let change = if op == PageOp::AddMeasured {
            PageChange::measured(hpa(page as u64), hpa(0), gpa, 1)
        } else {
            PageChange::new(op, hpa(page as u64), gpa, 1)
        };
        let res = self
            .pages
            .apply(&mut NullPageHardware, tvm, &[change], permit);
        if res.is_ok() {
            *self.done.entry(name).or_default() += 1;
        }
        res.is_ok()
    }

    fn act(&mut self, r: &mut Rng) {
        let (hart, page, gpa, t) = (
            r.below(HARTS),
            r.below(PAGES),
            r.below(GPAS),
            r.below(HANDLES),
        );
        let tvm = handle(t);
        match r.below(17) {
            0 if matches!(
                self.pages.meta(hpa(page as u64)).unwrap().state(),
                PageState::NonConfidential | PageState::Shared
            ) =>
            {
                self.host_tlb[hart].insert(page);
                if self.pages.meta(hpa(page as u64)).unwrap().state() == PageState::NonConfidential
                {
                    assert!(!is_tvm_data(self.data[page]));
                    self.data[page] = HOST_DATA;
                }
            }
            1 => {
                self.apply("convert", page, PageOp::Convert, None, None);
            }
            2 => {
                let online = self.pages.registry().online_harts();
                let _ = self
                    .pages
                    .registry_mut()
                    .global_fence_mut()
                    .begin_with(online);
            }
            3 => {
                if let Some(token) = self.pages.registry_mut().global_fence().pending_token() {
                    self.host_tlb[hart].clear();
                    let _ = self
                        .pages
                        .registry_mut()
                        .global_fence_mut()
                        .ack(token, hart as u32);
                }
            }
            4 => {
                if self
                    .pages
                    .epochs()
                    .conversion_ticket(hpa(page as u64))
                    .is_some()
                    && self
                        .pages
                        .registry()
                        .global_fence()
                        .completed_proof()
                        .is_some()
                {
                    self.apply(
                        "complete conversion",
                        page,
                        PageOp::CompleteConversion,
                        None,
                        None,
                    );
                }
            }
            5 => {
                if self.apply("scrub", page, PageOp::Scrub, None, None) {
                    self.data[page] = 0;
                }
            }
            6 => {
                self.apply("reclaim", page, PageOp::Reclaim, None, None);
            }
            7 => {
                let _ = self.pages.registry_mut().create(tvm);
            }
            8 => {
                if self.pages.registry_mut().set_finalized(tvm).is_ok() {
                    *self.done.entry("finalize").or_default() += 1;
                }
            }
            9..=11 => self.vcpu(r, hart, gpa, tvm),
            _ => {
                if let (Some(owner), Some(instance)) = (
                    self.pages.registry().owner_for(tvm),
                    self.pages.registry().incarnation(tvm),
                ) {
                    self.act_on_tvm(r, page, (instance, gpa), tvm, t, owner);
                }
            }
        }
    }

    fn vcpu(&mut self, r: &mut Rng, hart: usize, gpa: usize, tvm: TsmHandle) {
        let Some(tvm) = self.running[hart] else {
            if self
                .pages
                .registry_mut()
                .enter(tvm, VcpuId::new(hart as u64), hart as u32)
                .is_ok()
            {
                self.guest_tlb[hart].clear();
                self.running[hart] = Some(tvm);
                *self.done.entry("run vcpu").or_default() += 1;
            }
            return;
        };
        if r.below(3) == 0 {
            // Guest traps to the TSM: flush G-stage TLB and ack any fence.
            self.running[hart] = None;
            self.guest_tlb[hart].clear();
            self.pages
                .registry_mut()
                .ack_vcpu_trap(tvm, hart as u32, &mut NullPageHardware)
                .unwrap();
            return;
        }
        let instance = self.pages.registry().incarnation(tvm).unwrap();
        let owner = self.pages.registry().owner_for(tvm).unwrap();
        if let Some(&page) = self.pte.get(&(instance, gpa)) {
            self.guest_tlb[hart].insert((instance, gpa, page));
        }
        for &(inst, _, page) in &self.guest_tlb[hart] {
            let meta = self.pages.meta(hpa(page as u64)).unwrap();
            assert_eq!(meta.owner(), owner, "guest TLB reached a foreign page");
            if meta.state() == PageState::ConfidentialMapped {
                assert!(
                    self.data[page] == 0 || self.data[page] == inst,
                    "guest read stale data from page {page}"
                );
                self.data[page] = inst;
            }
        }
    }

    fn act_on_tvm(
        &mut self,
        r: &mut Rng,
        page: usize,
        at: (u64, usize),
        tvm: TsmHandle,
        t: usize,
        owner: PageOwner,
    ) {
        let free = !self.pte.contains_key(&at) && !self.blocked.contains_key(&at);
        let finalized = self.pages.registry().is_finalized(tvm);
        match r.below(8) {
            0 if free && !finalized => {
                if self.apply(
                    "add measured page",
                    page,
                    PageOp::AddMeasured,
                    Some(tvm),
                    None,
                ) {
                    assert!(
                        !is_tvm_data(self.data[page]),
                        "page {page} reached a TVM with stale TVM data in it"
                    );
                    self.data[page] = at.0;
                    self.pte.insert(at, page);
                }
            }
            0 if free => {
                if self.apply(
                    "add confidential page",
                    page,
                    PageOp::AddZero,
                    Some(tvm),
                    None,
                ) {
                    assert_eq!(
                        self.data[page], 0,
                        "page {page} reached a TVM with stale data in it"
                    );
                    self.pte.insert(at, page);
                }
            }
            1 => {
                if self.apply(
                    "add page-table page",
                    page,
                    PageOp::AddPageTable,
                    Some(tvm),
                    None,
                ) {
                    assert_eq!(
                        self.data[page], 0,
                        "page {page} became a page table with stale data in it"
                    );
                }
            }
            2 if free => {
                if self.apply("add shared page", page, PageOp::AddShared, Some(tvm), None) {
                    assert!(!is_tvm_data(self.data[page]));
                    self.pte.insert(at, page);
                }
            }
            3 => {
                if let Some(&page) = self.pte.get(&at)
                    && self.apply("invalidate", page, PageOp::Block, Some(tvm), None)
                {
                    self.pte.remove(&at);
                    self.blocked.insert(at, page);
                }
            }
            4 => {
                let _ = self.pages.registry_mut().begin_tvm_fence(tvm);
            }
            5 => {
                if let Some(&page) = self.blocked.get(&at) {
                    if r.below(3) == 0 {
                        if self.apply("validate", page, PageOp::Unblock, Some(tvm), None) {
                            self.blocked.remove(&at);
                            self.pte.insert(at, page);
                        }
                    } else if self
                        .pages
                        .epochs()
                        .invalidation_ticket(hpa(page as u64))
                        .is_some()
                        && self
                            .pages
                            .registry()
                            .fence_state(tvm)
                            .unwrap()
                            .completed_proof()
                            .is_some()
                        && self.apply("remove", page, PageOp::Remove, Some(tvm), None)
                    {
                        self.blocked.remove(&at);
                    }
                }
            }
            6 if r.below(8) == 0 => {
                let _ = self.pages.registry_mut().begin_destroy(tvm);
                if let Ok(stop) = begin_tvm_stop(
                    self.pages.registry().fence_state(tvm).unwrap(),
                    tvm,
                    self.pages.registry(),
                ) {
                    self.stop.insert(t, stop);
                }
            }
            7 => {
                if let Some(proof) = self
                    .pages
                    .registry()
                    .fence_state(tvm)
                    .unwrap()
                    .completed_proof()
                    && let Some(stop) = self.stop.remove(&t)
                    && let Ok(permit) = stop.complete(proof, self.pages.registry())
                {
                    for page in 0..PAGES {
                        if self.pages.meta(hpa(page as u64)).unwrap().owner() == owner {
                            assert!(self.apply(
                                "release",
                                page,
                                PageOp::ReleaseTvm,
                                Some(tvm),
                                Some(&permit),
                            ));
                        }
                    }
                    self.pte.retain(|key, _| key.0 != at.0);
                    self.blocked.retain(|key, _| key.0 != at.0);
                    assert!(self.pages.remove(tvm, &permit).is_ok());
                    *self.done.entry("destroy").or_default() += 1;
                }
            }
            _ => {}
        }
    }

    fn check(&self) {
        let owner_of = |instance| {
            (0..HANDLES)
                .map(handle)
                .find(|h| self.pages.registry().incarnation(*h) == Some(instance))
                .and_then(|h| self.pages.registry().owner_for(h))
        };
        let mapped = self.pte.iter().map(|(&(inst, _), &page)| (inst, page));
        let cached = self
            .guest_tlb
            .iter()
            .flatten()
            .map(|&(inst, _, page)| (inst, page));
        for (instance, page) in mapped.chain(cached) {
            let meta = self.pages.meta(hpa(page as u64)).unwrap();
            assert!(
                owner_of(instance) == Some(meta.owner()) && meta.state() != PageState::TsmPrivate,
                "TVM {instance} still reaches page {page}: {meta:?}"
            );
        }
        for &page in self.host_tlb.iter().flatten() {
            assert!(
                matches!(
                    self.pages.meta(hpa(page as u64)).unwrap().state(),
                    PageState::NonConfidential
                        | PageState::InTransition
                        | PageState::Shared
                        | PageState::SharedBlocked
                ),
                "host TLB still reaches confidential page {page}"
            );
        }
        for page in 0..PAGES {
            let readable = matches!(
                self.pages.meta(hpa(page as u64)).unwrap().state(),
                PageState::NonConfidential | PageState::Shared
            );
            assert!(
                !readable || !is_tvm_data(self.data[page]),
                "host can read TVM data in page {page}"
            );
            if self.pages.meta(hpa(page as u64)).unwrap().state()
                == PageState::ConfidentialUnassigned
            {
                assert_eq!(
                    self.data[page], 0,
                    "unassigned confidential page {page} was not wiped"
                );
            }
        }
    }
}

#[test]
fn test_random_walk_memory_isolation() {
    let mut total_steps = 0usize;
    let mut totals = BTreeMap::<&'static str, u64>::new();
    for seed in SEEDS {
        let mut rng = Rng(seed);
        let mut world = World::new();
        for _ in 0..STEPS_PER_SEED {
            world.act(&mut rng);
            world.check();
        }
        total_steps += STEPS_PER_SEED;
        for (name, n) in world.done {
            *totals.entry(name).or_default() += n;
        }
    }

    // Every action category must be exercised so the walk cannot pass vacuously.
    for required in [
        "convert",
        "complete conversion",
        "scrub",
        "reclaim",
        "finalize",
        "add measured page",
        "add confidential page",
        "add page-table page",
        "add shared page",
        "invalidate",
        "validate",
        "remove",
        "release",
        "destroy",
        "run vcpu",
    ] {
        assert!(
            totals.get(required).copied().unwrap_or(0) > 0,
            "random walk never exercised {required:?}"
        );
    }
    println!("random walk: {total_steps} steps, no violation; coverage: {totals:?}");
}
