//! Tests for framework-driven `PageHardware` ordering, failure atomicity,
//! hart refresh races, and concurrent host/TVM page operations.

use std::sync::{Arc, Mutex};
use std::thread;

use opentsm::abi::{Error, GuestPhysAddr, HostPhysAddr, Result, TsmHandle, VcpuId};
use opentsm::{
    FixedPageEpochStore, NullPageHardware, PageChange, PageEpochStore, PageHardware, PageKind,
    PageMeta, PageOp, PageOwner, PageState, PageTable, TransitionError, TvmRegistry, TvmState,
};

mod support;

use support::{SRC, SimHardware, convert_and_scrub, gpa, hpa, snapshot};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Hook {
    RemoveHostAccess(HostPhysAddr, u64),
    RestoreHostAccess(HostPhysAddr, u64),
    RefreshHart(u32),
    LeaveTvm(u32),
    ZeroPage(HostPhysAddr, PageKind),
    CopyAndMeasure(TsmHandle, HostPhysAddr, HostPhysAddr, GuestPhysAddr),
    MapPage(TsmHandle, PageOp, PageKind, HostPhysAddr, GuestPhysAddr),
    UnmapPage(TsmHandle, PageOp, PageKind, HostPhysAddr, GuestPhysAddr),
    UnmapTvm(TsmHandle),
}

#[derive(Default)]
struct LogHardware {
    log: Vec<Hook>,
    fail_on: Option<Hook>,
}

impl LogHardware {
    fn record(&mut self, hook: Hook) -> Result<()> {
        self.log.push(hook);
        if self.fail_on == Some(hook) {
            return Err(Error::Io);
        }
        Ok(())
    }
}

impl PageHardware for LogHardware {
    fn remove_host_access(&mut self, addr: HostPhysAddr, len: u64) -> Result<()> {
        self.record(Hook::RemoveHostAccess(addr, len))
    }

    fn restore_host_access(&mut self, addr: HostPhysAddr, len: u64) -> Result<()> {
        self.record(Hook::RestoreHostAccess(addr, len))
    }

    fn refresh_hart(&mut self, hart: u32) -> Result<()> {
        self.record(Hook::RefreshHart(hart))
    }

    fn leave_tvm(&mut self, hart: u32) {
        self.log.push(Hook::LeaveTvm(hart));
    }

    fn zero_page(&mut self, addr: HostPhysAddr, kind: PageKind) -> Result<()> {
        self.record(Hook::ZeroPage(addr, kind))
    }

    fn copy_and_measure(
        &mut self,
        tvm: TsmHandle,
        src: HostPhysAddr,
        dst: HostPhysAddr,
        gpa: GuestPhysAddr,
    ) -> Result<()> {
        self.record(Hook::CopyAndMeasure(tvm, src, dst, gpa))
    }

    fn map_page(
        &mut self,
        tvm: TsmHandle,
        op: PageOp,
        kind: PageKind,
        addr: HostPhysAddr,
        gpa: GuestPhysAddr,
    ) -> Result<()> {
        self.record(Hook::MapPage(tvm, op, kind, addr, gpa))
    }

    fn unmap_page(
        &mut self,
        tvm: TsmHandle,
        op: PageOp,
        kind: PageKind,
        addr: HostPhysAddr,
        gpa: GuestPhysAddr,
    ) -> Result<()> {
        self.record(Hook::UnmapPage(tvm, op, kind, addr, gpa))
    }

    fn unmap_tvm(&mut self, tvm: TsmHandle) -> Result<()> {
        self.record(Hook::UnmapTvm(tvm))
    }
}

fn ready_clean_table() -> (TsmHandle, PageTable<'static, 2, FixedPageEpochStore<8>>) {
    let tvm = TsmHandle::new(1);
    let mut reg = TvmRegistry::<2>::new();
    reg.register_hart(0, &mut LogHardware::default()).unwrap();
    let owner = reg.create(tvm).unwrap();
    let table = Box::leak(Box::new([0u8; 9]));
    table[1] = PageMeta::new(PageState::ConfidentialDirty, PageOwner::NONE).to_byte();
    table[2] = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE).to_byte();
    table[3] = PageMeta::new(PageState::ConfidentialMapped, owner).to_byte();
    table[4] = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE).to_byte();
    table[5] = PageMeta::new(PageState::ConfidentialDirty, PageOwner::NONE).to_byte();
    table[6] = PageMeta::new(PageState::ConfidentialDirty, PageOwner::NONE).to_byte();
    let pt = PageTable::new(reg, hpa(0), table, FixedPageEpochStore::new()).unwrap();
    (tvm, pt)
}

#[test]
fn test_pre_state_hook_failure_changes_no_metadata() {
    let (tvm, mut pt) = ready_clean_table();
    let before = snapshot(&pt);

    let cases = [
        (
            None,
            PageChange::host(PageOp::Convert, hpa(0), 1),
            Hook::RemoveHostAccess(hpa(0), 4096),
        ),
        (
            None,
            PageChange::host(PageOp::Scrub, hpa(1), 1),
            Hook::ZeroPage(hpa(1), PageKind::Confidential),
        ),
        (
            Some(tvm),
            PageChange::new(PageOp::Block, hpa(3), gpa(3), 1),
            Hook::UnmapPage(tvm, PageOp::Block, PageKind::Confidential, hpa(3), gpa(3)),
        ),
        (
            Some(tvm),
            PageChange::measured(hpa(2), HostPhysAddr::new(SRC), gpa(0), 1),
            Hook::CopyAndMeasure(tvm, HostPhysAddr::new(SRC), hpa(2), gpa(0)),
        ),
    ];

    let mut expected = before;
    for (who, change, hook) in cases {
        let mut hw = LogHardware {
            log: Vec::new(),
            fail_on: Some(hook),
        };
        assert_eq!(
            pt.apply(&mut hw, who, &[change], None),
            Err(TransitionError::Hardware(Error::Io))
        );
        if change.op == PageOp::AddMeasured {
            // A failed copy may have written to the destination, so it is
            // marked dirty until scrubbed; all other metadata is unchanged,
            // and the TVM is marked Destroying.
            expected[2] = PageMeta::new(PageState::ConfidentialDirty, PageOwner::NONE).to_byte();
            assert!(pt.registry().is_destroying(tvm));
        }
        assert_eq!(snapshot(&pt), expected);
        assert_eq!(pt.epochs().available_slots(), 8);
        assert_eq!(pt.epochs().conversion_ticket(hpa(0)), None);
        assert_eq!(pt.epochs().invalidation_ticket(hpa(3)), None);
        assert_eq!(hw.log, vec![hook]);
    }
}

#[test]
fn test_batch_hook_failure_commits_earlier_pages() {
    let (_tvm, mut pt) = ready_clean_table();
    let mut expected = snapshot(&pt);
    let mut hw = LogHardware {
        log: Vec::new(),
        fail_on: Some(Hook::RemoveHostAccess(hpa(0), 4096)),
    };
    // Scrub(p1) precedes Convert(p0) in the batch; Scrub commits, then
    // Convert's hook fails and leaves p0 untouched.
    let res = pt.apply(
        &mut hw,
        None,
        &[
            PageChange::host(PageOp::Scrub, hpa(1), 1),
            PageChange::host(PageOp::Convert, hpa(0), 1),
        ],
        None,
    );
    assert_eq!(res, Err(TransitionError::Hardware(Error::Io)));
    expected[1] = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE).to_byte();
    assert_eq!(snapshot(&pt), expected);
    assert_eq!(pt.epochs().available_slots(), 8);
}

#[test]
fn test_hardware_hook_call_order() {
    let (tvm, mut pt) = ready_clean_table();
    let mut hw = LogHardware::default();

    pt.apply(
        &mut hw,
        None,
        &[PageChange::host(PageOp::Convert, hpa(0), 1)],
        None,
    )
    .unwrap();
    assert_eq!(hw.log, vec![Hook::RemoveHostAccess(hpa(0), 4096)]);
    assert_eq!(pt.meta(hpa(0)).unwrap().state(), PageState::InTransition);

    hw.log.clear();
    pt.apply(
        &mut hw,
        None,
        &[PageChange::host(PageOp::Scrub, hpa(5), 2)],
        None,
    )
    .unwrap();
    assert_eq!(
        hw.log,
        vec![
            Hook::ZeroPage(hpa(5), PageKind::Confidential),
            Hook::ZeroPage(hpa(6), PageKind::Confidential)
        ]
    );

    hw.log.clear();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::measured(
            hpa(4),
            HostPhysAddr::new(SRC),
            gpa(4),
            1,
        )],
        None,
    )
    .unwrap();
    assert_eq!(
        hw.log,
        vec![
            Hook::CopyAndMeasure(tvm, HostPhysAddr::new(SRC), hpa(4), gpa(4)),
            Hook::MapPage(
                tvm,
                PageOp::AddMeasured,
                PageKind::Confidential,
                hpa(4),
                gpa(4)
            ),
        ]
    );

    hw.log.clear();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::Block, hpa(3), gpa(3), 2)],
        None,
    )
    .unwrap();
    assert_eq!(
        hw.log,
        vec![
            Hook::UnmapPage(tvm, PageOp::Block, PageKind::Confidential, hpa(3), gpa(3)),
            Hook::UnmapPage(tvm, PageOp::Block, PageKind::Confidential, hpa(4), gpa(4)),
        ]
    );

    hw.log.clear();
    pt.apply(
        &mut hw,
        None,
        &[PageChange::host(PageOp::Reclaim, hpa(5), 1)],
        None,
    )
    .unwrap();
    assert_eq!(hw.log, vec![Hook::RestoreHostAccess(hpa(5), 4096)]);
    assert_eq!(pt.meta(hpa(5)).unwrap().state(), PageState::NonConfidential);
}

#[test]
fn test_failed_map_leaves_page_unassigned() {
    let (tvm, mut pt) = ready_clean_table();
    pt.registry_mut().set_finalized(tvm).unwrap();
    let mut hw = LogHardware {
        log: Vec::new(),
        fail_on: Some(Hook::MapPage(
            tvm,
            PageOp::AddZero,
            PageKind::Confidential,
            hpa(2),
            gpa(2),
        )),
    };
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(tvm),
            &[PageChange::new(PageOp::AddZero, hpa(2), gpa(2), 1)],
            None,
        ),
        Err(TransitionError::Hardware(Error::Io))
    );
    assert_eq!(
        pt.meta(hpa(2)).unwrap(),
        PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE)
    );

    hw.fail_on = None;
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::AddZero, hpa(2), gpa(2), 1)],
        None,
    )
    .unwrap();
    assert_eq!(
        pt.meta(hpa(2)).unwrap().state(),
        PageState::ConfidentialMapped
    );
}

#[test]
fn test_hart_refresh_drives_register_and_local_fence() {
    let mut reg = TvmRegistry::<1>::new();
    let mut hw = LogHardware {
        log: Vec::new(),
        fail_on: Some(Hook::RefreshHart(1)),
    };
    assert_eq!(reg.register_hart(1, &mut hw), Err(Error::Io));
    assert!(reg.online_harts().is_empty());

    hw.fail_on = None;
    reg.register_hart(0, &mut hw).unwrap();
    reg.register_hart(1, &mut hw).unwrap();
    assert_eq!(reg.online_harts().bits(), 0b11);
    assert_eq!(
        hw.log,
        vec![
            Hook::RefreshHart(1),
            Hook::RefreshHart(0),
            Hook::RefreshHart(1)
        ]
    );

    hw.log.clear();
    reg.begin_global_fence().unwrap();
    hw.fail_on = Some(Hook::RefreshHart(0));
    assert_eq!(reg.ack_local_fence(0, &mut hw), Err(Error::Io));
    assert_eq!(reg.global_fence().remaining(), 2);

    hw.fail_on = None;
    hw.log.clear();
    // A hart outside the fence mask is rejected without touching hardware.
    assert_eq!(reg.ack_local_fence(5, &mut hw), Err(Error::InvalidParam));
    assert!(hw.log.is_empty());

    reg.ack_local_fence(0, &mut hw).unwrap();
    assert!(reg.global_fence().completed_proof().is_none());
    reg.ack_local_fence(1, &mut hw).unwrap();
    assert_eq!(hw.log, vec![Hook::RefreshHart(0), Hook::RefreshHart(1)]);
    assert!(
        reg.global_fence()
            .completed_proof()
            .is_some_and(|p| p.harts().bits() == 0b11)
    );
}

#[test]
fn test_two_thread_apply_and_hardware_race() {
    let mut reg = TvmRegistry::<2>::new();
    let mut boot_hw = SimHardware::new(9);
    reg.register_hart(0, &mut boot_hw).unwrap();
    reg.register_hart(1, &mut boot_hw).unwrap();
    let table = Box::leak(Box::new([0u8; 9]));
    let pt = PageTable::new(reg, hpa(0), table, FixedPageEpochStore::<8>::new()).unwrap();
    let shared = Arc::new(Mutex::new((pt, boot_hw)));

    let mut threads = Vec::new();
    for tid in 0..2u32 {
        let shared = Arc::clone(&shared);
        threads.push(thread::spawn(move || {
            let tvm = TsmHandle::new(u64::from(tid) + 1);
            let target = u64::from(tid);
            let src = HostPhysAddr::new(SRC + u64::from(tid) * 4096);
            let payload = if tid == 0 { 0x42 } else { 0x99 };
            {
                let mut guard = shared.lock().unwrap();
                guard.0.registry_mut().create(tvm).unwrap();
                guard.1.declare_confidential(tvm, gpa(0).get(), 0x4000);
            }
            for _ in 0..100 {
                {
                    let mut guard = shared.lock().unwrap();
                    let (pt, hw) = &mut *guard;
                    // Adversarial host writes race every transition; PMP
                    // simulation drops them once Convert removes access.
                    hw.host_write(hpa(target).get(), 0xEE);
                    let _ = pt.apply(
                        hw,
                        None,
                        &[PageChange::host(PageOp::Convert, hpa(target), 1)],
                        None,
                    );
                    hw.check_invariants();
                }
                // Release the table lock while harts acknowledge the fence.
                {
                    let mut guard = shared.lock().unwrap();
                    let _ = guard.0.registry_mut().begin_global_fence();
                }
                for hart in 0..2 {
                    let mut guard = shared.lock().unwrap();
                    let (pt, hw) = &mut *guard;
                    let _ = pt.registry_mut().ack_local_fence(hart, hw);
                }
                let mut guard = shared.lock().unwrap();
                let (pt, hw) = &mut *guard;
                hw.host_write(hpa(target).get(), 0xEE);
                let _ = pt.apply(
                    hw,
                    None,
                    &[PageChange::host(PageOp::CompleteConversion, hpa(target), 1)],
                    None,
                );
                let _ = pt.apply(
                    hw,
                    None,
                    &[PageChange::host(PageOp::Scrub, hpa(target), 1)],
                    None,
                );
                // Both threads also try to measure into the other TVM's
                // page; validation must refuse before copy_and_measure.
                let foreign = hpa(1 - target);
                let _ = pt.apply(
                    hw,
                    Some(tvm),
                    &[PageChange::measured(foreign, src, gpa(target), 1)],
                    None,
                );
                if pt
                    .apply(
                        hw,
                        Some(tvm),
                        &[PageChange::measured(hpa(target), src, gpa(target), 1)],
                        None,
                    )
                    .is_ok()
                {
                    assert_eq!(
                        hw.gstage.get(&(tvm, gpa(target).get())),
                        Some(&hpa(target).get())
                    );
                    assert_eq!(hw.mem.get(&hpa(target).get()), Some(&payload));
                }
                hw.host_write(hpa(target).get(), 0xEE);
                hw.check_invariants();
                let _ = pt.apply(
                    hw,
                    Some(tvm),
                    &[PageChange::new(PageOp::Block, hpa(target), gpa(target), 1)],
                    None,
                );
                pt.registry_mut().begin_tvm_fence(tvm).unwrap();
                hw.declare_shared(tvm, gpa(target).get(), 4096);
                let _ = pt.apply(
                    hw,
                    Some(tvm),
                    &[PageChange::new(PageOp::Remove, hpa(target), gpa(target), 1)],
                    None,
                );
                hw.revoke_shared(tvm, gpa(target).get(), 4096);
                let _ = pt.apply(
                    hw,
                    None,
                    &[PageChange::host(PageOp::Scrub, hpa(target), 1)],
                    None,
                );
                let _ = pt.apply(
                    hw,
                    None,
                    &[PageChange::host(PageOp::Reclaim, hpa(target), 1)],
                    None,
                );
                hw.check_invariants();
            }
        }));
    }
    for t in threads {
        t.join().unwrap();
    }
    let guard = shared.lock().unwrap();
    assert_eq!(guard.1.foreign_copy_attempts, 0);
}

#[test]
fn test_finalization_gates_measured_and_zero_pages() {
    let (tvm, mut pt) = ready_clean_table();
    let mut hw = LogHardware::default();

    assert!(!pt.registry().is_finalized(tvm));
    assert_eq!(
        pt.registry_mut().enter(tvm, VcpuId::new(0), 0),
        Err(Error::InvalidState)
    );
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(tvm),
            &[PageChange::new(PageOp::AddZero, hpa(2), gpa(2), 1)],
            None,
        ),
        Err(TransitionError::WrongState)
    );
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(tvm),
            &[PageChange::new(PageOp::AddShared, hpa(0), gpa(0), 1)],
            None,
        ),
        Err(TransitionError::WrongState)
    );
    assert!(hw.log.is_empty());

    // Page-table pages may be donated before or after finalization.
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::AddPageTable, hpa(2), gpa(2), 1)],
        None,
    )
    .unwrap();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::measured(
            hpa(4),
            HostPhysAddr::new(SRC),
            gpa(4),
            1,
        )],
        None,
    )
    .unwrap();
    assert_eq!(hw.log.len(), 2);

    pt.registry_mut().set_finalized(tvm).unwrap();
    assert!(pt.registry().is_finalized(tvm));
    hw.log.clear();

    // AddMeasured after finalization must fail before copy_and_measure runs.
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(tvm),
            &[PageChange::measured(
                hpa(5),
                HostPhysAddr::new(SRC),
                gpa(5),
                1,
            )],
            None,
        ),
        Err(TransitionError::WrongState)
    );
    assert!(hw.log.is_empty());
    assert_eq!(
        pt.meta(hpa(5)).unwrap().state(),
        PageState::ConfidentialDirty
    );

    pt.apply(
        &mut hw,
        None,
        &[PageChange::host(PageOp::Scrub, hpa(5), 1)],
        None,
    )
    .unwrap();
    hw.log.clear();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::AddZero, hpa(5), gpa(5), 1)],
        None,
    )
    .unwrap();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::AddShared, hpa(0), gpa(0), 1)],
        None,
    )
    .unwrap();
    assert_eq!(
        hw.log,
        vec![
            Hook::MapPage(tvm, PageOp::AddZero, PageKind::Confidential, hpa(5), gpa(5)),
            Hook::MapPage(tvm, PageOp::AddShared, PageKind::Shared, hpa(0), gpa(0)),
        ]
    );
    pt.registry_mut().enter(tvm, VcpuId::new(0), 0).unwrap();
}

#[test]
fn test_measured_refuses_confidential_or_reserved_src() {
    use TransitionError as E;
    let tvm = TsmHandle::new(1);
    let mut reg = TvmRegistry::<2>::new();
    reg.register_hart(0, &mut LogHardware::default()).unwrap();
    let owner = reg.create(tvm).unwrap();
    let table = Box::leak(Box::new([0u8; 12]));
    let none = PageOwner::NONE;
    table[0] = PageMeta::new(PageState::ConfidentialUnassigned, none).to_byte();
    table[1] = PageMeta::new(PageState::ConfidentialMapped, owner).to_byte();
    table[2] = PageMeta::new(PageState::TsmPrivate, owner).to_byte();
    table[3] = PageMeta::new(PageState::ConfidentialDirty, none).to_byte();
    table[4] = PageMeta::new(PageState::Reserved, none).to_byte();
    table[5] = PageMeta::new(PageState::ConfidentialUnassigned, none).to_byte();
    table[6] = PageMeta::new(PageState::InTransition, none).to_byte();
    table[7] = 0xFF;
    table[8] = PageMeta::new(PageState::Shared, owner).to_byte();
    table[9] = PageMeta::new(PageState::NonConfidential, none).to_byte();
    table[10] = PageMeta::new(PageState::ConfidentialUnassigned, none).to_byte();
    table[11] = PageMeta::new(PageState::ConfidentialUnassigned, none).to_byte();
    let mut pt = PageTable::new(reg, hpa(0), table, FixedPageEpochStore::<8>::new()).unwrap();
    let mut hw = LogHardware::default();
    let before = snapshot(&pt);

    for (idx, want) in [
        (1, E::WrongState),
        (2, E::WrongState),
        (3, E::WrongState),
        (4, E::WrongState),
        (5, E::WrongState),
        (6, E::WrongState),
        (7, E::Corrupted),
        (20, E::NotTracked),
    ] {
        assert_eq!(
            pt.apply(
                &mut hw,
                Some(tvm),
                &[PageChange::measured(hpa(0), hpa(idx), gpa(0), 1)],
                None,
            ),
            Err(want),
            "src page {idx}"
        );
        assert!(hw.log.is_empty());
    }
    // A multi-page change whose second source page is confidential is
    // refused before the first page is copied.
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(tvm),
            &[PageChange::measured(hpa(10), hpa(1), gpa(0), 2)],
            None,
        ),
        Err(E::WrongState)
    );
    assert!(hw.log.is_empty());
    assert_eq!(snapshot(&pt), before);

    // Shared and NonConfidential source pages are host-readable and valid.
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::measured(hpa(10), hpa(8), gpa(0), 2)],
        None,
    )
    .unwrap();
    assert_eq!(hw.log.len(), 4);
}

#[test]
fn test_teardown_unmaps_nonzero_gpa_via_stop() {
    let tvm = TsmHandle::new(1);
    let mut reg = TvmRegistry::<2>::new();
    let mut hw = SimHardware::new(9);
    reg.register_hart(0, &mut hw).unwrap();
    let owner = reg.create(tvm).unwrap();
    let table = Box::leak(Box::new([0u8; 9]));
    let mut pt = PageTable::new(reg, hpa(0), table, FixedPageEpochStore::<8>::new()).unwrap();

    convert_and_scrub(&mut pt, &mut hw, hpa(0), 1);
    pt.registry_mut().set_finalized(tvm).unwrap();
    let only_gpa = GuestPhysAddr::new(0x1_0000);
    hw.declare_confidential(tvm, only_gpa.get(), 4096);
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::AddZero, hpa(0), only_gpa, 1)],
        None,
    )
    .unwrap();
    assert_eq!(hw.gstage.get(&(tvm, only_gpa.get())), Some(&hpa(0).get()));

    pt.registry_mut().begin_destroy(tvm).unwrap();
    let permit = pt.registry_mut().stop(tvm, &mut hw).unwrap();
    assert!(hw.gstage.is_empty(), "stop left stale G-stage mappings");

    let mut ranges = Vec::new();
    for i in 0..9 {
        if pt.meta(hpa(i)).is_some_and(|m| m.owner() == owner) {
            ranges.push(PageChange::host(PageOp::ReleaseTvm, hpa(i), 1));
        }
    }
    pt.apply(&mut hw, Some(tvm), &ranges, Some(&permit))
        .unwrap();
    pt.remove(tvm, &permit).unwrap();
    assert!(hw.gstage.is_empty());

    // Reusing the same handle must not observe stale mappings.
    pt.registry_mut().create(tvm).unwrap();
    assert!(!hw.gstage.contains_key(&(tvm, only_gpa.get())));
    assert!(!hw.gstage.contains_key(&(tvm, 0)));
}

#[test]
fn test_partial_measured_failure_marks_dirty() {
    let tvm = TsmHandle::new(2);
    let table = Box::leak(Box::new([0u8; 9]));
    table[2] = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE).to_byte();
    table[3] = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE).to_byte();
    table[4] = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE).to_byte();
    let mut reg = TvmRegistry::<2>::new();
    reg.register_hart(0, &mut LogHardware::default()).unwrap();
    reg.create(tvm).unwrap();
    let mut pt = PageTable::new(reg, hpa(0), table, FixedPageEpochStore::<8>::new()).unwrap();

    let mut hw = LogHardware {
        log: Vec::new(),
        fail_on: Some(Hook::CopyAndMeasure(tvm, hpa(8), hpa(3), gpa(1))),
    };
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(tvm),
            &[PageChange::measured(hpa(2), hpa(7), gpa(0), 2)],
            None,
        ),
        Err(TransitionError::Hardware(Error::Io))
    );
    // Page hpa(2) copied and mapped before hpa(3) failed, so it stays
    // ConfidentialMapped; hpa(3) may hold host data and is ConfidentialDirty.
    let owner = pt.registry().owner_for(tvm).unwrap();
    assert_eq!(
        pt.meta(hpa(2)).unwrap(),
        PageMeta::new(PageState::ConfidentialMapped, owner)
    );
    assert_eq!(
        pt.meta(hpa(3)).unwrap(),
        PageMeta::new(PageState::ConfidentialDirty, PageOwner::NONE)
    );

    // The measurement may already include pages the TVM does not own, so
    // apply marks the TVM Destroying: it can never finalize or enter.
    assert!(pt.registry().is_destroying(tvm));
    assert_eq!(
        pt.registry_mut().set_finalized(tvm),
        Err(Error::InvalidState)
    );
    assert_eq!(
        pt.registry_mut().enter(tvm, VcpuId::new(0), 0),
        Err(Error::InvalidState)
    );
    hw.fail_on = None;
    hw.log.clear();
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(tvm),
            &[PageChange::new(PageOp::AddZero, hpa(4), gpa(0), 1)],
            None,
        ),
        Err(TransitionError::WrongState)
    );
    assert!(hw.log.is_empty());

    // Teardown releases hpa(2), then both pages scrub clean.
    let permit = pt.registry_mut().stop(tvm, &mut hw).unwrap();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::host(PageOp::ReleaseTvm, hpa(2), 1)],
        Some(&permit),
    )
    .unwrap();
    pt.remove(tvm, &permit).unwrap();
    pt.apply(
        &mut hw,
        None,
        &[PageChange::host(PageOp::Scrub, hpa(2), 2)],
        None,
    )
    .unwrap();
    for page in [hpa(2), hpa(3)] {
        assert_eq!(
            pt.meta(page).unwrap(),
            PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE)
        );
    }

    // Re-scrubbing an already unassigned page is idempotent and zeroes it.
    hw.log.clear();
    pt.apply(
        &mut hw,
        None,
        &[PageChange::host(PageOp::Scrub, hpa(4), 1)],
        None,
    )
    .unwrap();
    assert_eq!(hw.log, vec![Hook::ZeroPage(hpa(4), PageKind::Confidential)]);
    assert_eq!(
        pt.meta(hpa(4)).unwrap().state(),
        PageState::ConfidentialUnassigned
    );
}

#[test]
fn test_ack_vcpu_trap_runs_leave_tvm_before_exit() {
    let (tvm, mut pt) = ready_clean_table();
    let mut hw = LogHardware::default();
    pt.registry_mut().set_finalized(tvm).unwrap();
    pt.registry_mut().enter(tvm, VcpuId::new(0), 0).unwrap();
    pt.registry_mut().begin_tvm_fence(tvm).unwrap();

    assert_eq!(pt.registry_mut().ack_vcpu_trap(tvm, 0, &mut hw), Ok(()));
    assert_eq!(hw.log, vec![Hook::LeaveTvm(0)]);
    assert!(pt.registry().running_harts(tvm).unwrap().is_empty());
    assert!(
        pt.registry()
            .fence_state(tvm)
            .unwrap()
            .completed_proof()
            .is_some()
    );
}

#[test]
fn test_measured_map_failure_destroys_tvm() {
    let (tvm, mut pt) = ready_clean_table();
    let owner = pt.registry().owner_for(tvm).unwrap();
    let mut hw = LogHardware {
        log: Vec::new(),
        fail_on: Some(Hook::MapPage(
            tvm,
            PageOp::AddMeasured,
            PageKind::Confidential,
            hpa(2),
            gpa(0),
        )),
    };
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(tvm),
            &[PageChange::measured(hpa(2), hpa(7), gpa(0), 1)],
            None,
        ),
        Err(TransitionError::Hardware(Error::Io))
    );
    assert!(pt.registry().is_destroying(tvm));
    // copy_and_measure already wrote host data into hpa(2), so the failed
    // page must be ConfidentialDirty (unowned), never clean.
    assert_eq!(
        pt.meta(hpa(2)).unwrap(),
        PageMeta::new(PageState::ConfidentialDirty, PageOwner::NONE)
    );
    assert_eq!(
        pt.registry_mut().set_finalized(tvm),
        Err(Error::InvalidState)
    );
    assert_eq!(
        pt.registry_mut().enter(tvm, VcpuId::new(0), 0),
        Err(Error::InvalidState)
    );
    let permit = pt.registry_mut().stop(tvm, &mut hw).unwrap();
    let ranges: Vec<_> = (0..9)
        .filter(|&i| pt.meta(hpa(i)).is_some_and(|m| m.owner() == owner))
        .map(|i| PageChange::host(PageOp::ReleaseTvm, hpa(i), 1))
        .collect();
    pt.apply(&mut hw, Some(tvm), &ranges, Some(&permit))
        .unwrap();
    pt.remove(tvm, &permit).unwrap();
}

#[test]
fn test_misaligned_or_overflowing_gpa_fails_pass1() {
    let (tvm, mut pt) = ready_clean_table();
    pt.registry_mut().set_finalized(tvm).unwrap();
    let mut hw = LogHardware::default();
    let before = snapshot(&pt);

    for op in [
        PageOp::AddZero,
        PageOp::AddMeasured,
        PageOp::AddShared,
        PageOp::Block,
        PageOp::Unblock,
        PageOp::Remove,
    ] {
        let misaligned = if op == PageOp::AddMeasured {
            PageChange::measured(
                hpa(2),
                HostPhysAddr::new(SRC),
                GuestPhysAddr::new(0x1001),
                1,
            )
        } else {
            PageChange::new(op, hpa(2), GuestPhysAddr::new(0x1001), 1)
        };
        assert_eq!(
            pt.apply(&mut hw, Some(tvm), &[misaligned], None),
            Err(TransitionError::Misaligned),
            "{op:?}"
        );
        let overflow = if op == PageOp::AddMeasured {
            PageChange::measured(
                hpa(2),
                HostPhysAddr::new(SRC),
                GuestPhysAddr::new(0xFFFF_FFFF_FFFF_F000),
                2,
            )
        } else {
            PageChange::new(op, hpa(2), GuestPhysAddr::new(0xFFFF_FFFF_FFFF_F000), 2)
        };
        assert_eq!(
            pt.apply(&mut hw, Some(tvm), &[overflow], None),
            Err(TransitionError::Overflow),
            "{op:?}"
        );
    }
    assert!(hw.log.is_empty());
    assert_eq!(snapshot(&pt), before);
}

#[test]
fn test_add_vcpu_state_refused_after_finalization() {
    let (tvm, mut pt) = ready_clean_table();
    let mut hw = LogHardware::default();

    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::host(PageOp::AddVcpuState, hpa(2), 1)],
        None,
    )
    .unwrap();
    assert_eq!(pt.meta(hpa(2)).unwrap().state(), PageState::TsmPrivate);

    pt.registry_mut().set_finalized(tvm).unwrap();
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(tvm),
            &[PageChange::host(PageOp::AddVcpuState, hpa(4), 1)],
            None,
        ),
        Err(TransitionError::WrongState)
    );
    assert!(hw.log.is_empty());
    assert_eq!(
        pt.meta(hpa(4)).unwrap().state(),
        PageState::ConfidentialUnassigned
    );
}

#[test]
fn test_sim_hardware_enforces_mapping_contracts() {
    let tvm = TsmHandle::new(1);
    let mut hw = SimHardware::new(9);
    hw.declare_confidential(tvm, 0x1_0000, 0x4000);
    hw.declare_shared(tvm, 0x2_0000, 0x4000);
    hw.host_access.insert(hpa(0).get(), false);
    hw.mem.insert(hpa(0).get(), 0);

    let conf_gpa = GuestPhysAddr::new(0x1_0000);
    let shared_gpa = GuestPhysAddr::new(0x2_0000);
    let undeclared_gpa = GuestPhysAddr::new(0x3_0000);

    assert_eq!(
        hw.map_page(
            tvm,
            PageOp::AddZero,
            PageKind::Confidential,
            hpa(0),
            undeclared_gpa
        ),
        Err(Error::Denied)
    );
    assert_eq!(
        hw.map_page(tvm, PageOp::AddShared, PageKind::Shared, hpa(1), conf_gpa),
        Err(Error::Denied)
    );
    assert_eq!(
        hw.map_page(
            tvm,
            PageOp::AddZero,
            PageKind::Confidential,
            hpa(0),
            shared_gpa
        ),
        Err(Error::Denied)
    );
    assert_eq!(
        hw.map_page(
            tvm,
            PageOp::AddZero,
            PageKind::Confidential,
            hpa(0),
            conf_gpa
        ),
        Ok(())
    );
    assert_eq!(
        hw.map_page(
            tvm,
            PageOp::AddZero,
            PageKind::Confidential,
            hpa(0),
            conf_gpa
        ),
        Err(Error::InvalidState)
    );
    assert_eq!(
        hw.unmap_page(tvm, PageOp::Block, PageKind::Confidential, hpa(1), conf_gpa),
        Err(Error::Denied)
    );
    assert_eq!(hw.gstage.get(&(tvm, conf_gpa.get())), Some(&hpa(0).get()));
    // Remove fails while the region map says the GPA is confidential, and
    // succeeds once the guest shares the range (a different kind).
    assert_eq!(
        hw.unmap_page(
            tvm,
            PageOp::Remove,
            PageKind::Confidential,
            hpa(0),
            conf_gpa
        ),
        Err(Error::Denied)
    );
    hw.declare_shared(tvm, 0x1_0000, 0x1000);
    assert_eq!(
        hw.unmap_page(
            tvm,
            PageOp::Remove,
            PageKind::Confidential,
            hpa(0),
            conf_gpa
        ),
        Ok(())
    );
    // Once the PTE is empty, a second Remove fails even at the same GPA.
    assert_eq!(
        hw.unmap_page(
            tvm,
            PageOp::Remove,
            PageKind::Confidential,
            hpa(0),
            conf_gpa
        ),
        Err(Error::Denied)
    );
    assert_eq!(
        hw.map_page(tvm, PageOp::AddShared, PageKind::Shared, hpa(1), shared_gpa),
        Ok(())
    );
    hw.check_invariants();
}

#[test]
fn test_unmap_page_rejects_mismatched_gpa_when_mapped_elsewhere() {
    let mut hw = SimHardware::new(9);
    let tvm = TsmHandle::new(1);
    let p0 = HostPhysAddr::new(0x4000_0000);
    hw.declare_confidential(tvm, 0x1_0000, 0x1000);
    hw.gstage.insert((tvm, 0x1_0000), p0.get());
    assert_eq!(
        hw.unmap_page(
            tvm,
            PageOp::Block,
            PageKind::Confidential,
            p0,
            GuestPhysAddr::new(0x9990_0000)
        ),
        Err(Error::Denied)
    );
    assert_eq!(
        hw.unmap_page(
            tvm,
            PageOp::Block,
            PageKind::Confidential,
            p0,
            GuestPhysAddr::new(0x1_0000)
        ),
        Ok(())
    );
    assert_eq!(
        hw.blocked.get(&(tvm, 0x1_0000)),
        Some(&(p0.get(), PageKind::Confidential))
    );
    assert_eq!(
        hw.unmap_page(
            tvm,
            PageOp::Remove,
            PageKind::Confidential,
            p0,
            GuestPhysAddr::new(0x9990_0000)
        ),
        Err(Error::Denied)
    );
    hw.declare_shared(tvm, 0x1_0000, 0x1000);
    assert_eq!(
        hw.unmap_page(
            tvm,
            PageOp::Remove,
            PageKind::Confidential,
            p0,
            GuestPhysAddr::new(0x1_0000)
        ),
        Ok(())
    );
    assert!(hw.blocked.is_empty());
}

#[test]
fn test_blocked_gpa_taken_until_unblock() {
    let tvm = TsmHandle::new(1);
    let mut hw = SimHardware::new(9);
    hw.declare_confidential(tvm, 0x1_0000, 0x2000);
    hw.host_access.insert(hpa(0).get(), false);
    hw.host_access.insert(hpa(2).get(), false);
    hw.mem.insert(hpa(0).get(), 0);
    hw.mem.insert(hpa(2).get(), 0);
    let gpa = GuestPhysAddr::new(0x1_0000);

    assert_eq!(
        hw.map_page(tvm, PageOp::AddZero, PageKind::Confidential, hpa(0), gpa),
        Ok(())
    );
    assert_eq!(
        hw.unmap_page(tvm, PageOp::Block, PageKind::Confidential, hpa(0), gpa),
        Ok(())
    );
    assert_eq!(
        hw.map_page(tvm, PageOp::AddZero, PageKind::Confidential, hpa(2), gpa),
        Err(Error::InvalidState)
    );
    // Unblock must restore the same HPA, GPA, and region kind.
    assert_eq!(
        hw.map_page(tvm, PageOp::Unblock, PageKind::Confidential, hpa(2), gpa),
        Err(Error::Denied)
    );
    assert_eq!(
        hw.map_page(tvm, PageOp::Unblock, PageKind::Confidential, hpa(0), gpa),
        Ok(())
    );
    assert_eq!(hw.gstage.get(&(tvm, gpa.get())), Some(&hpa(0).get()));
}

#[test]
fn test_unblock_shared_page_restores_shared_mapping() {
    let tvm = TsmHandle::new(1);
    let mut hw = SimHardware::new(9);
    hw.declare_confidential(tvm, 0x1_0000, 0x1000);
    hw.declare_shared(tvm, 0x2_0000, 0x1000);
    hw.host_access.insert(hpa(0).get(), false);
    hw.host_access.insert(hpa(1).get(), true);
    hw.mem.insert(hpa(1).get(), 0);
    let conf_gpa = GuestPhysAddr::new(0x1_0000);
    let shared_gpa = GuestPhysAddr::new(0x2_0000);

    assert_eq!(
        hw.map_page(tvm, PageOp::AddShared, PageKind::Shared, hpa(1), shared_gpa),
        Ok(())
    );
    assert_eq!(
        hw.unmap_page(tvm, PageOp::Block, PageKind::Shared, hpa(1), shared_gpa),
        Ok(())
    );
    // Region kind must match the pre-Block mapping.
    assert_eq!(
        hw.map_page(tvm, PageOp::Unblock, PageKind::Shared, hpa(1), conf_gpa),
        Err(Error::Denied)
    );
    assert_eq!(
        hw.map_page(tvm, PageOp::Unblock, PageKind::Shared, hpa(1), shared_gpa),
        Ok(())
    );
    assert_eq!(hw.gstage.get(&(tvm, shared_gpa.get())), Some(&hpa(1).get()));
    hw.check_invariants();
}

#[test]
fn test_earlier_hook_failure_spares_later_measured() {
    let mut reg = TvmRegistry::<1>::new();
    let mut boot_hw = NullPageHardware;
    assert!(reg.register_hart(0, &mut boot_hw).is_ok());
    let tvm = TsmHandle::new(1);
    let owner = reg.create(tvm).unwrap();
    let inv = reg.fence_state(tvm).unwrap().mark_invalidation();
    let mut epochs = FixedPageEpochStore::<4>::new();
    assert!(epochs.try_record_invalidation(hpa(0), inv));
    let mut table = [0u8; 9];
    table[0] = PageMeta::new(PageState::ConfidentialBlocked, owner).to_byte();
    table[1] = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE).to_byte();
    let mut pt = PageTable::new(reg, hpa(0), &mut table, epochs).unwrap();
    let mut hw = LogHardware {
        log: Vec::new(),
        fail_on: Some(Hook::MapPage(
            tvm,
            PageOp::Unblock,
            PageKind::Confidential,
            hpa(0),
            GuestPhysAddr::new(0x1_0000),
        )),
    };
    let res = pt.apply(
        &mut hw,
        Some(tvm),
        &[
            PageChange::new(PageOp::Unblock, hpa(0), GuestPhysAddr::new(0x1_0000), 1),
            PageChange::measured(hpa(1), hpa(5), GuestPhysAddr::new(0x1_1000), 1),
        ],
        None,
    );
    // Unblock runs first and fails in map_page, so AddMeasured never runs:
    // the TVM is still live and hpa(1) is untouched.
    assert_eq!(res, Err(TransitionError::Hardware(Error::Io)));
    assert!(!pt.registry().is_destroying(tvm));
    assert_eq!(hw.log.len(), 1);
    assert_eq!(
        pt.meta(hpa(0)).unwrap(),
        PageMeta::new(PageState::ConfidentialBlocked, owner)
    );
    assert_eq!(pt.epochs().invalidation_ticket(hpa(0)), Some(inv));
    assert_eq!(
        pt.meta(hpa(1)).unwrap(),
        PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE)
    );
}

fn sim_confidential_table() -> (
    TsmHandle,
    PageTable<'static, 1, FixedPageEpochStore<8>>,
    SimHardware,
) {
    let tvm = TsmHandle::new(1);
    let mut reg = TvmRegistry::<1>::new();
    let mut hw = SimHardware::new(9);
    reg.register_hart(0, &mut hw).unwrap();
    reg.create(tvm).unwrap();
    let table = Box::leak(Box::new([0u8; 9]));
    let mut pt = PageTable::new(reg, hpa(0), table, FixedPageEpochStore::new()).unwrap();
    convert_and_scrub(&mut pt, &mut hw, hpa(1), 3);
    pt.registry_mut().set_finalized(tvm).unwrap();
    hw.declare_confidential(tvm, gpa(0).get(), 0x8000);
    (tvm, pt, hw)
}

#[test]
fn test_failed_unblock_stays_blocked() {
    let (tvm, mut pt, mut hw) = sim_confidential_table();
    let page = hpa(1);
    let owner = pt.registry().owner_for(tvm).unwrap();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::AddZero, page, gpa(0), 1)],
        None,
    )
    .unwrap();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::Block, page, gpa(0), 1)],
        None,
    )
    .unwrap();

    // Unblock at a wrong GPA fails in map_page before the state commits, so
    // the metadata stays ConfidentialBlocked and the PTE at gpa(0) stays
    // blocked.
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(tvm),
            &[PageChange::new(PageOp::Unblock, page, gpa(1), 1)],
            None,
        ),
        Err(TransitionError::Hardware(Error::Denied))
    );
    // Because the metadata is still blocked, a second Block is refused by
    // the state machine, and Unblock at another GPA still fails.
    for (op, expected) in [
        (PageOp::Block, TransitionError::WrongState),
        (PageOp::Unblock, TransitionError::Hardware(Error::Denied)),
    ] {
        assert_eq!(
            pt.apply(
                &mut hw,
                Some(tvm),
                &[PageChange::new(op, page, gpa(2), 1)],
                None,
            ),
            Err(expected)
        );
        assert_eq!(
            pt.meta(page).unwrap(),
            PageMeta::new(PageState::ConfidentialBlocked, owner)
        );
        assert!(!hw.gstage.contains_key(&(tvm, gpa(2).get())));
        assert_eq!(
            hw.blocked.get(&(tvm, gpa(0).get())),
            Some(&(page.get(), PageKind::Confidential))
        );
    }

    // Unblock at the original GPA still succeeds.
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::Unblock, page, gpa(0), 1)],
        None,
    )
    .unwrap();
    assert_eq!(hw.gstage.get(&(tvm, gpa(0).get())), Some(&page.get()));
    hw.check_invariants();
}

#[test]
fn test_remove_fails_after_guest_unshares_gpa() {
    let (tvm, mut pt, mut hw) = sim_confidential_table();
    let first = hpa(1);
    let second = hpa(2);

    // Guest shares the GPA, the old page is blocked and removed, then the
    // guest unshares the GPA and gets a fresh private page there.
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::AddZero, first, gpa(0), 1)],
        None,
    )
    .unwrap();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::Block, first, gpa(0), 1)],
        None,
    )
    .unwrap();
    pt.registry_mut().enter(tvm, VcpuId::new(0), 0).unwrap();
    pt.registry_mut().begin_tvm_fence(tvm).unwrap();
    pt.registry_mut().ack_vcpu_trap(tvm, 0, &mut hw).unwrap();
    hw.declare_shared(tvm, gpa(0).get(), 4096);
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::Remove, first, gpa(0), 1)],
        None,
    )
    .unwrap();
    hw.revoke_shared(tvm, gpa(0).get(), 4096);

    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::AddZero, second, gpa(0), 1)],
        None,
    )
    .unwrap();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::Block, second, gpa(0), 1)],
        None,
    )
    .unwrap();
    pt.registry_mut().enter(tvm, VcpuId::new(0), 0).unwrap();
    pt.registry_mut().begin_tvm_fence(tvm).unwrap();
    pt.registry_mut().ack_vcpu_trap(tvm, 0, &mut hw).unwrap();

    // The region map says confidential again, so Remove must fail even
    // though this GPA was once shared.
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(tvm),
            &[PageChange::new(PageOp::Remove, second, gpa(0), 1)],
            None,
        ),
        Err(TransitionError::Hardware(Error::Denied))
    );
    assert_eq!(
        pt.meta(second).unwrap().state(),
        PageState::ConfidentialBlocked
    );
    assert_eq!(
        hw.blocked.get(&(tvm, gpa(0).get())),
        Some(&(second.get(), PageKind::Confidential))
    );
}

#[test]
fn test_batch_second_page_wrong_gpa_stops() {
    let (tvm, mut pt, mut hw) = sim_confidential_table();
    // Map gpa(1) to hpa(3) so the second page's GPA is already occupied.
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::AddZero, hpa(3), gpa(1), 1)],
        None,
    )
    .unwrap();

    assert_eq!(
        pt.apply(
            &mut hw,
            Some(tvm),
            &[PageChange::new(PageOp::AddZero, hpa(1), gpa(0), 2)],
            None,
        ),
        Err(TransitionError::Hardware(Error::InvalidState))
    );
    // Page 1 mapped and stays owned; page 2 failed before its state
    // committed and stays ConfidentialUnassigned so it can be donated again.
    assert_eq!(
        pt.meta(hpa(1)).unwrap().state(),
        PageState::ConfidentialMapped
    );
    assert_eq!(
        pt.meta(hpa(2)).unwrap(),
        PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE)
    );
    assert!(!hw.gstage.contains_key(&(tvm, gpa(2).get())));
    assert_eq!(hw.gstage.get(&(tvm, gpa(1).get())), Some(&hpa(3).get()));
    hw.check_invariants();
}

#[test]
fn test_four_page_batch_stops_at_second_page() {
    let tvm = TsmHandle::new(1);
    let mut reg = TvmRegistry::<2>::new();
    reg.register_hart(0, &mut LogHardware::default()).unwrap();
    let owner = reg.create(tvm).unwrap();
    reg.set_finalized(tvm).unwrap();
    let table = Box::leak(Box::new([0u8; 6]));
    for byte in table.iter_mut().skip(1).take(4) {
        *byte = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE).to_byte();
    }
    let mut pt = PageTable::new(reg, hpa(0), table, FixedPageEpochStore::<8>::new()).unwrap();
    let mut hw = LogHardware {
        log: Vec::new(),
        fail_on: Some(Hook::MapPage(
            tvm,
            PageOp::AddZero,
            PageKind::Confidential,
            hpa(2),
            gpa(1),
        )),
    };
    // hpa(1)..hpa(4) are ConfidentialUnassigned; page 2 of 4 fails to map.
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(tvm),
            &[PageChange::new(PageOp::AddZero, hpa(1), gpa(0), 4)],
            None,
        ),
        Err(TransitionError::Hardware(Error::Io))
    );
    assert_eq!(hw.log.len(), 2);
    assert_eq!(
        pt.meta(hpa(1)).unwrap(),
        PageMeta::new(PageState::ConfidentialMapped, owner)
    );
    for page in [hpa(2), hpa(3), hpa(4)] {
        assert_eq!(
            pt.meta(page).unwrap(),
            PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE)
        );
    }

    // Reclaim(hpa(2)): the page commits to NonConfidential, then
    // restore_host_access fails. A retry of Reclaim on a NonConfidential
    // page reaches restore_host_access again.
    let mut hw = LogHardware {
        log: Vec::new(),
        fail_on: Some(Hook::RestoreHostAccess(hpa(2), 4096)),
    };
    assert_eq!(
        pt.apply(
            &mut hw,
            None,
            &[PageChange::host(PageOp::Reclaim, hpa(2), 1)],
            None,
        ),
        Err(TransitionError::Hardware(Error::Io))
    );
    assert_eq!(
        pt.meta(hpa(2)).unwrap(),
        PageMeta::new(PageState::NonConfidential, PageOwner::NONE)
    );
    hw.log.clear();
    hw.fail_on = None;
    pt.apply(
        &mut hw,
        None,
        &[PageChange::host(PageOp::Reclaim, hpa(2), 1)],
        None,
    )
    .unwrap();
    assert_eq!(hw.log, vec![Hook::RestoreHostAccess(hpa(2), 4096)]);
}

#[test]
fn test_failed_unblock_keeps_ticket_for_remove() {
    let (tvm, mut pt, mut hw) = sim_confidential_table();
    let page = hpa(1);
    let shared_page = hpa(6);
    hw.declare_shared(tvm, gpa(8).get(), 4096);
    pt.apply(
        &mut hw,
        Some(tvm),
        &[
            PageChange::new(PageOp::AddZero, page, gpa(0), 1),
            PageChange::new(PageOp::AddShared, shared_page, gpa(8), 1),
        ],
        None,
    )
    .unwrap();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::Block, page, gpa(0), 1)],
        None,
    )
    .unwrap();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::Block, shared_page, gpa(8), 1)],
        None,
    )
    .unwrap();

    // Guest shares gpa(0) and unshares gpa(8); Unblock fails on both
    // (wrong GPA for the confidential page, non-shared region for the
    // shared page). Both pages must stay removable after a fence.
    hw.declare_shared(tvm, gpa(0).get(), 4096);
    hw.revoke_shared(tvm, gpa(8).get(), 4096);
    assert!(pt.epochs().invalidation_ticket(page).is_some());
    assert!(pt.epochs().invalidation_ticket(shared_page).is_some());
    for (p, g) in [(page, gpa(1)), (shared_page, gpa(8))] {
        assert_eq!(
            pt.apply(
                &mut hw,
                Some(tvm),
                &[PageChange::new(PageOp::Unblock, p, g, 1)],
                None,
            ),
            Err(TransitionError::Hardware(Error::Denied))
        );
    }
    assert!(pt.epochs().invalidation_ticket(page).is_some());
    assert!(pt.epochs().invalidation_ticket(shared_page).is_some());

    pt.registry_mut().enter(tvm, VcpuId::new(0), 0).unwrap();
    pt.registry_mut().begin_tvm_fence(tvm).unwrap();
    pt.registry_mut().ack_vcpu_trap(tvm, 0, &mut hw).unwrap();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::Remove, page, gpa(0), 1)],
        None,
    )
    .unwrap();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::Remove, shared_page, gpa(8), 1)],
        None,
    )
    .unwrap();
    hw.check_invariants();
}

#[test]
fn test_multi_page_block_remove_uses_per_page_gpa() {
    // Each page of a multi-page Block and Remove must pass its own GPA to
    // SimHardware; passing a constant base GPA fails on the second page.
    let (tvm, mut pt, mut hw) = sim_confidential_table();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::AddZero, hpa(1), gpa(0), 2)],
        None,
    )
    .unwrap();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::Block, hpa(1), gpa(0), 2)],
        None,
    )
    .unwrap();
    for page in [hpa(1), hpa(2)] {
        assert_eq!(
            pt.meta(page).unwrap().state(),
            PageState::ConfidentialBlocked
        );
    }

    pt.registry_mut().enter(tvm, VcpuId::new(0), 0).unwrap();
    pt.registry_mut().begin_tvm_fence(tvm).unwrap();
    pt.registry_mut().ack_vcpu_trap(tvm, 0, &mut hw).unwrap();
    // Guest shared the invalidated range, so Remove may empty its PTEs.
    hw.declare_shared(tvm, gpa(0).get(), 0x2000);
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::Remove, hpa(1), gpa(0), 2)],
        None,
    )
    .unwrap();
    for page in [hpa(1), hpa(2)] {
        assert_eq!(pt.meta(page).unwrap().state(), PageState::ConfidentialDirty);
    }
    assert!(hw.gstage.is_empty());
    assert!(hw.blocked.is_empty());
    hw.check_invariants();
}

#[test]
fn test_second_page_wrong_gpa_leaves_it_untouched() {
    // A wrong second-page GPA fails Block or Remove in SimHardware without
    // mutating the second page's metadata or G-stage/blocked entry.
    let (tvm, mut pt, mut hw) = sim_confidential_table();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[
            PageChange::new(PageOp::AddZero, hpa(1), gpa(0), 2),
            PageChange::new(PageOp::AddZero, hpa(3), gpa(2), 1),
        ],
        None,
    )
    .unwrap();

    // gpa(1) is occupied by hpa(3) instead of hpa(2).
    hw.gstage.insert((tvm, gpa(1).get()), hpa(3).get());
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(tvm),
            &[PageChange::new(PageOp::Block, hpa(1), gpa(0), 2)],
            None,
        ),
        Err(TransitionError::Hardware(Error::Denied))
    );
    assert_eq!(
        pt.meta(hpa(2)).unwrap().state(),
        PageState::ConfidentialMapped
    );
    assert_eq!(hw.gstage.get(&(tvm, gpa(1).get())), Some(&hpa(3).get()));

    // Restore gpa(1), unblock hpa(1), and block both pages for Remove.
    hw.gstage.insert((tvm, gpa(1).get()), hpa(2).get());
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::Unblock, hpa(1), gpa(0), 1)],
        None,
    )
    .unwrap();
    pt.apply(
        &mut hw,
        Some(tvm),
        &[PageChange::new(PageOp::Block, hpa(1), gpa(0), 2)],
        None,
    )
    .unwrap();
    pt.registry_mut().enter(tvm, VcpuId::new(0), 0).unwrap();
    pt.registry_mut().begin_tvm_fence(tvm).unwrap();
    pt.registry_mut().ack_vcpu_trap(tvm, 0, &mut hw).unwrap();
    hw.declare_shared(tvm, gpa(0).get(), 0x2000);

    // Now the second page's blocked entry names the wrong physical page.
    hw.blocked
        .insert((tvm, gpa(1).get()), (hpa(3).get(), PageKind::Confidential));
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(tvm),
            &[PageChange::new(PageOp::Remove, hpa(1), gpa(0), 2)],
            None,
        ),
        Err(TransitionError::Hardware(Error::Denied))
    );
    assert_eq!(
        pt.meta(hpa(2)).unwrap().state(),
        PageState::ConfidentialBlocked
    );
    assert_eq!(
        hw.blocked.get(&(tvm, gpa(1).get())),
        Some(&(hpa(3).get(), PageKind::Confidential))
    );
}
