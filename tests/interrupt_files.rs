//! Tests for `covi` IMSIC interrupt-file tracking in `PageTable`.

#![cfg(feature = "covi")]

use opentsm::abi::{Error, GuestPhysAddr, HostPhysAddr, Result, TsmHandle, VcpuId};
use opentsm::{
    FixedPageEpochStore, PageChange, PageHardware, PageKind, PageMeta, PageOp, PageOwner,
    PageState, PageTable, TransitionError, TvmRegistry,
};

mod support;

use support::{SimHardware, convert_and_scrub, hpa, snapshot};

const PAGES: usize = 24;

fn imsic_gpa_at(i: u64) -> GuestPhysAddr {
    GuestPhysAddr::new(0x20_0000 + i * 4096)
}

#[derive(Default)]
struct RecordingHardware {
    zeroed: Vec<(HostPhysAddr, PageKind)>,
    mapped: Vec<(TsmHandle, PageOp, PageKind, HostPhysAddr, GuestPhysAddr)>,
    unmapped: Vec<(TsmHandle, PageOp, PageKind, HostPhysAddr, GuestPhysAddr)>,
    restored: Vec<(HostPhysAddr, u64)>,
    fail_map: bool,
}

impl PageHardware for RecordingHardware {
    fn remove_host_access(&mut self, _addr: HostPhysAddr, _len: u64) -> Result<()> {
        Ok(())
    }

    fn restore_host_access(&mut self, addr: HostPhysAddr, len: u64) -> Result<()> {
        self.restored.push((addr, len));
        Ok(())
    }

    fn refresh_hart(&mut self, _hart: u32) -> Result<()> {
        Ok(())
    }

    fn leave_tvm(&mut self, _hart: u32) {}

    fn zero_page(&mut self, addr: HostPhysAddr, kind: PageKind) -> Result<()> {
        self.zeroed.push((addr, kind));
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
        tvm: TsmHandle,
        op: PageOp,
        kind: PageKind,
        addr: HostPhysAddr,
        gpa: GuestPhysAddr,
    ) -> Result<()> {
        self.mapped.push((tvm, op, kind, addr, gpa));
        if self.fail_map {
            return Err(Error::Denied);
        }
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
        self.unmapped.push((tvm, op, kind, addr, gpa));
        Ok(())
    }

    fn unmap_tvm(&mut self, _tvm: TsmHandle) -> Result<()> {
        Ok(())
    }
}

fn table_with_tvms(
    base: HostPhysAddr,
    pages: usize,
) -> (
    TsmHandle,
    TsmHandle,
    PageTable<'static, 2, FixedPageEpochStore<16>>,
) {
    let mut reg = TvmRegistry::<2>::new();
    let mut hw = RecordingHardware::default();
    reg.register_hart(0, &mut hw).unwrap();
    let a = TsmHandle::new(1);
    let b = TsmHandle::new(2);
    reg.create(a).unwrap();
    reg.create(b).unwrap();
    let table = Box::leak(vec![0u8; pages].into_boxed_slice());
    let pt = PageTable::new(reg, base, table, FixedPageEpochStore::new()).unwrap();
    (a, b, pt)
}

#[test]
fn test_interrupt_file_registration() {
    let (_a, _b, mut pt) = table_with_tvms(hpa(0), PAGES);
    pt.interrupt_files(hpa(4), 4).unwrap();
    assert!(!pt.is_interrupt_file(hpa(3)));
    assert!(pt.is_interrupt_file(hpa(4)));
    assert!(pt.is_interrupt_file(hpa(5)));
    assert!(!pt.is_interrupt_file(hpa(8)));
    assert!(!pt.is_interrupt_file(HostPhysAddr::new(hpa(4).get() + 1)));
    assert!(!pt.is_interrupt_file(hpa(100)));

    // Reserving a page inside the window (such as an S-level IMSIC file)
    // keeps it Reserved.
    pt.reserve(hpa(4), 1).unwrap();
    pt.reserve(hpa(6), 1).unwrap();
    let before = snapshot(&pt);
    assert_eq!(
        pt.interrupt_files(hpa(3), 5),
        Err(TransitionError::OverlappingRanges)
    );
    assert_eq!(snapshot(&pt), before);
    // A second window cannot replace an already-registered window.
    assert_eq!(
        pt.interrupt_files(hpa(8), 2),
        Err(TransitionError::OverlappingRanges)
    );
    assert!(pt.is_interrupt_file(hpa(4)));
    assert!(!pt.is_interrupt_file(hpa(8)));
    let (_a2, _b2, mut pt2) = table_with_tvms(hpa(0), PAGES);
    pt2.interrupt_files(hpa(8), 2).unwrap();
    assert!(pt2.is_interrupt_file(hpa(8)));
    assert!(pt2.is_interrupt_file(hpa(9)));
    assert!(!pt2.is_interrupt_file(hpa(10)));
    assert_eq!(pt.meta(hpa(4)).unwrap().state(), PageState::Reserved);
    assert_eq!(pt.meta(hpa(6)).unwrap().state(), PageState::Reserved);
    assert_eq!(pt.meta(hpa(5)).unwrap().state(), PageState::NonConfidential);
}

#[test]
fn test_interrupt_file_registration_errors() {
    let (a, _b, mut pt) = table_with_tvms(hpa(0), PAGES);
    let mut hw = RecordingHardware::default();
    convert_and_scrub(&mut pt, &mut hw, hpa(20), 1);
    pt.registry_mut().set_finalized(a).unwrap();
    pt.apply(
        &mut hw,
        Some(a),
        &[PageChange::new(
            PageOp::AddZero,
            hpa(20),
            imsic_gpa_at(0),
            1,
        )],
        None,
    )
    .unwrap();

    assert_eq!(
        pt.interrupt_files(HostPhysAddr::new(hpa(0).get() + 1), 1),
        Err(TransitionError::Misaligned)
    );
    assert_eq!(
        pt.interrupt_files(hpa(PAGES as u64 - 1), 2),
        Err(TransitionError::NotTracked)
    );
    // No partial registration when a later page in the range is owned.
    assert_eq!(
        pt.interrupt_files(hpa(19), 2),
        Err(TransitionError::WrongState)
    );
    assert!(!pt.is_interrupt_file(hpa(19)));

    pt.interrupt_files(hpa(4), 3).unwrap();
    let before = snapshot(&pt);
    assert_eq!(
        pt.interrupt_files(hpa(6), 2),
        Err(TransitionError::OverlappingRanges)
    );
    assert!(!pt.is_interrupt_file(hpa(7)));
    assert_eq!(snapshot(&pt), before);
}

#[test]
fn test_interrupt_files_refuse_ram_ops() {
    let (a, _b, mut pt) = table_with_tvms(hpa(0), PAGES);
    let mut hw = RecordingHardware::default();
    pt.registry_mut().set_finalized(a).unwrap();
    pt.interrupt_files(hpa(4), 2).unwrap();
    convert_and_scrub(&mut pt, &mut hw, hpa(4), 1);
    let before = snapshot(&pt);

    let ram_ops = [
        PageChange::new(PageOp::AddZero, hpa(4), imsic_gpa_at(0), 1),
        PageChange::new(PageOp::AddPageTable, hpa(4), imsic_gpa_at(0), 1),
        PageChange::host(PageOp::AddTvmState, hpa(4), 1),
        PageChange::host(PageOp::AddVcpuState, hpa(4), 1),
        PageChange::new(PageOp::AddShared, hpa(5), imsic_gpa_at(1), 1),
        PageChange::measured(hpa(4), hpa(10), imsic_gpa_at(0), 1),
        PageChange::measured(hpa(10), hpa(5), imsic_gpa_at(0), 1),
    ];
    for change in ram_ops {
        assert_eq!(
            pt.apply(&mut hw, Some(a), &[change], None),
            Err(TransitionError::WrongState),
            "op {:?} must refuse interrupt files",
            change.op
        );
    }
    assert_eq!(
        pt.bind_interrupt_file(&mut hw, a, hpa(10), imsic_gpa_at(0)),
        Err(TransitionError::WrongState)
    );
    assert_eq!(snapshot(&pt), before);
}

#[test]
fn test_interrupt_file_bind_unbind_and_reclaim() {
    let (a, b, mut pt) = table_with_tvms(hpa(0), PAGES);
    let mut hw = RecordingHardware::default();
    let file = hpa(4);
    pt.interrupt_files(file, 1).unwrap();
    convert_and_scrub(&mut pt, &mut hw, file, 1);
    assert_eq!(hw.zeroed, vec![(file, PageKind::InterruptFile)]);

    // Binding before finalization is refused, because the vCPU's guest
    // interrupt-file address can still change until FinalizeTvm.
    assert_eq!(
        pt.bind_interrupt_file(&mut hw, a, file, imsic_gpa_at(4)),
        Err(TransitionError::WrongState)
    );
    pt.registry_mut().set_finalized(a).unwrap();
    pt.registry_mut().set_finalized(b).unwrap();
    assert_eq!(
        pt.bind_interrupt_file(&mut hw, TsmHandle::new(9), file, imsic_gpa_at(4)),
        Err(TransitionError::WrongOwner)
    );
    assert_eq!(
        pt.bind_interrupt_file(&mut hw, a, file, GuestPhysAddr::new(3)),
        Err(TransitionError::Misaligned)
    );

    pt.bind_interrupt_file(&mut hw, a, file, imsic_gpa_at(4))
        .unwrap();
    let owner_a = pt.registry().owner_for(a).unwrap();
    assert_eq!(
        pt.meta(file).unwrap(),
        PageMeta::new(PageState::ConfidentialMapped, owner_a)
    );

    // Another TVM cannot bind or reclaim a file owned by TVM A.
    assert_eq!(
        pt.bind_interrupt_file(&mut hw, b, file, imsic_gpa_at(0)),
        Err(TransitionError::WrongOwner)
    );
    assert_eq!(
        pt.apply(
            &mut hw,
            None,
            &[PageChange::host(PageOp::Reclaim, file, 1)],
            None
        ),
        Err(TransitionError::WrongState)
    );

    // Unbind: Block, per-TVM fence, Remove, Scrub; then bind to TVM B.
    pt.apply(
        &mut hw,
        Some(a),
        &[PageChange::new(PageOp::Block, file, imsic_gpa_at(4), 1)],
        None,
    )
    .unwrap();
    pt.registry_mut().enter(a, VcpuId::new(0), 0).unwrap();
    pt.registry_mut().begin_tvm_fence(a).unwrap();
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(a),
            &[PageChange::new(PageOp::Remove, file, imsic_gpa_at(4), 1)],
            None,
        ),
        Err(TransitionError::NotFenced)
    );
    pt.registry_mut().ack_vcpu_trap(a, 0, &mut hw).unwrap();
    pt.apply(
        &mut hw,
        Some(a),
        &[PageChange::new(PageOp::Remove, file, imsic_gpa_at(4), 1)],
        None,
    )
    .unwrap();
    pt.apply(
        &mut hw,
        None,
        &[PageChange::host(PageOp::Scrub, file, 1)],
        None,
    )
    .unwrap();
    assert_eq!(
        hw.zeroed,
        vec![
            (file, PageKind::InterruptFile),
            (file, PageKind::InterruptFile)
        ]
    );
    assert_eq!(
        hw.unmapped,
        vec![
            (
                a,
                PageOp::Block,
                PageKind::InterruptFile,
                file,
                imsic_gpa_at(4)
            ),
            (
                a,
                PageOp::Remove,
                PageKind::InterruptFile,
                file,
                imsic_gpa_at(4)
            ),
        ]
    );

    pt.bind_interrupt_file(&mut hw, b, file, imsic_gpa_at(1))
        .unwrap();
    assert_eq!(
        pt.meta(file).unwrap().owner(),
        pt.registry().owner_for(b).unwrap()
    );
}

#[test]
fn test_interrupt_file_reclaim_after_teardown() {
    let (a, b, mut pt) = table_with_tvms(hpa(0), PAGES);
    let mut hw = RecordingHardware::default();
    let file = hpa(4);
    pt.interrupt_files(file, 1).unwrap();
    convert_and_scrub(&mut pt, &mut hw, file, 1);
    pt.registry_mut().set_finalized(a).unwrap();
    pt.registry_mut().set_finalized(b).unwrap();
    pt.bind_interrupt_file(&mut hw, a, file, imsic_gpa_at(4))
        .unwrap();

    pt.registry_mut().begin_destroy(a).unwrap();
    assert_eq!(
        pt.bind_interrupt_file(&mut hw, a, hpa(4), imsic_gpa_at(4)),
        Err(TransitionError::WrongState)
    );
    let permit = pt.registry_mut().stop(a, &mut hw).unwrap();
    pt.apply(
        &mut hw,
        Some(a),
        &[PageChange::host(PageOp::ReleaseTvm, file, 1)],
        Some(&permit),
    )
    .unwrap();
    // Dirty interrupt files must be scrubbed (reset) before reclaim.
    assert_eq!(
        pt.apply(
            &mut hw,
            None,
            &[PageChange::host(PageOp::Reclaim, file, 1)],
            None
        ),
        Err(TransitionError::WrongState)
    );
    pt.apply(
        &mut hw,
        None,
        &[PageChange::host(PageOp::Scrub, file, 1)],
        None,
    )
    .unwrap();
    pt.remove(a, &permit).unwrap();

    // After reclaim, the file is NonConfidential again and can convert anew.
    pt.apply(
        &mut hw,
        None,
        &[PageChange::host(PageOp::Reclaim, file, 1)],
        None,
    )
    .unwrap();
    assert_eq!(pt.meta(file).unwrap().state(), PageState::NonConfidential);
    assert!(pt.is_interrupt_file(file));
    assert_eq!(hw.restored, vec![(file, 4096)]);

    convert_and_scrub(&mut pt, &mut hw, file, 1);
    pt.bind_interrupt_file(&mut hw, b, file, imsic_gpa_at(1))
        .unwrap();
    assert_eq!(
        hw.zeroed,
        vec![
            (file, PageKind::InterruptFile),
            (file, PageKind::InterruptFile),
            (file, PageKind::InterruptFile)
        ]
    );
}

#[test]
fn test_bind_interrupt_file_maps_and_rolls_back() {
    let (a, b, mut pt) = table_with_tvms(hpa(0), PAGES);
    let mut hw = RecordingHardware::default();
    let file = hpa(4);
    let second = hpa(5);
    pt.interrupt_files(file, 2).unwrap();
    convert_and_scrub(&mut pt, &mut hw, file, 1);
    pt.registry_mut().set_finalized(a).unwrap();
    pt.registry_mut().set_finalized(b).unwrap();

    pt.bind_interrupt_file(&mut hw, a, file, imsic_gpa_at(4))
        .unwrap();
    assert_eq!(hw.zeroed, vec![(file, PageKind::InterruptFile)]);
    assert_eq!(
        hw.mapped,
        vec![(
            a,
            PageOp::AddZero,
            PageKind::InterruptFile,
            file,
            imsic_gpa_at(4)
        )]
    );

    convert_and_scrub(&mut pt, &mut hw, second, 1);
    hw.fail_map = true;
    assert_eq!(
        pt.bind_interrupt_file(&mut hw, b, second, imsic_gpa_at(1)),
        Err(TransitionError::Hardware(Error::Denied))
    );
    assert_eq!(
        pt.meta(second).unwrap(),
        PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE)
    );

    hw.fail_map = false;
    pt.bind_interrupt_file(&mut hw, a, second, imsic_gpa_at(2))
        .unwrap();
    assert_eq!(
        pt.meta(second).unwrap().owner(),
        pt.registry().owner_for(a).unwrap()
    );
}

#[test]
fn test_sim_hardware_rejects_wrong_imsic_unblock() {
    let (a, _b, mut pt) = table_with_tvms(hpa(0), 16);
    let mut hw = SimHardware::new(16);
    let file = hpa(4);
    let second = hpa(5);
    let imsic_gpa = GuestPhysAddr::new(0x30_0000);
    let other_imsic_gpa = GuestPhysAddr::new(0x31_0000);
    let conf_gpa = support::gpa(0);
    hw.declare_confidential(a, conf_gpa.get(), 0x4000);
    hw.set_vcpu_imsic_addr(a, VcpuId::new(0), imsic_gpa);
    hw.set_vcpu_imsic_addr(a, VcpuId::new(1), other_imsic_gpa);
    pt.registry_mut().set_finalized(a).unwrap();
    pt.interrupt_files(file, 2).unwrap();
    convert_and_scrub(&mut pt, &mut hw, file, 1);
    convert_and_scrub(&mut pt, &mut hw, second, 1);
    pt.bind_interrupt_file(&mut hw, a, file, imsic_gpa).unwrap();
    pt.bind_interrupt_file(&mut hw, a, second, other_imsic_gpa)
        .unwrap();
    pt.apply(
        &mut hw,
        Some(a),
        &[
            PageChange::new(PageOp::Block, file, imsic_gpa, 1),
            PageChange::new(PageOp::Block, second, other_imsic_gpa, 1),
        ],
        None,
    )
    .unwrap();

    // Unblocking at a confidential GPA or at another file's IMSIC GPA is
    // refused by SimHardware; the original IMSIC GPAs stay blocked.
    for (page, wrong_gpa, blocked_gpa) in [
        (file, conf_gpa, imsic_gpa),
        (second, imsic_gpa, other_imsic_gpa),
    ] {
        assert_eq!(
            pt.apply(
                &mut hw,
                Some(a),
                &[PageChange::new(PageOp::Unblock, page, wrong_gpa, 1)],
                None,
            ),
            Err(TransitionError::Hardware(Error::Denied))
        );
        assert!(!hw.gstage.contains_key(&(a, wrong_gpa.get())));
        assert_eq!(
            hw.blocked.get(&(a, blocked_gpa.get())),
            Some(&(page.get(), PageKind::InterruptFile))
        );
    }
}

#[test]
fn test_sim_hardware_unblocks_imsic_at_same_gpa() {
    let (a, _b, mut pt) = table_with_tvms(hpa(0), 16);
    let mut hw = SimHardware::new(16);
    let file = hpa(4);
    let imsic_gpa = GuestPhysAddr::new(0x30_0000);
    hw.set_vcpu_imsic_addr(a, VcpuId::new(0), imsic_gpa);
    pt.registry_mut().set_finalized(a).unwrap();
    pt.interrupt_files(file, 1).unwrap();
    convert_and_scrub(&mut pt, &mut hw, file, 1);
    pt.bind_interrupt_file(&mut hw, a, file, imsic_gpa).unwrap();
    pt.apply(
        &mut hw,
        Some(a),
        &[PageChange::new(PageOp::Block, file, imsic_gpa, 1)],
        None,
    )
    .unwrap();
    pt.apply(
        &mut hw,
        Some(a),
        &[PageChange::new(PageOp::Unblock, file, imsic_gpa, 1)],
        None,
    )
    .unwrap();
    assert_eq!(hw.gstage.get(&(a, imsic_gpa.get())), Some(&file.get()));
    assert_eq!(
        pt.meta(file).unwrap().state(),
        PageState::ConfidentialMapped
    );
    hw.check_invariants();
}

#[test]
fn test_sim_hardware_rejects_ram_at_imsic_gpa() {
    let (a, _b, mut pt) = table_with_tvms(hpa(0), 16);
    let mut hw = SimHardware::new(16);
    let ram = hpa(2);
    let file = hpa(4);
    let imsic_gpa = support::gpa(1);
    let conf_gpa = support::gpa(0);
    hw.declare_confidential(a, conf_gpa.get(), 0x4000);
    // Configured via SetTvmAiaCpuImsicAddr, but not yet bound.
    hw.set_vcpu_imsic_addr(a, VcpuId::new(0), imsic_gpa);
    pt.registry_mut().set_finalized(a).unwrap();

    convert_and_scrub(&mut pt, &mut hw, ram, 1);
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(a),
            &[PageChange::new(PageOp::AddZero, ram, imsic_gpa, 1)],
            None,
        ),
        Err(TransitionError::Hardware(Error::Denied))
    );
    assert!(!hw.gstage.contains_key(&(a, imsic_gpa.get())));

    // Binding an interrupt file at an ordinary confidential GPA fails in
    // map_page and leaves the file unassigned and unowned.
    pt.interrupt_files(file, 1).unwrap();
    convert_and_scrub(&mut pt, &mut hw, file, 1);
    assert_eq!(
        pt.bind_interrupt_file(&mut hw, a, file, conf_gpa),
        Err(TransitionError::Hardware(Error::Denied))
    );
    assert_eq!(
        pt.meta(file).unwrap(),
        PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE)
    );
    pt.bind_interrupt_file(&mut hw, a, file, imsic_gpa).unwrap();
    assert_eq!(hw.gstage.get(&(a, imsic_gpa.get())), Some(&file.get()));
    hw.check_invariants();
}

#[test]
fn test_sim_hardware_imsic_remove_and_scrub_reset() {
    let (a, b, mut pt) = table_with_tvms(hpa(0), 16);
    let mut hw = SimHardware::new(16);
    let ram = hpa(2);
    let file = hpa(4);
    let conf_gpa = support::gpa(0);
    let imsic_gpa = GuestPhysAddr::new(0x30_0000);
    hw.declare_confidential(a, conf_gpa.get(), 0x4000);
    hw.set_vcpu_imsic_addr(a, VcpuId::new(0), imsic_gpa);
    pt.interrupt_files(file, 1).unwrap();
    convert_and_scrub(&mut pt, &mut hw, ram, 1);
    convert_and_scrub(&mut pt, &mut hw, file, 1);
    // Scrub resets IMSIC state rather than writing DRAM zeros.
    assert_eq!(hw.mem.get(&file.get()), Some(&0xAA));
    assert_eq!(hw.imsic_state.get(&file.get()), Some(&0));

    pt.registry_mut().set_finalized(a).unwrap();
    pt.apply(
        &mut hw,
        Some(a),
        &[PageChange::new(PageOp::AddZero, ram, conf_gpa, 1)],
        None,
    )
    .unwrap();
    pt.bind_interrupt_file(&mut hw, a, file, imsic_gpa).unwrap();
    // Interrupts arrive while bound to TVM A.
    hw.imsic_state.insert(file.get(), 0x5A);

    pt.apply(
        &mut hw,
        Some(a),
        &[
            PageChange::new(PageOp::Block, ram, conf_gpa, 1),
            PageChange::new(PageOp::Block, file, imsic_gpa, 1),
        ],
        None,
    )
    .unwrap();
    pt.registry_mut().enter(a, VcpuId::new(0), 0).unwrap();
    pt.registry_mut().begin_tvm_fence(a).unwrap();
    pt.registry_mut().ack_vcpu_trap(a, 0, &mut hw).unwrap();

    // Removing ordinary RAM fails while the guest region map still marks
    // the GPA confidential.
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(a),
            &[PageChange::new(PageOp::Remove, ram, conf_gpa, 1)],
            None,
        ),
        Err(TransitionError::Hardware(Error::Denied))
    );
    // The host may unbind an interrupt file without one.
    pt.apply(
        &mut hw,
        Some(a),
        &[PageChange::new(PageOp::Remove, file, imsic_gpa, 1)],
        None,
    )
    .unwrap();
    pt.apply(
        &mut hw,
        None,
        &[PageChange::host(PageOp::Scrub, file, 1)],
        None,
    )
    .unwrap();
    assert_eq!(hw.imsic_state.get(&file.get()), Some(&0));
    assert_eq!(hw.mem.get(&file.get()), Some(&0xAA));

    hw.set_vcpu_imsic_addr(b, VcpuId::new(0), imsic_gpa);
    pt.registry_mut().set_finalized(b).unwrap();
    pt.bind_interrupt_file(&mut hw, b, file, imsic_gpa).unwrap();
    hw.check_invariants();
}

#[test]
fn test_reserved_s_level_imsic_cannot_bind() {
    // One window covers hart 0's S-level file (hpa(4)) and guest files
    // (hpa(5)..), and hart 1's S-level file (hpa(8)) and guest files.
    let (a, _b, mut pt) = table_with_tvms(hpa(0), 16);
    let mut hw = SimHardware::new(16);
    let imsic_gpa = GuestPhysAddr::new(0x30_0000);
    hw.set_vcpu_imsic_addr(a, VcpuId::new(0), imsic_gpa);
    pt.registry_mut().set_finalized(a).unwrap();
    pt.reserve(hpa(4), 1).unwrap();
    pt.interrupt_files(hpa(4), 6).unwrap();
    pt.reserve(hpa(8), 1).unwrap();
    assert!(pt.is_interrupt_file(hpa(4)));
    assert!(pt.is_interrupt_file(hpa(8)));

    for s_file in [hpa(4), hpa(8)] {
        assert_eq!(pt.meta(s_file).unwrap().state(), PageState::Reserved);
        assert_eq!(
            pt.bind_interrupt_file(&mut hw, a, s_file, imsic_gpa),
            Err(TransitionError::WrongState)
        );
        assert_eq!(
            pt.apply(
                &mut hw,
                None,
                &[PageChange::host(PageOp::Convert, s_file, 1)],
                None,
            ),
            Err(TransitionError::WrongState)
        );
    }
    // Guest files in the same window still convert and bind normally.
    let guest_file = hpa(5);
    convert_and_scrub(&mut pt, &mut hw, guest_file, 1);
    pt.bind_interrupt_file(&mut hw, a, guest_file, imsic_gpa)
        .unwrap();
    hw.check_invariants();
}
