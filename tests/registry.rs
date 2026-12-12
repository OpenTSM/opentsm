//! TVM registry lifecycle, owner-slot reuse, hart tracking, and fence-bound
//! teardown tests.

mod support;

use opentsm::PageTable;
use opentsm::abi::{Error, GuestPhysAddr, HostPhysAddr, TsmHandle, VcpuId};
use opentsm::{
    FenceEvidence, FenceState, FixedPageEpochStore, HartMask, NullPageHardware, PageChange,
    PageEpochStore, PageMeta, PageOp, PageOwner, PageState, TransitionAuth, TransitionError,
    TvmRegistry, TvmState, begin_tvm_stop, transition, transition_strict,
};
use support::{finish_registry_tvm_fence, finish_single_hart_fence};

const PAGE_A: HostPhysAddr = HostPhysAddr::new(0x4000_0000);
const PAGE_B: HostPhysAddr = HostPhysAddr::new(0x4000_1000);

#[test]
fn test_strict_conversion_binds_page() {
    let mut epochs = FixedPageEpochStore::<8>::new();

    let mut registry = TvmRegistry::<1>::new();
    assert!(registry.register_hart(0, &mut NullPageHardware).is_ok());
    // PAGE_A starts converting at epoch 0; global fence 1 completes.
    let ticket_a = registry.global_fence().begin_conversion();
    transition_strict(
        PageMeta::from_byte(0),
        PageOp::Convert,
        PageOwner::NONE,
        PAGE_A,
        TransitionAuth::with_ticket(ticket_a),
        &registry,
        &mut epochs,
    )
    .unwrap();
    let ev_a_old = finish_single_hart_fence(registry.global_fence_mut(), ticket_a);

    // PAGE_B starts converting later at epoch 1.
    let ticket_b = registry.global_fence().begin_conversion();
    let in_trans = transition_strict(
        PageMeta::from_byte(0),
        PageOp::Convert,
        PageOwner::NONE,
        PAGE_B,
        TransitionAuth::with_ticket(ticket_b),
        &registry,
        &mut epochs,
    )
    .unwrap();

    // Epoch-0 evidence fails on PAGE_B (recorded at epoch 1) since strict
    // mode requires the conversion ticket of the page itself.
    assert_eq!(
        transition_strict(
            in_trans,
            PageOp::CompleteConversion,
            PageOwner::NONE,
            PAGE_B,
            TransitionAuth::with_evidence(ev_a_old),
            &registry,
            &mut epochs,
        ),
        Err(TransitionError::EpochMismatch)
    );

    // Permissive `transition` accepts any global proof. Strict mode requires
    // the ticket of the page and a newer fence.
    assert!(
        transition(
            in_trans,
            PageOp::CompleteConversion,
            PageOwner::NONE,
            Some(ev_a_old),
            &opentsm::GuestIdOwnerMap::handle_for
        )
        .is_ok()
    );

    let ev_b = finish_single_hart_fence(registry.global_fence_mut(), ticket_b);
    let done = transition_strict(
        in_trans,
        PageOp::CompleteConversion,
        PageOwner::NONE,
        PAGE_B,
        TransitionAuth::with_evidence(ev_b),
        &registry,
        &mut epochs,
    )
    .unwrap();
    // Completion clears the sidecar entry so the slot can be reused.
    assert_eq!(epochs.conversion_ticket(PAGE_B), None);
    assert_eq!(done.state(), PageState::ConfidentialDirty);
}

#[test]
fn test_apply_reoccupied_epoch_slot_capacity() {
    // Unblock(p0) frees the single slot before Convert(p1) records, even
    // when Convert comes first in the batch. Asking for three new slots
    // fails in pass 1 without touching the table.
    let handle = TsmHandle::new(0x1111);
    let p0 = HostPhysAddr::new(0x4000_0000);
    let p1 = HostPhysAddr::new(0x4000_1000);
    let p2 = HostPhysAddr::new(0x4000_2000);
    let p3 = HostPhysAddr::new(0x4000_3000);
    let mut reg = TvmRegistry::<1>::new();
    let owner = reg.create(handle).unwrap();
    reg.set_finalized(handle).unwrap();
    let mut epochs = FixedPageEpochStore::<1>::new();
    let inv = reg.fence_state(handle).unwrap().mark_invalidation();
    assert!(epochs.try_record_invalidation(p0, inv));
    let mut table = [
        PageMeta::new(PageState::ConfidentialBlocked, owner).to_byte(),
        PageMeta::new(PageState::NonConfidential, PageOwner::NONE).to_byte(),
        PageMeta::new(PageState::NonConfidential, PageOwner::NONE).to_byte(),
        PageMeta::new(PageState::NonConfidential, PageOwner::NONE).to_byte(),
    ];
    let before = table;
    let mut pt = PageTable::new(reg, p0, &mut table, epochs).unwrap();
    assert_eq!(
        pt.apply(
            &mut NullPageHardware,
            Some(handle),
            &[
                PageChange::new(PageOp::Unblock, p0, GuestPhysAddr::new(0), 1),
                PageChange::host(PageOp::Convert, p1, 1),
                PageChange::host(PageOp::Convert, p2, 1),
                PageChange::host(PageOp::Convert, p3, 1),
            ],
            None,
        ),
        Err(TransitionError::NotTracked)
    );
    for (i, &byte) in before.iter().enumerate() {
        assert_eq!(
            pt.meta(HostPhysAddr::new(p0.get() + i as u64 * 4096))
                .unwrap()
                .to_byte(),
            byte
        );
    }
    assert_eq!(pt.epochs().available_slots(), 0);
    assert!(pt.epochs().invalidation_ticket(p0).is_some());
    assert!(pt.epochs().conversion_ticket(p1).is_none());

    // Put Convert before Unblock: Unblock runs first in pass 2 and frees p0.
    pt.apply(
        &mut NullPageHardware,
        Some(handle),
        &[
            PageChange::host(PageOp::Convert, p1, 1),
            PageChange::new(PageOp::Unblock, p0, GuestPhysAddr::new(0), 1),
        ],
        None,
    )
    .unwrap();
    assert_eq!(pt.epochs().available_slots(), 0);
    assert!(pt.epochs().invalidation_ticket(p0).is_none());
    assert!(pt.epochs().conversion_ticket(p1).is_some());
    assert_eq!(pt.meta(p0).unwrap().state(), PageState::ConfidentialMapped);
    assert_eq!(pt.meta(p1).unwrap().state(), PageState::InTransition);
}

#[test]
fn test_strict_remove_fence_order() {
    let tvm1 = TsmHandle::new(0x1111);
    let tvm2 = TsmHandle::new(0x2222);
    let mut registry = TvmRegistry::<2>::new();
    let owner = registry.create(tvm1).unwrap();
    registry.set_finalized(tvm1).unwrap();
    registry.create(tvm2).unwrap();
    let mut epochs = FixedPageEpochStore::<8>::new();

    let unassigned = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE);
    let mapped = transition(
        unassigned,
        PageOp::AddZero,
        owner,
        None,
        &opentsm::GuestIdOwnerMap::handle_for,
    )
    .unwrap();

    // Record the invalidation at TVM 1's current epoch.
    let inv_ticket = registry.fence_state(tvm1).unwrap().mark_invalidation();
    let blocked = transition_strict(
        mapped,
        PageOp::Block,
        owner,
        PAGE_A,
        TransitionAuth::with_ticket(inv_ticket),
        &registry,
        &mut epochs,
    )
    .unwrap();

    let wrong_ticket = registry.fence_state(tvm2).unwrap().mark_invalidation();
    let ev_wrong_tvm = finish_registry_tvm_fence(&mut registry, tvm2, wrong_ticket);
    assert_eq!(
        transition_strict(
            blocked,
            PageOp::Remove,
            owner,
            PAGE_A,
            TransitionAuth::with_evidence(ev_wrong_tvm),
            &registry,
            &mut epochs,
        ),
        Err(TransitionError::WrongFenceDomain)
    );

    // A fence completed before Block cannot remove the page.
    let early_ticket = registry.fence_state(tvm1).unwrap().mark_invalidation();
    let early_ev = finish_registry_tvm_fence(&mut registry, tvm1, early_ticket);
    let second_inv = registry.fence_state(tvm1).unwrap().mark_invalidation();
    transition_strict(
        mapped,
        PageOp::Block,
        owner,
        PAGE_B,
        TransitionAuth::with_ticket(second_inv),
        &registry,
        &mut epochs,
    )
    .unwrap();
    assert_eq!(
        transition_strict(
            blocked,
            PageOp::Remove,
            owner,
            PAGE_B,
            TransitionAuth::with_evidence(early_ev),
            &registry,
            &mut epochs,
        ),
        Err(TransitionError::EpochMismatch)
    );

    let ev1 = finish_registry_tvm_fence(&mut registry, tvm1, inv_ticket);
    let removed = transition_strict(
        blocked,
        PageOp::Remove,
        owner,
        PAGE_A,
        TransitionAuth::with_evidence(ev1),
        &registry,
        &mut epochs,
    )
    .unwrap();
    assert_eq!(removed.state(), PageState::ConfidentialDirty);
    assert!(removed.owner().is_none());
}

#[test]
fn test_epoch_store_full_and_clear() {
    let tvm = TsmHandle::new(1);
    let mut registry = TvmRegistry::<1>::new();
    assert!(registry.register_hart(0, &mut NullPageHardware).is_ok());
    let owner = registry.create(tvm).unwrap();
    registry.set_finalized(tvm).unwrap();
    let mut epochs = FixedPageEpochStore::<1>::new();

    // Fill the single slot with a live InTransition page A.
    transition_strict(
        PageMeta::from_byte(0),
        PageOp::Convert,
        PageOwner::NONE,
        PAGE_A,
        TransitionAuth::with_ticket(registry.global_fence().begin_conversion()),
        &registry,
        &mut epochs,
    )
    .unwrap();
    // Converting page B must fail closed instead of evicting A.
    assert_eq!(
        transition_strict(
            PageMeta::from_byte(0),
            PageOp::Convert,
            PageOwner::NONE,
            PAGE_B,
            TransitionAuth::with_ticket(registry.global_fence().begin_conversion()),
            &registry,
            &mut epochs,
        ),
        Err(TransitionError::NotTracked)
    );
    let ev_a = finish_single_hart_fence(
        registry.global_fence_mut(),
        epochs.conversion_ticket(PAGE_A).unwrap(),
    );
    assert!(
        transition_strict(
            PageMeta::from_byte(0x01),
            PageOp::CompleteConversion,
            PageOwner::NONE,
            PAGE_A,
            TransitionAuth::with_evidence(ev_a),
            &registry,
            &mut epochs,
        )
        .is_ok()
    );

    // Block, unblock, then block again: the first fence evidence fails.
    let unassigned = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE);
    let mapped = transition(
        unassigned,
        PageOp::AddZero,
        owner,
        None,
        &opentsm::GuestIdOwnerMap::handle_for,
    )
    .unwrap();
    let t1 = registry.fence_state(tvm).unwrap().mark_invalidation();
    let blocked1 = transition_strict(
        mapped,
        PageOp::Block,
        owner,
        PAGE_A,
        TransitionAuth::with_ticket(t1),
        &registry,
        &mut epochs,
    )
    .unwrap();
    let ev1 = finish_registry_tvm_fence(&mut registry, tvm, t1);
    let mapped2 = transition_strict(
        blocked1,
        PageOp::Unblock,
        owner,
        PAGE_A,
        TransitionAuth::none(),
        &registry,
        &mut epochs,
    )
    .unwrap();
    assert_eq!(epochs.invalidation_ticket(PAGE_A), None);
    let t2 = registry.fence_state(tvm).unwrap().mark_invalidation();
    let blocked2 = transition_strict(
        mapped2,
        PageOp::Block,
        owner,
        PAGE_A,
        TransitionAuth::with_ticket(t2),
        &registry,
        &mut epochs,
    )
    .unwrap();
    assert_eq!(
        transition_strict(
            blocked2,
            PageOp::Remove,
            owner,
            PAGE_A,
            TransitionAuth::with_evidence(ev1),
            &registry,
            &mut epochs,
        ),
        Err(TransitionError::EpochMismatch)
    );
}

#[test]
fn test_release_tvm_frees_pages_on_destroy() {
    let tvm = TsmHandle::new(0x3333);
    let unassigned = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE);

    for op in [
        PageOp::AddPageTable,
        PageOp::AddTvmState,
        PageOp::AddVcpuState,
    ] {
        let mut registry = TvmRegistry::<1>::new();
        let owner = registry.create(tvm).unwrap();
        let mut epochs = FixedPageEpochStore::<2>::new();
        let private = transition_strict(
            unassigned,
            op,
            owner,
            PAGE_A,
            TransitionAuth::none(),
            &registry,
            &mut epochs,
        )
        .unwrap();
        assert_eq!(private.state(), PageState::TsmPrivate);
        registry.set_finalized(tvm).unwrap();
        // TsmPrivate cannot be reclaimed while owned by a live TVM.
        assert_eq!(
            transition(
                private,
                PageOp::Reclaim,
                PageOwner::NONE,
                None,
                &opentsm::GuestIdOwnerMap::handle_for
            ),
            Err(TransitionError::WrongState)
        );
        // ReleaseTvm requires a post-stop permit, not a bare fence.
        assert_eq!(
            transition_strict(
                private,
                PageOp::ReleaseTvm,
                owner,
                PAGE_A,
                TransitionAuth::none(),
                &registry,
                &mut epochs,
            ),
            Err(TransitionError::NotFenced)
        );
        assert!(registry.begin_destroy(tvm).is_ok());
        let stop = begin_tvm_stop(registry.fence_state(tvm).unwrap(), tvm, &registry).unwrap();
        let proof = {
            registry.begin_tvm_fence(tvm).unwrap();
            registry
                .fence_state(tvm)
                .unwrap()
                .completed_proof()
                .unwrap()
        };
        let permit = stop.complete(proof, &registry).unwrap();
        let released = transition_strict(
            private,
            PageOp::ReleaseTvm,
            owner,
            PAGE_A,
            TransitionAuth::with_permit(&permit),
            &registry,
            &mut epochs,
        )
        .unwrap();
        assert_eq!(released.state(), PageState::ConfidentialDirty);
        let released = transition_strict(
            released,
            PageOp::Scrub,
            PageOwner::NONE,
            PAGE_A,
            TransitionAuth::none(),
            &registry,
            &mut epochs,
        )
        .unwrap();
        // Strict Reclaim accepts the scrubbed page.
        assert_eq!(
            transition_strict(
                released,
                PageOp::Reclaim,
                PageOwner::NONE,
                PAGE_A,
                TransitionAuth::none(),
                &registry,
                &mut epochs,
            )
            .unwrap()
            .state(),
            PageState::NonConfidential
        );
    }
}

#[test]
fn test_teardown_permit_handle_reuse() {
    let handle = TsmHandle::new(0x5000);
    let mut table = [0u8; 16];
    let mut pt = PageTable::new(
        TvmRegistry::<2>::new(),
        HostPhysAddr::new(0x4000_0000),
        &mut table,
        FixedPageEpochStore::<8>::new(),
    )
    .unwrap();
    pt.registry_mut()
        .set_online_harts(HartMask::from_bits(0b11))
        .unwrap();
    let owner = pt.registry_mut().create(handle).unwrap();
    pt.registry_mut().set_finalized(handle).unwrap();
    let mapped = transition(
        PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE),
        PageOp::AddZero,
        owner,
        None,
        &opentsm::GuestIdOwnerMap::handle_for,
    )
    .unwrap();

    // Cannot begin stop while live or while a vCPU is running.
    assert_eq!(
        begin_tvm_stop(
            pt.registry().fence_state(handle).unwrap(),
            handle,
            pt.registry()
        )
        .unwrap_err(),
        TransitionError::WrongState
    );
    assert!(pt.registry_mut().enter(handle, VcpuId::new(0), 1).is_ok());
    assert!(pt.registry_mut().begin_destroy(handle).is_ok());
    // Gate is non-enterable.
    assert!(pt.registry_mut().enter(handle, VcpuId::new(0), 0).is_err());
    assert_eq!(
        begin_tvm_stop(
            pt.registry().fence_state(handle).unwrap(),
            handle,
            pt.registry()
        )
        .unwrap_err(),
        TransitionError::WrongState
    );

    // A fence completed before the stop cannot complete the StopTicket.
    pt.registry_mut().begin_tvm_fence(handle).unwrap();
    assert!(pt.registry().fence_state(handle).unwrap().is_pending());
    let pre_proof = {
        pt.registry_mut()
            .ack_vcpu_trap(handle, 1, &mut NullPageHardware)
            .unwrap();
        pt.registry()
            .fence_state(handle)
            .unwrap()
            .completed_proof()
            .unwrap()
    };

    let stop = begin_tvm_stop(
        pt.registry().fence_state(handle).unwrap(),
        handle,
        pt.registry(),
    )
    .unwrap();
    assert_eq!(stop.epoch(), pre_proof.generation());
    // Completing with the pre-stop proof fails; use a second ticket from
    // the same epoch for this check.
    let stop_dup = begin_tvm_stop(
        pt.registry().fence_state(handle).unwrap(),
        handle,
        pt.registry(),
    )
    .unwrap();
    assert_eq!(
        stop_dup.complete(pre_proof, pt.registry()).unwrap_err(),
        TransitionError::EpochMismatch
    );

    // Post-stop fence completes the permit.
    let post_proof = {
        pt.registry_mut().begin_tvm_fence(handle).unwrap();
        pt.registry()
            .fence_state(handle)
            .unwrap()
            .completed_proof()
            .unwrap()
    };
    let permit = stop.complete(post_proof, pt.registry()).unwrap();
    assert_eq!(
        transition_strict(
            mapped,
            PageOp::ReleaseTvm,
            owner,
            PAGE_A,
            TransitionAuth::with_permit(&permit),
            pt.registry(),
            &mut FixedPageEpochStore::<8>::new(),
        )
        .unwrap()
        .state(),
        PageState::ConfidentialDirty
    );
    assert!(pt.remove(handle, &permit).is_ok());

    // Reusing the handle for a new TVM invalidates the old permit.
    assert!(pt.registry_mut().create(handle).is_some());
    assert_eq!(
        permit.verify(handle, pt.registry()),
        Err(TransitionError::WrongState)
    );
    assert!(pt.registry_mut().begin_destroy(handle).is_ok());
    assert_eq!(
        permit.verify(handle, pt.registry()),
        Err(TransitionError::WrongState)
    );
    let mut reg2 = TvmRegistry::<2>::new();
    reg2.create(TsmHandle::new(0x6000)).unwrap();
    assert_ne!(reg2.create(handle), None);
    assert_ne!(
        reg2.incarnation(handle),
        reg2.incarnation(TsmHandle::new(0x6000))
    );
}

/// Check that `ReleaseTvm` re-validates the permit against the live gate,
/// and moving a handle to another slot does not reuse an old destroy epoch.
#[test]
fn test_release_tvm_incarnations_and_slots() {
    let h = TsmHandle::new(0x7777);
    let mut table = [0u8; 16];
    let mut pt = PageTable::new(
        TvmRegistry::<2>::new(),
        HostPhysAddr::new(0x4000_0000),
        &mut table,
        FixedPageEpochStore::<8>::new(),
    )
    .unwrap();
    assert!(
        pt.registry_mut()
            .register_hart(1, &mut NullPageHardware)
            .is_ok()
    );
    let unassigned = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE);

    // First instance of the TVM in slot 0.
    let owner1 = pt.registry_mut().create(h).unwrap();
    pt.registry_mut().set_finalized(h).unwrap();
    let stale_fence = FenceState::for_tvm(h, pt.registry().incarnation(h).unwrap());
    assert!(pt.registry_mut().begin_destroy(h).is_ok());
    let stop1 = begin_tvm_stop(pt.registry().fence_state(h).unwrap(), h, pt.registry()).unwrap();
    let proof1 = {
        pt.registry_mut().begin_tvm_fence(h).unwrap();
        pt.registry()
            .fence_state(h)
            .unwrap()
            .completed_proof()
            .unwrap()
    };
    let permit1 = stop1.complete(proof1, pt.registry()).unwrap();
    assert!(pt.remove(h, &permit1).is_ok());

    // Another TVM takes slot 0, and h is recreated in slot 1.
    let other = TsmHandle::new(0x8888);
    pt.registry_mut().create(other).unwrap();
    let owner2 = pt.registry_mut().create(h).unwrap();
    pt.registry_mut().set_finalized(h).unwrap();
    assert_ne!(owner1, owner2);
    let mapped2 = transition_strict(
        unassigned,
        PageOp::AddZero,
        owner2,
        PAGE_A,
        TransitionAuth::none(),
        pt.registry(),
        &mut FixedPageEpochStore::<8>::new(),
    )
    .unwrap();

    // The new instance has a running vCPU and no post-stop fence yet.
    assert!(pt.registry_mut().enter(h, VcpuId::new(0), 1).is_ok());
    assert!(pt.registry_mut().begin_destroy(h).is_ok());
    assert_eq!(
        permit1.verify(h, pt.registry()),
        Err(TransitionError::WrongState)
    );
    // The old permit cannot release the page of the new TVM instance.
    assert_eq!(
        transition_strict(
            mapped2,
            PageOp::ReleaseTvm,
            owner2,
            PAGE_A,
            TransitionAuth::with_permit(&permit1),
            pt.registry(),
            &mut FixedPageEpochStore::<8>::new(),
        ),
        Err(TransitionError::WrongState)
    );
    // `remove` rejects the stale permit and running vCPUs.
    assert!(pt.remove(h, &permit1).is_err());
    assert!(
        pt.registry_mut()
            .ack_vcpu_trap(h, 1, &mut NullPageHardware)
            .is_ok()
    );
    assert!(pt.remove(h, &permit1).is_err());

    // A fence state bound to the first incarnation is rejected.
    assert_eq!(
        begin_tvm_stop(&stale_fence, h, pt.registry()),
        Err(TransitionError::WrongState)
    );
    // The registry's fence state for the second incarnation succeeds.
    let stop2 = begin_tvm_stop(pt.registry().fence_state(h).unwrap(), h, pt.registry()).unwrap();
    let proof2 = {
        pt.registry_mut().begin_tvm_fence(h).unwrap();
        pt.registry()
            .fence_state(h)
            .unwrap()
            .completed_proof()
            .unwrap()
    };
    let permit2 = stop2.complete(proof2, pt.registry()).unwrap();
    assert!(
        transition_strict(
            mapped2,
            PageOp::ReleaseTvm,
            owner2,
            PAGE_A,
            TransitionAuth::with_permit(&permit2),
            pt.registry(),
            &mut FixedPageEpochStore::<8>::new(),
        )
        .is_ok()
    );
    assert!(pt.remove(h, &permit2).is_ok());
}

#[test]
fn test_hart_mask_and_map_fail_closed() {
    assert_eq!(HartMask::EMPTY.with(64), None);
    assert_eq!(HartMask::EMPTY.with(u32::MAX), None);

    let mut fence = FenceState::new();
    let tok = fence.begin_on(5).unwrap();
    assert!(fence.ack(tok, 5).unwrap().is_some());
    assert_eq!(fence.begin_on(64), Err(Error::InvalidParam));

    let known = TsmHandle::new(1);
    let unknown = TsmHandle::new(0x99);
    let mut tvm_fence = FenceState::for_tvm(known, 1);
    let mut reg = TvmRegistry::<1>::new();
    reg.register_hart(0, &mut NullPageHardware).unwrap();
    reg.register_hart(1, &mut NullPageHardware).unwrap();
    // Unregistered TVM fails closed.
    assert_eq!(
        tvm_fence.begin_tvm_fence(known, &reg),
        Err(Error::InvalidParam)
    );
    // TVM 1 takes the only slot, so TVM 2 cannot be tracked.
    reg.create(known).unwrap();
    reg.set_finalized(known).unwrap();
    assert!(reg.enter(known, VcpuId::new(0), 0).is_ok());
    assert_eq!(reg.create(unknown), None);
    assert_eq!(reg.running_harts(unknown), None);
    reg.begin_tvm_fence(known).unwrap();
    assert!(reg.fence_state(known).unwrap().is_pending());
    reg.ack_vcpu_trap(known, 0, &mut NullPageHardware).unwrap();
    assert!(reg.fence_state(known).unwrap().completed_proof().is_some());
    // Registered idle TVM completes synchronously.
    assert!(tvm_fence.begin_tvm_fence(known, &reg).unwrap().is_some());
}

/// Run 3 TVMs across 8 harts (`TvmRegistry<4>`) through conversion,
/// per-TVM fences, teardown, and slot reuse.
#[test]
fn test_three_tvms_harts_and_slot_reuse() {
    const HARTS: u32 = 8;
    let tvms = [
        TsmHandle::new(0xA000),
        TsmHandle::new(0xB000),
        TsmHandle::new(0xC000),
    ];
    // Each TVM's vCPUs run on a disjoint subset of the 8 harts.
    let tvm_harts: [&[u32]; 3] = [&[0, 1, 2], &[3, 4, 5], &[6, 7]];
    let tvm_hart_masks = [0b0000_0111u64, 0b0011_1000u64, 0b1100_0000u64];
    let page_base = 0x4000_0000u64;
    // Pages per TVM: [0] mapped, [1] page-table (TsmPrivate), [2] shared.
    let page_addr =
        |t: usize, k: usize| HostPhysAddr::new(page_base + ((t * 4 + k) as u64) * 0x1000);

    let mut table = [0u8; 16];
    let mut pt = PageTable::new(
        TvmRegistry::<4>::new(),
        HostPhysAddr::new(0x4000_0000),
        &mut table,
        FixedPageEpochStore::<8>::new(),
    )
    .unwrap();
    pt.registry_mut()
        .set_online_harts(HartMask::from_bits((1u64 << HARTS) - 1))
        .unwrap();
    let mut owners = [PageOwner::NONE; 3];
    let mut mapped = [PageMeta::default(); 3];
    let mut private = [PageMeta::default(); 3];
    let mut shared = [PageMeta::default(); 3];
    let mut epochs = FixedPageEpochStore::<8>::new();

    for t in 0..3 {
        owners[t] = pt.registry_mut().create(tvms[t]).expect("slot available");
        pt.registry_mut().set_finalized(tvms[t]).unwrap();
        for &hart in tvm_harts[t] {
            assert!(
                pt.registry_mut()
                    .enter(tvms[t], VcpuId::new(hart as u64), hart)
                    .is_ok()
            );
        }
        assert_eq!(
            pt.registry().running_harts(tvms[t]),
            Some(HartMask::from_bits(tvm_hart_masks[t]))
        );
    }
    // Convert two pages per TVM under one global fence acked by all 8 harts.
    let conv_ticket = pt.registry().global_fence().begin_conversion();
    for t in 0..3 {
        for k in 0..2 {
            let meta = transition_strict(
                PageMeta::from_byte(0),
                PageOp::Convert,
                PageOwner::NONE,
                page_addr(t, k),
                TransitionAuth::with_ticket(conv_ticket),
                pt.registry(),
                &mut epochs,
            )
            .unwrap();
            assert_eq!(meta.state(), PageState::InTransition);
        }
    }
    let all_harts = HartMask::from_bits((1u64 << HARTS) - 1);
    let global_tok = pt
        .registry_mut()
        .global_fence_mut()
        .begin_with(all_harts)
        .unwrap();
    let mut global_proof = None;
    for hart in 0..HARTS {
        let res = pt
            .registry_mut()
            .global_fence_mut()
            .ack(global_tok, hart)
            .unwrap();
        if hart + 1 < HARTS {
            assert!(res.is_none());
            assert_eq!(pt.registry().global_fence().remaining(), HARTS - 1 - hart);
        } else {
            global_proof = res;
        }
    }
    let global_ev = FenceEvidence::new(conv_ticket, global_proof.unwrap()).unwrap();
    for t in 0..3 {
        for k in 0..2 {
            let dirty = transition_strict(
                PageMeta::new(PageState::InTransition, PageOwner::NONE),
                PageOp::CompleteConversion,
                PageOwner::NONE,
                page_addr(t, k),
                TransitionAuth::with_evidence(global_ev),
                pt.registry(),
                &mut epochs,
            )
            .unwrap();
            let unassigned = transition_strict(
                dirty,
                PageOp::Scrub,
                PageOwner::NONE,
                page_addr(t, k),
                TransitionAuth::none(),
                pt.registry(),
                &mut epochs,
            )
            .unwrap();
            let (op, dst) = if k == 0 {
                (PageOp::AddZero, &mut mapped[t])
            } else {
                (PageOp::AddPageTable, &mut private[t])
            };
            *dst = transition_strict(
                unassigned,
                op,
                owners[t],
                page_addr(t, k),
                TransitionAuth::none(),
                pt.registry(),
                &mut epochs,
            )
            .unwrap();
        }
        // Shared pages map directly from NonConfidential into the TVM.
        shared[t] = transition_strict(
            PageMeta::from_byte(0),
            PageOp::AddShared,
            owners[t],
            page_addr(t, 2),
            TransitionAuth::none(),
            pt.registry(),
            &mut epochs,
        )
        .unwrap();
        assert_eq!(shared[t].state(), PageState::Shared);
    }

    // Block TVM 0 and TVM 1's mapped page; collect trap acks from all running harts.
    let mut blocked = [PageMeta::default(); 3];
    let mut tvm_evidence = [None, None, None];
    for t in 0..2 {
        let inv_ticket = pt
            .registry()
            .fence_state(tvms[t])
            .unwrap()
            .mark_invalidation();
        blocked[t] = transition_strict(
            mapped[t],
            PageOp::Block,
            owners[t],
            page_addr(t, 0),
            TransitionAuth::with_ticket(inv_ticket),
            pt.registry(),
            &mut epochs,
        )
        .unwrap();
        assert_eq!(blocked[t].state(), PageState::ConfidentialBlocked);

        // Per-TVM fence stays pending until all 3 running harts trap.
        pt.registry_mut().begin_tvm_fence(tvms[t]).unwrap();
        assert!(pt.registry().fence_state(tvms[t]).unwrap().is_pending());
        assert_eq!(
            pt.registry().fence_state(tvms[t]).unwrap().remaining(),
            tvm_harts[t].len() as u32
        );
        let mut proof = None;
        for (idx, &hart) in tvm_harts[t].iter().enumerate() {
            pt.registry_mut()
                .ack_vcpu_trap(tvms[t], hart, &mut NullPageHardware)
                .unwrap();
            let res = pt
                .registry()
                .fence_state(tvms[t])
                .unwrap()
                .completed_proof();
            if idx + 1 < tvm_harts[t].len() {
                assert!(res.is_none());
            } else {
                proof = res;
            }
        }
        tvm_evidence[t] = Some(FenceEvidence::new(inv_ticket, proof.unwrap()).unwrap());
    }
    let ev0 = tvm_evidence[0].unwrap();
    let ev1 = tvm_evidence[1].unwrap();

    // Cross-TVM checks: another TVM's fence or owner nibble cannot act on TVM 0's page.
    assert_eq!(
        transition_strict(
            blocked[0],
            PageOp::Remove,
            owners[0],
            page_addr(0, 0),
            TransitionAuth::with_evidence(ev1),
            pt.registry(),
            &mut epochs,
        ),
        Err(TransitionError::WrongFenceDomain)
    );
    assert_eq!(
        transition_strict(
            blocked[0],
            PageOp::Remove,
            owners[1],
            page_addr(0, 0),
            TransitionAuth::with_evidence(ev1),
            pt.registry(),
            &mut epochs,
        ),
        Err(TransitionError::WrongOwner)
    );
    assert_eq!(
        transition_strict(
            mapped[2],
            PageOp::Unblock,
            owners[0],
            page_addr(2, 0),
            TransitionAuth::none(),
            pt.registry(),
            &mut epochs,
        ),
        Err(TransitionError::WrongOwner)
    );

    // Remove and scrub TVM 0's page; Unblock returns TVM 1's page to ConfidentialMapped.
    let removed = transition_strict(
        blocked[0],
        PageOp::Remove,
        owners[0],
        page_addr(0, 0),
        TransitionAuth::with_evidence(ev0),
        pt.registry(),
        &mut epochs,
    )
    .unwrap();
    assert_eq!(removed.state(), PageState::ConfidentialDirty);
    let removed = transition_strict(
        removed,
        PageOp::Scrub,
        PageOwner::NONE,
        page_addr(0, 0),
        TransitionAuth::none(),
        pt.registry(),
        &mut epochs,
    )
    .unwrap();
    mapped[0] = transition_strict(
        removed,
        PageOp::Reclaim,
        PageOwner::NONE,
        page_addr(0, 0),
        TransitionAuth::none(),
        pt.registry(),
        &mut epochs,
    )
    .unwrap();
    assert_eq!(mapped[0].state(), PageState::NonConfidential);
    mapped[1] = transition_strict(
        blocked[1],
        PageOp::Unblock,
        owners[1],
        page_addr(1, 0),
        TransitionAuth::none(),
        pt.registry(),
        &mut epochs,
    )
    .unwrap();
    assert_eq!(mapped[1].state(), PageState::ConfidentialMapped);

    // BeginDestroy on all three TVMs; TVM 2's stop waits until its harts trap out.
    for &tvm in &tvms {
        assert!(pt.registry_mut().begin_destroy(tvm).is_ok());
        assert!(pt.registry_mut().enter(tvm, VcpuId::new(0), 0).is_err()); // gate is non-enterable
    }
    assert_eq!(
        begin_tvm_stop(
            pt.registry().fence_state(tvms[2]).unwrap(),
            tvms[2],
            pt.registry()
        )
        .unwrap_err(),
        TransitionError::WrongState
    );
    pt.registry_mut().begin_tvm_fence(tvms[2]).unwrap();
    assert!(pt.registry().fence_state(tvms[2]).unwrap().is_pending());
    assert_eq!(pt.registry().fence_state(tvms[2]).unwrap().remaining(), 2);
    pt.registry_mut()
        .ack_vcpu_trap(tvms[2], 6, &mut NullPageHardware)
        .unwrap();
    assert!(pt.registry().fence_state(tvms[2]).unwrap().is_pending());
    pt.registry_mut()
        .ack_vcpu_trap(tvms[2], 7, &mut NullPageHardware)
        .unwrap();
    let pre_stop_proof = pt
        .registry()
        .fence_state(tvms[2])
        .unwrap()
        .completed_proof()
        .unwrap();

    let mut permits = [None, None, None];
    for t in 0..3 {
        let stop = begin_tvm_stop(
            pt.registry().fence_state(tvms[t]).unwrap(),
            tvms[t],
            pt.registry(),
        )
        .unwrap();
        if t == 2 {
            // A fence completed before the stop observation is stale.
            let dup = begin_tvm_stop(
                pt.registry().fence_state(tvms[t]).unwrap(),
                tvms[t],
                pt.registry(),
            )
            .unwrap();
            assert_eq!(
                dup.complete(pre_stop_proof, pt.registry()).unwrap_err(),
                TransitionError::EpochMismatch
            );
        }
        pt.registry_mut().begin_tvm_fence(tvms[t]).unwrap();
        let post_proof = pt
            .registry()
            .fence_state(tvms[t])
            .unwrap()
            .completed_proof()
            .expect("idle post-stop fence");
        permits[t] = Some(stop.complete(post_proof, pt.registry()).unwrap());
    }

    // A permit for TVM 0 cannot release TVM 1's pages.
    assert_eq!(
        transition_strict(
            mapped[1],
            PageOp::ReleaseTvm,
            owners[1],
            page_addr(1, 0),
            TransitionAuth::with_permit(permits[0].as_ref().unwrap()),
            pt.registry(),
            &mut epochs,
        ),
        Err(TransitionError::WrongFenceDomain)
    );

    for t in 0..3 {
        let permit = permits[t].take().unwrap();
        // TVM 0's mapped page was already removed and reclaimed above.
        let live_pages = [
            Some((private[t], 1, true)),
            Some((shared[t], 2, false)),
            (t != 0).then_some((mapped[t], 0, true)),
        ];
        for (meta, k, confidential) in live_pages.into_iter().flatten() {
            let released = transition_strict(
                meta,
                PageOp::ReleaseTvm,
                owners[t],
                page_addr(t, k),
                TransitionAuth::with_permit(&permit),
                pt.registry(),
                &mut epochs,
            )
            .unwrap();
            if confidential {
                assert_eq!(released.state(), PageState::ConfidentialDirty);
                let released = transition_strict(
                    released,
                    PageOp::Scrub,
                    PageOwner::NONE,
                    page_addr(t, k),
                    TransitionAuth::none(),
                    pt.registry(),
                    &mut epochs,
                )
                .unwrap();
                assert_eq!(
                    transition_strict(
                        released,
                        PageOp::Reclaim,
                        PageOwner::NONE,
                        page_addr(t, k),
                        TransitionAuth::none(),
                        pt.registry(),
                        &mut epochs,
                    )
                    .unwrap()
                    .state(),
                    PageState::NonConfidential
                );
            } else {
                assert_eq!(released.state(), PageState::NonConfidential);
            }
        }
        assert!(pt.remove(tvms[t], &permit).is_ok());
        if t == 0 {
            permits[0] = Some(permit);
        }
    }

    // Recreate TVMs in the freed slots; permits from the previous instance must fail.
    let recycled = [tvms[0], TsmHandle::new(0xD000), TsmHandle::new(0xE000)];
    let old_permit0 = permits[0].take().unwrap();
    for (t, &handle) in recycled.iter().enumerate() {
        let new_owner = pt
            .registry_mut()
            .create(handle)
            .expect("freed slot reusable");
        pt.registry_mut().set_finalized(handle).unwrap();
        let new_mapped = transition_strict(
            PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE),
            PageOp::AddZero,
            new_owner,
            page_addr(t, 0),
            TransitionAuth::none(),
            pt.registry(),
            &mut epochs,
        )
        .unwrap();
        if t == 0 {
            assert_eq!(
                transition_strict(
                    new_mapped,
                    PageOp::ReleaseTvm,
                    new_owner,
                    page_addr(t, 0),
                    TransitionAuth::with_permit(&old_permit0),
                    pt.registry(),
                    &mut epochs,
                ),
                Err(TransitionError::WrongState)
            );
        }
        assert!(pt.registry_mut().begin_destroy(handle).is_ok());
        // A recycled handle gets a new incarnation and a fresh fence state.
        let stop = begin_tvm_stop(
            pt.registry().fence_state(handle).unwrap(),
            handle,
            pt.registry(),
        )
        .unwrap();
        let proof = {
            pt.registry_mut().begin_tvm_fence(handle).unwrap();
            pt.registry()
                .fence_state(handle)
                .unwrap()
                .completed_proof()
                .unwrap()
        };
        let permit = stop.complete(proof, pt.registry()).unwrap();
        transition_strict(
            new_mapped,
            PageOp::ReleaseTvm,
            new_owner,
            page_addr(t, 0),
            TransitionAuth::with_permit(&permit),
            pt.registry(),
            &mut epochs,
        )
        .unwrap();
        assert!(pt.remove(handle, &permit).is_ok());
    }
    assert!(pt.registry_mut().create(TsmHandle::new(0xF000)).is_some());
}

#[test]
fn test_teardown_rejects_new_page_operations() {
    let tvm = TsmHandle::new(0x7100);
    let mut reg = TvmRegistry::<2>::new();
    let owner = reg.create(tvm).unwrap();
    reg.set_finalized(tvm).unwrap();
    let mut epochs = FixedPageEpochStore::<8>::new();
    let unassigned = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE);
    let host_page = PageMeta::new(PageState::NonConfidential, PageOwner::NONE);

    let mapped = transition_strict(
        unassigned,
        PageOp::AddZero,
        owner,
        PAGE_A,
        TransitionAuth::none(),
        &reg,
        &mut epochs,
    )
    .unwrap();
    let inv = reg.fence_state(tvm).unwrap().mark_invalidation();
    let blocked = transition_strict(
        mapped,
        PageOp::Block,
        owner,
        PAGE_A,
        TransitionAuth::with_ticket(inv),
        &reg,
        &mut epochs,
    )
    .unwrap();
    let ev = finish_registry_tvm_fence(&mut reg, tvm, inv);

    assert!(reg.begin_destroy(tvm).is_ok());
    assert!(reg.enter(tvm, VcpuId::new(0), 0).is_err());
    for (meta, op, auth) in [
        (unassigned, PageOp::AddZero, TransitionAuth::none()),
        (unassigned, PageOp::AddPageTable, TransitionAuth::none()),
        (host_page, PageOp::AddShared, TransitionAuth::none()),
        (mapped, PageOp::Block, TransitionAuth::none()),
        (blocked, PageOp::Unblock, TransitionAuth::none()),
        (blocked, PageOp::Remove, TransitionAuth::with_evidence(ev)),
    ] {
        assert_eq!(
            transition_strict(meta, op, owner, PAGE_A, auth, &reg, &mut epochs),
            Err(TransitionError::WrongState),
            "{op:?}"
        );
    }

    // ReleaseTvm still succeeds once the TVM has stopped and fenced.
    let stop = begin_tvm_stop(reg.fence_state(tvm).unwrap(), tvm, &reg).unwrap();
    let proof = {
        reg.begin_tvm_fence(tvm).unwrap();
        reg.fence_state(tvm).unwrap().completed_proof().unwrap()
    };
    let permit = stop.complete(proof, &reg).unwrap();
    let released = transition_strict(
        blocked,
        PageOp::ReleaseTvm,
        owner,
        PAGE_A,
        TransitionAuth::with_permit(&permit),
        &reg,
        &mut epochs,
    )
    .unwrap();
    assert_eq!(released.state(), PageState::ConfidentialDirty);
}

#[test]
fn test_vcpu_entry_gate_and_hart_exclusion() {
    let tvm_a = TsmHandle::new(0x7200);
    let tvm_b = TsmHandle::new(0x7300);
    let mut reg = TvmRegistry::<2>::new();
    reg.set_online_harts(HartMask::from_bits(0b11)).unwrap();
    reg.create(tvm_a).unwrap();
    reg.set_finalized(tvm_a).unwrap();
    reg.create(tvm_b).unwrap();
    reg.set_finalized(tvm_b).unwrap();
    assert!(reg.enter(tvm_a, VcpuId::new(0), 0).is_ok());
    // A physical hart runs at most one TVM at a time.
    assert!(reg.enter(tvm_b, VcpuId::new(0), 0).is_err());
    assert!(reg.enter(tvm_b, VcpuId::new(0), 1).is_ok());
    assert!(reg.ack_vcpu_trap(tvm_b, 1, &mut NullPageHardware).is_ok());

    // A vCPU may not enter a TVM while its per-TVM fence is pending, even on
    // an idle hart that was not part of the fence's running-hart snapshot.
    reg.begin_tvm_fence(tvm_a).unwrap();
    assert!(reg.fence_state(tvm_a).unwrap().is_pending());
    assert!(reg.enter(tvm_a, VcpuId::new(0), 1).is_err());
    reg.ack_vcpu_trap(tvm_a, 0, &mut NullPageHardware).unwrap();
    assert!(reg.fence_state(tvm_a).unwrap().completed_proof().is_some());
    assert!(reg.enter(tvm_a, VcpuId::new(0), 1).is_ok());
    assert!(reg.ack_vcpu_trap(tvm_a, 1, &mut NullPageHardware).is_ok());
    assert!(reg.running_harts(tvm_a).unwrap().is_empty());
}

#[test]
fn test_enter_refuses_active_vcpu_on_second_hart() {
    let tvm = TsmHandle::new(0x7401);
    let other = TsmHandle::new(0x7402);
    let mut reg = TvmRegistry::<2>::new();
    for hart in 0..3 {
        reg.register_hart(hart, &mut NullPageHardware).unwrap();
    }
    reg.create(tvm).unwrap();
    reg.set_finalized(tvm).unwrap();
    reg.create(other).unwrap();
    reg.set_finalized(other).unwrap();
    let vcpu0 = VcpuId::new(0);
    let vcpu1 = VcpuId::new(1);

    assert_eq!(reg.enter(tvm, vcpu0, 0), Ok(()));
    // The same vCPU is already active on hart 0.
    assert_eq!(reg.enter(tvm, vcpu0, 1), Err(Error::InvalidState));
    assert_eq!(reg.enter(tvm, vcpu0, 0), Err(Error::InvalidState));
    // A second vCPU of the same TVM may run on hart 2, and another TVM's
    // vCPU 0 is a distinct vCPU.
    assert_eq!(reg.enter(tvm, vcpu1, 2), Ok(()));
    assert_eq!(reg.enter(other, vcpu0, 1), Ok(()));
    // Hart 1 is occupied by the other TVM.
    assert_eq!(reg.enter(tvm, vcpu1, 1), Err(Error::InvalidState));

    // Once vCPU 0 traps out on hart 0 it can enter again on a free hart,
    // including on u64::MAX without colliding with an idle-hart sentinel.
    assert_eq!(reg.ack_vcpu_trap(tvm, 0, &mut NullPageHardware), Ok(()));
    assert_eq!(reg.enter(tvm, VcpuId::new(u64::MAX), 0), Ok(()));
    assert_eq!(reg.ack_vcpu_trap(tvm, 0, &mut NullPageHardware), Ok(()));
    assert_eq!(reg.ack_vcpu_trap(other, 1, &mut NullPageHardware), Ok(()));
    assert_eq!(reg.enter(tvm, vcpu0, 1), Ok(()));
}

#[test]
fn test_block_requires_live_tvm_generation() {
    let tvm = TsmHandle::new(0x7400);
    let mut reg = TvmRegistry::<1>::new();
    let owner = reg.create(tvm).unwrap();
    reg.set_finalized(tvm).unwrap();
    let mut epochs = FixedPageEpochStore::<4>::new();
    let mapped = PageMeta::new(PageState::ConfidentialMapped, owner);

    let tk0 = reg.fence_state(tvm).unwrap().mark_invalidation();
    let blocked = transition_strict(
        mapped,
        PageOp::Block,
        owner,
        PAGE_A,
        TransitionAuth::with_ticket(tk0),
        &reg,
        &mut epochs,
    )
    .unwrap();
    let proof1 = {
        reg.begin_tvm_fence(tvm).unwrap();
        reg.fence_state(tvm).unwrap().completed_proof().unwrap()
    };
    let tk1_stale = reg.fence_state(tvm).unwrap().mark_invalidation();
    let proof2 = {
        reg.begin_tvm_fence(tvm).unwrap();
        reg.fence_state(tvm).unwrap().completed_proof().unwrap()
    };

    let mapped = transition_strict(
        blocked,
        PageOp::Unblock,
        owner,
        PAGE_A,
        TransitionAuth::none(),
        &reg,
        &mut epochs,
    )
    .unwrap();

    // Both tk0 (epoch 0) and tk1_stale (epoch 1) predate generation 2.
    for stale in [tk0, tk1_stale] {
        assert_eq!(
            transition_strict(
                mapped,
                PageOp::Block,
                owner,
                PAGE_A,
                TransitionAuth::with_ticket(stale),
                &reg,
                &mut epochs,
            ),
            Err(TransitionError::EpochMismatch)
        );
    }

    // A ticket at the live generation 2 blocks cleanly, and neither earlier
    // proof can remove the page before a third fence completes.
    let fresh_tk2 = reg.fence_state(tvm).unwrap().mark_invalidation();
    let blocked = transition_strict(
        mapped,
        PageOp::Block,
        owner,
        PAGE_A,
        TransitionAuth::with_ticket(fresh_tk2),
        &reg,
        &mut epochs,
    )
    .unwrap();
    for (ticket, proof) in [(tk0, proof1), (tk1_stale, proof2)] {
        let ev = FenceEvidence::new(ticket, proof).unwrap();
        assert_eq!(
            transition_strict(
                blocked,
                PageOp::Remove,
                owner,
                PAGE_A,
                TransitionAuth::with_evidence(ev),
                &reg,
                &mut epochs,
            ),
            Err(TransitionError::EpochMismatch)
        );
    }
    let proof3 = {
        reg.begin_tvm_fence(tvm).unwrap();
        reg.fence_state(tvm).unwrap().completed_proof().unwrap()
    };
    let ev3 = FenceEvidence::new(fresh_tk2, proof3).unwrap();
    let removed = transition_strict(
        blocked,
        PageOp::Remove,
        owner,
        PAGE_A,
        TransitionAuth::with_evidence(ev3),
        &reg,
        &mut epochs,
    )
    .unwrap();
    assert_eq!(removed.state(), PageState::ConfidentialDirty);
}

#[test]
fn test_unblock_reblock_without_fence() {
    let tvm = TsmHandle::new(0x7500);
    let mut reg = TvmRegistry::<1>::new();
    let owner = reg.create(tvm).unwrap();
    reg.set_finalized(tvm).unwrap();
    let mut epochs = FixedPageEpochStore::<4>::new();
    let mapped = PageMeta::new(PageState::ConfidentialMapped, owner);

    let tk0 = reg.fence_state(tvm).unwrap().mark_invalidation();
    let blocked = transition_strict(
        mapped,
        PageOp::Block,
        owner,
        PAGE_A,
        TransitionAuth::with_ticket(tk0),
        &reg,
        &mut epochs,
    )
    .unwrap();
    let mapped = transition_strict(
        blocked,
        PageOp::Unblock,
        owner,
        PAGE_A,
        TransitionAuth::none(),
        &reg,
        &mut epochs,
    )
    .unwrap();
    let blocked = transition_strict(
        mapped,
        PageOp::Block,
        owner,
        PAGE_A,
        TransitionAuth::with_ticket(tk0),
        &reg,
        &mut epochs,
    )
    .unwrap();
    let proof1 = {
        reg.begin_tvm_fence(tvm).unwrap();
        reg.fence_state(tvm).unwrap().completed_proof().unwrap()
    };
    let ev = FenceEvidence::new(tk0, proof1).unwrap();
    assert!(
        transition_strict(
            blocked,
            PageOp::Remove,
            owner,
            PAGE_A,
            TransitionAuth::with_evidence(ev),
            &reg,
            &mut epochs,
        )
        .is_ok()
    );
}

#[test]
fn test_unblock_does_not_pin_epoch_slot() {
    let tvm = TsmHandle::new(0x7600);
    let mut reg = TvmRegistry::<1>::new();
    let owner = reg.create(tvm).unwrap();
    reg.set_finalized(tvm).unwrap();
    let mut epochs = FixedPageEpochStore::<1>::new();
    let mapped = PageMeta::new(PageState::ConfidentialMapped, owner);

    let ticket = reg.fence_state(tvm).unwrap().mark_invalidation();
    let blocked = transition_strict(
        mapped,
        PageOp::Block,
        owner,
        PAGE_A,
        TransitionAuth::with_ticket(ticket),
        &reg,
        &mut epochs,
    )
    .unwrap();
    assert_eq!(epochs.available_slots(), 0);
    let mut table = [blocked.to_byte(), 0];
    let mut pt = PageTable::new(reg, PAGE_A, &mut table, epochs).unwrap();
    assert_eq!(pt.epochs().available_slots(), 0);
    pt.apply(
        &mut NullPageHardware,
        Some(tvm),
        &[PageChange::new(
            PageOp::Unblock,
            PAGE_A,
            GuestPhysAddr::new(0),
            1,
        )],
        None,
    )
    .unwrap();
    assert_eq!(pt.epochs().available_slots(), 1);

    // The freed slot is immediately reusable for another page conversion.
    pt.apply(
        &mut NullPageHardware,
        None,
        &[PageChange::host(PageOp::Convert, PAGE_B, 1)],
        None,
    )
    .unwrap();
    assert_eq!(pt.epochs().available_slots(), 0);
}

#[test]
fn test_apply_unblock_frees_slot_binds_epoch() {
    // Unblock(p0) + Block(p1) in one apply binds p1 to its own epoch and
    // releases p0's slot, and a pre-Block proof still cannot Remove(p1).
    let tvm = TsmHandle::new(0x7700);
    let mut reg = TvmRegistry::<1>::new();
    let owner = reg.create(tvm).unwrap();
    reg.set_finalized(tvm).unwrap();
    let mut epochs = FixedPageEpochStore::<1>::new();
    let tk0 = reg.fence_state(tvm).unwrap().mark_invalidation();
    assert!(epochs.try_record_invalidation(PAGE_A, tk0));
    let proof1 = {
        reg.begin_tvm_fence(tvm).unwrap();
        reg.fence_state(tvm).unwrap().completed_proof().unwrap()
    };
    let stale_ev = FenceEvidence::new(tk0, proof1).unwrap();
    let mut table = [
        PageMeta::new(PageState::ConfidentialBlocked, owner).to_byte(),
        PageMeta::new(PageState::ConfidentialMapped, owner).to_byte(),
    ];
    let page_b = PAGE_B;
    let mut pt = PageTable::new(reg, PAGE_A, &mut table, epochs).unwrap();
    pt.apply(
        &mut NullPageHardware,
        Some(tvm),
        &[
            PageChange::new(PageOp::Unblock, PAGE_A, GuestPhysAddr::new(0), 1),
            PageChange::new(PageOp::Block, page_b, GuestPhysAddr::new(0), 1),
        ],
        None,
    )
    .unwrap();
    assert_eq!(pt.epochs().available_slots(), 0);
    assert_eq!(pt.epochs().invalidation_ticket(PAGE_A), None);
    assert!(pt.epochs().invalidation_ticket(page_b).is_some());
    assert_eq!(
        pt.meta(page_b).unwrap().state(),
        PageState::ConfidentialBlocked
    );

    // The pre-Block proof must not remove page_b.
    let blocked = pt.meta(page_b).unwrap();
    let mut epochs2 = FixedPageEpochStore::<1>::new();
    let tk1 = pt.registry().fence_state(tvm).unwrap().mark_invalidation();
    assert!(epochs2.try_record_invalidation(page_b, tk1));
    assert_eq!(
        transition_strict(
            blocked,
            PageOp::Remove,
            owner,
            page_b,
            TransitionAuth::with_evidence(stale_ev),
            pt.registry(),
            &mut epochs2,
        ),
        Err(TransitionError::EpochMismatch)
    );
}

#[test]
fn test_complete_conversion_checks_online_harts() {
    let mut reg = TvmRegistry::<1>::new();
    assert!(reg.register_hart(0, &mut NullPageHardware).is_ok());
    assert!(reg.register_hart(1, &mut NullPageHardware).is_ok());
    assert!(reg.register_hart(64, &mut NullPageHardware).is_err());
    let mut epochs = FixedPageEpochStore::<4>::new();

    let ticket0 = reg.global_fence().begin_conversion();
    let converting = transition_strict(
        PageMeta::default(),
        PageOp::Convert,
        PageOwner::NONE,
        PAGE_A,
        TransitionAuth::with_ticket(ticket0),
        &reg,
        &mut epochs,
    )
    .unwrap();

    // A proof acknowledged only by hart 0 omits online hart 1.
    let tok1 = reg.global_fence_mut().begin_on(0).unwrap();
    let partial = reg.global_fence_mut().ack(tok1, 0).unwrap().unwrap();
    let partial_ev = FenceEvidence::new(ticket0, partial).unwrap();
    assert_eq!(
        transition_strict(
            converting,
            PageOp::CompleteConversion,
            PageOwner::NONE,
            PAGE_A,
            TransitionAuth::with_evidence(partial_ev),
            &reg,
            &mut epochs,
        ),
        Err(TransitionError::EpochMismatch)
    );

    // ticket0 is now stale relative to the live global generation 1.
    assert_eq!(
        transition_strict(
            PageMeta::default(),
            PageOp::Convert,
            PageOwner::NONE,
            PAGE_B,
            TransitionAuth::with_ticket(ticket0),
            &reg,
            &mut epochs,
        ),
        Err(TransitionError::EpochMismatch)
    );

    // A fence covering all registered online harts completes the conversion.
    reg.set_online_harts(HartMask::from_bits(0b11)).unwrap();
    let tok2 = reg
        .global_fence_mut()
        .begin_with(HartMask::from_bits(0b11))
        .unwrap();
    assert!(reg.global_fence_mut().ack(tok2, 0).unwrap().is_none());
    let full = reg.global_fence_mut().ack(tok2, 1).unwrap().unwrap();
    let full_ev = FenceEvidence::new(ticket0, full).unwrap();
    let dirty = transition_strict(
        converting,
        PageOp::CompleteConversion,
        PageOwner::NONE,
        PAGE_A,
        TransitionAuth::with_evidence(full_ev),
        &reg,
        &mut epochs,
    )
    .unwrap();
    assert_eq!(dirty.state(), PageState::ConfidentialDirty);
}

#[test]
fn test_conversion_requires_registered_online_harts() {
    let mut reg = TvmRegistry::<1>::new();
    let mut epochs = FixedPageEpochStore::<4>::new();
    let host_page = PageMeta::new(PageState::NonConfidential, PageOwner::NONE);
    let ticket = reg.global_fence_mut().begin_conversion();
    let converting = transition_strict(
        host_page,
        PageOp::Convert,
        PageOwner::NONE,
        PAGE_A,
        TransitionAuth::with_ticket(ticket),
        &reg,
        &mut epochs,
    )
    .unwrap();
    let token = reg.global_fence_mut().begin_on(0).unwrap();
    let proof = reg.global_fence_mut().ack(token, 0).unwrap().unwrap();
    let ev = FenceEvidence::new(ticket, proof).unwrap();
    assert_eq!(
        transition_strict(
            converting,
            PageOp::CompleteConversion,
            PageOwner::NONE,
            PAGE_A,
            TransitionAuth::with_evidence(ev),
            &reg,
            &mut epochs,
        ),
        Err(TransitionError::NotFenced)
    );
    assert!(reg.register_hart(0, &mut NullPageHardware).is_ok());
    assert!(
        transition_strict(
            converting,
            PageOp::CompleteConversion,
            PageOwner::NONE,
            PAGE_A,
            TransitionAuth::with_evidence(ev),
            &reg,
            &mut epochs,
        )
        .is_ok()
    );
}

#[test]
fn test_ack_vcpu_trap_clears_hart_without_pending_fence() {
    let tvm = TsmHandle::new(0x1234);
    let mut reg = TvmRegistry::<1>::new();
    reg.set_online_harts(HartMask::from_bits(0b11)).unwrap();
    reg.create(tvm).unwrap();
    reg.set_finalized(tvm).unwrap();
    assert!(reg.enter(tvm, VcpuId::new(0), 0).is_ok());
    assert_eq!(reg.ack_vcpu_trap(tvm, 0, &mut NullPageHardware), Ok(()));
    assert!(reg.running_harts(tvm).unwrap().is_empty());
    assert!(reg.enter(tvm, VcpuId::new(0), 1).is_ok());
    assert_eq!(
        reg.ack_vcpu_trap(tvm, 2, &mut NullPageHardware),
        Err(Error::InvalidParam)
    );
}

#[test]
fn test_vcpu_entry_requires_registered_hart() {
    fn convert_with_hart_0(reg: &mut TvmRegistry<1>) -> Result<PageMeta, TransitionError> {
        let mut epochs = FixedPageEpochStore::<4>::new();
        let host_page = PageMeta::new(PageState::NonConfidential, PageOwner::NONE);
        let ticket = reg.global_fence().begin_conversion();
        let converting = transition_strict(
            host_page,
            PageOp::Convert,
            PageOwner::NONE,
            PAGE_A,
            TransitionAuth::with_ticket(ticket),
            reg,
            &mut epochs,
        )?;
        let token = reg.global_fence_mut().begin_on(0).unwrap();
        let proof = reg.global_fence_mut().ack(token, 0).unwrap().unwrap();
        let ev = FenceEvidence::new(ticket, proof).unwrap();
        transition_strict(
            converting,
            PageOp::CompleteConversion,
            PageOwner::NONE,
            PAGE_A,
            TransitionAuth::with_evidence(ev),
            reg,
            &mut epochs,
        )
    }

    // No hart registered: entry is refused and conversion stays unfenced.
    let tvm = TsmHandle::new(0x1100);
    let mut reg = TvmRegistry::<1>::new();
    reg.create(tvm).unwrap();
    reg.set_finalized(tvm).unwrap();
    assert_eq!(
        convert_with_hart_0(&mut reg),
        Err(TransitionError::NotFenced)
    );
    assert!(reg.enter(tvm, VcpuId::new(0), 0).is_err());
    assert_eq!(reg.online_harts(), HartMask::EMPTY);
    assert_eq!(
        convert_with_hart_0(&mut reg),
        Err(TransitionError::NotFenced)
    );

    // Two harts online: running a vCPU on hart 0 alone must not shrink the
    // online-hart set that CompleteConversion checks.
    let mut reg = TvmRegistry::<1>::new();
    reg.set_online_harts(HartMask::from_bits(0b11)).unwrap();
    reg.create(tvm).unwrap();
    reg.set_finalized(tvm).unwrap();
    assert!(reg.enter(tvm, VcpuId::new(0), 0).is_ok());
    assert_eq!(reg.ack_vcpu_trap(tvm, 0, &mut NullPageHardware), Ok(()));
    assert!(reg.enter(tvm, VcpuId::new(0), 2).is_err());
    assert_eq!(reg.online_harts(), HartMask::from_bits(0b11));
    assert_eq!(
        convert_with_hart_0(&mut reg),
        Err(TransitionError::EpochMismatch)
    );
}

#[test]
fn test_ack_vcpu_trap_completes_pending_fence() {
    let tvm = TsmHandle::new(0x1200);
    let mut reg = TvmRegistry::<1>::new();
    assert!(reg.register_hart(0, &mut NullPageHardware).is_ok());
    assert!(reg.register_hart(1, &mut NullPageHardware).is_ok());
    reg.create(tvm).unwrap();
    reg.set_finalized(tvm).unwrap();
    assert!(reg.enter(tvm, VcpuId::new(0), 0).is_ok());
    reg.begin_tvm_fence(tvm).unwrap();
    assert!(reg.fence_state(tvm).unwrap().is_pending());

    // An idle hart has no vCPU exit to acknowledge.
    assert_eq!(
        reg.ack_vcpu_trap(tvm, 1, &mut NullPageHardware),
        Err(Error::InvalidParam)
    );
    assert_eq!(reg.running_harts(tvm), Some(HartMask::from_bits(1)));
    assert!(reg.fence_state(tvm).unwrap().is_pending());

    let proof = {
        reg.ack_vcpu_trap(tvm, 0, &mut NullPageHardware).unwrap();
        reg.fence_state(tvm)
            .unwrap()
            .completed_proof()
            .expect("fence completes")
    };
    assert_eq!(proof.harts(), HartMask::from_bits(1));
    assert!(reg.running_harts(tvm).unwrap().is_empty());
    assert!(!reg.fence_state(tvm).unwrap().is_pending());

    assert!(reg.enter(tvm, VcpuId::new(0), 0).is_ok());
    assert!(reg.ack_vcpu_trap(tvm, 0, &mut NullPageHardware).is_ok());
    assert!(reg.running_harts(tvm).unwrap().is_empty());
}

fn blocked_page_on_hart_0() -> (
    TvmRegistry<2>,
    FixedPageEpochStore<4>,
    PageOwner,
    PageMeta,
    opentsm::ConversionTicket,
) {
    let tvm = TsmHandle::new(0x2100);
    let mut reg = TvmRegistry::<2>::new();
    assert!(reg.register_hart(0, &mut NullPageHardware).is_ok());
    let owner = reg.create(tvm).unwrap();
    reg.set_finalized(tvm).unwrap();
    assert!(reg.enter(tvm, VcpuId::new(0), 0).is_ok());
    let mut epochs = FixedPageEpochStore::<4>::new();
    let clean = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE);
    let mapped = transition_strict(
        clean,
        PageOp::AddZero,
        owner,
        PAGE_A,
        TransitionAuth::none(),
        &reg,
        &mut epochs,
    )
    .unwrap();
    let ticket = reg.fence_state(tvm).unwrap().mark_invalidation();
    let blocked = transition_strict(
        mapped,
        PageOp::Block,
        owner,
        PAGE_A,
        TransitionAuth::with_ticket(ticket),
        &reg,
        &mut epochs,
    )
    .unwrap();
    (reg, epochs, owner, blocked, ticket)
}

#[test]
fn test_remove_rejects_stray_fence_state_proof() {
    let (reg, mut epochs, owner, blocked, ticket) = blocked_page_on_hart_0();
    let tvm = TsmHandle::new(0x2100);
    let mut stray = FenceState::for_tvm(tvm, reg.incarnation(tvm).unwrap());
    let token = stray.begin_on(5).unwrap();
    let stray_proof = stray.ack(token, 5).unwrap().unwrap();
    let stray_ev = FenceEvidence::new(ticket, stray_proof).unwrap();
    assert_eq!(
        transition_strict(
            blocked,
            PageOp::Remove,
            owner,
            PAGE_A,
            TransitionAuth::with_evidence(stray_ev),
            &reg,
            &mut epochs,
        ),
        Err(TransitionError::EpochMismatch)
    );
    assert_eq!(reg.fence_state(tvm).unwrap().generation(), 0);

    // CompleteConversion likewise rejects a proof from a separate global
    // FenceState that the registry never completed.
    let conv_ticket = reg.global_fence().begin_conversion();
    let mut stray_global = FenceState::new();
    let converting = transition_strict(
        PageMeta::new(PageState::NonConfidential, PageOwner::NONE),
        PageOp::Convert,
        PageOwner::NONE,
        PAGE_B,
        TransitionAuth::with_ticket(conv_ticket),
        &reg,
        &mut epochs,
    )
    .unwrap();
    let g_tok = stray_global.begin_on(0).unwrap();
    let g_proof = stray_global.ack(g_tok, 0).unwrap().unwrap();
    let g_ev = FenceEvidence::new(conv_ticket, g_proof).unwrap();
    assert_eq!(
        transition_strict(
            converting,
            PageOp::CompleteConversion,
            PageOwner::NONE,
            PAGE_B,
            TransitionAuth::with_evidence(g_ev),
            &reg,
            &mut epochs,
        ),
        Err(TransitionError::EpochMismatch)
    );
}

#[test]
fn test_remove_uses_registry_fence_after_trap() {
    let tvm = TsmHandle::new(0x2100);
    let mut reg = TvmRegistry::<2>::new();
    assert!(reg.register_hart(0, &mut NullPageHardware).is_ok());
    let owner = reg.create(tvm).unwrap();
    reg.set_finalized(tvm).unwrap();
    let mut epochs = FixedPageEpochStore::<4>::new();

    // Complete a fence before Block; that proof must not release the page.
    let early_ticket = reg.fence_state(tvm).unwrap().mark_invalidation();
    assert!(reg.enter(tvm, VcpuId::new(0), 0).is_ok());
    reg.begin_tvm_fence(tvm).unwrap();
    assert!(reg.fence_state(tvm).unwrap().is_pending());
    reg.ack_vcpu_trap(tvm, 0, &mut NullPageHardware).unwrap();
    assert!(reg.fence_state(tvm).unwrap().completed_proof().is_some());
    let early_proof = reg.fence_state(tvm).unwrap().completed_proof().unwrap();
    let early_ev = FenceEvidence::new(early_ticket, early_proof).unwrap();

    let clean = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE);
    let mapped = transition_strict(
        clean,
        PageOp::AddZero,
        owner,
        PAGE_A,
        TransitionAuth::none(),
        &reg,
        &mut epochs,
    )
    .unwrap();
    let ticket = reg.fence_state(tvm).unwrap().mark_invalidation();
    let blocked = transition_strict(
        mapped,
        PageOp::Block,
        owner,
        PAGE_A,
        TransitionAuth::with_ticket(ticket),
        &reg,
        &mut epochs,
    )
    .unwrap();
    assert_eq!(
        transition_strict(
            blocked,
            PageOp::Remove,
            owner,
            PAGE_A,
            TransitionAuth::with_evidence(early_ev),
            &reg,
            &mut epochs,
        ),
        Err(TransitionError::EpochMismatch)
    );

    assert!(reg.enter(tvm, VcpuId::new(0), 0).is_ok());
    reg.begin_tvm_fence(tvm).unwrap();
    assert!(reg.fence_state(tvm).unwrap().is_pending());
    // Replaying the previous proof while the new fence is pending fails.
    assert_eq!(
        transition_strict(
            blocked,
            PageOp::Remove,
            owner,
            PAGE_A,
            TransitionAuth::with_evidence(early_ev),
            &reg,
            &mut epochs,
        ),
        Err(TransitionError::EpochMismatch)
    );
    let proof = {
        reg.ack_vcpu_trap(tvm, 0, &mut NullPageHardware).unwrap();
        reg.fence_state(tvm)
            .unwrap()
            .completed_proof()
            .expect("fence completes")
    };
    let ev = FenceEvidence::new(ticket, proof).unwrap();
    let removed = transition_strict(
        blocked,
        PageOp::Remove,
        owner,
        PAGE_A,
        TransitionAuth::with_evidence(ev),
        &reg,
        &mut epochs,
    )
    .unwrap();
    assert_eq!(removed.owner(), PageOwner::NONE);
    assert_eq!(removed.state(), PageState::ConfidentialDirty);
}

#[test]
fn test_checked_slot_free_refuses_leftover_pages() {
    let (tvm, next) = (TsmHandle::new(0x50), TsmHandle::new(0x51));
    let clean = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE);
    let mut table = [0u8; 16];
    let mut pt = PageTable::new(
        TvmRegistry::<1>::new(),
        HostPhysAddr::new(0x4000_0000),
        &mut table,
        FixedPageEpochStore::<8>::new(),
    )
    .unwrap();

    // 1. rollback_create refuses while any byte carries the owner nibble,
    // even if the rest of the byte is corrupted.
    pt.registry_mut().create(tvm).unwrap();
    pt.registry_mut().set_finalized(tvm).unwrap();
    pt.apply(
        &mut NullPageHardware,
        None,
        &[PageChange::host(PageOp::Convert, PAGE_A, 1)],
        None,
    )
    .unwrap();
    assert!(
        pt.registry_mut()
            .register_hart(0, &mut NullPageHardware)
            .is_ok()
    );
    let tok = pt.registry_mut().global_fence_mut().begin_on(0).unwrap();
    pt.registry_mut().global_fence_mut().ack(tok, 0).unwrap();
    pt.apply(
        &mut NullPageHardware,
        None,
        &[PageChange::host(PageOp::CompleteConversion, PAGE_A, 1)],
        None,
    )
    .unwrap();
    pt.apply(
        &mut NullPageHardware,
        None,
        &[PageChange::host(PageOp::Scrub, PAGE_A, 1)],
        None,
    )
    .unwrap();
    pt.apply(
        &mut NullPageHardware,
        Some(tvm),
        &[PageChange::new(
            PageOp::AddZero,
            PAGE_A,
            GuestPhysAddr::new(0),
            1,
        )],
        None,
    )
    .unwrap();
    assert!(pt.rollback_create(tvm).is_err());

    // Detach, scrub, and reclaim the page so the owner nibble returns to NONE.
    pt.apply(
        &mut NullPageHardware,
        Some(tvm),
        &[PageChange::new(
            PageOp::Block,
            PAGE_A,
            GuestPhysAddr::new(0),
            1,
        )],
        None,
    )
    .unwrap();
    pt.registry_mut().begin_tvm_fence(tvm).unwrap();
    pt.apply(
        &mut NullPageHardware,
        Some(tvm),
        &[PageChange::new(
            PageOp::Remove,
            PAGE_A,
            GuestPhysAddr::new(0),
            1,
        )],
        None,
    )
    .unwrap();
    pt.apply(
        &mut NullPageHardware,
        None,
        &[PageChange::host(PageOp::Scrub, PAGE_A, 1)],
        None,
    )
    .unwrap();
    pt.apply(
        &mut NullPageHardware,
        None,
        &[PageChange::host(PageOp::Reclaim, PAGE_A, 1)],
        None,
    )
    .unwrap();
    assert_eq!(pt.meta(PAGE_A).unwrap().owner(), PageOwner::NONE);
    assert!(pt.rollback_create(tvm).is_ok());
    assert_eq!(
        pt.registry_mut().create(next).unwrap(),
        PageOwner::new(0).unwrap()
    );
    pt.registry_mut().set_finalized(next).unwrap();

    // 2. Teardown that missed a confidential page.
    let tvm2 = TsmHandle::new(0x60);
    let mut reg2 = TvmRegistry::<1>::new();
    let owner2 = reg2.create(tvm2).unwrap();
    reg2.set_finalized(tvm2).unwrap();
    reg2.begin_destroy(tvm2).unwrap();
    let stop2 = begin_tvm_stop(reg2.fence_state(tvm2).unwrap(), tvm2, &reg2).unwrap();
    let proof2 = {
        reg2.begin_tvm_fence(tvm2).unwrap();
        reg2.fence_state(tvm2).unwrap().completed_proof().unwrap()
    };
    let permit2 = stop2.complete(proof2, &reg2).unwrap();
    let mut table2 = [clean.to_byte(), (owner2.raw() << 4) | 0x0F];
    let mut pt2 =
        PageTable::new(reg2, PAGE_A, &mut table2, FixedPageEpochStore::<4>::new()).unwrap();
    // Corrupted byte with owner2 nibble blocks removal.
    assert!(pt2.remove(tvm2, &permit2).is_err());
    assert_eq!(pt2.meta(PAGE_B).unwrap().owner(), owner2);

    // 3. Destroying is one-way and permits bind to the incarnation.
    let tvm3 = TsmHandle::new(0x70);
    let mut table3 = [0u8; 2];
    let mut pt3 = PageTable::new(
        TvmRegistry::<1>::new(),
        PAGE_A,
        &mut table3,
        FixedPageEpochStore::<4>::new(),
    )
    .unwrap();
    assert!(
        pt3.registry_mut()
            .register_hart(0, &mut NullPageHardware)
            .is_ok()
    );
    assert!(pt3.registry_mut().create(tvm3).is_some());
    pt3.registry_mut().set_finalized(tvm3).unwrap();
    assert!(pt3.registry_mut().begin_destroy(tvm3).is_ok());
    assert!(pt3.registry_mut().enter(tvm3, VcpuId::new(0), 0).is_err());
    let stop3 = begin_tvm_stop(
        pt3.registry().fence_state(tvm3).unwrap(),
        tvm3,
        pt3.registry(),
    )
    .unwrap();
    let proof3 = {
        pt3.registry_mut().begin_tvm_fence(tvm3).unwrap();
        pt3.registry()
            .fence_state(tvm3)
            .unwrap()
            .completed_proof()
            .unwrap()
    };
    let permit3 = stop3.complete(proof3, pt3.registry()).unwrap();
    assert_eq!(permit3.tvm(), tvm3);
    pt3.apply(
        &mut NullPageHardware,
        None,
        &[PageChange::host(PageOp::Convert, PAGE_A, 1)],
        None,
    )
    .unwrap();
    let tok3 = pt3.registry_mut().global_fence_mut().begin_on(0).unwrap();
    pt3.registry_mut().global_fence_mut().ack(tok3, 0).unwrap();
    pt3.apply(
        &mut NullPageHardware,
        None,
        &[PageChange::host(PageOp::CompleteConversion, PAGE_A, 1)],
        None,
    )
    .unwrap();
    // New mappings are refused once Destroying, even before pages exist.
    assert!(
        pt3.apply(
            &mut NullPageHardware,
            Some(tvm3),
            &[PageChange::new(
                PageOp::AddZero,
                PAGE_A,
                GuestPhysAddr::new(0),
                1
            )],
            None
        )
        .is_err()
    );
}

#[test]
fn test_remove_accepts_earlier_completed_fence() {
    let tvm = TsmHandle::new(0x1111);
    let mut reg = TvmRegistry::<1>::new();
    assert!(reg.register_hart(0, &mut NullPageHardware).is_ok());
    let owner = reg.create(tvm).unwrap();
    reg.set_finalized(tvm).unwrap();
    let mut epochs = FixedPageEpochStore::<4>::new();
    let clean = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE);
    let pa = PAGE_A;
    let pb = PAGE_B;

    let map = |reg: &TvmRegistry<1>, epochs: &mut FixedPageEpochStore<4>, p| {
        transition_strict(
            clean,
            PageOp::AddZero,
            owner,
            p,
            TransitionAuth::none(),
            reg,
            epochs,
        )
        .unwrap()
    };
    let mapped_a = map(&reg, &mut epochs, pa);
    let mapped_b = map(&reg, &mut epochs, pb);

    let tk_a = reg.fence_state(tvm).unwrap().mark_invalidation();
    let blocked_a = transition_strict(
        mapped_a,
        PageOp::Block,
        owner,
        pa,
        TransitionAuth::with_ticket(tk_a),
        &reg,
        &mut epochs,
    )
    .unwrap();
    let proof1 = {
        reg.begin_tvm_fence(tvm).unwrap();
        reg.fence_state(tvm).unwrap().completed_proof().unwrap()
    };
    let ev1 = FenceEvidence::new(tk_a, proof1).unwrap();

    let tk_b = reg.fence_state(tvm).unwrap().mark_invalidation();
    let blocked_b = transition_strict(
        mapped_b,
        PageOp::Block,
        owner,
        pb,
        TransitionAuth::with_ticket(tk_b),
        &reg,
        &mut epochs,
    )
    .unwrap();

    // While fence 2 is pending on hart 0, page A was already fenced in round 1.
    assert!(reg.enter(tvm, VcpuId::new(0), 0).is_ok());
    assert_eq!(reg.begin_tvm_fence(tvm), Ok(()));
    let removed_a = transition_strict(
        blocked_a,
        PageOp::Remove,
        owner,
        pa,
        TransitionAuth::with_evidence(ev1),
        &reg,
        &mut epochs,
    )
    .unwrap();
    assert_eq!(removed_a.state(), PageState::ConfidentialDirty);
    // Page B still needs fence 2 to finish.
    assert!(FenceEvidence::new(tk_b, proof1).is_err());
    reg.ack_vcpu_trap(tvm, 0, &mut NullPageHardware).unwrap();
    assert!(reg.fence_state(tvm).unwrap().completed_proof().is_some());
    let proof2 = reg.fence_state(tvm).unwrap().completed_proof().unwrap();
    let ev2 = FenceEvidence::new(tk_b, proof2).unwrap();
    assert!(
        transition_strict(
            blocked_b,
            PageOp::Remove,
            owner,
            pb,
            TransitionAuth::with_evidence(ev2),
            &reg,
            &mut epochs,
        )
        .is_ok()
    );
}

#[test]
fn test_complete_conversion_accepts_earlier_fence() {
    let mut reg = TvmRegistry::<1>::new();
    assert!(reg.set_online_harts(HartMask::from_bits(0b11)).is_ok());
    let mut epochs = FixedPageEpochStore::<4>::new();
    let pa = PAGE_A;
    let pb = PAGE_B;

    let convert = |reg: &mut TvmRegistry<1>, epochs: &mut FixedPageEpochStore<4>, p| {
        let ticket = reg.global_fence().begin_conversion();
        let meta = transition_strict(
            PageMeta::default(),
            PageOp::Convert,
            PageOwner::NONE,
            p,
            TransitionAuth::with_ticket(ticket),
            reg,
            epochs,
        )
        .unwrap();
        let tok = reg
            .global_fence_mut()
            .begin_with(HartMask::from_bits(0b11))
            .unwrap();
        assert!(reg.global_fence_mut().ack(tok, 0).unwrap().is_none());
        let proof = reg.global_fence_mut().ack(tok, 1).unwrap().unwrap();
        (meta, FenceEvidence::new(ticket, proof).unwrap())
    };
    let (conv_a, ev_a) = convert(&mut reg, &mut epochs, pa);
    let (conv_b, ev_b) = convert(&mut reg, &mut epochs, pb);
    assert!(
        transition_strict(
            conv_a,
            PageOp::CompleteConversion,
            PageOwner::NONE,
            pa,
            TransitionAuth::with_evidence(ev_a),
            &reg,
            &mut epochs,
        )
        .is_ok()
    );
    assert!(
        transition_strict(
            conv_b,
            PageOp::CompleteConversion,
            PageOwner::NONE,
            pb,
            TransitionAuth::with_evidence(ev_b),
            &reg,
            &mut epochs,
        )
        .is_ok()
    );
}

#[test]
fn test_set_online_harts_refuses_running_hart_removal() {
    let tvm = TsmHandle::new(0x2222);
    let mut reg = TvmRegistry::<1>::new();
    assert!(reg.set_online_harts(HartMask::from_bits(0b11)).is_ok());
    reg.create(tvm).unwrap();
    reg.set_finalized(tvm).unwrap();
    assert!(reg.enter(tvm, VcpuId::new(0), 1).is_ok());
    assert!(reg.set_online_harts(HartMask::from_bits(0b01)).is_err());
    assert_eq!(reg.online_harts().bits(), 0b11);
    assert!(reg.ack_vcpu_trap(tvm, 1, &mut NullPageHardware).is_ok());
    assert!(reg.set_online_harts(HartMask::from_bits(0b01)).is_ok());
    assert_eq!(reg.online_harts().bits(), 0b01);
}

#[test]
fn test_conversion_rejects_stray_proof_after_hotplug() {
    let mut reg = TvmRegistry::<1>::new();
    assert!(reg.set_online_harts(HartMask::from_bits(0b01)).is_ok());
    let mut epochs = FixedPageEpochStore::<4>::new();
    let page = HostPhysAddr::new(0x4000_0000);
    let ticket = reg.global_fence().begin_conversion();
    let converting = transition_strict(
        PageMeta::default(),
        PageOp::Convert,
        PageOwner::NONE,
        page,
        TransitionAuth::with_ticket(ticket),
        &reg,
        &mut epochs,
    )
    .unwrap();
    let online = reg.online_harts();
    let tok = reg.global_fence_mut().begin_with(online).unwrap();
    let real_proof = reg.global_fence_mut().ack(tok, 0).unwrap().unwrap();

    // Hart 1 comes online after the fence; the genuine proof no longer covers it.
    assert!(reg.register_hart(1, &mut NullPageHardware).is_ok());
    let real_ev = FenceEvidence::new(ticket, real_proof).unwrap();
    assert_eq!(
        transition_strict(
            converting,
            PageOp::CompleteConversion,
            PageOwner::NONE,
            page,
            TransitionAuth::with_evidence(real_ev),
            &reg,
            &mut epochs,
        ),
        Err(TransitionError::EpochMismatch)
    );

    // A stray proof at the same generation claiming both harts must also fail.
    let mut stray = FenceState::new();
    let st = stray.begin_with(HartMask::from_bits(0b11)).unwrap();
    assert!(stray.ack(st, 0).unwrap().is_none());
    let stray_proof = stray.ack(st, 1).unwrap().unwrap();
    let stray_ev = FenceEvidence::new(ticket, stray_proof).unwrap();
    assert_eq!(
        transition_strict(
            converting,
            PageOp::CompleteConversion,
            PageOwner::NONE,
            page,
            TransitionAuth::with_evidence(stray_ev),
            &reg,
            &mut epochs,
        ),
        Err(TransitionError::EpochMismatch)
    );
}

#[test]
fn test_stop_ticket_rejects_stray_fence_proof() {
    let tvm = TsmHandle::new(0x3333);
    let mut reg = TvmRegistry::<1>::new();
    assert!(reg.register_hart(0, &mut NullPageHardware).is_ok());
    reg.create(tvm).unwrap();
    reg.set_finalized(tvm).unwrap();
    let inc = reg.incarnation(tvm).unwrap();
    assert!(reg.begin_destroy(tvm).is_ok());
    let stop = begin_tvm_stop(reg.fence_state(tvm).unwrap(), tvm, &reg).unwrap();
    let mut stray = FenceState::for_tvm(tvm, inc);
    let tok = stray.begin_on(0).unwrap();
    let stray_proof = stray.ack(tok, 0).unwrap().unwrap();
    assert_eq!(
        stop.complete(stray_proof, &reg),
        Err(TransitionError::EpochMismatch)
    );
}

#[test]
fn test_registry_refusals_return_result_errors() {
    let tvm = TsmHandle::new(0x42);
    let mut reg = TvmRegistry::<1>::new();
    assert_eq!(
        reg.register_hart(64, &mut NullPageHardware),
        Err(Error::InvalidParam)
    );
    assert_eq!(reg.register_hart(0, &mut NullPageHardware), Ok(()));
    assert_eq!(reg.begin_destroy(tvm), Err(Error::InvalidParam));
    assert_eq!(reg.set_finalized(tvm), Err(Error::InvalidParam));
    assert_eq!(reg.enter(tvm, VcpuId::new(0), 0), Err(Error::InvalidParam));

    reg.create(tvm).unwrap();
    assert_eq!(reg.enter(tvm, VcpuId::new(0), 0), Err(Error::InvalidState));
    assert_eq!(reg.set_finalized(tvm), Ok(()));
    assert_eq!(reg.enter(tvm, VcpuId::new(0), 64), Err(Error::InvalidParam));
    assert_eq!(reg.enter(tvm, VcpuId::new(0), 1), Err(Error::InvalidState));
    assert_eq!(reg.enter(tvm, VcpuId::new(0), 0), Ok(()));
    // Hart 0 is busy running a vCPU, so offlining it must fail.
    assert_eq!(
        reg.set_online_harts(HartMask::EMPTY),
        Err(Error::InvalidState)
    );
    reg.begin_tvm_fence(tvm).unwrap();
    assert_eq!(
        reg.ack_vcpu_trap(tvm, 1, &mut NullPageHardware),
        Err(Error::InvalidParam)
    );
    assert_eq!(reg.ack_vcpu_trap(tvm, 0, &mut NullPageHardware), Ok(()));
    assert!(reg.fence_state(tvm).unwrap().completed_proof().is_some());
    assert_eq!(reg.begin_destroy(tvm), Ok(()));
    assert_eq!(reg.set_finalized(tvm), Err(Error::InvalidState));
    assert_eq!(reg.enter(tvm, VcpuId::new(0), 0), Err(Error::InvalidState));

    let mut table = [0u8; 1];
    let mut pt = PageTable::new(reg, PAGE_A, &mut table, FixedPageEpochStore::<2>::new()).unwrap();
    assert_eq!(pt.rollback_create(tvm), Err(Error::InvalidState));
    let stop = begin_tvm_stop(pt.registry().fence_state(tvm).unwrap(), tvm, pt.registry()).unwrap();
    let proof = {
        pt.registry_mut().begin_tvm_fence(tvm).unwrap();
        pt.registry()
            .fence_state(tvm)
            .unwrap()
            .completed_proof()
            .unwrap()
    };
    let permit = stop.complete(proof, pt.registry()).unwrap();
    assert_eq!(pt.remove(tvm, &permit), Ok(()));
}

#[test]
fn test_global_fence_requires_online_harts() {
    let mut reg: TvmRegistry<4> = TvmRegistry::new();
    assert_eq!(
        reg.ack_local_fence(0, &mut NullPageHardware),
        Err(Error::InvalidState)
    );
    assert_eq!(reg.begin_global_fence(), Err(Error::InvalidState));
    reg.register_hart(0, &mut NullPageHardware).unwrap();
    reg.register_hart(2, &mut NullPageHardware).unwrap();
    assert_eq!(reg.begin_global_fence(), Ok(()));
    assert_eq!(reg.begin_global_fence(), Err(Error::AlreadyStarted));
    assert_eq!(
        reg.ack_local_fence(1, &mut NullPageHardware),
        Err(Error::InvalidParam)
    );
    assert_eq!(reg.ack_local_fence(0, &mut NullPageHardware), Ok(()));
    assert!(reg.global_fence().completed_proof().is_none());
    assert_eq!(reg.ack_local_fence(2, &mut NullPageHardware), Ok(()));
    let proof = reg.global_fence().completed_proof().unwrap();
    assert_eq!(proof.generation(), 1);
    assert_eq!(
        reg.ack_local_fence(2, &mut NullPageHardware),
        Err(Error::InvalidState)
    );
}

#[test]
fn test_stop_checks_destroying_and_drained_vcpus() {
    let mut reg: TvmRegistry<4> = TvmRegistry::new();
    let handle = TsmHandle::new(7);
    reg.register_hart(0, &mut NullPageHardware).unwrap();
    reg.create(handle).unwrap();
    reg.set_finalized(handle).unwrap();
    assert_eq!(
        reg.stop(TsmHandle::new(99), &mut NullPageHardware),
        Err(Error::InvalidParam)
    );
    assert_eq!(
        reg.stop(handle, &mut NullPageHardware),
        Err(Error::InvalidState)
    );
    reg.enter(handle, VcpuId::new(0), 0).unwrap();
    reg.begin_destroy(handle).unwrap();
    assert_eq!(
        reg.stop(handle, &mut NullPageHardware),
        Err(Error::InvalidState)
    );
    reg.ack_vcpu_trap(handle, 0, &mut NullPageHardware).unwrap();
    let permit = reg.stop(handle, &mut NullPageHardware).unwrap();
    assert_eq!(permit.tvm(), handle);
}

#[test]
fn test_duplicate_set_finalized_is_refused() {
    let handle = TsmHandle::new(3);
    let mut reg = TvmRegistry::<1>::new();
    reg.register_hart(0, &mut NullPageHardware).unwrap();
    reg.create(handle).unwrap();
    assert_eq!(reg.set_finalized(handle), Ok(()));
    assert_eq!(reg.set_finalized(handle), Err(Error::InvalidState));
    reg.enter(handle, VcpuId::new(0), 0).unwrap();
    assert_eq!(reg.set_finalized(handle), Err(Error::InvalidState));
    reg.ack_vcpu_trap(handle, 0, &mut NullPageHardware).unwrap();
    assert_eq!(reg.set_finalized(handle), Err(Error::InvalidState));
}

#[test]
fn test_offline_hart_refusals_and_reentry() {
    let handle = TsmHandle::new(4);
    let mut reg = TvmRegistry::<1>::new();
    assert_eq!(reg.offline_hart(64), Err(Error::InvalidParam));
    reg.register_hart(0, &mut NullPageHardware).unwrap();
    reg.register_hart(1, &mut NullPageHardware).unwrap();
    reg.create(handle).unwrap();
    reg.set_finalized(handle).unwrap();

    reg.begin_global_fence().unwrap();
    assert_eq!(reg.offline_hart(1), Err(Error::InvalidState));
    reg.ack_local_fence(0, &mut NullPageHardware).unwrap();
    reg.ack_local_fence(1, &mut NullPageHardware).unwrap();

    reg.enter(handle, VcpuId::new(0), 1).unwrap();
    assert_eq!(reg.offline_hart(1), Err(Error::InvalidState));
    assert!(reg.online_harts().contains(1));
    reg.ack_vcpu_trap(handle, 1, &mut NullPageHardware).unwrap();

    assert_eq!(reg.offline_hart(1), Ok(()));
    assert!(!reg.online_harts().contains(1));
    assert_eq!(
        reg.enter(handle, VcpuId::new(0), 1),
        Err(Error::InvalidState)
    );
    reg.register_hart(1, &mut NullPageHardware).unwrap();
    assert!(reg.online_harts().contains(1));
}

#[test]
fn test_ack_vcpu_trap_rejects_wrong_tvm_without_clearing_hart() {
    let a = TsmHandle::new(0xA);
    let b = TsmHandle::new(0xB);
    let vcpu0 = VcpuId::new(0);
    let mut reg = TvmRegistry::<2>::new();
    let mut hw = NullPageHardware;
    assert!(reg.register_hart(0, &mut hw).is_ok());
    assert!(reg.register_hart(1, &mut hw).is_ok());
    reg.create(a).unwrap();
    reg.create(b).unwrap();
    assert!(reg.set_finalized(a).is_ok());
    assert!(reg.set_finalized(b).is_ok());
    assert!(reg.enter(a, vcpu0, 0).is_ok());

    // A wrong handle on an occupied hart must not clear its active vCPU.
    assert_eq!(reg.ack_vcpu_trap(b, 0, &mut hw), Err(Error::InvalidParam));
    assert_eq!(reg.enter(a, vcpu0, 1), Err(Error::InvalidState));

    assert!(reg.ack_vcpu_trap(a, 0, &mut hw).is_ok());
    assert!(reg.enter(a, vcpu0, 1).is_ok());
}
