//! Tests for owner-bound fences and explicit hart selection.
//!
//! * `opentsm::pages::transition` binds the fence `TsmHandle` to the
//!   page owner, so TVM B cannot `Remove` or `ReleaseTvm` pages of TVM A.
//! * `TvmState::running_harts` fails closed on unknown TVMs.
//! * `FenceState::begin_on` and `begin_with` select harts explicitly.

mod support;

use opentsm::abi::{Error, TsmHandle, VcpuId};
use opentsm::{
    FenceEvidence, FenceState, GuestIdOwnerMap, HartMask, NullPageHardware, PageMeta, PageOp,
    PageOwner, PageState, TransitionError, TvmRegistry, TvmState, transition, transition_raw,
};
use support::{finish_registry_tvm_fence, finish_single_hart_fence};

fn invalidate_and_finish_tvm_fence(f: &mut FenceState, hart: u32) -> FenceEvidence {
    let ticket = f.mark_invalidation();
    if hart == 0 {
        return finish_single_hart_fence(f, ticket);
    }
    let tok = f.begin_on(hart).unwrap();
    let proof = f.ack(tok, hart).unwrap().unwrap();
    FenceEvidence::new(ticket, proof).unwrap()
}

#[test]
fn test_remove_rejects_other_tvm_fence() {
    let tvm_a = TsmHandle::new(0xAAAA_0001);
    let tvm_b = TsmHandle::new(0xBBBB_0002);
    let mut registry = TvmRegistry::<2>::new();
    let owner_a = registry.create(tvm_a).unwrap();
    assert!(registry.create(tvm_b).is_some());

    let unassigned = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE);
    let mapped = transition(unassigned, PageOp::AddZero, owner_a, None, &|o| {
        registry.handle_for(o)
    })
    .unwrap();
    let blocked = transition(mapped, PageOp::Block, owner_a, None, &|o| {
        registry.handle_for(o)
    })
    .unwrap();

    let ticket = registry.fence_state(tvm_b).unwrap().mark_invalidation();
    let ev_b = finish_registry_tvm_fence(&mut registry, tvm_b, ticket);

    // Raw table accepts TVM B fence, while `transition` rejects it.
    assert!(transition_raw(blocked, PageOp::Remove, owner_a, Some(ev_b)).is_ok());
    assert_eq!(
        transition(blocked, PageOp::Remove, owner_a, Some(ev_b), &|o| registry
            .handle_for(o)),
        Err(TransitionError::WrongFenceDomain)
    );

    // TVM A's own fence succeeds.
    let ticket = registry.fence_state(tvm_a).unwrap().mark_invalidation();
    let ev_a = finish_registry_tvm_fence(&mut registry, tvm_a, ticket);
    let removed = transition(blocked, PageOp::Remove, owner_a, Some(ev_a), &|o| {
        registry.handle_for(o)
    })
    .unwrap();
    assert_eq!(removed.state(), PageState::ConfidentialDirty);
    let scrubbed = transition(removed, PageOp::Scrub, owner_a, None, &|o| {
        registry.handle_for(o)
    })
    .unwrap();
    assert_eq!(scrubbed.state(), PageState::ConfidentialUnassigned);
}

#[test]
fn test_release_rejects_other_tvm_fence() {
    let tvm_a = TsmHandle::new(0x1111);
    let tvm_b = TsmHandle::new(0x2222);
    let mut registry = TvmRegistry::<2>::new();
    let owner_a = registry.create(tvm_a).unwrap();
    registry.create(tvm_b).unwrap();

    let unassigned = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE);
    for op in [
        PageOp::AddZero,
        PageOp::AddPageTable,
        PageOp::AddTvmState,
        PageOp::AddVcpuState,
    ] {
        let owned = transition(unassigned, op, owner_a, None, &|o| registry.handle_for(o)).unwrap();
        let ticket = registry.fence_state(tvm_b).unwrap().mark_invalidation();
        let ev_b = finish_registry_tvm_fence(&mut registry, tvm_b, ticket);
        assert_eq!(
            transition(owned, PageOp::ReleaseTvm, owner_a, Some(ev_b), &|o| {
                registry.handle_for(o)
            }),
            Err(TransitionError::WrongFenceDomain)
        );
        assert_eq!(
            transition(owned, PageOp::ReleaseTvm, owner_a, None, &|o| registry
                .handle_for(o)),
            Err(TransitionError::NotFenced)
        );
        let ticket = registry.fence_state(tvm_a).unwrap().mark_invalidation();
        let ev_a = finish_registry_tvm_fence(&mut registry, tvm_a, ticket);
        assert!(
            transition(owned, PageOp::ReleaseTvm, owner_a, Some(ev_a), &|o| {
                registry.handle_for(o)
            })
            .is_ok()
        );
    }
}

/// Check default owner-bound `transition` over all 256 metadata bytes,
/// 16 requesters, 14 ops, and 5 fence variants (286,720 cases).
#[test]
fn test_exhaustive_default_cross_tvm_fences() {
    let evidences = [
        None,
        Some(invalidate_and_finish_tvm_fence(&mut FenceState::new(), 0)), // Global
        Some(invalidate_and_finish_tvm_fence(
            &mut FenceState::for_tvm(TsmHandle::new(1), 1),
            0,
        )),
        Some(invalidate_and_finish_tvm_fence(
            &mut FenceState::for_tvm(TsmHandle::new(2), 1),
            1,
        )),
        Some(invalidate_and_finish_tvm_fence(
            &mut FenceState::for_tvm(TsmHandle::new(3), 1),
            2,
        )),
    ];
    let ops = [
        PageOp::Convert,
        PageOp::CompleteConversion,
        PageOp::AddZero,
        PageOp::AddMeasured,
        PageOp::AddPageTable,
        PageOp::AddShared,
        PageOp::Block,
        PageOp::Unblock,
        PageOp::Remove,
        PageOp::Reclaim,
        PageOp::AddTvmState,
        PageOp::AddVcpuState,
        PageOp::ReleaseTvm,
        PageOp::Scrub,
    ];
    let mut total = 0usize;
    let mut cross_tvm_rejected = 0usize;
    for byte in 0u8..=255 {
        let meta = PageMeta::from_byte(byte);
        for req_raw in 0u8..16 {
            let requester = PageOwner::from_raw(req_raw);
            for op in ops {
                for ev in evidences {
                    let raw = transition_raw(meta, op, requester, ev);
                    let bound = transition(meta, op, requester, ev, &GuestIdOwnerMap::handle_for);
                    // `transition` only accepts cases accepted by raw.
                    if let Ok(bound_next) = bound {
                        let raw_next = raw.expect("default transition implies raw transition");
                        assert_eq!(bound_next, raw_next);
                        if matches!(op, PageOp::Remove | PageOp::ReleaseTvm) {
                            let expected_handle = GuestIdOwnerMap::handle_for(requester).unwrap();
                            assert_eq!(
                                ev.unwrap().proof().domain(),
                                opentsm::FenceDomain::Tvm(expected_handle)
                            );
                        }
                    } else if raw.is_ok() {
                        cross_tvm_rejected += 1;
                    }
                    total += 1;
                }
            }
        }
    }
    assert_eq!(total, 256 * 16 * ops.len() * evidences.len());
    assert!(cross_tvm_rejected > 0, "cross-TVM fence cases");
    println!(
        "test_exhaustive_default_cross_tvm_fences: {total} cases ({cross_tvm_rejected} cross-TVM/unregistered acceptances blocked)"
    );
}

#[test]
fn test_unregistered_tvm_run_set_fails() {
    let unknown = TsmHandle::new(0x9999);
    let tvm = TsmHandle::new(0x1111);
    let mut fence = FenceState::for_tvm(tvm, 1);
    let mut registry = TvmRegistry::<2>::new();
    registry.register_hart(5, &mut NullPageHardware).unwrap();
    registry.register_hart(7, &mut NullPageHardware).unwrap();

    assert_eq!(registry.running_harts(unknown), None);
    assert_eq!(
        fence.begin_tvm_fence(unknown, &registry),
        Err(Error::InvalidParam)
    );

    // Registered TVM with running harts waits for all harts to trap.
    registry.create(tvm).unwrap();
    registry.set_finalized(tvm).unwrap();
    assert!(registry.enter(tvm, VcpuId::new(5), 5).is_ok());
    assert!(registry.enter(tvm, VcpuId::new(7), 7).is_ok());
    assert!(fence.begin_tvm_fence(tvm, &registry).unwrap().is_none());
    let tok = fence.pending_token().unwrap();
    assert!(fence.ack_vcpu_trap(tok, 5).unwrap().is_none());
    assert!(fence.ack_vcpu_trap(tok, 7).unwrap().is_some());
}

#[test]
fn test_explicit_hart_fence_begin() {
    let mut f = FenceState::new();
    assert_eq!(f.begin_on(64), Err(Error::InvalidParam));
    assert_eq!(f.begin_with(HartMask::EMPTY), Err(Error::InvalidParam));
    // Explicit non-zero hart works; acknowledging as hart 0 fails closed.
    let tok = f.begin_on(4).unwrap();
    assert_eq!(f.ack(tok, 0), Err(Error::InvalidParam));
    assert!(f.ack(tok, 4).unwrap().is_some());
}
