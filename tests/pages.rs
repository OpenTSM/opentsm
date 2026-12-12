//! Page state machine, metadata encoding, epoch stores, shared mappings,
//! scrub-before-reuse, and host-range access tests.

use core::cell::Cell;

mod support;

#[cfg(feature = "covi")]
use support::convert_and_scrub;
use support::finish_single_hart_fence;

#[cfg(feature = "covi")]
use opentsm::abi::GuestPhysAddr;
use opentsm::abi::{Error, HostPhysAddr, TsmHandle};
use opentsm::{
    FenceEvidence, FencePhase, FenceState, FenceToken, FixedPageEpochStore, HartMask,
    NullPageHardware, PageChange, PageMeta, PageOp, PageOwner, PageState, PageTable,
    TransitionAuth, TransitionError, TvmRegistry, TvmState, begin_tvm_stop, transition,
    transition_strict,
};
#[cfg(feature = "hashed-epochs")]
use opentsm::{HashedPageEpochStore, PageEpochStore};

#[test]
fn test_default_transition_binds_pages() {
    let owner_a = PageOwner::new(0).unwrap();
    let owner_b = PageOwner::new(1).unwrap();
    let unassigned = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE);
    let mapped = transition(
        unassigned,
        PageOp::AddZero,
        owner_a,
        None,
        &opentsm::GuestIdOwnerMap::handle_for,
    )
    .unwrap();
    let blocked = transition(
        mapped,
        PageOp::Block,
        owner_a,
        None,
        &opentsm::GuestIdOwnerMap::handle_for,
    )
    .unwrap();

    let mut fence_b = FenceState::for_tvm(TsmHandle::new(2), 1);
    let ticket_b = fence_b.mark_invalidation();
    let ev_b = finish_single_hart_fence(&mut fence_b, ticket_b);

    // TVM B cannot remove or release TVM A pages with its own fence on the
    // `transition` path.
    assert_eq!(
        transition(
            blocked,
            PageOp::Remove,
            owner_b,
            Some(ev_b),
            &opentsm::GuestIdOwnerMap::handle_for
        ),
        Err(TransitionError::WrongOwner)
    );
    assert_eq!(
        transition(
            mapped,
            PageOp::ReleaseTvm,
            owner_b,
            Some(ev_b),
            &opentsm::GuestIdOwnerMap::handle_for
        ),
        Err(TransitionError::WrongOwner)
    );
    // `ReleaseTvm` requires at least a per-TVM fence.
    assert_eq!(
        transition(
            mapped,
            PageOp::ReleaseTvm,
            owner_a,
            None,
            &opentsm::GuestIdOwnerMap::handle_for
        ),
        Err(TransitionError::NotFenced)
    );
    // Unowned pages return WrongState, not WrongOwner.
    assert_eq!(
        transition(
            unassigned,
            PageOp::Block,
            owner_a,
            None,
            &opentsm::GuestIdOwnerMap::handle_for
        ),
        Err(TransitionError::WrongState)
    );
    assert_eq!(
        transition(
            unassigned,
            PageOp::Remove,
            owner_a,
            Some(ev_b),
            &opentsm::GuestIdOwnerMap::handle_for
        ),
        Err(TransitionError::WrongState)
    );
    // Invalid metadata bytes return Corrupted for each op, including Reclaim.
    for bad in [0x06u8, 0x10, 0x12, 0x80] {
        assert_eq!(
            transition(
                PageMeta::from_byte(bad),
                PageOp::Reclaim,
                PageOwner::NONE,
                None,
                &opentsm::GuestIdOwnerMap::handle_for
            ),
            Err(TransitionError::Corrupted)
        );
    }
}

#[cfg(feature = "hashed-epochs")]
#[test]
fn test_hashed_epoch_store_full_and_clear() {
    let mut store = HashedPageEpochStore::<4>::new();
    let fence = FenceState::new();
    let t0 = fence.begin_conversion();
    let pages = [
        HostPhysAddr::new(0x4000_0000),
        HostPhysAddr::new(0x4000_1000),
        HostPhysAddr::new(0x4000_2000),
        HostPhysAddr::new(0x4000_3000),
        HostPhysAddr::new(0x4000_4000),
    ];
    for &p in &pages[..4] {
        assert!(store.try_record_conversion(p, t0));
    }
    // Store is full, so the fifth page fails closed without evicting.
    assert!(!store.try_record_conversion(pages[4], t0));
    // Clearing backshifts the probe cluster so lookup still finds later
    // entries without leaving a tombstone behind.
    store.clear(pages[1]);
    assert_eq!(store.conversion_ticket(pages[1]), None);
    assert_eq!(store.conversion_ticket(pages[3]), Some(t0));
    assert!(store.try_record_conversion(pages[4], t0));
    assert_eq!(store.conversion_ticket(pages[4]), Some(t0));
    assert_eq!(store.available_slots(), 0);
}

#[cfg(feature = "hashed-epochs")]
#[test]
fn test_hashed_epoch_store_strided_churn() {
    let mut store = HashedPageEpochStore::<64>::new();
    let fence = FenceState::new();
    let ticket = fence.begin_conversion();
    let stride = 4096 * 64;
    let page = |i: u64| HostPhysAddr::new(0x1_0000 + i * stride);

    // Pages 64 apart share the same low 6 page-number bits; 32 of them at
    // once would form a 31-deep probe chain if the hash kept the low bits.
    for i in 0..32 {
        assert!(store.try_record_conversion(page(i), ticket));
    }
    for i in 0..32 {
        assert_eq!(store.conversion_ticket(page(i)), Some(ticket));
    }
    assert!(
        store.max_probe_length() <= 8,
        "probe chain grew to {}",
        store.max_probe_length()
    );

    for cycle in 0..5_000u64 {
        for i in 0..16 {
            assert!(store.try_record_conversion(page(100 + cycle * 16 + i), ticket));
        }
        for i in 0..16 {
            let p = page(100 + cycle * 16 + i);
            assert_eq!(store.conversion_ticket(p), Some(ticket));
            store.clear(p);
            assert_eq!(store.conversion_ticket(p), None);
        }
        for i in 0..32 {
            assert_eq!(store.conversion_ticket(page(i)), Some(ticket));
            assert_eq!(store.conversion_ticket(page(1000 + cycle * 64 + i)), None);
        }
    }
    for i in 0..32 {
        store.clear(page(i));
    }
    assert_eq!(store.available_slots(), 64);
    assert_eq!(store.max_probe_length(), 0);
    assert_eq!(store.conversion_ticket(page(999_999)), None);
}

#[cfg(feature = "hashed-epochs")]
#[test]
fn test_hashed_epoch_store_degenerate_capacities() {
    let fence = FenceState::new();
    let ticket = fence.begin_conversion();
    let a = HostPhysAddr::new(0x2000);
    let b = HostPhysAddr::new(0x3000);

    let mut zero = HashedPageEpochStore::<0>::new();
    assert!(!zero.try_record_conversion(a, ticket));
    assert_eq!(zero.conversion_ticket(a), None);
    zero.clear(a);
    assert_eq!(zero.available_slots(), 0);

    let mut one = HashedPageEpochStore::<1>::new();
    assert!(one.try_record_conversion(a, ticket));
    assert!(!one.try_record_conversion(b, ticket));
    assert_eq!(one.conversion_ticket(a), Some(ticket));
    one.clear(a);
    assert_eq!(one.available_slots(), 1);

    // Non-power-of-two capacity exercises the modulo probe path and
    // wrap-around backshift deletion.
    let mut odd = HashedPageEpochStore::<5>::new();
    let pages: Vec<_> = (0..5u64)
        .map(|i| HostPhysAddr::new(0x10_0000 + i * 0x1000))
        .collect();
    for &p in &pages {
        assert!(odd.try_record_conversion(p, ticket));
    }
    for &p in &pages[1..4] {
        odd.clear(p);
    }
    for &p in &pages {
        let expected = if pages[1..4].contains(&p) {
            None
        } else {
            Some(ticket)
        };
        assert_eq!(odd.conversion_ticket(p), expected);
    }
    assert_eq!(odd.available_slots(), 3);
}

mod page_transitions {
    use super::*;

    fn owner(id: u8) -> PageOwner {
        PageOwner::new(id).unwrap()
    }

    fn converted_page(fence: &mut FenceState) -> PageMeta {
        let ticket = fence.begin_conversion();
        let converting = transition(
            PageMeta::from_byte(0),
            PageOp::Convert,
            PageOwner::NONE,
            None,
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap();
        let evidence = finish_single_hart_fence(fence, ticket);
        let dirty = transition(
            converting,
            PageOp::CompleteConversion,
            PageOwner::NONE,
            Some(evidence),
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap();
        transition(
            dirty,
            PageOp::Scrub,
            PageOwner::NONE,
            None,
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap()
    }

    /// Builds a completed per-TVM fence proof for `tvm`.
    fn tvm_fence_evidence(tvm: TsmHandle) -> FenceEvidence {
        let mut fence = FenceState::for_tvm(tvm, 1);
        let ticket = fence.begin_conversion();
        finish_single_hart_fence(&mut fence, ticket)
    }

    #[test]
    fn test_fence_requires_all_harts() {
        let mut fence = FenceState::new();
        assert_eq!(fence.phase(), FencePhase::Idle);
        let ticket = fence.begin_conversion();

        let token = fence
            .begin_with(HartMask::single(0).unwrap().with(2).unwrap())
            .unwrap();
        assert_eq!(fence.phase(), FencePhase::Pending);
        assert_eq!(fence.remaining(), 2);
        assert_eq!(fence.begin_on(0).unwrap_err(), Error::AlreadyStarted);

        // A token from a different generation is stale.
        assert_eq!(
            fence
                .ack(FenceToken::from_generation(token.generation() + 1), 0)
                .unwrap_err(),
            Error::InvalidState
        );
        // A hart outside the mask cannot acknowledge.
        assert_eq!(fence.ack(token, 1).unwrap_err(), Error::InvalidParam);

        assert_eq!(fence.ack(token, 0).unwrap(), None);
        assert_eq!(fence.phase(), FencePhase::Pending);
        let proof = fence.ack(token, 2).unwrap().unwrap();
        assert_eq!(fence.phase(), FencePhase::Idle);
        assert_eq!(fence.ack(token, 0).unwrap_err(), Error::InvalidState);

        let evidence = FenceEvidence::new(ticket, proof).unwrap();
        assert_eq!(evidence.proof(), proof);
    }

    #[test]
    fn test_fence_proof_newer_than_convert() {
        let mut fence = FenceState::new();
        let token = fence.begin_on(0).unwrap();
        let old_proof = fence.ack(token, 0).unwrap().unwrap();

        // A conversion that starts after the fence completed cannot be released
        // by that older fence.
        let ticket = fence.begin_conversion();
        assert_eq!(
            FenceEvidence::new(ticket, old_proof).unwrap_err(),
            Error::InvalidState
        );
    }

    #[test]
    fn test_page_metadata_packing() {
        let owner = PageOwner::new(3).unwrap();
        let meta = PageMeta::new(PageState::ConfidentialMapped, owner);

        assert_eq!(meta.state(), PageState::ConfidentialMapped);
        assert_eq!(meta.owner().guest_id(), Some(3));
        assert_eq!(meta.to_byte(), 0x43);
        assert_eq!(PageMeta::from_byte(0x43), meta);
        assert_eq!(
            PageMeta::from_byte(0x08).state(),
            PageState::ConfidentialDirty
        );
        assert_eq!(PageMeta::from_byte(0x09).state(), PageState::Reserved);
        assert_eq!(PageMeta::from_byte(0x0A).state(), PageState::Corrupted);
        assert_eq!(PageMeta::from_byte(0x0F).state(), PageState::Corrupted);
        assert!(PageState::ConfidentialMapped.is_claimed());
        assert!(PageState::Reserved.is_claimed());
        assert!(!PageState::NonConfidential.is_claimed());
    }

    #[test]
    fn test_page_encoding_matches_reference() {
        // Low nibble holds the state; high nibble holds `guest_id + 1`.
        assert_eq!(PageState::TsmPrivate as u8, 6);
        assert_eq!(PageState::SharedBlocked as u8, 7);
        assert_eq!(PageState::ConfidentialDirty as u8, 8);
        assert_eq!(PageState::Reserved as u8, 9);
        assert_eq!(PageState::Corrupted as u8, 10);
        assert_eq!(
            PageMeta::new(PageState::TsmPrivate, PageOwner::NONE).to_byte(),
            0x06
        );
        assert_eq!(
            PageMeta::new(PageState::SharedBlocked, PageOwner::NONE).to_byte(),
            0x07
        );
    }

    #[test]
    fn test_conversion_requires_completed_fence() {
        let mut fence = FenceState::new();
        let ticket = fence.begin_conversion();
        let converting = transition(
            PageMeta::from_byte(0),
            PageOp::Convert,
            PageOwner::NONE,
            None,
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap();
        assert_eq!(converting.state(), PageState::InTransition);

        assert_eq!(
            transition(
                converting,
                PageOp::CompleteConversion,
                PageOwner::NONE,
                None,
                &opentsm::GuestIdOwnerMap::handle_for
            )
            .unwrap_err(),
            TransitionError::NotFenced
        );

        let evidence = finish_single_hart_fence(&mut fence, ticket);
        let dirty = transition(
            converting,
            PageOp::CompleteConversion,
            PageOwner::NONE,
            Some(evidence),
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap();
        assert_eq!(dirty.state(), PageState::ConfidentialDirty);
        let ready = transition(
            dirty,
            PageOp::Scrub,
            PageOwner::NONE,
            None,
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap();
        assert_eq!(ready.state(), PageState::ConfidentialUnassigned);
    }

    #[test]
    fn test_tvm_page_ops_check_owner() {
        let mut fence = FenceState::new();
        let unassigned = converted_page(&mut fence);
        let a = owner(1);
        let b = owner(2);

        let mapped = transition(
            unassigned,
            PageOp::AddMeasured,
            a,
            None,
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap();
        assert_eq!(mapped.state(), PageState::ConfidentialMapped);

        assert_eq!(
            transition(
                mapped,
                PageOp::Block,
                b,
                None,
                &opentsm::GuestIdOwnerMap::handle_for
            )
            .unwrap_err(),
            TransitionError::WrongOwner
        );
        // Removing a live page is refused; block it first.
        assert_eq!(
            transition(
                mapped,
                PageOp::Remove,
                a,
                None,
                &opentsm::GuestIdOwnerMap::handle_for
            )
            .unwrap_err(),
            TransitionError::WrongState
        );

        let blocked = transition(
            mapped,
            PageOp::Block,
            a,
            None,
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap();
        assert_eq!(blocked.state(), PageState::ConfidentialBlocked);
        // Removing a blocked confidential page still needs a completed fence.
        assert_eq!(
            transition(
                blocked,
                PageOp::Remove,
                a,
                None,
                &opentsm::GuestIdOwnerMap::handle_for
            )
            .unwrap_err(),
            TransitionError::NotFenced
        );
    }

    #[test]
    fn test_tsm_private_pages_not_reclaimed() {
        let a = owner(1);
        let unassigned = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE);
        let ptp = transition(
            unassigned,
            PageOp::AddPageTable,
            a,
            None,
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap();
        assert_eq!(ptp.state(), PageState::TsmPrivate);
        assert_eq!(
            transition(
                ptp,
                PageOp::Reclaim,
                PageOwner::NONE,
                None,
                &opentsm::GuestIdOwnerMap::handle_for
            )
            .unwrap_err(),
            TransitionError::WrongState
        );
    }

    #[test]
    fn test_remove_shared_page_returns_host() {
        let a = owner(1);
        let shared = transition(
            PageMeta::from_byte(0),
            PageOp::AddShared,
            a,
            None,
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap();
        assert_eq!(shared.state(), PageState::Shared);

        let blocked = transition(
            shared,
            PageOp::Block,
            a,
            None,
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap();
        assert_eq!(blocked.state(), PageState::SharedBlocked);

        // Shared pages also need invalidation and a fence before removal.
        assert_eq!(
            transition(
                blocked,
                PageOp::Remove,
                a,
                None,
                &opentsm::GuestIdOwnerMap::handle_for
            )
            .unwrap_err(),
            TransitionError::NotFenced
        );

        let released = transition(
            blocked,
            PageOp::Remove,
            a,
            Some(tvm_fence_evidence(TsmHandle::new(2))),
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap();
        assert_eq!(released.state(), PageState::NonConfidential);
        assert_eq!(released.owner(), PageOwner::NONE);
    }

    #[test]
    fn test_removal_rejects_conversion_fence() {
        let a = owner(1);
        let shared = transition(
            PageMeta::from_byte(0),
            PageOp::AddShared,
            a,
            None,
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap();
        let blocked = transition(
            shared,
            PageOp::Block,
            a,
            None,
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap();

        // A completed global conversion fence must not release a TVM removal.
        let mut global = FenceState::new();
        let ticket = global.begin_conversion();
        let evidence = finish_single_hart_fence(&mut global, ticket);
        assert_eq!(
            transition(
                blocked,
                PageOp::Remove,
                a,
                Some(evidence),
                &opentsm::GuestIdOwnerMap::handle_for
            )
            .unwrap_err(),
            TransitionError::NotFenced
        );
    }

    #[test]
    fn test_conversion_rejects_tvm_fence() {
        let converting = transition(
            PageMeta::from_byte(0),
            PageOp::Convert,
            PageOwner::NONE,
            None,
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap();
        // Evidence from a per-TVM fence cannot complete a conversion.
        assert_eq!(
            transition(
                converting,
                PageOp::CompleteConversion,
                PageOwner::NONE,
                Some(tvm_fence_evidence(TsmHandle::new(0x1000))),
                &opentsm::GuestIdOwnerMap::handle_for
            )
            .unwrap_err(),
            TransitionError::NotFenced
        );
    }

    #[test]
    fn test_block_and_unblock_check_page_state() {
        let a = owner(1);
        let live = transition(
            PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE),
            PageOp::AddZero,
            a,
            None,
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap();

        // Validate only accepts a page that was previously invalidated.
        assert_eq!(
            transition(
                live,
                PageOp::Unblock,
                a,
                None,
                &opentsm::GuestIdOwnerMap::handle_for
            )
            .unwrap_err(),
            TransitionError::WrongState
        );

        // Invalidate only accepts a page that is currently present.
        let blocked = transition(
            live,
            PageOp::Block,
            a,
            None,
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap();
        assert_eq!(
            transition(
                blocked,
                PageOp::Block,
                a,
                None,
                &opentsm::GuestIdOwnerMap::handle_for
            )
            .unwrap_err(),
            TransitionError::WrongState
        );

        // The matching transitions still work.
        assert_eq!(
            transition(
                blocked,
                PageOp::Unblock,
                a,
                None,
                &opentsm::GuestIdOwnerMap::handle_for
            )
            .unwrap()
            .state(),
            PageState::ConfidentialMapped
        );
    }

    #[test]
    fn test_corrupted_metadata_rejects_ops() {
        let meta = PageMeta::from_byte(0x0A);
        assert_eq!(
            transition(
                meta,
                PageOp::Reclaim,
                PageOwner::NONE,
                None,
                &opentsm::GuestIdOwnerMap::handle_for
            )
            .unwrap_err(),
            TransitionError::Corrupted
        );
        assert_eq!(
            transition(
                meta,
                PageOp::Convert,
                PageOwner::NONE,
                None,
                &opentsm::GuestIdOwnerMap::handle_for
            )
            .unwrap_err(),
            TransitionError::Corrupted
        );
    }
}

mod shared_mapping_tests {
    use super::*;

    #[test]
    fn test_shared_page_refuses_second_mapping() {
        let mut reg = TvmRegistry::<2>::new();
        let a = TsmHandle::new(0xA);
        let b = TsmHandle::new(0xB);
        let owner_a = reg.create(a).unwrap();
        let owner_b = reg.create(b).unwrap();
        reg.set_finalized(a).unwrap();
        reg.set_finalized(b).unwrap();
        let page = HostPhysAddr::new(0x4000_0000);
        let mut epochs = FixedPageEpochStore::<4>::new();

        let shared = transition_strict(
            PageMeta::default(),
            PageOp::AddShared,
            owner_a,
            page,
            TransitionAuth::none(),
            &reg,
            &mut epochs,
        )
        .unwrap();
        assert_eq!(
            transition_strict(
                shared,
                PageOp::AddShared,
                owner_a,
                page,
                TransitionAuth::none(),
                &reg,
                &mut epochs,
            ),
            Err(TransitionError::WrongState)
        );
        assert_eq!(
            transition(shared, PageOp::AddShared, owner_b, None, &|o| reg
                .handle_for(o)),
            Err(TransitionError::WrongOwner)
        );

        // Removing the only mapping frees the page for conversion.
        let ticket = reg.fence_state(a).unwrap().mark_invalidation();
        let blocked = transition_strict(
            shared,
            PageOp::Block,
            owner_a,
            page,
            TransitionAuth::with_ticket(ticket),
            &reg,
            &mut epochs,
        )
        .unwrap();
        let proof = {
            reg.begin_tvm_fence(a).unwrap();
            reg.fence_state(a).unwrap().completed_proof().unwrap()
        };
        let ev = FenceEvidence::new(ticket, proof).unwrap();
        let host = transition_strict(
            blocked,
            PageOp::Remove,
            owner_a,
            page,
            TransitionAuth::with_evidence(ev),
            &reg,
            &mut epochs,
        )
        .unwrap();
        assert_eq!(host.state(), PageState::NonConfidential);

        let conv_ticket = reg.global_fence().begin_conversion();
        let converting = transition_strict(
            host,
            PageOp::Convert,
            PageOwner::NONE,
            page,
            TransitionAuth::with_ticket(conv_ticket),
            &reg,
            &mut epochs,
        )
        .unwrap();
        let tok = reg
            .global_fence_mut()
            .begin_with(HartMask::from_bits(0b11))
            .unwrap();
        assert!(reg.global_fence_mut().ack(tok, 0).unwrap().is_none());
        let proof = reg.global_fence_mut().ack(tok, 1).unwrap().unwrap();
        let conv_ev = FenceEvidence::new(conv_ticket, proof).unwrap();
        assert!(reg.register_hart(0, &mut NullPageHardware).is_ok());
        assert!(reg.register_hart(1, &mut NullPageHardware).is_ok());
        let dirty = transition_strict(
            converting,
            PageOp::CompleteConversion,
            PageOwner::NONE,
            page,
            TransitionAuth::with_evidence(conv_ev),
            &reg,
            &mut epochs,
        )
        .unwrap();
        let converted = transition_strict(
            dirty,
            PageOp::Scrub,
            PageOwner::NONE,
            page,
            TransitionAuth::none(),
            &reg,
            &mut epochs,
        )
        .unwrap();
        let assigned = transition_strict(
            converted,
            PageOp::AddZero,
            owner_b,
            page,
            TransitionAuth::none(),
            &reg,
            &mut epochs,
        )
        .unwrap();
        assert_eq!(assigned.owner(), owner_b);
    }

    #[test]
    fn test_shared_page_cannot_convert() {
        let mut reg = TvmRegistry::<2>::new();
        let owner_a = reg.create(TsmHandle::new(0xA)).unwrap();
        let owner_b = reg.create(TsmHandle::new(0xB)).unwrap();
        reg.set_finalized(TsmHandle::new(0xA)).unwrap();
        reg.set_finalized(TsmHandle::new(0xB)).unwrap();
        let page = HostPhysAddr::new(0x4000_0000);
        let mut epochs = FixedPageEpochStore::<4>::new();

        let shared = transition_strict(
            PageMeta::default(),
            PageOp::AddShared,
            owner_a,
            page,
            TransitionAuth::none(),
            &reg,
            &mut epochs,
        )
        .unwrap();
        let ticket = reg.global_fence().begin_conversion();
        assert_eq!(
            transition_strict(
                shared,
                PageOp::Convert,
                PageOwner::NONE,
                page,
                TransitionAuth::with_ticket(ticket),
                &reg,
                &mut epochs,
            ),
            Err(TransitionError::WrongState)
        );
        for op in [PageOp::AddZero, PageOp::AddPageTable] {
            assert_eq!(
                transition_strict(
                    shared,
                    op,
                    owner_b,
                    page,
                    TransitionAuth::none(),
                    &reg,
                    &mut epochs,
                ),
                Err(TransitionError::WrongState)
            );
        }
    }
}

mod scrub_tests {
    use super::*;

    #[test]
    fn test_dirty_page_requires_scrub_before_reuse() {
        let mut reg = TvmRegistry::<1>::new();
        let owner = reg.create(TsmHandle::new(0x1000)).unwrap();
        let page = HostPhysAddr::new(0x4000_0000);
        let mut epochs = FixedPageEpochStore::<4>::new();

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
        let tok = reg
            .global_fence_mut()
            .begin_with(HartMask::from_bits(0b11))
            .unwrap();
        assert!(reg.global_fence_mut().ack(tok, 0).unwrap().is_none());
        let proof = reg.global_fence_mut().ack(tok, 1).unwrap().unwrap();
        let ev = FenceEvidence::new(ticket, proof).unwrap();
        assert!(reg.register_hart(0, &mut NullPageHardware).is_ok());
        assert!(reg.register_hart(1, &mut NullPageHardware).is_ok());
        let dirty = transition_strict(
            converting,
            PageOp::CompleteConversion,
            PageOwner::NONE,
            page,
            TransitionAuth::with_evidence(ev),
            &reg,
            &mut epochs,
        )
        .unwrap();
        assert_eq!(dirty.state(), PageState::ConfidentialDirty);

        assert_eq!(
            transition_strict(
                dirty,
                PageOp::Reclaim,
                PageOwner::NONE,
                page,
                TransitionAuth::none(),
                &reg,
                &mut epochs,
            ),
            Err(TransitionError::WrongState)
        );
        for op in [
            PageOp::AddZero,
            PageOp::AddMeasured,
            PageOp::AddPageTable,
            PageOp::AddTvmState,
            PageOp::AddVcpuState,
        ] {
            assert_eq!(
                transition_strict(
                    dirty,
                    op,
                    owner,
                    page,
                    TransitionAuth::none(),
                    &reg,
                    &mut epochs,
                ),
                Err(TransitionError::WrongState)
            );
        }

        let clean = transition_strict(
            dirty,
            PageOp::Scrub,
            PageOwner::NONE,
            page,
            TransitionAuth::none(),
            &reg,
            &mut epochs,
        )
        .unwrap();
        assert_eq!(clean.state(), PageState::ConfidentialUnassigned);
        reg.set_finalized(TsmHandle::new(0x1000)).unwrap();
        let mapped = transition_strict(
            clean,
            PageOp::AddZero,
            owner,
            page,
            TransitionAuth::none(),
            &reg,
            &mut epochs,
        )
        .unwrap();
        assert_eq!(mapped.state(), PageState::ConfidentialMapped);
    }

    #[test]
    fn test_removed_and_released_pages_are_dirty() {
        let tvm = TsmHandle::new(0x2000);
        let mut reg = TvmRegistry::<1>::new();
        let owner = reg.create(tvm).unwrap();
        reg.set_finalized(tvm).unwrap();
        let page = HostPhysAddr::new(0x4000_0000);
        let mut epochs = FixedPageEpochStore::<4>::new();
        let clean = PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE);

        let mapped = transition_strict(
            clean,
            PageOp::AddZero,
            owner,
            page,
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
            page,
            TransitionAuth::with_ticket(ticket),
            &reg,
            &mut epochs,
        )
        .unwrap();
        let proof = {
            reg.begin_tvm_fence(tvm).unwrap();
            reg.fence_state(tvm).unwrap().completed_proof().unwrap()
        };
        let ev = FenceEvidence::new(ticket, proof).unwrap();
        let removed = transition_strict(
            blocked,
            PageOp::Remove,
            owner,
            page,
            TransitionAuth::with_evidence(ev),
            &reg,
            &mut epochs,
        )
        .unwrap();
        assert_eq!(removed.state(), PageState::ConfidentialDirty);
        assert_eq!(
            transition_strict(
                removed,
                PageOp::Reclaim,
                PageOwner::NONE,
                page,
                TransitionAuth::none(),
                &reg,
                &mut epochs,
            ),
            Err(TransitionError::WrongState)
        );
        let clean = transition_strict(
            removed,
            PageOp::Scrub,
            PageOwner::NONE,
            page,
            TransitionAuth::none(),
            &reg,
            &mut epochs,
        )
        .unwrap();
        let reclaimed = transition_strict(
            clean,
            PageOp::Reclaim,
            PageOwner::NONE,
            page,
            TransitionAuth::none(),
            &reg,
            &mut epochs,
        )
        .unwrap();
        assert_eq!(reclaimed.state(), PageState::NonConfidential);

        // Neither a reclaimed nor a dirty page can be assigned directly.
        for prev in [reclaimed, removed] {
            let private = transition_strict(
                prev,
                PageOp::AddPageTable,
                owner,
                page,
                TransitionAuth::none(),
                &reg,
                &mut epochs,
            );
            assert_eq!(private, Err(TransitionError::WrongState));
        }

        // ReleaseTvm also leaves confidential pages dirty until Scrub.
        let assigned = transition_strict(
            PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE),
            PageOp::AddPageTable,
            owner,
            page,
            TransitionAuth::none(),
            &reg,
            &mut epochs,
        )
        .unwrap();
        assert!(reg.begin_destroy(tvm).is_ok());
        let stop = begin_tvm_stop(reg.fence_state(tvm).unwrap(), tvm, &reg).unwrap();
        let proof = {
            reg.begin_tvm_fence(tvm).unwrap();
            reg.fence_state(tvm).unwrap().completed_proof().unwrap()
        };
        let permit = stop.complete(proof, &reg).unwrap();
        let released = transition_strict(
            assigned,
            PageOp::ReleaseTvm,
            owner,
            page,
            TransitionAuth::with_permit(&permit),
            &reg,
            &mut epochs,
        )
        .unwrap();
        assert_eq!(released.state(), PageState::ConfidentialDirty);
    }
}

#[cfg(feature = "hashed-epochs")]
#[test]
fn test_hashed_epoch_backshift_non_power_of_two() {
    let mut store = HashedPageEpochStore::<3>::new();
    let fence = FenceState::new();
    let t_a = fence.begin_conversion();
    let t_b = fence.begin_conversion();
    let t_c = fence.begin_conversion();
    let pa = HostPhysAddr::new(0x1000);
    let pb = HostPhysAddr::new(0x3000);
    let pc = HostPhysAddr::new(0x6000);
    assert!(store.try_record_conversion(pa, t_a));
    assert!(store.try_record_conversion(pb, t_b));
    assert!(store.try_record_conversion(pc, t_c));
    store.clear(pa);
    assert_eq!(store.conversion_ticket(pb), Some(t_b));
    assert_eq!(store.conversion_ticket(pc), Some(t_c));
    store.clear(pc);
    assert_eq!(store.conversion_ticket(pb), Some(t_b));
    assert_eq!(store.conversion_ticket(pc), None);
}

#[test]
fn test_access_host_ranges() {
    // Check aligned, unaligned, empty, overflowing, and out-of-window ranges.
    let base = 0x4000_0000u64;
    let table = Box::leak(Box::new([0u8; 4]));
    let pt = PageTable::new(
        TvmRegistry::<2>::new(),
        HostPhysAddr::new(base),
        table,
        FixedPageEpochStore::<8>::new(),
    )
    .unwrap();
    let addr = |off: u64| HostPhysAddr::new(base + off);
    let calls = Cell::new(0u32);
    let runs = |a: HostPhysAddr, len: usize| -> bool {
        let before = calls.get();
        let res = pt.access_host(a, len, || calls.set(before + 1));
        assert_eq!(calls.get() == before + 1, res.is_ok());
        res.is_ok()
    };

    assert!(runs(addr(0), 4096));
    assert!(runs(addr(0), 4 * 4096));
    assert!(runs(addr(123), 17));
    assert!(runs(addr(4095), 2));
    assert_eq!(
        pt.access_host(addr(4095), 3 * 4096 + 2, || panic!("must not copy")),
        Err(Error::InvalidAddress)
    );
    assert!(!runs(addr(4095), 3 * 4096 + 2));
    assert!(!runs(addr(4 * 4096), 1));
    assert!(!runs(HostPhysAddr::new(base - 1), 2));
    assert!(!runs(addr(1), usize::MAX));
    assert!(!runs(HostPhysAddr::new(u64::MAX), 1));
    assert!(!runs(HostPhysAddr::new(u64::MAX), usize::MAX));
    assert!(!runs(addr(0), usize::MAX));

    // An empty range needs no pages, even unaligned or outside the window.
    assert!(runs(addr(123), 0));
    assert!(runs(HostPhysAddr::new(u64::MAX), 0));
}

#[test]
fn test_access_host_refuses_non_host_pages() {
    // Only NonConfidential pages are host RAM; refuse every other state
    // without running the copy.
    let base = 0x4000_0000u64;
    let table = Box::leak(Box::new([0u8; 9]));
    let owner = PageOwner::new(0).unwrap();
    let states = [
        (PageState::NonConfidential, PageOwner::NONE),
        (PageState::InTransition, PageOwner::NONE),
        (PageState::ConfidentialUnassigned, PageOwner::NONE),
        (PageState::ConfidentialMapped, owner),
        (PageState::TsmPrivate, owner),
        (PageState::Shared, owner),
        (PageState::SharedBlocked, owner),
        (PageState::Reserved, PageOwner::NONE),
    ];
    for (i, &(state, page_owner)) in states.iter().enumerate() {
        table[i] = PageMeta::new(state, page_owner).to_byte();
    }
    table[8] = 0x0A; // Corrupted metadata.
    let pt = PageTable::new(
        TvmRegistry::<2>::new(),
        HostPhysAddr::new(base),
        table,
        FixedPageEpochStore::<8>::new(),
    )
    .unwrap();

    let calls = Cell::new(0u32);
    let refused = |pt: &PageTable<'_, 2, FixedPageEpochStore<8>>, a: HostPhysAddr, len: usize| {
        let before = calls.get();
        let res = pt.access_host(a, len, || calls.set(before + 1));
        assert_eq!(calls.get(), before);
        assert_eq!(res, Err(Error::InvalidAddress));
    };

    for (i, &(state, _)) in states.iter().enumerate() {
        let page = HostPhysAddr::new(base + (i as u64) * 4096);
        if state == PageState::NonConfidential {
            assert_eq!(
                pt.access_host(page, 4096, || calls.set(calls.get() + 1)),
                Ok(())
            );
            assert_eq!(calls.get(), 1);
        } else {
            refused(&pt, page, 4096);
        }
    }
    refused(&pt, HostPhysAddr::new(base + 8 * 4096), 1);
    // A second page that is not host RAM poisons a range starting in page 0.
    refused(&pt, HostPhysAddr::new(base + 4000), 200);
    assert_eq!(
        pt.access_host(HostPhysAddr::new(base + 4000), 96, || {
            calls.set(calls.get() + 1);
        }),
        Ok(())
    );
    assert_eq!(calls.get(), 2);

    // Exercise real reserve and Convert transitions as well.
    let fresh = Box::leak(Box::new([0u8; 3]));
    let mut reg = TvmRegistry::<2>::new();
    let mut hw = NullPageHardware;
    reg.register_hart(0, &mut hw).unwrap();
    let mut pt = PageTable::new(
        reg,
        HostPhysAddr::new(base),
        fresh,
        FixedPageEpochStore::<8>::new(),
    )
    .unwrap();
    pt.reserve(HostPhysAddr::new(base), 1).unwrap();
    refused(&pt, HostPhysAddr::new(base), 1);
    pt.apply(
        &mut hw,
        None,
        &[PageChange::host(
            PageOp::Convert,
            HostPhysAddr::new(base + 4096),
            1,
        )],
        None,
    )
    .unwrap();
    assert_eq!(
        pt.access_host(HostPhysAddr::new(base + 2 * 4096), 4096, || {
            calls.set(calls.get() + 1);
        }),
        Ok(())
    );
    assert_eq!(calls.get(), 3);
    refused(&pt, HostPhysAddr::new(base + 4096), 4096);
}

#[cfg(feature = "covi")]
#[test]
fn test_access_host_refuses_interrupt_files() {
    // Registered host-owned IMSIC files are not host RAM: neither host copies
    // nor AddMeasured may read them as ordinary bytes.
    let base = 0x4000_0000u64;
    let table = Box::leak(Box::new([0u8; 4]));
    let mut reg = TvmRegistry::<2>::new();
    let mut hw = NullPageHardware;
    reg.register_hart(0, &mut hw).unwrap();
    let mut pt = PageTable::new(
        reg,
        HostPhysAddr::new(base),
        table,
        FixedPageEpochStore::<8>::new(),
    )
    .unwrap();
    let addr = |off: u64| HostPhysAddr::new(base + off);
    let file = addr(2 * 4096);
    pt.interrupt_files(file, 1).unwrap();
    assert_eq!(pt.meta(file).unwrap().state(), PageState::NonConfidential);

    let calls = Cell::new(0u32);
    assert_eq!(
        pt.access_host(file, 16, || calls.set(calls.get() + 1)),
        Err(Error::InvalidAddress)
    );
    assert_eq!(
        pt.access_host(addr(2 * 4096 - 8), 16, || calls.set(calls.get() + 1)),
        Err(Error::InvalidAddress)
    );
    assert_eq!(calls.get(), 0);
    assert_eq!(
        pt.access_host(addr(4096), 16, || calls.set(calls.get() + 1)),
        Ok(())
    );
    assert_eq!(calls.get(), 1);

    // Convert and scrub page 0 as the destination for AddMeasured.
    convert_and_scrub(&mut pt, &mut hw, addr(0), 1);

    let tvm = TsmHandle::new(0);
    pt.registry_mut().create(tvm).unwrap();
    assert_eq!(
        pt.apply(
            &mut hw,
            Some(tvm),
            &[PageChange::measured(
                addr(0),
                file,
                GuestPhysAddr::new(0x20_0000),
                1
            )],
            None,
        ),
        Err(TransitionError::WrongState)
    );
}
