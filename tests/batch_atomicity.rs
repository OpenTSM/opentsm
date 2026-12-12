//! Tests for `PageTable::apply` atomicity, exact epoch accounting, and
//! leftover-page teardown checks.

use opentsm::abi::{Error, GuestPhysAddr, HostPhysAddr, TsmHandle};
use opentsm::{
    ConversionTicket, FenceEvidence, FenceState, FixedPageEpochStore, HartMask,
    HashedPageEpochStore, NullPageHardware, PageChange, PageEpochStore, PageMeta, PageOp,
    PageOwner, PageState, PageTable, TransitionAuth, TransitionError, TvmRegistry, begin_tvm_stop,
    transition_strict,
};

mod support;

use support::{BASE, hpa};

#[test]
fn test_apply_rolls_back_on_wrong_state_or_owner() {
    let (a, b) = (TsmHandle::new(1), TsmHandle::new(2));
    let mut reg = TvmRegistry::<2>::new();
    let owner_a = reg.create(a).unwrap();
    let owner_b = reg.create(b).unwrap();
    reg.set_finalized(a).unwrap();
    let mut table = [0u8; 4];
    table[1] = PageMeta::new(PageState::InTransition, PageOwner::NONE).to_byte();
    table[2] = PageMeta::new(PageState::ConfidentialMapped, owner_a).to_byte();
    table[3] = PageMeta::new(PageState::ConfidentialMapped, owner_b).to_byte();
    let before = table;
    let mut pt = PageTable::new(reg, hpa(0), &mut table, FixedPageEpochStore::<4>::new()).unwrap();

    // Page 0 is valid, page 1 is mid-conversion: nothing may change.
    assert_eq!(
        pt.apply(
            &mut NullPageHardware,
            Some(a),
            &[PageChange::new(
                PageOp::AddZero,
                hpa(0),
                GuestPhysAddr::new(0),
                2
            )],
            None
        ),
        Err(TransitionError::WrongState)
    );
    // Block on page 2 is valid, page 3 belongs to TVM B: nothing may change.
    assert_eq!(
        pt.apply(
            &mut NullPageHardware,
            Some(a),
            &[PageChange::new(
                PageOp::Block,
                hpa(2),
                GuestPhysAddr::new(0),
                2
            )],
            None
        ),
        Err(TransitionError::WrongOwner)
    );
    assert_eq!(pt.epochs().invalidation_ticket(hpa(2)), None);
    for (i, &exp) in before.iter().enumerate() {
        assert_eq!(pt.meta(hpa(i as u64)).unwrap().to_byte(), exp);
    }
    assert_eq!(pt.epochs().available_slots(), 4);

    // Valid call succeeds once the range only covers pages of TVM A.
    pt.apply(
        &mut NullPageHardware,
        Some(a),
        &[PageChange::new(
            PageOp::Block,
            hpa(2),
            GuestPhysAddr::new(0),
            1,
        )],
        None,
    )
    .unwrap();
    assert_eq!(
        pt.meta(hpa(2)).unwrap().state(),
        PageState::ConfidentialBlocked
    );
    assert_eq!(pt.meta(hpa(3)).unwrap().owner(), owner_b);
}

#[test]
fn test_apply_rolls_back_on_epoch_capacity() {
    let reg = TvmRegistry::<1>::new();
    let mut table = [0u8; 4];
    let mut pt = PageTable::new(reg, hpa(0), &mut table, FixedPageEpochStore::<2>::new()).unwrap();
    assert_eq!(
        pt.apply(
            &mut NullPageHardware,
            None,
            &[PageChange::host(PageOp::Convert, hpa(0), 3)],
            None
        ),
        Err(TransitionError::NotTracked)
    );
    for i in 0..4 {
        assert_eq!(pt.meta(hpa(i as u64)).unwrap().to_byte(), 0);
        assert_eq!(pt.epochs().conversion_ticket(hpa(i as u64)), None);
    }
    assert_eq!(pt.epochs().available_slots(), 2);
}

#[test]
fn test_apply_reuses_slot_freed_in_same_call() {
    let mut reg = TvmRegistry::<1>::new();
    assert!(reg.register_hart(0, &mut NullPageHardware).is_ok());
    let mut table = [0u8; 4];
    let mut pt = PageTable::new(reg, hpa(0), &mut table, FixedPageEpochStore::<1>::new()).unwrap();
    pt.apply(
        &mut NullPageHardware,
        None,
        &[PageChange::host(PageOp::Convert, hpa(0), 1)],
        None,
    )
    .unwrap();
    assert_eq!(pt.epochs().available_slots(), 0);
    let tok = pt.registry_mut().global_fence_mut().begin_on(0).unwrap();
    assert!(
        pt.registry_mut()
            .global_fence_mut()
            .ack(tok, 0)
            .unwrap()
            .is_some()
    );

    // Convert(p1) comes before CompleteConversion(p0); the freed slot from
    // p0 still lets p1 convert in a 1-slot store.
    pt.apply(
        &mut NullPageHardware,
        None,
        &[
            PageChange::host(PageOp::Convert, hpa(1), 1),
            PageChange::host(PageOp::CompleteConversion, hpa(0), 1),
        ],
        None,
    )
    .unwrap();
    assert_eq!(
        pt.meta(hpa(0)).unwrap().state(),
        PageState::ConfidentialDirty
    );
    assert_eq!(pt.meta(hpa(1)).unwrap().state(), PageState::InTransition);
    assert_eq!(pt.epochs().conversion_ticket(hpa(0)), None);
    assert!(pt.epochs().conversion_ticket(hpa(1)).is_some());
    assert_eq!(pt.epochs().available_slots(), 0);
}

#[test]
fn test_remove_and_rollback_refuse_leftover_pages() {
    let tvm = TsmHandle::new(7);
    let mut reg = TvmRegistry::<2>::new();
    let owner = reg.create(tvm).unwrap();
    let mut table = [0u8; 4];
    table[2] = PageMeta::new(PageState::ConfidentialMapped, owner).to_byte();
    let mut pt = PageTable::new(reg, hpa(0), &mut table, FixedPageEpochStore::<4>::new()).unwrap();

    assert_eq!(pt.rollback_create(tvm), Err(Error::InvalidState));
    assert_eq!(
        pt.rollback_create(TsmHandle::new(99)),
        Err(Error::InvalidParam)
    );
    pt.registry_mut().begin_destroy(tvm).unwrap();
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
    assert_eq!(pt.remove(tvm, &permit), Err(Error::InvalidState));

    pt.apply(
        &mut NullPageHardware,
        Some(tvm),
        &[PageChange::host(PageOp::ReleaseTvm, hpa(2), 1)],
        Some(&permit),
    )
    .unwrap();
    assert_eq!(pt.remove(tvm, &permit), Ok(()));
    assert!(pt.registry().owner_for(tvm).is_none());

    // A corrupted byte that still carries the slot's owner nibble blocks
    // rollback even though its state nibble is invalid. Corrupt via raw
    // table access in a fresh PageTable over the same bytes.
    let owner = PageOwner::new(0).unwrap();
    table[3] = (owner.raw() << 4) | 0x0F;
    {
        let mut reg = TvmRegistry::<2>::new();
        reg.create(tvm).unwrap();
        let mut pt =
            PageTable::new(reg, hpa(0), &mut table, FixedPageEpochStore::<4>::new()).unwrap();
        assert_eq!(pt.rollback_create(tvm), Err(Error::InvalidState));
    }
    table[3] = 0;
    let mut reg = TvmRegistry::<2>::new();
    reg.create(tvm).unwrap();
    let mut pt = PageTable::new(reg, hpa(0), &mut table, FixedPageEpochStore::<4>::new()).unwrap();
    assert_eq!(pt.rollback_create(tvm), Ok(()));
}

#[test]
fn test_apply_rejects_overlap_misaligned_and_bounds() {
    let reg = TvmRegistry::<1>::new();
    let mut table = [0u8; 4];
    let mut pt = PageTable::new(reg, hpa(0), &mut table, FixedPageEpochStore::<4>::new()).unwrap();
    assert_eq!(
        pt.apply(
            &mut NullPageHardware,
            None,
            &[
                PageChange::host(PageOp::Convert, hpa(0), 2),
                PageChange::host(PageOp::Convert, hpa(1), 2)
            ],
            None,
        ),
        Err(TransitionError::OverlappingRanges)
    );
    assert_eq!(
        TransitionError::OverlappingRanges.to_string(),
        "batch ranges overlap or an interrupt-file window is registered"
    );
    assert_eq!(
        pt.apply(
            &mut NullPageHardware,
            None,
            &[PageChange::host(
                PageOp::Convert,
                HostPhysAddr::new(BASE + 1),
                1
            )],
            None
        ),
        Err(TransitionError::Misaligned)
    );
    assert_eq!(
        pt.apply(
            &mut NullPageHardware,
            None,
            &[PageChange::host(PageOp::Convert, hpa(3), 2)],
            None
        ),
        Err(TransitionError::NotTracked)
    );
    assert!(
        PageTable::new(
            TvmRegistry::<1>::new(),
            HostPhysAddr::new(BASE + 1),
            &mut [0u8; 4],
            FixedPageEpochStore::<4>::new(),
        )
        .is_err()
    );
}

/// Reference model: run `transition_strict` sequentially on scratch state,
/// discarding all changes if any step fails. `PageTable::apply` runs
/// clearing operations before recording ones, which only matters when
/// slots freed in the batch are reused.
type ModelState = (
    [u8; 4],
    Vec<Option<ConversionTicket>>,
    Vec<Option<ConversionTicket>>,
);

fn reference_apply(
    reg: &TvmRegistry<2>,
    table: &[u8; 4],
    conv: &[Option<ConversionTicket>],
    inv: &[Option<ConversionTicket>],
    tvm: Option<TsmHandle>,
    changes: &[PageChange],
) -> Result<ModelState, TransitionError> {
    let mut out = *table;
    let mut c = conv.to_vec();
    let mut i = inv.to_vec();
    for change in changes {
        let op = change.op;
        for k in 0..change.count {
            let addr = change.addr.get() + (k as u64) * 4096;
            let idx = ((addr - BASE) / 4096) as usize;
            let owner = match tvm {
                Some(h) => reg.owner_for(h).ok_or(TransitionError::WrongOwner)?,
                None => PageOwner::NONE,
            };
            let tf = || {
                tvm.and_then(|h| reg.fence_state(h))
                    .ok_or(TransitionError::WrongOwner)
            };
            let ev = |t: Option<ConversionTicket>, f: &FenceState| {
                let (t, p) = t
                    .zip(f.completed_proof())
                    .ok_or(TransitionError::NotFenced)?;
                FenceEvidence::new(t, p).map_err(|_| TransitionError::EpochMismatch)
            };
            let auth = match op {
                PageOp::Convert => {
                    TransitionAuth::with_ticket(reg.global_fence().begin_conversion())
                }
                PageOp::Block => TransitionAuth::with_ticket(tf()?.mark_invalidation()),
                PageOp::CompleteConversion => {
                    TransitionAuth::with_evidence(ev(c[idx], reg.global_fence())?)
                }
                PageOp::Remove => TransitionAuth::with_evidence(ev(i[idx], tf()?)?),
                _ => TransitionAuth::none(),
            };
            if matches!(op, PageOp::Convert | PageOp::Block) && c[idx].is_none() && i[idx].is_none()
            {
                let free = c
                    .iter()
                    .zip(&i)
                    .filter(|(a, b)| a.is_none() && b.is_none())
                    .count();
                if free == 0 {
                    return Err(TransitionError::NotTracked);
                }
            }
            let next = transition_strict(
                PageMeta::from_byte(out[idx]),
                op,
                owner,
                HostPhysAddr::new(addr),
                auth,
                reg,
                &mut ModelEpochs {
                    conv: &mut c,
                    inv: &mut i,
                    base: HostPhysAddr::new(BASE),
                },
            )?;
            out[idx] = next.to_byte();
        }
    }
    Ok((out, c, i))
}

struct ModelEpochs<'a> {
    conv: &'a mut [Option<ConversionTicket>],
    inv: &'a mut [Option<ConversionTicket>],
    base: HostPhysAddr,
}

impl opentsm::pages::PageEpochStoreSeal for ModelEpochs<'_> {}

impl PageEpochStore for ModelEpochs<'_> {
    fn available_slots(&self) -> usize {
        usize::MAX
    }

    fn conversion_ticket(&self, page: HostPhysAddr) -> Option<ConversionTicket> {
        let idx = ((page.get() - self.base.get()) / 4096) as usize;
        self.conv.get(idx).copied().flatten()
    }
    fn invalidation_ticket(&self, page: HostPhysAddr) -> Option<ConversionTicket> {
        let idx = ((page.get() - self.base.get()) / 4096) as usize;
        self.inv.get(idx).copied().flatten()
    }
    fn clear(&mut self, page: HostPhysAddr) {
        let idx = ((page.get() - self.base.get()) / 4096) as usize;
        self.conv[idx] = None;
        self.inv[idx] = None;
    }
    fn try_record_conversion(&mut self, page: HostPhysAddr, ticket: ConversionTicket) -> bool {
        let idx = ((page.get() - self.base.get()) / 4096) as usize;
        self.conv[idx] = Some(ticket);
        true
    }
    fn try_record_invalidation(&mut self, page: HostPhysAddr, ticket: ConversionTicket) -> bool {
        let idx = ((page.get() - self.base.get()) / 4096) as usize;
        self.inv[idx] = Some(ticket);
        true
    }
}

#[test]
fn test_apply_matches_transition_strict_differential() {
    let ops = [
        PageOp::Convert,
        PageOp::CompleteConversion,
        PageOp::Scrub,
        PageOp::Reclaim,
        PageOp::AddZero,
        PageOp::AddShared,
        PageOp::Block,
        PageOp::Unblock,
        PageOp::Remove,
    ];
    let mut rng = support::Rng(0x1234_5678_9ABC_DEF0);
    for _case in 0..400 {
        let mut reg = TvmRegistry::<2>::new();
        assert!(reg.set_online_harts(HartMask::from_bits(0b1)).is_ok());
        let a = TsmHandle::new(0xA);
        let owner_a = reg.create(a).unwrap();
        if rng.below(2) == 1 {
            reg.set_finalized(a).unwrap();
        }
        // Capture tickets before completing the fences so proofs postdate
        // the recorded conversion and invalidation epochs.
        let pre_conv = reg.global_fence().begin_conversion();
        let pre_inv = reg.fence_state(a).unwrap().mark_invalidation();

        let mut init = [0u8; 4];
        let mut conv = vec![None; 4];
        let mut inv = vec![None; 4];
        for p in 0..4 {
            match rng.below(5) {
                1 => {
                    init[p] =
                        PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE).to_byte()
                }
                2 => init[p] = PageMeta::new(PageState::ConfidentialMapped, owner_a).to_byte(),
                3 => {
                    init[p] = PageMeta::new(PageState::ConfidentialBlocked, owner_a).to_byte();
                    inv[p] = Some(pre_inv);
                }
                4 => {
                    init[p] = PageMeta::new(PageState::InTransition, PageOwner::NONE).to_byte();
                    conv[p] = Some(pre_conv);
                }
                _ => {}
            }
        }
        let gt = reg.global_fence_mut().begin_on(0).unwrap();
        reg.global_fence_mut().ack(gt, 0).unwrap();
        reg.begin_tvm_fence(a).unwrap();
        // Build 1..=3 disjoint single-page ranges in random order.
        let mut perm = [0usize, 1, 2, 3];
        for k in (1..4).rev() {
            perm.swap(k, rng.below(k + 1));
        }
        let nranges = 1 + rng.below(3);
        let mut ranges = [PageChange::host(PageOp::Scrub, HostPhysAddr::new(BASE), 1); 3];
        for k in 0..nranges {
            ranges[k] = PageChange::host(ops[rng.below(ops.len())], hpa(perm[k] as u64), 1);
        }
        let ranges = &ranges[..nranges];
        let tvm = if rng.below(4) == 0 { None } else { Some(a) };
        let expected = reference_apply(&reg, &init, &conv, &inv, tvm, ranges);

        let mut table = init;
        let mut epochs = HashedPageEpochStore::<8>::new();
        for p in 0..4 {
            if let Some(t) = conv[p] {
                assert!(epochs.try_record_conversion(hpa(p as u64), t));
            }
            if let Some(t) = inv[p] {
                assert!(epochs.try_record_invalidation(hpa(p as u64), t));
            }
        }
        let mut pt = PageTable::new(reg, hpa(0), &mut table, epochs).unwrap();
        let got = pt.apply(&mut NullPageHardware, tvm, ranges, None);
        match expected {
            Ok((exp_table, exp_c, exp_i)) => {
                got.unwrap();
                for p in 0..4 {
                    assert_eq!(pt.meta(hpa(p as u64)).unwrap().to_byte(), exp_table[p]);
                    assert_eq!(pt.epochs().conversion_ticket(hpa(p as u64)), exp_c[p]);
                    assert_eq!(pt.epochs().invalidation_ticket(hpa(p as u64)), exp_i[p]);
                }
            }
            Err(e) => {
                assert_eq!(got, Err(e));
                for p in 0..4 {
                    assert_eq!(
                        pt.meta(hpa(p as u64)).unwrap().to_byte(),
                        init[p],
                        "no partial write"
                    );
                    assert_eq!(pt.epochs().conversion_ticket(hpa(p as u64)), conv[p]);
                    assert_eq!(pt.epochs().invalidation_ticket(hpa(p as u64)), inv[p]);
                }
            }
        }
    }
}

#[test]
fn test_shared_state_lock_order_stress() {
    use std::sync::{Arc, Mutex};
    use std::thread;

    let mut reg = TvmRegistry::<4>::new();
    assert!(reg.set_online_harts(HartMask::from_bits(0b11)).is_ok());
    let table = Box::leak(vec![0u8; 8].into_boxed_slice());
    let pt = PageTable::new(reg, hpa(0), table, FixedPageEpochStore::<8>::new()).unwrap();
    let shared = Arc::new(Mutex::new(pt));
    let reclaimed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut handles = Vec::new();
    for tid in 0..4u32 {
        let shared = Arc::clone(&shared);
        let reclaimed = Arc::clone(&reclaimed);
        handles.push(thread::spawn(move || {
            let tvm = TsmHandle::new(0x100 + u64::from(tid));
            shared.lock().unwrap().registry_mut().create(tvm).unwrap();
            for _ in 0..50 {
                let mut guard = shared.lock().unwrap();
                let pt = &mut *guard;
                if pt
                    .apply(
                        &mut NullPageHardware,
                        None,
                        &[PageChange::host(PageOp::Convert, hpa(u64::from(tid)), 1)],
                        None,
                    )
                    .is_ok()
                {
                    let online = pt.registry().online_harts();
                    if let Ok(tok) = pt.registry_mut().global_fence_mut().begin_with(online) {
                        for h in 0..2 {
                            let _ = pt.registry_mut().global_fence_mut().ack(tok, h);
                        }
                    }
                    let _ = pt.apply(
                        &mut NullPageHardware,
                        None,
                        &[PageChange::host(
                            PageOp::CompleteConversion,
                            hpa(u64::from(tid)),
                            1,
                        )],
                        None,
                    );
                    let _ = pt.apply(
                        &mut NullPageHardware,
                        None,
                        &[PageChange::host(PageOp::Scrub, hpa(u64::from(tid)), 1)],
                        None,
                    );
                    if pt
                        .apply(
                            &mut NullPageHardware,
                            None,
                            &[PageChange::host(PageOp::Reclaim, hpa(u64::from(tid)), 1)],
                            None,
                        )
                        .is_ok()
                    {
                        reclaimed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert!(reclaimed.load(std::sync::atomic::Ordering::Relaxed) > 0);
}

#[test]
fn test_reserve_marks_boot_ranges_off_limits() {
    let tvm = TsmHandle::new(1);
    let mut reg = TvmRegistry::<1>::new();
    reg.register_hart(0, &mut NullPageHardware).unwrap();
    reg.create(tvm).unwrap();
    let mut table = [0u8; 8];
    let mut pt = PageTable::new(reg, hpa(0), &mut table, FixedPageEpochStore::<4>::new()).unwrap();

    pt.reserve(hpa(0), 2).unwrap();
    for i in 0..2 {
        let meta = pt.meta(hpa(i as u64)).unwrap();
        assert_eq!(meta.state(), PageState::Reserved);
        assert!(meta.owner().is_none());
    }

    // Complete a global fence so CompleteConversion reaches its state check.
    pt.registry_mut().begin_global_fence().unwrap();
    pt.registry_mut()
        .ack_local_fence(0, &mut NullPageHardware)
        .unwrap();

    let ops = [
        PageOp::Convert,
        PageOp::CompleteConversion,
        PageOp::Scrub,
        PageOp::Reclaim,
        PageOp::AddZero,
        PageOp::AddShared,
        PageOp::AddPageTable,
        PageOp::AddTvmState,
        PageOp::AddVcpuState,
        PageOp::Block,
        PageOp::Unblock,
        PageOp::Remove,
        PageOp::ReleaseTvm,
    ];
    for op in ops {
        let who = if matches!(
            op,
            PageOp::Convert | PageOp::CompleteConversion | PageOp::Scrub | PageOp::Reclaim
        ) {
            None
        } else {
            Some(tvm)
        };
        assert!(
            pt.apply(
                &mut NullPageHardware,
                who,
                &[PageChange::host(op, hpa(0), 2)],
                None,
            )
            .is_err(),
            "{op:?} accepted Reserved pages"
        );
    }
    assert_eq!(
        pt.apply(
            &mut NullPageHardware,
            Some(tvm),
            &[PageChange::measured(
                hpa(0),
                hpa(4),
                GuestPhysAddr::new(0),
                1
            )],
            None,
        ),
        Err(TransitionError::WrongState)
    );
    for i in 0..2 {
        assert_eq!(pt.meta(hpa(i as u64)).unwrap().state(), PageState::Reserved);
    }
    assert_eq!(pt.reserve(hpa(0), 1), Err(TransitionError::WrongState));
    assert_eq!(
        pt.reserve(HostPhysAddr::new(BASE + 1), 1),
        Err(TransitionError::Misaligned)
    );
    assert_eq!(pt.reserve(hpa(7), 2), Err(TransitionError::NotTracked));
}

#[test]
fn test_reserve_refuses_claimed_or_dirty_pages() {
    let reg = TvmRegistry::<1>::new();
    let mut table = [0u8; 4];
    table[3] = PageMeta::new(PageState::ConfidentialDirty, PageOwner::NONE).to_byte();
    let mut pt = PageTable::new(reg, hpa(0), &mut table, FixedPageEpochStore::<4>::new()).unwrap();

    // Page 3 is already in the confidential lifecycle: refuse the whole range.
    assert_eq!(pt.reserve(hpa(1), 3), Err(TransitionError::WrongState));
    for i in 0..3 {
        assert_eq!(
            pt.meta(hpa(i as u64)).unwrap().state(),
            PageState::NonConfidential
        );
    }
    pt.reserve(hpa(0), 3).unwrap();
    assert_eq!(pt.meta(hpa(2)).unwrap().state(), PageState::Reserved);

    // Non-canonical owner on a NonConfidential byte fails closed.
    let mut bad = [0x10u8; 1];
    let mut pt2 = PageTable::new(
        TvmRegistry::<1>::new(),
        hpa(0),
        &mut bad,
        FixedPageEpochStore::<1>::new(),
    )
    .unwrap();
    assert_eq!(pt2.reserve(hpa(0), 1), Err(TransitionError::Corrupted));
}

#[test]
fn test_batch_rejects_measured_source_overlap() {
    let tvm = TsmHandle::new(0x42);
    let mut reg = TvmRegistry::<1>::new();
    reg.create(tvm).unwrap();
    let mut table = [
        PageMeta::new(PageState::NonConfidential, PageOwner::NONE).to_byte(),
        PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE).to_byte(),
    ];
    let mut pt = PageTable::new(reg, hpa(0), &mut table, FixedPageEpochStore::<2>::new()).unwrap();
    let before = [
        pt.meta(hpa(0)).unwrap().to_byte(),
        pt.meta(hpa(1)).unwrap().to_byte(),
    ];
    assert_eq!(
        pt.apply(
            &mut NullPageHardware,
            Some(tvm),
            &[
                PageChange::host(PageOp::Convert, hpa(0), 1),
                PageChange::measured(hpa(1), hpa(0), GuestPhysAddr::new(0), 1),
            ],
            None,
        ),
        Err(TransitionError::OverlappingRanges)
    );
    assert_eq!(pt.meta(hpa(0)).unwrap().to_byte(), before[0]);
    assert_eq!(pt.meta(hpa(1)).unwrap().to_byte(), before[1]);
}
