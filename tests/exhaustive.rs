//! Exhaustive host checks of `pages::transition_raw` (458,752 combinations),
//! `CallHeader::parse` and `decode_with_sdid`, `abi::nacl::csr_to_nacl_index`,
//! and wire structure round-trips and padding.

use opentsm::abi::nacl::{
    INTERRUPT_BIT, NACL_CSRS_WORDS, TvmException, TvmInterruptExit, csr_to_nacl_index,
};
use opentsm::abi::{
    AttestationCapabilities, CallHeader, ConfidentialPhysAddr, CoveCall, CoveCallSet, EXT_COVG,
    EXT_COVH, EXT_COVI, EXT_SUPD, Error, FID_MASK, GuestPhysAddr, HashAlgorithm,
    MAX_MEASUREMENT_REGISTERS, MeasurementRegisterDescriptor, MeasurementType, RESERVED_MASK,
    SDID_SHIFT, TsmCapabilities, TsmHandle, TsmInfo, TsmPageType, TsmShmemScratch, TsmState,
    TvmAiaParams, TvmCreateParams, Wire, decode_with_sdid,
};
use opentsm::{
    ConversionTicket, FenceDomain, FenceEvidence, FenceState, HartMask, MAX_HARTS, PageMeta,
    PageOp, PageOwner, PageState, TransitionError, transition_raw,
};

mod support;

use support::Rng;

const ALL_OPS: [PageOp; 14] = [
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

/// Build `(ticket, proof)` pairs through `FenceState`.
fn evidence_after_fences(
    mut fence: FenceState,
    pre_fences: usize,
    post_fences: usize,
) -> FenceEvidence {
    for _ in 0..pre_fences {
        let token = fence.begin_with(HartMask::from_bits(0b11)).unwrap();
        assert!(fence.ack(token, 0).unwrap().is_none());
        assert!(fence.ack(token, 1).unwrap().is_some());
    }
    let ticket = fence.begin_conversion();
    let mut proof = None;
    for _ in 0..post_fences.max(1) {
        let token = fence.begin_with(HartMask::from_bits(0b101)).unwrap();
        assert!(fence.ack(token, 0).unwrap().is_none());
        proof = fence.ack(token, 2).unwrap();
    }
    FenceEvidence::new(ticket, proof.unwrap()).unwrap()
}

/// Reference page transition over raw metadata bytes (CoVE v0.7 COVH FIDs
/// 1-5, 8, 10-14, 17-19), using no `PageMeta` helpers. Low nibble is state
/// (`0`..`9`, `10..15` corrupt); high nibble is owner (`0` = none).
fn reference_transition(
    raw: u8,
    op: PageOp,
    requester_raw: u8,
    evidence: Option<FenceEvidence>,
) -> Result<u8, TransitionError> {
    use PageOp as O;
    use TransitionError as E;

    let state = raw & 0x0F;
    let owner = raw >> 4;
    let req = requester_raw & 0x0F;

    let canonical = match state {
        0..=2 | 8 | 9 => owner == 0,
        3..=7 => owner != 0,
        _ => false,
    };
    if !canonical {
        return Err(E::Corrupted);
    }

    let needs_owner = !matches!(
        op,
        O::Convert | O::CompleteConversion | O::Scrub | O::Reclaim
    );
    if needs_owner && req == 0 {
        return Err(E::WrongOwner);
    }

    let pack = |st: u8, ow: u8| Ok((ow << 4) | st);
    let has_global = evidence.is_some_and(|e| matches!(e.proof().domain(), FenceDomain::Global));
    let has_tvm = evidence.is_some_and(|e| matches!(e.proof().domain(), FenceDomain::Tvm(_)));

    match op {
        O::Convert => match state {
            0 => pack(1, 0),
            _ => Err(E::WrongState),
        },
        O::CompleteConversion => {
            if !has_global {
                return Err(E::NotFenced);
            }
            match state {
                1 => pack(8, 0),
                _ => Err(E::WrongState),
            }
        }
        O::Scrub => match state {
            2 | 8 => pack(2, 0),
            _ => Err(E::WrongState),
        },
        O::AddZero | O::AddMeasured => match state {
            2 => pack(3, req),
            _ => Err(E::WrongState),
        },
        O::AddPageTable | O::AddTvmState | O::AddVcpuState => match state {
            2 => pack(6, req),
            _ => Err(E::WrongState),
        },
        O::AddShared => match state {
            0 => pack(5, req),
            5 if owner != req => Err(E::WrongOwner),
            _ => Err(E::WrongState),
        },
        O::Block => {
            if owner == 0 {
                return Err(E::WrongState);
            }
            if owner != req {
                return Err(E::WrongOwner);
            }
            match state {
                3 => pack(4, owner),
                5 => pack(7, owner),
                _ => Err(E::WrongState),
            }
        }
        O::Unblock => {
            if owner == 0 {
                return Err(E::WrongState);
            }
            if owner != req {
                return Err(E::WrongOwner);
            }
            match state {
                4 => pack(3, owner),
                7 => pack(5, owner),
                _ => Err(E::WrongState),
            }
        }
        O::Remove => {
            if owner == 0 {
                return Err(E::WrongState);
            }
            if owner != req {
                return Err(E::WrongOwner);
            }
            match state {
                4 | 7 => {
                    if !has_tvm {
                        return Err(E::NotFenced);
                    }
                    pack(if state == 4 { 8 } else { 0 }, 0)
                }
                _ => Err(E::WrongState),
            }
        }
        O::Reclaim => match state {
            0 | 2 => pack(0, 0),
            _ => Err(E::WrongState),
        },
        O::ReleaseTvm => {
            if owner == 0 {
                return Err(E::WrongState);
            }
            if owner != req {
                return Err(E::WrongOwner);
            }
            match state {
                3 | 4 | 6 => {
                    if !has_tvm {
                        return Err(E::NotFenced);
                    }
                    pack(8, 0)
                }
                5 | 7 => {
                    if !has_tvm {
                        return Err(E::NotFenced);
                    }
                    pack(0, 0)
                }
                _ => Err(E::WrongState),
            }
        }
    }
}

fn check_transition_invariants(
    meta: PageMeta,
    op: PageOp,
    requester: PageOwner,
    evidence: Option<FenceEvidence>,
    result: Result<PageMeta, TransitionError>,
) {
    let state = meta.state();
    let owner = meta.owner();

    // Corrupt metadata (state nibble >= 10) always fails.
    if meta.is_corrupted() {
        assert_eq!(result, Err(TransitionError::Corrupted));
        return;
    }
    let Ok(next) = result else {
        return;
    };

    // Transitions must not produce corrupt metadata or owners on unowned
    // states.
    assert!(!next.is_corrupted());
    if matches!(
        next.state(),
        PageState::NonConfidential
            | PageState::InTransition
            | PageState::ConfidentialUnassigned
            | PageState::ConfidentialDirty
    ) {
        assert!(
            next.owner().is_none(),
            "{op:?} kept owner on {:?}",
            next.state()
        );
    }

    // TVM operations need a requester and must not take another TVM's page.
    let needs_owner = matches!(
        op,
        PageOp::AddZero
            | PageOp::AddMeasured
            | PageOp::AddPageTable
            | PageOp::AddShared
            | PageOp::Block
            | PageOp::Unblock
            | PageOp::Remove
            | PageOp::AddTvmState
            | PageOp::AddVcpuState
            | PageOp::ReleaseTvm
    );
    if needs_owner {
        assert!(!requester.is_none(), "{op:?} succeeded with no requester");
        if !matches!(
            op,
            PageOp::AddZero
                | PageOp::AddMeasured
                | PageOp::AddPageTable
                | PageOp::AddTvmState
                | PageOp::AddVcpuState
        ) && !(matches!(op, PageOp::AddShared) && owner.is_none())
        {
            assert_eq!(owner, requester, "{op:?} succeeded on other TVM page");
        }
    }

    match op {
        PageOp::Convert => {
            assert_eq!(state, PageState::NonConfidential);
            assert!(owner.is_none());
            assert_eq!(next.state(), PageState::InTransition);
        }
        // S:892-896: completing conversion requires global fence evidence.
        PageOp::CompleteConversion => {
            assert_eq!(state, PageState::InTransition);
            let ev = evidence.expect("CompleteConversion evidence");
            assert_eq!(ev.proof().domain(), FenceDomain::Global);
            assert!(ev.proof().generation() > ev.ticket().epoch());
            assert_eq!(next.state(), PageState::ConfidentialDirty);
        }
        PageOp::Scrub => {
            assert!(matches!(
                state,
                PageState::ConfidentialDirty | PageState::ConfidentialUnassigned
            ));
            assert!(owner.is_none());
            assert_eq!(next.state(), PageState::ConfidentialUnassigned);
            assert!(next.owner().is_none());
        }
        PageOp::AddZero | PageOp::AddMeasured => {
            assert_eq!(state, PageState::ConfidentialUnassigned);
            assert_eq!(next.state(), PageState::ConfidentialMapped);
            assert_eq!(next.owner(), requester);
        }
        PageOp::AddPageTable | PageOp::AddTvmState | PageOp::AddVcpuState => {
            assert_eq!(state, PageState::ConfidentialUnassigned);
            assert_eq!(next.state(), PageState::TsmPrivate);
            assert_eq!(next.owner(), requester);
        }
        PageOp::ReleaseTvm => {
            assert_eq!(owner, requester);
            assert!(evidence.is_some_and(|e| e.proof().domain().is_tvm()));
            match state {
                PageState::ConfidentialMapped
                | PageState::ConfidentialBlocked
                | PageState::TsmPrivate => {
                    assert_eq!(next.state(), PageState::ConfidentialDirty);
                }
                PageState::Shared | PageState::SharedBlocked => {
                    assert_eq!(next.state(), PageState::NonConfidential);
                }
                _ => panic!("ReleaseTvm succeeded from {state:?}"),
            }
        }
        PageOp::AddShared => {
            assert_eq!(state, PageState::NonConfidential);
            assert!(owner.is_none());
            assert_eq!(next.state(), PageState::Shared);
            assert_eq!(next.owner(), requester);
        }
        // S:1583-1587: only currently mapped pages may be invalidated.
        PageOp::Block => {
            assert!(matches!(
                state,
                PageState::ConfidentialMapped | PageState::Shared
            ));
            assert!(next.state().is_blocked());
            assert_eq!(next.owner(), owner);
        }
        // S:1623-1625: only previously invalidated pages may be validated.
        PageOp::Unblock => {
            assert!(matches!(
                state,
                PageState::ConfidentialBlocked | PageState::SharedBlocked
            ));
            assert!(matches!(
                next.state(),
                PageState::ConfidentialMapped | PageState::Shared
            ));
            assert_eq!(next.owner(), owner);
        }
        // S:1652-1654: removing a blocked page needs per-TVM fence evidence.
        PageOp::Remove => {
            assert!(state.is_blocked());
            let ev = evidence.expect("Remove requires evidence");
            assert!(ev.proof().domain().is_tvm());
            assert!(ev.proof().generation() > ev.ticket().epoch());
            match state {
                PageState::ConfidentialBlocked => {
                    assert_eq!(next.state(), PageState::ConfidentialDirty)
                }
                PageState::SharedBlocked => assert_eq!(next.state(), PageState::NonConfidential),
                _ => unreachable!(),
            }
        }
        // S:922-924: reclaim fails on a page claimed by a TVM.
        PageOp::Reclaim => {
            assert!(!state.is_claimed());
            assert_eq!(next.state(), PageState::NonConfidential);
        }
    }
}

#[test]
fn test_exhaustive_page_transitions() {
    let evidences = [
        None,
        Some(evidence_after_fences(FenceState::new(), 0, 1)),
        Some(evidence_after_fences(FenceState::new(), 1, 2)),
        Some(evidence_after_fences(
            FenceState::for_tvm(TsmHandle::new(1), 1),
            0,
            1,
        )),
        Some(evidence_after_fences(
            FenceState::for_tvm(TsmHandle::new(1), 1),
            2,
            1,
        )),
        Some(evidence_after_fences(
            FenceState::for_tvm(TsmHandle::new(2), 1),
            0,
            1,
        )),
        Some(evidence_after_fences(
            FenceState::for_tvm(TsmHandle::new(14), 1),
            0,
            2,
        )),
        Some(evidence_after_fences(
            FenceState::for_tvm(TsmHandle::new(15), 1),
            0,
            1,
        )),
    ];

    let mut total = 0usize;
    let mut successes = 0usize;
    for byte in 0u8..=255 {
        let meta = PageMeta::from_byte(byte);
        for raw_requester in 0u8..16 {
            let requester = PageOwner::from_raw(raw_requester);
            for op in ALL_OPS {
                for evidence in evidences {
                    let result = transition_raw(meta, op, requester, evidence);
                    let want = reference_transition(byte, op, raw_requester, evidence);
                    assert_eq!(
                        result.map(PageMeta::to_byte),
                        want,
                        "oracle mismatch: meta=0x{byte:02x} op={op:?} req={raw_requester} ev={evidence:?}"
                    );
                    check_transition_invariants(meta, op, requester, evidence, result);
                    total += 1;
                    successes += usize::from(result.is_ok());
                }
            }
        }
    }

    assert_eq!(total, 256 * 16 * ALL_OPS.len() * evidences.len());
    assert_eq!(total, 458_752);
    assert!(successes > 0);
    println!("exhaustive_page_transitions: {total} cases ({successes} accepted)");
}

#[test]
fn test_reserved_pages_refuse_all_transitions() {
    let reserved = PageMeta::new(PageState::Reserved, PageOwner::NONE);
    assert!(!reserved.is_corrupted());
    assert!(reserved.state().is_claimed());

    let global = evidence_after_fences(FenceState::new(), 0, 1);
    let tvm_ev = evidence_after_fences(FenceState::for_tvm(TsmHandle::new(1), 1), 0, 1);
    for op in ALL_OPS {
        for raw_req in [0u8, 1, 14] {
            let req = PageOwner::from_raw(raw_req);
            for ev in [None, Some(global), Some(tvm_ev)] {
                assert!(
                    transition_raw(reserved, op, req, ev).is_err(),
                    "{op:?} accepted Reserved page (req={raw_req})"
                );
            }
        }
    }
    // A Reserved nibble with a non-zero owner is non-canonical.
    assert!(PageMeta::from_byte(0x19).is_corrupted());
}

#[test]
fn test_fence_evidence_cross_domain_pairs() {
    let global = FenceState::new();
    let tvm1 = FenceState::for_tvm(TsmHandle::new(1), 1);
    let tvm2 = FenceState::for_tvm(TsmHandle::new(2), 1);

    let mut global_tickets: [Option<ConversionTicket>; 6] = [None; 6];
    let mut global_proofs = Vec::new();
    let mut g = global;
    for slot in &mut global_tickets {
        *slot = Some(g.begin_conversion());
        let tok = g.begin_on(0).unwrap();
        global_proofs.push(g.ack(tok, 0).unwrap().unwrap());
    }

    for (ti, ticket) in global_tickets.iter().enumerate() {
        for (pi, proof) in global_proofs.iter().enumerate() {
            let res = FenceEvidence::new(ticket.unwrap(), *proof);
            // ticket.epoch == ti; proof.generation == pi + 1.
            if pi >= ti {
                assert!(res.is_ok());
            } else {
                assert_eq!(res, Err(Error::InvalidState));
            }
        }
    }

    let t1 = tvm1.begin_conversion();
    let mut tvm1 = tvm1;
    let tok1 = tvm1.begin_on(0).unwrap();
    let p1 = tvm1.ack(tok1, 0).unwrap().unwrap();

    let mut tvm2 = tvm2;
    let t2 = tvm2.begin_conversion();
    let tok2 = tvm2.begin_on(0).unwrap();
    let p2 = tvm2.ack(tok2, 0).unwrap().unwrap();

    assert_eq!(
        FenceEvidence::new(t1, global_proofs[5]),
        Err(Error::InvalidState)
    );
    assert_eq!(
        FenceEvidence::new(global_tickets[0].unwrap(), p1),
        Err(Error::InvalidState)
    );
    assert_eq!(FenceEvidence::new(t1, p2), Err(Error::InvalidState));
    assert_eq!(FenceEvidence::new(t2, p1), Err(Error::InvalidState));
}

#[test]
fn test_exhaustive_call_header_and_fids() {
    // Every reserved bit individually (both [25:16] and [63:32]) and all
    // 1024 patterns of [25:16].
    for bit in (16..=25).chain(32..=63) {
        for sdid in [0u64, 1, 31, 63] {
            for fid in [0u64, 7, 19, 1023, 1024, 0xFFFF] {
                let a6 = (sdid << SDID_SHIFT) | (1u64 << bit) | fid;
                assert_eq!(CallHeader::parse(a6), Err(Error::InvalidParam));
            }
        }
    }
    for reserved in 0u64..1024 {
        let a6 = (reserved << 16) | 7;
        if reserved == 0 {
            assert!(CallHeader::parse(a6).is_ok());
            assert!(decode_with_sdid(EXT_COVH, a6, [0; 6], 0).is_ok());
        } else {
            assert_eq!(CallHeader::parse(a6), Err(Error::InvalidParam));
            for (sdid, fid) in [(0u64, 7u64), (0, 19), (7, 3), (63, 0xFFFF)] {
                let a6 = (sdid << SDID_SHIFT) | (reserved << 16) | fid;
                assert_eq!(CallHeader::parse(a6), Err(Error::InvalidParam));
                assert_eq!(
                    decode_with_sdid(EXT_COVH, a6, [0; 6], sdid as u8),
                    Err(Error::InvalidParam)
                );
            }
        }
    }

    // All 64 SDIDs and all 65,536 FIDs: parse must agree with the bit layout,
    // and decode must reject SDID mismatches and unknown FIDs without panic.
    for sdid in 0u64..64 {
        for fid in 0u64..=u64::from(u16::MAX) {
            let a6 = (sdid << SDID_SHIFT) | fid;
            let header = CallHeader::parse(a6).unwrap();
            assert_eq!(header.sdid as u64, sdid);
            assert_eq!(header.fid as u64, fid);

            // Matching SDID passes; unknown FIDs give NotSupported.
            if opentsm::abi::covh::ALL.contains(&fid) {
                assert!(
                    decode_with_sdid(EXT_COVH, a6, [0; 6], sdid as u8).is_ok(),
                    "FID {fid} SDID {sdid} decode"
                );
            } else {
                assert_eq!(
                    decode_with_sdid(EXT_COVH, a6, [0; 6], sdid as u8),
                    Err(Error::NotSupported)
                );
            }

            if sdid != 0 {
                assert!(matches!(
                    decode_with_sdid(EXT_COVH, a6, [0; 6], 0),
                    Err(Error::InvalidParam)
                ));
            } else if opentsm::abi::covh::ALL.contains(&fid) {
                let CoveCallSet::Host(call) = decode_with_sdid(EXT_COVH, a6, [0; 6], 0).unwrap()
                else {
                    unreachable!()
                };
                assert_eq!(call.fid(), fid);
            } else {
                assert_eq!(
                    decode_with_sdid(EXT_COVH, a6, [0; 6], 0),
                    Err(Error::NotSupported)
                );
            }
        }
    }

    for fid in 0u64..=u64::from(u16::MAX) {
        for (eid, known) in [
            (EXT_COVH, opentsm::abi::covh::ALL),
            (EXT_COVI, opentsm::abi::covi::ALL),
            (EXT_COVG, opentsm::abi::covg::ALL),
        ] {
            let decoded = decode_with_sdid(eid, fid, [0; 6], 0);
            if known.contains(&fid) {
                let call = decoded.unwrap();
                assert_eq!(call.eid(), eid);
            } else {
                assert_eq!(decoded, Err(Error::NotSupported));
            }
        }
        assert_eq!(
            decode_with_sdid(EXT_SUPD, fid, [0; 6], 0),
            Err(Error::NotSupported)
        );
    }
}

fn check_roundtrip<W>(value: &W, buf: &mut [u8])
where
    W: Wire + PartialEq + core::fmt::Debug,
{
    buf.fill(0xAA);
    value.encode_into(buf).unwrap();
    let decoded = W::decode_from(&buf[..W::SIZE]).unwrap();
    assert_eq!(&decoded, value);
    assert!(W::decode_from(&buf[..W::SIZE - 1]).is_err());
}

#[test]
fn test_wire_roundtrip_and_random_decode() {
    let mut rng = Rng(0xC0DE_0001);
    let mut buf = [0u8; 2048];

    for _ in 0..2000 {
        let state = match rng.next() % 3 {
            0 => TsmState::NotLoaded,
            1 => TsmState::Loaded,
            _ => TsmState::Ready,
        };
        let info = TsmInfo::new(
            state,
            rng.next() as u32,
            rng.next() as u32,
            TsmCapabilities::from_bits(rng.next()),
            rng.next(),
            rng.next(),
            rng.next(),
        );
        let bytes = info.encode();
        assert_eq!(&bytes[12..16], &[0; 4], "TsmInfo padding");
        assert_eq!(TsmInfo::decode(&bytes).unwrap(), info);

        let create = TvmCreateParams::new(
            ConfidentialPhysAddr::new(rng.next()),
            ConfidentialPhysAddr::new(rng.next()),
        );
        check_roundtrip(&create, &mut buf);

        let aia = TvmAiaParams::new(
            GuestPhysAddr::new(rng.next()),
            rng.next() as u32,
            rng.next() as u32,
            rng.next() as u32,
            rng.next() as u32,
            rng.next() as u32,
        );
        let aia_bytes = aia.encode();
        assert_eq!(&aia_bytes[28..32], &[0; 4], "TvmAiaParams padding");
        assert_eq!(TvmAiaParams::decode(&aia_bytes).unwrap(), aia);

        let hash = HashAlgorithm::try_from((rng.next() % 4) as u32).unwrap();
        let mtype = MeasurementType::try_from((rng.next() % 2) as u32).unwrap();
        let desc = MeasurementRegisterDescriptor::new(hash, mtype, rng.next() as u8);
        let desc_bytes = desc.encode();
        assert_eq!(&desc_bytes[9..12], &[0; 3], "descriptor padding");
        assert_eq!(
            MeasurementRegisterDescriptor::decode(&desc_bytes).unwrap(),
            desc
        );

        let mut caps = AttestationCapabilities::new(
            rng.next(),
            hash,
            rng.next() as u32,
            rng.next() as u8,
            rng.next() as u8,
        );
        for reg in &mut caps.msmt_regs {
            *reg = MeasurementRegisterDescriptor::new(
                HashAlgorithm::try_from((rng.next() % 4) as u32).unwrap(),
                MeasurementType::try_from((rng.next() % 2) as u32).unwrap(),
                rng.next() as u8,
            );
        }
        let caps_bytes = caps.encode();
        assert_eq!(&caps_bytes[18..20], &[0; 2]);
        assert_eq!(&caps_bytes[332..336], &[0; 4]);
        for idx in 0..MAX_MEASUREMENT_REGISTERS {
            let base = 20 + idx * 12;
            assert_eq!(&caps_bytes[base + 9..base + 12], &[0; 3]);
        }
        assert_eq!(AttestationCapabilities::decode(&caps_bytes).unwrap(), caps);

        let mut scratch = TsmShmemScratch::new();
        for reg in 0..32 {
            assert!(scratch.set_gpr(reg, rng.next()));
        }
        let mut scratch_buf = [0xFFu8; 2048];
        scratch.encode_into(&mut scratch_buf).unwrap();
        assert_eq!(&scratch_buf[256..2048], &[0; (2048 - 256)]);
        assert_eq!(TsmShmemScratch::decode_from(&scratch_buf).unwrap(), scratch);
    }

    // Arbitrary and truncated byte slices must not panic.
    for len in 0..400usize {
        for b in buf[..len].iter_mut() {
            *b = rng.next() as u8;
        }
        let slice = &buf[..len];
        let _ = TsmInfo::decode(slice);
        let _ = TvmCreateParams::decode(slice);
        let _ = TvmAiaParams::decode(slice);
        let _ = MeasurementRegisterDescriptor::decode(slice);
        let _ = AttestationCapabilities::decode(slice);
        let _ = TsmShmemScratch::decode_from(slice);
    }

    // Every low-16-bit scause value, with and without the interrupt bit.
    for code in 0u64..=0xFFFF {
        let intr = TvmInterruptExit::from_scause(INTERRUPT_BIT | code);
        assert_eq!(intr.is_some(), code <= 12);
        let exc = TvmException::from_scause(code);
        assert_eq!(exc.is_some(), matches!(code, 0..=13 | 15 | 20..=23));
        assert!(TvmInterruptExit::from_scause(code).is_none());
        assert!(TvmException::from_scause(INTERRUPT_BIT | code).is_none());
    }

    assert_eq!(FID_MASK, 0xFFFF);
    assert_eq!(RESERVED_MASK, 0xFFFF_FFFF_03FF_0000);
}

#[test]
fn test_nacl_csr_index_all_addresses() {
    for csr in 0u16..=0xFFF {
        let idx = csr_to_nacl_index(csr);
        if (csr >> 8) & 0x3 == 2 {
            let expected = ((((csr >> 10) & 0x3) << 8) | (csr & 0xFF)) as usize;
            assert_eq!(idx, Some(expected));
            assert!(expected < NACL_CSRS_WORDS);
        } else {
            assert_eq!(idx, None, "CSR 0x{csr:03x} not HS/VS");
        }
    }
    // CSR addresses are 12-bit; values >= 0x1000 must fail.
    assert_eq!(csr_to_nacl_index(0x1000), None);
    assert_eq!(csr_to_nacl_index(0x1600), None);
    for csr in 0x1000u16..=u16::MAX {
        assert_eq!(csr_to_nacl_index(csr), None);
    }
}

#[test]
fn test_exhaustive_enum_decoding() {
    for raw in 0u64..16 {
        assert_eq!(TsmPageType::from_raw(raw).is_some(), raw <= 3);
    }
    for raw in 0u32..16 {
        assert_eq!(TsmState::try_from(raw).is_ok(), raw <= 2);
        assert_eq!(HashAlgorithm::try_from(raw).is_ok(), raw <= 3);
        assert_eq!(MeasurementType::try_from(raw).is_ok(), raw <= 1);
    }
    for guest_id in 0u8..=255 {
        match PageOwner::new(guest_id) {
            Some(owner) => {
                assert!(guest_id <= PageOwner::MAX_GUEST_ID);
                assert_eq!(owner.guest_id(), Some(guest_id));
            }
            None => assert!(guest_id > PageOwner::MAX_GUEST_ID),
        }
    }
}

#[test]
fn test_exhaustive_hart_mask_operations() {
    for hart in 0u32..70 {
        let single = HartMask::single(hart);
        if hart < MAX_HARTS {
            let mask = single.unwrap();
            assert_eq!(mask.bits(), 1u64 << hart);
            assert!(mask.contains(hart));
            assert_eq!(mask.count(), 1);
            assert_eq!(HartMask::EMPTY.with(hart), Some(mask));
        } else {
            assert!(single.is_none());
            assert_eq!(HartMask::EMPTY.with(hart), None);
            assert!(!HartMask::EMPTY.contains(hart));
        }
    }
}
