//! Kani bounded model-checking harnesses K1-K18 for `opentsm`. `cargo test`
//! skips this crate, and without `--cfg kani` it builds as an empty library.
//!
//! ```bash
//! cargo kani -p opentsm-verify
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![allow(unexpected_cfgs, reason = "cfg(kani) is set by the Kani compiler")]

// The proof module is `cfg(kani)`-only; keep `opentsm` linked in normal builds.
use opentsm as _;

// Every `FenceProof` and `ConversionTicket` comes from real `FenceState`
// transitions, never from fabricated private fields.
#[cfg(kani)]
mod proofs {
    use opentsm::TransitionError;
    use opentsm::abi::nacl::csr_to_nacl_index;
    use opentsm::abi::{
        AttestationCapabilities, CallHeader, ConfidentialPhysAddr, EXT_COVG, EXT_COVH, EXT_COVI,
        Error, GuestPhysAddr, HashAlgorithm, HostPhysAddr, MeasurementRegisterDescriptor,
        MeasurementType, SDID_SHIFT, TsmCapabilities, TsmHandle, TsmInfo, TsmShmemScratch,
        TsmState, TvmAiaParams, TvmCreateParams, VcpuId, decode_with_sdid,
    };
    use opentsm::pages::PageEpochStore;
    use opentsm::{
        ConversionTicket, FenceDomain, FenceEvidence, FenceProof, FenceState, FixedPageEpochStore,
        HartMask, NullPageHardware, PageChange, PageMeta, PageOp, PageOwner, PageState, PageTable,
        TransitionAuth, TvmRegistry, TvmState, begin_tvm_stop, transition, transition_strict,
    };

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

    fn any_op() -> PageOp {
        let idx: u8 = kani::any();
        kani::assume((idx as usize) < ALL_OPS.len());
        ALL_OPS[idx as usize]
    }

    fn run_single_hart_fence(f: &mut FenceState) -> FenceProof {
        let tok = f.begin_on(0).expect("idle fence begins");
        f.ack(tok, 0)
            .expect("member hart acks")
            .expect("single hart completes")
    }

    fn make_ticket_and_proof(
        domain: FenceDomain,
        pre: u8,
        post: u8,
    ) -> (ConversionTicket, FenceProof) {
        let mut f = match domain {
            FenceDomain::Global => FenceState::new(),
            FenceDomain::Tvm(tvm) => FenceState::for_tvm(tvm, 1),
        };
        let mut i = 0;
        while i < pre {
            run_single_hart_fence(&mut f);
            i += 1;
        }
        let ticket = f.begin_conversion();
        kani::assume(post >= 1);
        let mut j = 1;
        let mut proof = run_single_hart_fence(&mut f);
        while j < post {
            proof = run_single_hart_fence(&mut f);
            j += 1;
        }
        (ticket, proof)
    }

    /// Builds evidence from real `FenceState` runs: `None`, a valid pair, or
    /// a cross-domain pair (`kind == 4` pairs a TVM proof with a Global
    /// ticket) that `FenceEvidence::new` rejects.
    fn any_evidence() -> Option<FenceEvidence> {
        let kind: u8 = kani::any();
        kani::assume(kind < 5);
        if kind == 0 {
            return None;
        }
        let domain = if kind == 1 {
            FenceDomain::Global
        } else {
            let id: u8 = kani::any();
            kani::assume(id < 3);
            FenceDomain::Tvm(TsmHandle::new(id as u64 + 1))
        };
        let pre: u8 = kani::any();
        let post: u8 = kani::any();
        kani::assume(pre <= 2 && post <= 2);
        let (ticket, proof) = make_ticket_and_proof(domain, pre, post);
        if kind == 4 {
            // Attempt to pair with a ticket from a different domain.
            let other = FenceDomain::Global;
            let (other_ticket, _) = make_ticket_and_proof(other, pre, 1);
            FenceEvidence::new(other_ticket, proof).ok()
        } else {
            FenceEvidence::new(ticket, proof).ok()
        }
    }

    fn any_hash_algorithm() -> HashAlgorithm {
        let raw: u8 = kani::any();
        kani::assume(raw <= 3);
        match raw {
            0 => HashAlgorithm::Sha384,
            1 => HashAlgorithm::Sha512,
            2 => HashAlgorithm::Sha3_384,
            _ => HashAlgorithm::Sha3_512,
        }
    }

    /// K1: Non-canonical metadata (state nibble >= 10 or mismatched owner
    /// nibble) fails for every op.
    #[kani::proof]
    #[kani::unwind(4)]
    fn k1_corrupt_metadata_never_succeeds() {
        let meta = PageMeta::from_byte(kani::any());
        kani::assume(meta.is_corrupted());
        let op = any_op();
        let requester = PageOwner::from_raw(kani::any());
        let evidence = any_evidence();
        assert!(
            transition(
                meta,
                op,
                requester,
                evidence,
                &opentsm::GuestIdOwnerMap::handle_for
            )
            .is_err()
        );

        let mut registry = TvmRegistry::<1>::new();
        let live_owner = registry.create(TsmHandle::new(1)).unwrap();
        let req = if requester.is_none() {
            live_owner
        } else {
            requester
        };
        let mut epochs = FixedPageEpochStore::<2>::new();
        let auth = TransitionAuth {
            evidence,
            op_ticket: None,
            stop_permit: None,
        };
        assert!(
            transition_strict(
                meta,
                op,
                req,
                HostPhysAddr::new(0x4000_0000),
                auth,
                &registry,
                &mut epochs,
            )
            .is_err()
        );
    }

    /// K2 (`S:892-896`): `CompleteConversion` requires global fence evidence
    /// newer than the conversion ticket.
    #[kani::proof]
    #[kani::unwind(4)]
    fn k2_complete_conversion_requires_global_fence() {
        let meta = PageMeta::from_byte(kani::any());
        let requester = PageOwner::from_raw(kani::any());
        let evidence = any_evidence();
        if let Ok(next) = transition(
            meta,
            PageOp::CompleteConversion,
            requester,
            evidence,
            &opentsm::GuestIdOwnerMap::handle_for,
        ) {
            assert_eq!(meta.state(), PageState::InTransition);
            assert!(meta.owner().is_none());
            let ev = evidence.expect("evidence must exist");
            assert_eq!(ev.proof().domain(), FenceDomain::Global);
            assert!(ev.proof().generation() > ev.ticket().epoch());
            assert_eq!(next.state(), PageState::ConfidentialDirty);
            assert!(next.owner().is_none());
            // A dirty page cannot be reclaimed or assigned before Scrub.
            assert_eq!(
                transition(
                    next,
                    PageOp::Reclaim,
                    requester,
                    None,
                    &opentsm::GuestIdOwnerMap::handle_for
                ),
                Err(TransitionError::WrongState)
            );
            let clean = transition(
                next,
                PageOp::Scrub,
                PageOwner::NONE,
                None,
                &opentsm::GuestIdOwnerMap::handle_for,
            )
            .unwrap();
            assert_eq!(clean.state(), PageState::ConfidentialUnassigned);
        }
    }

    /// K3 (`S:1587-1588`, `S:1652-1654`): `Remove` requires a blocked page
    /// and per-TVM fence evidence. Strict mode also binds the same TVM and a
    /// generation newer than invalidation.
    #[kani::proof]
    #[kani::unwind(4)]
    fn k3_remove_requires_post_invalidation_same_tvm_fence() {
        let meta = PageMeta::from_byte(kani::any());
        let owner_raw: u8 = kani::any();
        kani::assume(owner_raw >= 1 && owner_raw <= 15);
        let requester = PageOwner::from_raw(owner_raw);
        let evidence = any_evidence();

        if transition(
            meta,
            PageOp::Remove,
            requester,
            evidence,
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .is_ok()
        {
            assert!(meta.state().is_blocked());
            assert_eq!(meta.owner(), requester);
            let ev = evidence.expect("evidence must exist");
            assert!(ev.proof().domain().is_tvm());
        }

        // Strict check with a recorded invalidation at a real epoch.
        let tvm = TsmHandle::new(1);
        let mut registry = TvmRegistry::<1>::new();
        let owner = registry.create(tvm).unwrap();
        let pre: u8 = kani::any();
        kani::assume(pre <= 1);
        if pre == 1 {
            registry.begin_tvm_fence(tvm).unwrap();
        }
        let inv_ticket = registry.fence_state(tvm).unwrap().mark_invalidation();
        let mut store = FixedPageEpochStore::<2>::new();
        let page = HostPhysAddr::new(0x4000_0000);
        assert!(store.try_record_invalidation(page, inv_ticket));
        let post: bool = kani::any();
        let live_ev = if post {
            let proof = {
                registry.begin_tvm_fence(tvm).unwrap();
                registry
                    .fence_state(tvm)
                    .unwrap()
                    .completed_proof()
                    .unwrap()
            };
            Some(FenceEvidence::new(inv_ticket, proof).unwrap())
        } else {
            None
        };
        let chosen = if evidence.is_some() {
            evidence
        } else {
            live_ev
        };
        let mut live_store = FixedPageEpochStore::<2>::new();
        assert!(live_store.try_record_invalidation(page, inv_ticket));
        let res = transition_strict(
            meta,
            PageOp::Remove,
            requester,
            page,
            TransitionAuth {
                evidence: chosen,
                op_ticket: None,
                stop_permit: None,
            },
            &registry,
            &mut store,
        );
        if res.is_ok() {
            let ev = chosen.expect("evidence must exist");
            assert_eq!(ev.proof().domain(), FenceDomain::Tvm(tvm));
            assert!(ev.proof().generation() > inv_ticket.epoch());
            assert!(ev.ticket().epoch() >= inv_ticket.epoch());
        }
        if let Some(ev) = live_ev {
            let live_res = transition_strict(
                meta,
                PageOp::Remove,
                requester,
                page,
                TransitionAuth {
                    evidence: Some(ev),
                    op_ticket: None,
                    stop_permit: None,
                },
                &registry,
                &mut live_store,
            );
            if meta.state() == PageState::ConfidentialBlocked
                && meta.owner() == owner
                && requester == owner
            {
                assert!(live_res.is_ok());
            }
        }
    }

    /// K4 (`S:1583-1587`): The ten operations on attached pages require a
    /// requester and matching owner.
    #[kani::proof]
    #[kani::unwind(4)]
    fn k4_attached_operations_require_matching_owner() {
        let meta = PageMeta::from_byte(kani::any());
        let ops = [
            PageOp::AddZero,
            PageOp::AddMeasured,
            PageOp::AddPageTable,
            PageOp::AddShared,
            PageOp::Block,
            PageOp::Unblock,
            PageOp::Remove,
            PageOp::AddTvmState,
            PageOp::AddVcpuState,
            PageOp::ReleaseTvm,
        ];
        let idx: u8 = kani::any();
        kani::assume(idx < 10);
        let op = ops[idx as usize];
        let requester = PageOwner::from_raw(kani::any());
        let evidence = any_evidence();
        if transition(
            meta,
            op,
            requester,
            evidence,
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .is_ok()
        {
            assert!(!requester.is_none());
            if meta.owner().is_none() {
                // Only attach operations succeed on an unowned page.
                assert!(matches!(
                    meta.state(),
                    PageState::NonConfidential | PageState::ConfidentialUnassigned
                ));
                assert!(matches!(
                    op,
                    PageOp::AddZero
                        | PageOp::AddMeasured
                        | PageOp::AddPageTable
                        | PageOp::AddShared
                        | PageOp::AddTvmState
                        | PageOp::AddVcpuState
                ));
            } else {
                assert_eq!(meta.owner(), requester);
            }
        }
        if requester.is_none() && !meta.is_corrupted() {
            assert_eq!(
                transition(
                    meta,
                    op,
                    requester,
                    evidence,
                    &opentsm::GuestIdOwnerMap::handle_for
                ),
                Err(TransitionError::WrongOwner)
            );
        }
    }

    /// K5 (`S:922-924`): `Reclaim` fails on any page claimed by a TVM.
    #[kani::proof]
    #[kani::unwind(4)]
    fn k5_reclaim_never_frees_claimed_pages() {
        let meta = PageMeta::from_byte(kani::any());
        let requester = PageOwner::from_raw(kani::any());
        let evidence = any_evidence();
        if let Ok(next) = transition(
            meta,
            PageOp::Reclaim,
            requester,
            evidence,
            &opentsm::GuestIdOwnerMap::handle_for,
        ) {
            // List TVM-occupied states directly instead of calling
            // `PageState::is_claimed()`.
            assert!(!matches!(
                meta.state(),
                PageState::ConfidentialMapped
                    | PageState::ConfidentialBlocked
                    | PageState::Shared
                    | PageState::SharedBlocked
                    | PageState::TsmPrivate
                    | PageState::Reserved
                    | PageState::Corrupted
            ));
            assert!(matches!(
                meta.state(),
                PageState::NonConfidential | PageState::ConfidentialUnassigned
            ));
            assert_eq!(next.state(), PageState::NonConfidential);
            assert!(next.owner().is_none());
        }
    }

    /// K6: `FenceState::ack` returns a proof only after all harts in the mask
    /// ack. Stale or future tokens fail.
    #[kani::proof]
    #[kani::unwind(10)]
    fn k6_fence_proof_requires_all_harts_and_rejects_stale_tokens() {
        let mask_bits: u8 = kani::any();
        kani::assume(mask_bits != 0);
        let mask = HartMask::from_bits(mask_bits as u64);

        let mut f = FenceState::new();
        // Complete generation 1 so its tokens become stale.
        run_single_hart_fence(&mut f);

        let token = f.begin_with(mask).expect("idle fence starts");
        let skipped: u8 = kani::any();
        kani::assume(skipped < 8 && (mask_bits & (1 << skipped)) != 0);

        // Ack all harts in the mask except `skipped`.
        let mut hart = 0u32;
        while hart < 8 {
            if hart != skipped as u32 && mask.contains(hart) {
                let res = f.ack(token, hart);
                assert!(res.is_ok());
                assert!(
                    res.unwrap().is_none(),
                    "proof emitted while a hart is still unacked"
                );
            }
            hart += 1;
        }
        assert!(f.is_pending());

        // Stale token from generation 1 must fail.
        let stale = opentsm::FenceToken::from_generation(1);
        assert_eq!(f.ack(stale, skipped as u32), Err(Error::InvalidState));
        assert!(f.is_pending());

        // Future or offset tokens (`delta != 0`) must also fail.
        let delta: u64 = kani::any();
        kani::assume(delta != 0);
        let offset = opentsm::FenceToken::from_generation(token.generation().wrapping_add(delta));
        assert_eq!(f.ack(offset, skipped as u32), Err(Error::InvalidState));
        assert_eq!(
            f.ack_vcpu_trap(offset, skipped as u32),
            Err(Error::InvalidState)
        );
        assert!(f.is_pending());

        // Final hart completes the fence.
        let proof = f
            .ack(token, skipped as u32)
            .expect("valid member ack")
            .expect("last hart yields proof");
        assert_eq!(proof.generation(), token.generation());
        assert!(!f.is_pending());
    }

    /// K7: `FenceEvidence::new` rejects proofs older than the ticket or from
    /// a different domain.
    #[kani::proof]
    #[kani::unwind(5)]
    fn k7_evidence_rejects_older_generations_and_wrong_domains() {
        let mut f = FenceState::new();
        let n: u8 = kani::any();
        kani::assume(n >= 1 && n <= 2);

        // Complete fence 1, then take ticket (epoch 1), then complete fence 2.
        let proof_before = run_single_hart_fence(&mut f); // generation 1
        let ticket = f.begin_conversion(); // epoch 1
        assert!(FenceEvidence::new(ticket, proof_before).is_err());

        if n == 2 {
            let proof_after = run_single_hart_fence(&mut f); // generation 2
            let ev = FenceEvidence::new(ticket, proof_after);
            assert!(ev.is_ok());

            // A per-TVM proof never pairs with a global ticket.
            let mut tvm_f = FenceState::for_tvm(TsmHandle::new(7), 1);
            let mut k = 0;
            let reps: u8 = kani::any();
            kani::assume(reps >= 1 && reps <= 3);
            let mut tvm_proof = run_single_hart_fence(&mut tvm_f);
            while k < reps {
                tvm_proof = run_single_hart_fence(&mut tvm_f);
                k += 1;
            }
            assert!(FenceEvidence::new(ticket, tvm_proof).is_err());
        }
    }

    /// K8 (`S:16-34`): Arbitrary `a6` and `sdid` do not panic. Reserved bits
    /// (`[25:16]`, `[63:32]`) and SDID mismatches fail.
    #[kani::proof]
    fn k8_header_and_sdid_validation() {
        let a6: u64 = kani::any();
        let eid: u64 = kani::any();
        let args: [u64; 6] = kani::any();
        let sdid: u8 = kani::any();

        // Spec reserved mask (bits [25:16] and [63:32]), written literally.
        const SPEC_RESERVED: u64 = 0xFFFF_FFFF_03FF_0000;
        let parsed = CallHeader::parse(a6);
        if (a6 & SPEC_RESERVED) != 0 {
            assert_eq!(parsed, Err(Error::InvalidParam));
        } else {
            let header = parsed.expect("non-reserved header parses");
            assert_eq!(header.fid as u64, a6 & 0xFFFF);
            assert_eq!(header.sdid as u64, (a6 >> SDID_SHIFT) & 0x3F);
        }

        let decoded = decode_with_sdid(eid, a6, args, sdid);
        if (a6 & SPEC_RESERVED) != 0 || ((a6 >> SDID_SHIFT) & 0x3F) != sdid as u64 {
            assert_eq!(decoded, Err(Error::InvalidParam));
        }
        if eid != EXT_COVH && eid != EXT_COVI && eid != EXT_COVG {
            if (a6 & SPEC_RESERVED) == 0 && ((a6 >> SDID_SHIFT) & 0x3F) == sdid as u64 {
                assert_eq!(decoded, Err(Error::NotSupported));
            }
        }
    }

    /// K9: Decoding arbitrary bytes does not panic, `decode(encode(x)) == x`,
    /// and fields sit at spec offsets.
    #[kani::proof]
    fn k9_wire_roundtrip_and_exact_field_offsets() {
        let raw: [u8; 48] = kani::any();
        let _ = TsmInfo::decode(&raw);
        let _ = TvmCreateParams::decode(&raw[..16]);
        let _ = TvmAiaParams::decode(&raw[..32]);
        let _ = MeasurementRegisterDescriptor::decode(&raw[..12]);

        let state = match kani::any::<u8>() % 3 {
            0 => TsmState::NotLoaded,
            1 => TsmState::Loaded,
            _ => TsmState::Ready,
        };
        let impl_id: u32 = kani::any();
        let version: u32 = kani::any();
        let caps: u64 = kani::any();
        let state_pages: u64 = kani::any();
        let max_vcpus: u64 = kani::any();
        let vcpu_pages: u64 = kani::any();
        let info = TsmInfo::new(
            state,
            impl_id,
            version,
            TsmCapabilities::from_bits(caps),
            state_pages,
            max_vcpus,
            vcpu_pages,
        );
        let enc = info.encode();
        assert_eq!(TsmInfo::decode(&enc).unwrap(), info);
        // Manifest offsets for `struct tsm_info` (S:781-821).
        assert_eq!(enc[0..4], (state as u32).to_ne_bytes());
        assert_eq!(enc[4..8], impl_id.to_ne_bytes());
        assert_eq!(enc[8..12], version.to_ne_bytes());
        assert_eq!(enc[12..16], [0u8; 4]);
        assert_eq!(enc[16..24], caps.to_ne_bytes());
        assert_eq!(enc[24..32], state_pages.to_ne_bytes());
        assert_eq!(enc[32..40], max_vcpus.to_ne_bytes());
        assert_eq!(enc[40..48], vcpu_pages.to_ne_bytes());

        let dir: u64 = kani::any();
        let st: u64 = kani::any();
        let params = TvmCreateParams::new(
            ConfidentialPhysAddr::new(dir),
            ConfidentialPhysAddr::new(st),
        );
        let p_enc = params.encode();
        assert_eq!(TvmCreateParams::decode(&p_enc).unwrap(), params);
        assert_eq!(p_enc[0..8], dir.to_ne_bytes());
        assert_eq!(p_enc[8..16], st.to_ne_bytes());

        let aia_base: u64 = kani::any();
        let aia = TvmAiaParams::new(
            GuestPhysAddr::new(aia_base),
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
        );
        let a_enc = aia.encode();
        assert_eq!(TvmAiaParams::decode(&a_enc).unwrap(), aia);
        assert_eq!(a_enc[0..8], aia_base.to_ne_bytes());
        assert_eq!(a_enc[28..32], [0u8; 4]);

        let hash = any_hash_algorithm();
        let mtype = if kani::any() {
            MeasurementType::Runtime
        } else {
            MeasurementType::Initial
        };
        let pcr: u8 = kani::any();
        let desc = MeasurementRegisterDescriptor::new(hash, mtype, pcr);
        let d_enc = desc.encode();
        assert_eq!(MeasurementRegisterDescriptor::decode(&d_enc).unwrap(), desc);
        assert_eq!(d_enc[0..4], (hash as u32).to_ne_bytes());
        assert_eq!(d_enc[4..8], (mtype as u32).to_ne_bytes());
        assert_eq!(d_enc[8], pcr);
        assert_eq!(d_enc[9..12], [0u8; 3]);
    }

    /// K10: `AttestationCapabilities` roundtrip with zeroed padding.
    /// Unwind bound covers 26 descriptors in `encode` and `decode` plus slack.
    #[kani::proof]
    #[kani::unwind(32)]
    fn k10_attestation_capabilities_roundtrip() {
        let caps = AttestationCapabilities::new(
            kani::any(),
            any_hash_algorithm(),
            kani::any(),
            kani::any(),
            kani::any(),
        );
        let bytes = caps.encode();
        assert_eq!(&bytes[18..20], &[0, 0]);
        assert_eq!(&bytes[332..336], &[0, 0, 0, 0]);
        assert!(AttestationCapabilities::decode(&bytes) == Ok(caps));
    }

    /// K11: `TsmShmemScratch` roundtrip with zeroed reserved words.
    /// Unwind bound covers 32 GPRs and 224 reserved `u64` words plus slack.
    #[kani::proof]
    #[kani::unwind(260)]
    fn k11_tsm_shmem_scratch_roundtrip() {
        let mut gprs = [0u64; 32];
        let mut j = 0usize;
        while j < 32 {
            gprs[j] = kani::any();
            j += 1;
        }
        let mut scratch = TsmShmemScratch::new();
        let mut i = 0usize;
        while i < 32 {
            assert!(scratch.set_gpr(i, gprs[i]));
            i += 1;
        }
        let out = scratch.encode();
        let mut w = 0usize;
        while w < 224 {
            assert_eq!(read_reserved_word(&out, w), 0);
            w += 1;
        }
        let Ok(decoded) = TsmShmemScratch::decode(&out) else {
            panic!("decode failed");
        };
        // Compare the 32 GPRs one by one instead of `memcmp` over 2 KiB.
        let mut k = 0usize;
        while k < 32 {
            assert!(decoded.gpr(k) == Some(gprs[k]));
            k += 1;
        }
    }

    fn read_reserved_word(bytes: &[u8; 2048], word: usize) -> u64 {
        let base = 256 + word * 8;
        u64::from_ne_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
            bytes[base + 4],
            bytes[base + 5],
            bytes[base + 6],
            bytes[base + 7],
        ])
    }

    /// K12: Decoding arbitrary bounded byte slices does not panic.
    #[kani::proof]
    #[kani::unwind(32)]
    fn k12_decode_arbitrary_bytes_never_panics() {
        let info_bytes: [u8; 48] = kani::any();
        let _ = TsmInfo::decode(&info_bytes);
        let params_bytes: [u8; 16] = kani::any();
        let _ = TvmCreateParams::decode(&params_bytes);
        let aia_bytes: [u8; 32] = kani::any();
        let _ = TvmAiaParams::decode(&aia_bytes);
        let desc_bytes: [u8; 12] = kani::any();
        let _ = MeasurementRegisterDescriptor::decode(&desc_bytes);
        let caps_bytes: [u8; 336] = kani::any();
        let _ = AttestationCapabilities::decode(&caps_bytes);
    }

    /// K13: NACL 12-bit CSR index accepts only HS/VS CSRs (`csr <= 0xFFF`,
    /// `csr[9:8] == 0b10`) and returns a 10-bit index.
    #[kani::proof]
    fn k13_csr_to_nacl_index_bounds() {
        let csr: u16 = kani::any();
        match csr_to_nacl_index(csr) {
            Some(idx) => {
                assert!(csr <= 0x0FFF);
                assert_eq!((csr >> 8) & 0x3, 0b10);
                assert!(idx < 1024);
                assert_eq!(idx & 0xFF, (csr & 0xFF) as usize);
                assert_eq!(idx >> 8, ((csr >> 10) & 0x3) as usize);
            }
            None => assert!(csr > 0x0FFF || ((csr >> 8) & 0x3) != 0b10),
        }
    }

    /// K14: Strict `Remove` binds the fence domain to the requester's handle
    /// in `TvmRegistry` and needs a proof newer than invalidation.
    #[kani::proof]
    #[kani::unwind(4)]
    fn k14_strict_remove_binds_owner_map_handle() {
        let mut registry = TvmRegistry::<2>::new();
        let h0 = TsmHandle::new(kani::any());
        let h1 = TsmHandle::new(kani::any());
        let owner0 = registry.create(h0).unwrap();
        let two_tvms: bool = kani::any();
        kani::assume(!two_tvms || h0 != h1);
        let owner1 = if two_tvms {
            Some(registry.create(h1).unwrap())
        } else {
            None
        };

        let inc1 = registry.incarnation(h1).unwrap_or(2);
        let mut f1 = FenceState::for_tvm(h1, inc1);
        let n0: u8 = kani::any();
        let n1: u8 = kani::any();
        kani::assume(n0 <= 1 && n1 <= 1);
        if n0 == 1 {
            registry.begin_tvm_fence(h0).unwrap();
        }
        if n1 == 1 {
            run_single_hart_fence(&mut f1);
        }
        let pre0 = registry.fence_state(h0).unwrap().mark_invalidation();
        let pre1 = f1.mark_invalidation();

        let page = HostPhysAddr::new(0x4000_0000);
        let mut epochs = FixedPageEpochStore::<2>::new();
        let inv_choice: u8 = kani::any();
        kani::assume(inv_choice < 3);
        match inv_choice {
            0 => assert!(epochs.try_record_invalidation(page, pre0)),
            1 => assert!(epochs.try_record_invalidation(page, pre1)),
            _ => {}
        }

        let post0: bool = kani::any();
        let post1: bool = kani::any();
        if post0 {
            registry.begin_tvm_fence(h0).unwrap();
        }
        if post1 {
            run_single_hart_fence(&mut f1);
        }

        let meta = PageMeta::from_byte(kani::any());
        let req_choice: u8 = kani::any();
        kani::assume(req_choice < 4);
        let requester = match req_choice {
            0 => owner0,
            1 => owner1.unwrap_or(PageOwner::from_raw(2)),
            2 => PageOwner::NONE,
            _ => PageOwner::from_raw(kani::any()),
        };

        let f0 = registry.fence_state(h0).unwrap();
        let ev_choice: u8 = kani::any();
        kani::assume(ev_choice < 4);
        let evidence = match ev_choice {
            0 => None,
            1 => f0
                .completed_proof()
                .and_then(|p| FenceEvidence::new(pre0, p).ok()),
            2 => f1
                .completed_proof()
                .and_then(|p| FenceEvidence::new(pre1, p).ok()),
            _ => f0
                .completed_proof()
                .and_then(|p| FenceEvidence::new(pre1, p).ok()),
        };

        let recorded_inv = epochs.invalidation_ticket(page);
        let auth = TransitionAuth {
            evidence,
            op_ticket: None,
            stop_permit: None,
        };
        if transition_strict(
            meta,
            PageOp::Remove,
            requester,
            page,
            auth,
            &registry,
            &mut epochs,
        )
        .is_ok()
        {
            let ev = evidence.expect("successful strict Remove carries evidence");
            let tvm = registry
                .handle_for(requester)
                .expect("requester must resolve to a live TVM");
            assert_eq!(ev.proof().domain(), FenceDomain::Tvm(tvm));
            let inv = recorded_inv.expect("recorded invalidation must exist");
            assert!(ev.proof().generation() > inv.epoch());
            assert!(ev.ticket().epoch() >= inv.epoch());
        }
    }

    /// K15: `begin_tvm_stop` and `StopTicket::complete` require
    /// `is_destroying`, no running harts, and a newer post-stop proof.
    #[kani::proof]
    #[kani::unwind(4)]
    fn k15_stop_permit_requires_post_stop_fence() {
        let handle = TsmHandle::new(kani::any());
        let mut registry = TvmRegistry::<1>::new();
        assert!(registry.create(handle).is_some());
        assert!(registry.set_finalized(handle).is_ok());

        // Start running before begin_destroy to reach both running and idle.
        let hart: u32 = kani::any();
        kani::assume(hart < 3);
        assert!(registry.register_hart(hart, &mut NullPageHardware).is_ok());
        let start_running: bool = kani::any();
        if start_running {
            assert!(registry.enter(handle, VcpuId::new(0), hart).is_ok());
        }
        let destroying: bool = kani::any();
        if destroying {
            assert!(registry.begin_destroy(handle).is_ok());
        }
        let stop_running: bool = kani::any();
        if stop_running {
            let _ = registry.ack_vcpu_trap(handle, hart, &mut NullPageHardware);
        }

        let pre: u8 = kani::any();
        kani::assume(pre <= 1);
        if pre == 1 {
            registry.begin_tvm_fence(handle).unwrap();
        }

        let was_destroying = registry.is_destroying(handle);
        let had_running = !registry.running_harts(handle).unwrap().is_empty();
        let pre_gen = registry.fence_state(handle).unwrap().generation();

        if let Ok(stop_ticket) =
            begin_tvm_stop(registry.fence_state(handle).unwrap(), handle, &registry)
        {
            assert!(was_destroying);
            assert!(!had_running);
            assert_eq!(stop_ticket.epoch(), pre_gen);
            let stop_epoch = stop_ticket.epoch();
            let post: bool = kani::any();
            let proof = if post {
                registry.begin_tvm_fence(handle).unwrap();
                registry
                    .fence_state(handle)
                    .unwrap()
                    .completed_proof()
                    .expect("idle fence completes at once")
            } else if let Some(p) = registry.fence_state(handle).unwrap().completed_proof() {
                p
            } else {
                return;
            };
            if let Ok(permit) = stop_ticket.complete(proof, &registry) {
                assert!(registry.is_destroying(handle));
                assert!(registry.running_harts(handle).unwrap().is_empty());
                assert!(proof.generation() > stop_epoch);
                assert_eq!(permit.tvm(), handle);
            } else {
                assert!(proof.generation() <= stop_epoch || !registry.is_destroying(handle));
            }
        } else {
            assert!(!was_destroying || had_running);
        }
    }

    /// K16: `HartMask::with` inserts `hart` only if `hart < 64`.
    #[kani::proof]
    fn k16_hart_mask_out_of_range_never_inserts() {
        let hart: u32 = kani::any();
        match HartMask::EMPTY.with(hart) {
            Some(m) => {
                assert!(hart < 64);
                assert_eq!(m.bits(), 1u64 << hart);
                assert_eq!(m.count(), 1);
                assert!(m.contains(hart));
            }
            None => assert!(hart >= 64),
        }
    }

    /// K17: A `TvmStopPermit` for an old TVM cannot authorize `ReleaseTvm`
    /// after the handle is recreated in the same or a different registry slot
    /// (fresh incarnation).
    #[kani::proof]
    #[kani::unwind(4)]
    fn k17_stop_permit_rejected_after_handle_recycling() {
        let handle = TsmHandle::new(0x4242);
        let other = TsmHandle::new(0x9999);
        let mut table = [0u8; 1];
        let mut pt = PageTable::new(
            TvmRegistry::<2>::new(),
            HostPhysAddr::new(0x4000_0000),
            &mut table,
            FixedPageEpochStore::<2>::new(),
        )
        .unwrap();
        assert!(pt.registry_mut().create(handle).is_some());
        assert!(pt.registry_mut().begin_destroy(handle).is_ok());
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
        assert!(pt.remove(handle, &permit).is_ok());

        // Optionally occupy slot 0 first; recreate `handle` in the same or a
        // different slot (fresh incarnation).
        let occupy_first: bool = kani::any();
        if occupy_first {
            assert!(pt.registry_mut().create(other).is_some());
        }
        let owner2 = pt.registry_mut().create(handle).unwrap();
        let mapped = transition(
            PageMeta::new(PageState::ConfidentialUnassigned, PageOwner::NONE),
            PageOp::AddZero,
            owner2,
            None,
            &opentsm::GuestIdOwnerMap::handle_for,
        )
        .unwrap();

        // Even if the new TVM enters Destroying, the old permit must fail.
        let destroy2: bool = kani::any();
        if destroy2 {
            assert!(pt.registry_mut().begin_destroy(handle).is_ok());
        }
        let mut epochs = FixedPageEpochStore::<2>::new();
        let res = transition_strict(
            mapped,
            PageOp::ReleaseTvm,
            owner2,
            HostPhysAddr::new(0x4000_0000),
            TransitionAuth::with_permit(&permit),
            pt.registry(),
            &mut epochs,
        );
        assert_eq!(res, Err(TransitionError::WrongState));
    }

    /// K18: `PageTable::apply` matches sequential `transition_strict` for
    /// `Unblock(0) -> Block(1)` on a 1-slot store (`Unblock` frees its slot
    /// before `Block` records). On failure, metadata and epochs stay
    /// untouched.
    #[kani::proof]
    #[kani::unwind(6)]
    fn k18_page_table_apply_matches_sequential_strict() {
        let tvm = TsmHandle::new(1);
        let mut registry = TvmRegistry::<1>::new();
        let owner = registry.create(tvm).unwrap();
        let ticket = registry.fence_state(tvm).unwrap().mark_invalidation();

        let init_bytes: [u8; 2] = [kani::any(), kani::any()];
        let addrs = [
            HostPhysAddr::new(0x4000_0000),
            HostPhysAddr::new(0x4000_1000),
        ];
        let steps = [(0usize, PageOp::Unblock), (1usize, PageOp::Block)];

        let mut table_a = init_bytes;
        let mut epochs_a = FixedPageEpochStore::<1>::new();
        assert!(epochs_a.try_record_invalidation(addrs[0], ticket));
        let mut seq_ok = true;
        let mut i = 0;
        while i < 2 {
            let (idx, op) = steps[i];
            let auth = if op == PageOp::Block {
                TransitionAuth::with_ticket(ticket)
            } else {
                TransitionAuth::none()
            };
            match transition_strict(
                PageMeta::from_byte(table_a[idx]),
                op,
                owner,
                addrs[idx],
                auth,
                &registry,
                &mut epochs_a,
            ) {
                Ok(next) => {
                    table_a[idx] = next.to_byte();
                }
                Err(_) => {
                    seq_ok = false;
                    break;
                }
            }
            i += 1;
        }

        let mut table_b = init_bytes;
        let mut epochs_b = FixedPageEpochStore::<1>::new();
        assert!(epochs_b.try_record_invalidation(addrs[0], ticket));
        let mut pt = PageTable::new(registry, addrs[0], &mut table_b, epochs_b).unwrap();
        let res = pt.apply(
            &mut NullPageHardware,
            Some(tvm),
            &[
                PageChange::new(PageOp::Unblock, addrs[0], GuestPhysAddr::new(0), 1),
                PageChange::new(PageOp::Block, addrs[1], GuestPhysAddr::new(0), 1),
            ],
            None,
        );
        assert_eq!(res.is_ok(), seq_ok);
        if res.is_ok() {
            assert_eq!(pt.meta(addrs[0]).unwrap().to_byte(), table_a[0]);
            assert_eq!(pt.meta(addrs[1]).unwrap().to_byte(), table_a[1]);
            assert_eq!(pt.epochs().invalidation_ticket(addrs[0]), None);
            assert_eq!(
                pt.epochs().invalidation_ticket(addrs[1]),
                epochs_a.invalidation_ticket(addrs[1])
            );
        } else {
            assert_eq!(pt.meta(addrs[0]).unwrap().to_byte(), init_bytes[0]);
            assert_eq!(pt.meta(addrs[1]).unwrap().to_byte(), init_bytes[1]);
            assert!(pt.epochs().invalidation_ticket(addrs[0]).is_some());
            assert_eq!(pt.epochs().invalidation_ticket(addrs[1]), None);
        }
    }
}
