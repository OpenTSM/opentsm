//! Tests of `opentsm::conformance`, including negative checks for the golden
//! vectors, role checks, error vocabulary, and ABI checks. Foreign TSM use
//! without the framework is in `examples/external-tsm-conformance`.

use opentsm::abi::{
    ConfidentialPhysAddr, CoveCallSet, CoveHostCall, EXT_COVG, EXT_COVH, EXT_COVI, Error,
    GuestPhysAddr, HostPhysAddr, Result, SbiRet, TsmCapabilities, TsmHandle, TsmInfo, TsmState,
    VcpuId, covg, covh, covi, decode_with_sdid,
};
use opentsm::conformance::driver::{GuestContext, TsmDriver};
use opentsm::conformance::pages::{
    EvidenceScope, PageError, PageMachine, PageOp, check_page_machine, reference_transition,
};
use opentsm::conformance::{
    CheckOptions, DriverOutcome, OpentsmDriver, abi, dispatch, errors, fence,
};
use opentsm::mock::{MOCK_HOST_BASE, MockPlatform, MockTsm};
use opentsm::{CoveGuest, CoveHost, CoveInterrupt, DispatchPolicy, GuestOutcome, Tsm};

#[test]
fn test_abi_golden_vectors_and_layouts() {
    opentsm_self_checks::abi_check_all().expect("ABI golden vectors");
}

#[test]
fn test_page_state_machine_matches_oracle() {
    let checked = opentsm_self_checks::page_check_exhaustive().expect("page state machine oracle");
    assert_eq!(checked, 256 * 16 * 14 * 7);
}

#[test]
fn test_random_fence_sequences_invariants() {
    let steps = opentsm_self_checks::fence_check_sequences(16_384).expect("fence invariants");
    assert_eq!(steps, 16_384);
}

#[test]
fn test_page_machine_missing_fence_gate() {
    struct UnfencedConversionMachine;
    impl PageMachine for UnfencedConversionMachine {
        fn transition(
            &mut self,
            meta: u8,
            op: PageOp,
            requester: u8,
            evidence: EvidenceScope,
        ) -> core::result::Result<u8, PageError> {
            if op == PageOp::CompleteConversion && meta == 0x01 && evidence == EvidenceScope::None {
                // Bug: completes a conversion without global fence evidence.
                return Ok(0x08);
            }
            reference_transition(meta, op, requester, evidence)
        }
    }

    let err = check_page_machine(&mut UnfencedConversionMachine).unwrap_err();
    assert!(err.detail.contains("CompleteConversion"), "{}", err.detail);
}

#[test]
fn test_strict_page_classification_oracle() {
    use opentsm_self_checks::OpentsmPageMachine;

    let mut opentsm_machine = OpentsmPageMachine;
    let check =
        |machine: &mut OpentsmPageMachine, meta: u8, op: PageOp, req: u8, ev: EvidenceScope| {
            let expected = reference_transition(meta, op, req, ev);
            assert_eq!(
                machine.transition(meta, op, req, ev),
                expected,
                "meta=0x{meta:02x} op={op:?} req={req} ev={ev:?}"
            );
            expected
        };

    // Non-canonical (state, owner) pairs give Corrupted.
    for bad in [0x10u8, 0x21, 0x32, 0x03, 0x06, 0x90, 0xFF] {
        for op in [
            PageOp::Convert,
            PageOp::Reclaim,
            PageOp::Block,
            PageOp::ReleaseTvm,
        ] {
            assert_eq!(
                check(&mut opentsm_machine, bad, op, 1, EvidenceScope::Tvm(1)),
                Err(PageError::Corrupted)
            );
        }
    }

    // Unowned pages give WrongState (not WrongOwner) for TVM ops.
    for unowned in [0x00u8, 0x01, 0x02, 0x08] {
        for op in [
            PageOp::Block,
            PageOp::Unblock,
            PageOp::Remove,
            PageOp::ReleaseTvm,
        ] {
            assert_eq!(
                check(&mut opentsm_machine, unowned, op, 1, EvidenceScope::Tvm(1)),
                Err(PageError::WrongState)
            );
        }
    }

    // ReleaseTvm requires per-TVM fence evidence.
    let mapped_tvm1 = 0x13; // ConfidentialMapped, owner nibble 1.
    assert_eq!(
        check(
            &mut opentsm_machine,
            mapped_tvm1,
            PageOp::ReleaseTvm,
            1,
            EvidenceScope::None
        ),
        Err(PageError::NotFenced)
    );
    assert_eq!(
        check(
            &mut opentsm_machine,
            mapped_tvm1,
            PageOp::ReleaseTvm,
            1,
            EvidenceScope::Global
        ),
        Err(PageError::NotFenced)
    );
    assert_eq!(
        check(
            &mut opentsm_machine,
            mapped_tvm1,
            PageOp::ReleaseTvm,
            1,
            EvidenceScope::Tvm(1)
        ),
        Ok(0x08)
    );
    assert_eq!(
        check(
            &mut opentsm_machine,
            mapped_tvm1,
            PageOp::ReleaseTvm,
            2,
            EvidenceScope::Tvm(2)
        ),
        Err(PageError::WrongOwner)
    );
}

#[test]
fn test_page_machine_oracle_relaxed_rules() {
    // Bug 1: classify unowned pages as WrongOwner instead of WrongState.
    struct WrongOwnerOnUnowned;
    impl PageMachine for WrongOwnerOnUnowned {
        fn transition(
            &mut self,
            meta: u8,
            op: PageOp,
            requester: u8,
            evidence: EvidenceScope,
        ) -> core::result::Result<u8, PageError> {
            let res = reference_transition(meta, op, requester, evidence);
            if meta >> 4 == 0
                && matches!(meta & 0x0F, 0..=2 | 8)
                && matches!(
                    op,
                    PageOp::Block | PageOp::Unblock | PageOp::Remove | PageOp::ReleaseTvm
                )
                && res == Err(PageError::WrongState)
            {
                return Err(PageError::WrongOwner);
            }
            res
        }
    }
    assert!(check_page_machine(&mut WrongOwnerOnUnowned).is_err());

    // Bug 2: allow ReleaseTvm without a per-TVM fence.
    struct UnfencedRelease;
    impl PageMachine for UnfencedRelease {
        fn transition(
            &mut self,
            meta: u8,
            op: PageOp,
            requester: u8,
            evidence: EvidenceScope,
        ) -> core::result::Result<u8, PageError> {
            if op == PageOp::ReleaseTvm && meta == 0x13 && requester == 1 {
                return Ok(0x08);
            }
            reference_transition(meta, op, requester, evidence)
        }
    }
    let err = check_page_machine(&mut UnfencedRelease).unwrap_err();
    assert!(err.detail.contains("ReleaseTvm"), "{}", err.detail);

    // Bug 3: accept an owner nibble on an unowned state.
    struct InconsistentOwner;
    impl PageMachine for InconsistentOwner {
        fn transition(
            &mut self,
            meta: u8,
            op: PageOp,
            requester: u8,
            evidence: EvidenceScope,
        ) -> core::result::Result<u8, PageError> {
            if meta == 0x10 && op == PageOp::Convert {
                return Ok(0x01);
            }
            reference_transition(meta, op, requester, evidence)
        }
    }
    let err = check_page_machine(&mut InconsistentOwner).unwrap_err();
    assert!(err.detail.contains("Corrupted"), "{}", err.detail);
}

struct AiaTsm {
    inner: MockTsm,
    covi_calls: u32,
}

impl Tsm for AiaTsm {
    type Platform = MockPlatform;

    fn info(&self) -> TsmInfo {
        self.inner.info
    }

    fn platform(&mut self) -> &mut Self::Platform {
        &mut self.inner.platform
    }
}

impl CoveHost for AiaTsm {}
impl CoveGuest for AiaTsm {}
impl CoveInterrupt for AiaTsm {
    fn convert_aia_imsic(&mut self, _imsic_page: HostPhysAddr) -> Result<()> {
        self.covi_calls += 1;
        Ok(())
    }
}

#[test]
fn test_aia_tsm_blocks_guest_covi() {
    let mut tsm = AiaTsm {
        inner: MockTsm::with_capabilities(TsmCapabilities::AIA),
        covi_calls: 0,
    };
    {
        let mut driver = OpentsmDriver::new(&mut tsm);
        dispatch::check_role_isolation(&mut driver).expect("guest COVI rejection");
        dispatch::check_properties(&mut driver, 256).expect("dispatch properties");
    }
    assert_eq!(tsm.covi_calls, 0, "guest COVI called host AIA hook");

    // A host COVI call still reaches the hook.
    let mut driver = OpentsmDriver::new(&mut tsm);
    let host = driver.ecall(
        EXT_COVI,
        covi::CONVERT_AIA_IMSIC,
        [0x1000, 0, 0, 0, 0, 0],
        None,
    );
    assert!(host.ret.is_success());
    assert_eq!(tsm.covi_calls, 1);
}

#[test]
fn test_fence_untracked_tvm_completion() {
    use opentsm::conformance::fence::{FenceModel, check_fence_sequences};
    use opentsm_self_checks::OpentsmFenceModel;

    struct VacuousUntrackedFence(OpentsmFenceModel);
    impl FenceModel for VacuousUntrackedFence {
        fn begin_conversion(&mut self, domain: fence::FenceDomainId) -> u64 {
            self.0.begin_conversion(domain)
        }
        fn begin_global(&mut self, mask: u64) -> core::result::Result<u64, fence::FenceError> {
            self.0.begin_global(mask)
        }
        fn begin_tvm(
            &mut self,
            tvm: u64,
            running_harts: Option<u64>,
        ) -> core::result::Result<Option<u64>, fence::FenceError> {
            // Bug: treats an untracked TVM as an idle registered TVM.
            self.0.begin_tvm(tvm, Some(running_harts.unwrap_or(0)))
        }
        fn ack(
            &mut self,
            domain: fence::FenceDomainId,
            token: u64,
            hart: u32,
        ) -> core::result::Result<Option<u64>, fence::FenceError> {
            self.0.ack(domain, token, hart)
        }
        fn verify_evidence(
            &mut self,
            ticket_domain: fence::FenceDomainId,
            ticket_epoch: u64,
            proof_domain: fence::FenceDomainId,
            proof_generation: u64,
        ) -> core::result::Result<(), fence::FenceError> {
            self.0
                .verify_evidence(ticket_domain, ticket_epoch, proof_domain, proof_generation)
        }
        fn is_pending(&self, domain: fence::FenceDomainId) -> bool {
            self.0.is_pending(domain)
        }
        fn remaining(&self, domain: fence::FenceDomainId) -> u32 {
            self.0.remaining(domain)
        }
        fn generation(&self, domain: fence::FenceDomainId) -> u64 {
            self.0.generation(domain)
        }
    }

    let mut model = VacuousUntrackedFence(OpentsmFenceModel::new());
    let err = check_fence_sequences(&mut model, 16).unwrap_err();
    assert!(err.detail.contains("unregistered TVM"), "{}", err.detail);
}

#[test]
fn test_fence_hart_limit_and_untracked_tvm() {
    use opentsm::{FenceState, HartMask, MAX_HARTS, TvmRegistry};

    let mut global = FenceState::new();
    let tok = global.begin_with(HartMask::from_bits(0b1)).unwrap();
    assert_eq!(global.ack(tok, MAX_HARTS), Err(Error::InvalidParam));
    assert_eq!(global.ack(tok, MAX_HARTS + 1), Err(Error::InvalidParam));
    assert!(global.is_pending());
    assert!(global.ack(tok, 0).unwrap().is_some());

    // An unregistered TVM fence must fail.
    let registry = TvmRegistry::<2>::new();
    let unknown = TsmHandle::new(0x999);
    let mut tvm_fence = FenceState::for_tvm(unknown, 1);
    assert_eq!(
        tvm_fence.begin_tvm_fence(unknown, &registry),
        Err(Error::InvalidParam)
    );
    assert!(!tvm_fence.is_pending());
}

#[test]
fn test_mock_tsm_error_vocabulary() {
    let mut tsm = MockTsm::new();
    let mut driver = OpentsmDriver::new(&mut tsm);
    dispatch::check_properties(&mut driver, 4096).expect("dispatcher properties hold");
    dispatch::check_role_isolation(&mut driver).expect("role isolation holds");
    // MockTsm handlers accept any argument, so its harness opts in explicitly.
    let mock_opts = CheckOptions {
        allow_permissive_success: true,
    };
    errors::check_error_vocabulary_with_options(&mut driver, true, mock_opts)
        .expect("error vocabulary conforms");
    let probes = errors::check_raw_vocabulary_with_options(
        &mut driver,
        errors::RawNotSupported::Allowed,
        mock_opts,
    )
    .expect("raw error vocabulary");
    assert!(probes >= 42 * 3);
    // MockTsm returns NotSupported for optional FIDs, so Forbidden fails.
    assert!(
        errors::check_raw_vocabulary_with_options(
            &mut driver,
            errors::RawNotSupported::Forbidden,
            mock_opts,
        )
        .is_err()
    );
    // Default strict conformance must reject MockTsm's unconditional success.
    assert!(errors::check_error_vocabulary(&mut driver).is_err());
}

#[test]
fn test_get_tsm_info_non_ready_zeroed() {
    let mut tsm = MockTsm::new();
    {
        let mut driver = OpentsmDriver::new(&mut tsm);
        abi::check_get_tsm_info(&mut driver).expect("READY GetTsmInfo check");
    }

    // In Loaded state, GetTsmInfo must zero every field after tsm_state.
    tsm.info.tsm_state = TsmState::Loaded;
    tsm.info.tsm_impl_id = 0xDEAD_BEEF;
    tsm.info.tvm_max_vcpus = 128;
    {
        let mut driver = OpentsmDriver::new(&mut tsm);
        abi::check_get_tsm_info(&mut driver).expect("Loaded GetTsmInfo fields");
        let mut buf = [0xFFu8; 48];
        driver.read_host_memory(MOCK_HOST_BASE, &mut buf).unwrap();
        assert_eq!(&buf[0..4], &(TsmState::Loaded as u32).to_le_bytes());
        assert!(buf[4..].iter().all(|&b| b == 0));
    }
}

#[test]
fn test_get_tsm_info_catches_non_ready_leak() {
    struct LeakyInfoDriver;
    impl TsmDriver for LeakyInfoDriver {
        fn ecall(
            &mut self,
            _eid: u64,
            _a6: u64,
            args: [u64; 6],
            _guest: Option<GuestContext>,
        ) -> DriverOutcome {
            if args[0] & 3 != 0 {
                return DriverOutcome {
                    ret: SbiRet::err(Error::InvalidAddress),
                    action: None,
                };
            }
            if args[1] < 48 {
                return DriverOutcome {
                    ret: SbiRet::err(Error::InvalidParam),
                    action: None,
                };
            }
            DriverOutcome {
                ret: SbiRet::ok(48),
                action: None,
            }
        }

        fn read_host_memory(&mut self, addr: u64, buf: &mut [u8]) -> core::result::Result<(), ()> {
            if addr != 0x1000_0000 || buf.len() != 48 {
                return Err(());
            }
            buf.fill(0);
            buf[0] = TsmState::Loaded as u8;
            buf[40] = 0xAA; // leaked field in a non-READY TSM
            Ok(())
        }
    }
    let err = abi::check_get_tsm_info(&mut LeakyInfoDriver).unwrap_err();
    assert!(err.detail.contains("non-READY"), "{}", err.detail);
}

#[test]
fn test_clamped_driver_error_vocabulary() {
    let mut tsm = MockTsm::new();
    let mut driver = OpentsmDriver::with_policy(&mut tsm, DispatchPolicy::CLAMP_DM1);
    let mock_opts = CheckOptions {
        allow_permissive_success: true,
    };
    errors::check_error_vocabulary_with_options(&mut driver, false, mock_opts)
        .expect("clamped error vocabulary");
}

/// TSM whose handlers accept every request and always return success.
struct YesTsm {
    platform: MockPlatform,
    info: TsmInfo,
}

impl YesTsm {
    fn new() -> Self {
        Self {
            platform: MockPlatform::new(),
            info: TsmInfo::new(
                TsmState::Ready,
                9,
                1,
                TsmCapabilities::MEMORY_ALLOCATION | TsmCapabilities::ATTESTATION_LOCAL,
                1,
                8,
                1,
            ),
        }
    }
}

impl Tsm for YesTsm {
    type Platform = MockPlatform;

    fn info(&self) -> TsmInfo {
        self.info
    }

    fn platform(&mut self) -> &mut Self::Platform {
        &mut self.platform
    }
}

impl CoveHost for YesTsm {
    fn convert_pages(&mut self, _base: HostPhysAddr, _num_pages: u64) -> Result<()> {
        Ok(())
    }

    fn reclaim_pages(&mut self, _base: ConfidentialPhysAddr, _num_pages: u64) -> Result<()> {
        Ok(())
    }

    fn destroy_tvm(&mut self, _tvm: TsmHandle) -> Result<()> {
        Ok(())
    }

    fn run_tvm_vcpu(&mut self, _tvm: TsmHandle, _vcpu: VcpuId) -> Result<u64> {
        Ok(0)
    }
}

impl CoveGuest for YesTsm {
    fn get_attestation_capabilities(
        &mut self,
        _ctx: opentsm::GuestContext,
        _gpa: GuestPhysAddr,
        _size: u64,
    ) -> Result<GuestOutcome> {
        Ok(GuestOutcome::resume(0))
    }

    fn retrieve_secret(
        &mut self,
        _ctx: opentsm::GuestContext,
        _buf: GuestPhysAddr,
        _size: u64,
    ) -> Result<GuestOutcome> {
        Ok(GuestOutcome::resume(0))
    }
}

impl CoveInterrupt for YesTsm {}

#[test]
fn test_always_success_tsm_fails_strict_conformance() {
    let mut tsm = YesTsm::new();
    let mut driver = OpentsmDriver::with_policy(&mut tsm, DispatchPolicy::STRICT_DM1);

    abi::check_get_tsm_info(&mut driver).expect("header and GetTsmInfo are valid");
    dispatch::check_properties(&mut driver, 512).expect("dispatcher properties are valid");
    dispatch::check_role_isolation(&mut driver).expect("role isolation is valid");
    dispatch::check_capability_consistency(&mut driver).expect("capabilities are consistent");
    dispatch::check_capability_converse(&mut driver).expect("capability converse holds");
    errors::check_unknown_fids(&mut driver).expect("unknown FIDs are rejected");

    let err = errors::check_error_vocabulary(&mut driver).unwrap_err();
    assert!(err.detail.contains("accepted malformed input"), "{err}");

    let err =
        errors::check_raw_vocabulary(&mut driver, errors::RawNotSupported::Forbidden).unwrap_err();
    assert!(err.detail.contains("accepted malformed input"), "{err}");

    let mut default_driver = OpentsmDriver::new(&mut tsm);
    assert!(errors::check_error_vocabulary(&mut default_driver).is_err());
}

/// Driver returning `Error::Busy` from `COVH.DestroyTvm`, outside its table.
struct OutOfVocabDriver;

impl TsmDriver for OutOfVocabDriver {
    fn ecall(
        &mut self,
        eid: u64,
        a6: u64,
        _args: [u64; 6],
        _guest: Option<GuestContext>,
    ) -> DriverOutcome {
        let ret = if eid == EXT_COVH && a6 == covh::DESTROY_TVM {
            SbiRet::err(Error::Busy)
        } else {
            SbiRet::err(Error::NotSupported)
        };
        DriverOutcome { ret, action: None }
    }
}

/// Driver returning an unrecognized numeric error code for every call.
struct UnknownCodeDriver;

impl TsmDriver for UnknownCodeDriver {
    fn ecall(
        &mut self,
        _eid: u64,
        _a6: u64,
        _args: [u64; 6],
        _guest: Option<GuestContext>,
    ) -> DriverOutcome {
        DriverOutcome {
            ret: SbiRet {
                error: -99,
                value: 0,
            },
            action: None,
        }
    }
}

#[test]
fn test_golden_replay_rejects_unknown_code() {
    let err = opentsm::conformance::golden::replay_calls(&mut UnknownCodeDriver).unwrap_err();
    assert!(err.detail.contains("unknown error code"), "{}", err.detail);
}

#[test]
fn test_opentsm_driver_translates_domain_and_error_codes() {
    use opentsm::abi::SDID_SHIFT;
    use opentsm::conformance::GuestAction;
    use opentsm::conformance::driver::guest_ctx;

    struct DomainRemapTsm {
        inner: MockTsm,
    }
    impl Tsm for DomainRemapTsm {
        type Platform = MockPlatform;
        fn info(&self) -> TsmInfo {
            self.inner.info
        }
        fn platform(&mut self) -> &mut MockPlatform {
            &mut self.inner.platform
        }
        fn sdid(&self) -> u8 {
            5
        }
        fn error_code(&self, error: Error) -> i64 {
            match error {
                Error::Auth => -42,
                other => other.code(),
            }
        }
    }
    impl CoveHost for DomainRemapTsm {
        fn destroy_tvm(&mut self, _tvm: TsmHandle) -> Result<()> {
            Err(Error::Auth)
        }
    }
    impl CoveGuest for DomainRemapTsm {}
    #[cfg(feature = "covi")]
    impl CoveInterrupt for DomainRemapTsm {}

    let mut tsm = DomainRemapTsm {
        inner: MockTsm::new(),
    };
    let mut driver = OpentsmDriver::new(&mut tsm);
    // Suite calls target SDID 0; the driver maps them to SDID 5 and keeps gates.
    let out = driver.ecall(EXT_COVH, covh::DESTROY_TVM, [0x1000, 0, 0, 0, 0, 0], None);
    assert_eq!(out.ret.error, Error::Auth.code());
    // Suite SDID 1 maps to SDID 4 (!= 5), so the dispatcher's SDID gate holds.
    let wrong_domain = driver.ecall(
        EXT_COVH,
        (1 << SDID_SHIFT) | covh::DESTROY_TVM,
        [0x1000, 0, 0, 0, 0, 0],
        None,
    );
    assert_eq!(wrong_domain.ret.error, Error::InvalidParam.code());
    // A guest-context call with a non-COVG EID is answered locally (role gate).
    let guest_out = driver.ecall(
        EXT_COVH,
        covh::DESTROY_TVM,
        [0x1000, 0, 0, 0, 0, 0],
        Some(guest_ctx(0x1000, 0)),
    );
    assert_eq!(guest_out.ret.error, Error::NotSupported.code());
    assert_eq!(guest_out.action, Some(GuestAction::Resume));
}

#[test]
fn test_raw_vocabulary_out_of_table_error() {
    let err = errors::check_raw_vocabulary(&mut OutOfVocabDriver, errors::RawNotSupported::Allowed)
        .unwrap_err();
    assert!(
        err.detail.contains("sbi_covh_destroy_tvm"),
        "{}",
        err.detail
    );
    assert!(err.detail.contains("Busy"), "{}", err.detail);
}

/// Broken driver that lets a guest execute `COVI`.
struct GuestCoviDriver;

impl TsmDriver for GuestCoviDriver {
    fn ecall(
        &mut self,
        eid: u64,
        _a6: u64,
        _args: [u64; 6],
        _guest: Option<GuestContext>,
    ) -> DriverOutcome {
        let ret = if eid == EXT_COVI {
            SbiRet::unit()
        } else {
            SbiRet::err(Error::NotSupported)
        };
        DriverOutcome { ret, action: None }
    }
}

/// Broken driver that executes `COVG` without a guest context.
struct HostCovgDriver;

impl TsmDriver for HostCovgDriver {
    fn ecall(
        &mut self,
        eid: u64,
        _a6: u64,
        _args: [u64; 6],
        _guest: Option<GuestContext>,
    ) -> DriverOutcome {
        let ret = if eid == EXT_COVG {
            SbiRet::unit()
        } else {
            SbiRet::err(Error::NotSupported)
        };
        DriverOutcome { ret, action: None }
    }
}

#[test]
fn test_role_isolation_cross_role_calls() {
    let err = dispatch::check_role_isolation(&mut GuestCoviDriver).unwrap_err();
    assert!(err.detail.contains("guest context"), "{}", err.detail);
    assert!(dispatch::check_properties(&mut GuestCoviDriver, 256).is_err());

    let err = dispatch::check_role_isolation(&mut HostCovgDriver).unwrap_err();
    assert!(err.detail.contains("COVG"), "{}", err.detail);
}

#[test]
fn test_capability_catches_overclaimed_bits() {
    // MockTsm implements ConvertPages (satisfying MEMORY_ALLOCATION) but not
    // PromoteToTvm, so advertising PROMOTE_TVM must fail.
    let mut tsm = MockTsm::with_capabilities(TsmCapabilities::PROMOTE_TVM);
    let mut driver = OpentsmDriver::new(&mut tsm);
    let err = dispatch::check_capability_consistency(&mut driver).unwrap_err();
    assert!(err.detail.contains("PROMOTE_TVM"));

    // Advertising MEMORY_ALLOCATION while all conversion and demand-paging
    // FIDs return NotSupported must also fail.
    struct NoMemoryDriver;
    impl TsmDriver for NoMemoryDriver {
        fn ecall(
            &mut self,
            _eid: u64,
            _a6: u64,
            _args: [u64; 6],
            _guest: Option<GuestContext>,
        ) -> DriverOutcome {
            DriverOutcome {
                ret: SbiRet::err(Error::NotSupported),
                action: None,
            }
        }

        fn tsm_info(&mut self) -> Option<TsmInfo> {
            Some(MockTsm::with_capabilities(TsmCapabilities::MEMORY_ALLOCATION).info())
        }
    }
    let err = dispatch::check_capability_consistency(&mut NoMemoryDriver).unwrap_err();
    assert!(err.detail.contains("MEMORY_ALLOCATION"));
}

#[test]
fn test_dynamic_only_capability_consistency() {
    // A TSM advertising MEMORY_ALLOCATION with only dynamic page conversion
    // (covh-dynamic without covh-demand-paging) satisfies both directions.
    struct DynamicOnlyDriver;
    impl TsmDriver for DynamicOnlyDriver {
        fn ecall(
            &mut self,
            eid: u64,
            a6: u64,
            _args: [u64; 6],
            _guest: Option<GuestContext>,
        ) -> DriverOutcome {
            let ret = if eid == EXT_COVH && a6 == covh::CONVERT_PAGES {
                SbiRet::unit()
            } else {
                SbiRet::err(Error::NotSupported)
            };
            DriverOutcome { ret, action: None }
        }

        fn tsm_info(&mut self) -> Option<TsmInfo> {
            Some(MockTsm::with_capabilities(TsmCapabilities::MEMORY_ALLOCATION).info())
        }
    }

    let mut driver = DynamicOnlyDriver;
    dispatch::check_capability_consistency(&mut driver)
        .expect("conversion-only MEMORY_ALLOCATION passes forward consistency");
    dispatch::check_capability_converse(&mut driver)
        .expect("conversion-only MEMORY_ALLOCATION passes converse consistency");
}

#[test]
fn test_capability_converse_catches_underclaimed_fids() {
    // A TSM advertising NONE must not succeed on any capability-gated FID;
    // NotSupported and clamped in-table errors are accepted.
    struct LeakyFidDriver {
        ok_eid: u64,
        ok_fid: u64,
        clamped: bool,
    }
    impl TsmDriver for LeakyFidDriver {
        fn ecall(
            &mut self,
            eid: u64,
            a6: u64,
            _args: [u64; 6],
            _guest: Option<GuestContext>,
        ) -> DriverOutcome {
            let ret = if eid == self.ok_eid && a6 == self.ok_fid {
                if self.clamped {
                    // CoVE v0.7 omits FAILED from RetrieveSecret; clamping uses AUTH.
                    let err = if self.ok_fid == covg::RETRIEVE_SECRET {
                        Error::Auth
                    } else {
                        Error::Failed
                    };
                    SbiRet::err(err)
                } else {
                    SbiRet::unit()
                }
            } else {
                SbiRet::err(Error::NotSupported)
            };
            DriverOutcome { ret, action: None }
        }

        fn tsm_info(&mut self) -> Option<TsmInfo> {
            let mut info = MockTsm::with_capabilities(TsmCapabilities::NONE).info();
            info.tsm_state = TsmState::Ready;
            Some(info)
        }
    }

    for (bit, eid, fid) in [
        ("PROMOTE_TVM", EXT_COVH, covh::PROMOTE_TO_TVM),
        ("MEMORY_ALLOCATION", EXT_COVH, covh::CONVERT_PAGES),
        ("MEMORY_ALLOCATION", EXT_COVH, covh::TVM_REMOVE_PAGES),
        ("AIA", EXT_COVI, covi::BIND_AIA_IMSIC),
        ("ATTESTATION_REMOTE", EXT_COVG, covg::GET_EVIDENCE),
        ("Attestation", EXT_COVG, covg::READ_MEASUREMENT),
        ("ATTESTATION_LOCAL", EXT_COVG, covg::RETRIEVE_SECRET),
    ] {
        let mut leaky = LeakyFidDriver {
            ok_eid: eid,
            ok_fid: fid,
            clamped: false,
        };
        let err = dispatch::check_capability_converse(&mut leaky).unwrap_err();
        assert!(err.detail.contains(bit), "{}", err.detail);

        let mut clamped = LeakyFidDriver {
            ok_eid: eid,
            ok_fid: fid,
            clamped: true,
        };
        dispatch::check_capability_converse(&mut clamped)
            .unwrap_or_else(|e| panic!("clamped {bit} error must be accepted: {e}"));
    }
}

#[test]
fn test_omitted_fids_unsupported_probe() {
    let mut tsm = MockTsm::new();
    let mut driver = OpentsmDriver::new(&mut tsm);
    dispatch::check_fids_unsupported(
        &mut driver,
        EXT_COVH,
        &[
            covh::RECLAIM_PAGES,
            covh::ADD_TVM_ZERO_PAGES,
            covh::TVM_REMOVE_PAGES,
        ],
    )
    .expect("unimplemented MockTsm FIDs return NotSupported");
    // COVI FIDs 1..=10 hit the default NotSupported stubs directly (FID 0
    // reads and validates `TvmAiaParams` first when `covi` is compiled in).
    dispatch::check_fids_unsupported(&mut driver, EXT_COVI, &covi::ALL[1..])
        .expect("unimplemented COVI FIDs return NotSupported");
    let err =
        dispatch::check_fids_unsupported(&mut driver, EXT_COVH, &[covh::DESTROY_TVM]).unwrap_err();
    assert!(
        err.detail.contains("instead of NOT_SUPPORTED"),
        "{}",
        err.detail
    );
}

#[test]
fn test_golden_table_vectors_replay() {
    // Golden calls replay against a TSM and reject reserved a6 bits.
    let mut tsm = MockTsm::new();
    let mut driver = OpentsmDriver::new(&mut tsm);
    assert_eq!(
        opentsm::conformance::golden::replay_calls(&mut driver).unwrap(),
        42
    );

    let info_st = opentsm::conformance::golden::GOLDEN_STRUCTS
        .iter()
        .find(|s| s.name == "tsm_info")
        .unwrap();
    assert_eq!(info_st.size, core::mem::size_of::<TsmInfo>());
    assert_eq!(info_st.fields[0].name, "tsm_state");
    assert_eq!(info_st.fields[0].offset, 0);
}

/// Checks that golden vectors pin down the argument order of `PromoteToTvm`.
#[test]
fn test_golden_vectors_swapped_args() {
    let promote = opentsm::conformance::golden::GOLDEN_CALLS
        .iter()
        .find(|c| c.name == "sbi_covh_promote_to_tvm")
        .unwrap();
    let CoveCallSet::Host(CoveHostCall::PromoteToTvm {
        fdt_addr,
        tap_addr,
        entry_sepc,
        tvm_identity_addr,
    }) = decode_with_sdid(EXT_COVH, promote.a6, promote.args, 0).unwrap()
    else {
        panic!("wrong variant")
    };
    // Spec order: (fdt_addr, tap_addr, entry_sepc, tvm_identity_addr).
    assert_eq!(fdt_addr, GuestPhysAddr::new(promote.args[0]));
    assert_eq!(tap_addr, GuestPhysAddr::new(promote.args[1]));
    assert_eq!(entry_sepc, promote.args[2]);
    assert_eq!(tvm_identity_addr, HostPhysAddr::new(promote.args[3]));
    assert_ne!(promote.args[0], promote.args[1]);
}

/// Checks that `check_page_machine` rejects a fence from a different TVM.
#[test]
fn test_page_machine_oracle_tvm_fence_bug() {
    use opentsm_self_checks::OpentsmPageMachine;

    // Owner=3 ConfidentialBlocked (0x34), Remove by requester=3 with a fence
    // for TVM 15 must give WrongFenceDomain.
    assert_eq!(
        reference_transition(0x34, PageOp::Remove, 3, EvidenceScope::Tvm(15)),
        Err(PageError::WrongFenceDomain)
    );
    assert_eq!(
        OpentsmPageMachine.transition(0x34, PageOp::Remove, 3, EvidenceScope::Tvm(15)),
        Err(PageError::WrongFenceDomain)
    );
    assert_eq!(
        OpentsmPageMachine.transition(0x34, PageOp::Remove, 3, EvidenceScope::Tvm(3)),
        Ok(0x08)
    );

    struct ScopeOnlyBugMachine;
    impl PageMachine for ScopeOnlyBugMachine {
        fn transition(
            &mut self,
            meta: u8,
            op: PageOp,
            requester: u8,
            evidence: EvidenceScope,
        ) -> core::result::Result<u8, PageError> {
            let res = reference_transition(meta, op, requester, evidence);
            // Bug: accept any per-TVM fence, even for another TVM.
            if matches!(op, PageOp::Remove | PageOp::ReleaseTvm)
                && res == Err(PageError::WrongFenceDomain)
                && matches!(evidence, EvidenceScope::Tvm(_))
            {
                let st = meta & 0xF;
                let to_host = st == 5 || st == 7;
                return Ok(if to_host { 0x00 } else { 0x08 });
            }
            res
        }
    }
    let err = check_page_machine(&mut ScopeOnlyBugMachine).unwrap_err();
    assert!(err.detail.contains("WrongFenceDomain"), "{err:?}");
}

/// Driver returning an unrecognized raw integer for every malformed probe.
struct UnknownRawErrorDriver(i64);

impl TsmDriver for UnknownRawErrorDriver {
    fn ecall(
        &mut self,
        eid: u64,
        a6: u64,
        _args: [u64; 6],
        _guest: Option<GuestContext>,
    ) -> DriverOutcome {
        // RetrieveSecret omits FAILED in CoVE v0.7; every other FID gets
        // the unknown integer, which decodes to Error::Failed.
        let error = if eid == EXT_COVG && a6 == covg::RETRIEVE_SECRET {
            Error::Auth.code()
        } else {
            self.0
        };
        DriverOutcome {
            ret: SbiRet { error, value: 0 },
            action: None,
        }
    }
}

#[test]
fn test_vocabulary_rejects_unknown_raw_errors() {
    for code in [-100i64, 1, i64::MIN] {
        let mut driver = UnknownRawErrorDriver(code);
        let err = errors::check_error_vocabulary(&mut driver).unwrap_err();
        assert!(err.detail.contains("not a known SBI error code"), "{err}");
        for policy in [
            errors::RawNotSupported::Allowed,
            errors::RawNotSupported::Forbidden,
        ] {
            let err = errors::check_raw_vocabulary(&mut driver, policy).unwrap_err();
            assert!(err.detail.contains("not a known SBI error code"), "{err}");
        }
    }
}

#[test]
fn test_unknown_fids_reject_unrecognized_raw_errors() {
    for code in [-100i64, 1, i64::MIN] {
        let mut driver = UnknownRawErrorDriver(code);
        assert!(
            errors::check_unknown_fids(&mut driver).is_err(),
            "code={code}"
        );
        let mut driver = UnknownRawErrorDriver(code);
        assert!(
            errors::check_unknown_fids_with_options(
                &mut driver,
                CheckOptions {
                    allow_permissive_success: true,
                },
            )
            .is_err(),
            "permissive code={code}"
        );
    }
}

#[test]
fn test_remote_only_capabilities_allow_measurement_fids() {
    struct RemoteOnlyDriver;
    impl TsmDriver for RemoteOnlyDriver {
        fn ecall(
            &mut self,
            eid: u64,
            a6: u64,
            _args: [u64; 6],
            _guest: Option<GuestContext>,
        ) -> DriverOutcome {
            let ret = if eid == EXT_COVG
                && matches!(
                    a6,
                    covg::GET_ATTESTATION_CAPABILITIES
                        | covg::EXTEND_MEASUREMENT
                        | covg::READ_MEASUREMENT
                        | covg::GET_EVIDENCE
                ) {
                SbiRet::unit()
            } else {
                SbiRet::err(Error::NotSupported)
            };
            DriverOutcome { ret, action: None }
        }

        fn tsm_info(&mut self) -> Option<TsmInfo> {
            let mut info = MockTsm::with_capabilities(TsmCapabilities::ATTESTATION_REMOTE).info();
            info.tsm_state = TsmState::Ready;
            Some(info)
        }
    }
    let mut driver = RemoteOnlyDriver;
    dispatch::check_capability_consistency(&mut driver).expect("remote forward");
    dispatch::check_capability_converse(&mut driver).expect("remote converse");
}

/// Self-checks running the conformance suite against `opentsm` itself.
mod opentsm_self_checks {
    use opentsm::FenceEvidence;
    use opentsm::abi::spec::verify_call_arg_positions;
    use opentsm::abi::{
        AttestationCapabilities, ConfidentialPhysAddr, CoveCall, CoveCallSet, CoveHostCall,
        EXT_COVG, EXT_COVI, GuestPhysAddr, HashAlgorithm, MeasurementRegisterDescriptor,
        MeasurementType, TsmCapabilities, TsmHandle, TsmInfo, TsmShmemScratch, TsmState,
        TvmAiaParams, TvmCreateParams, decode_with_sdid,
    };
    use opentsm::conformance::golden::{GOLDEN_CALLS, GOLDEN_STRUCTS};
    use opentsm::conformance::pages::{
        EvidenceScope, PageError, PageMachine, PageOp, check_page_machine,
    };
    use opentsm::conformance::{ConformanceError, ConformanceResult};

    fn fail(detail: impl Into<String>) -> ConformanceError {
        ConformanceError::new("abi", detail)
    }

    /// Runs all ABI conformance checks: call vectors, argument positions,
    /// structure layouts, and zero padding.
    pub fn abi_check_all() -> ConformanceResult {
        check_golden_calls()?;
        check_struct_layouts_and_bytes()?;
        Ok(())
    }

    /// Checks all 42 TSM function decoders against golden register vectors and
    /// named-field positions.
    fn check_golden_calls() -> ConformanceResult {
        if GOLDEN_CALLS.len() != 42 {
            return Err(fail(format!(
                "expected 42 golden call vectors, got {}",
                GOLDEN_CALLS.len()
            )));
        }

        for vector in GOLDEN_CALLS {
            let decoded = match decode_with_sdid(vector.eid, vector.a6, vector.args, 0) {
                Ok(call) => call,
                Err(e) => {
                    return Err(fail(format!(
                        "{} (FID {:#x}) decode failed: {e}",
                        vector.name, vector.a6
                    )));
                }
            };
            let (eid, fid, encoded) = match decoded {
                CoveCallSet::Host(call) => (CoveHostCall::EID, call.fid(), call.to_args()),
                CoveCallSet::Guest(call) => (EXT_COVG, call.fid(), call.to_args()),
                CoveCallSet::Interrupt(call) => (EXT_COVI, call.fid(), call.to_args()),
            };
            if eid != vector.eid || fid != vector.a6 {
                return Err(fail(format!(
                    "{} decoded to wrong (eid={eid:#x}, fid={fid})",
                    vector.name
                )));
            }
            if encoded != vector.args {
                return Err(fail(format!(
                    "{} register mismatch: expected {:x?}, got {:x?}",
                    vector.name, vector.args, encoded
                )));
            }
        }

        // Named-field destructuring checks generated from the spec C prototypes.
        if let Err(name) = verify_call_arg_positions() {
            return Err(fail(format!("{name} argument order mismatch")));
        }
        Ok(())
    }

    /// Checks `SIZE`, field offsets, encoded field bytes, and zero padding of
    /// each fixed-layout structure against the spec manifest.
    fn check_struct_layouts_and_bytes() -> ConformanceResult {
        for st in GOLDEN_STRUCTS {
            match st.name {
                "tsm_info" => {
                    let value = TsmInfo::new(
                        TsmState::Ready,
                        0x0403_0201,
                        0x0807_0605,
                        TsmCapabilities::from_bits(0x1817_1615_1413_1211),
                        0x2827_2625_2423_2221,
                        0x3837_3635_3433_3231,
                        0x4847_4645_4443_4241,
                    );
                    let bytes = value.encode();
                    check_bytes(
                        st,
                        &bytes,
                        &[
                            ("tsm_state", &[2, 0, 0, 0]),
                            ("tsm_impl_id", &[1, 2, 3, 4]),
                            ("tsm_version", &[5, 6, 7, 8]),
                            (
                                "tsm_capabilities",
                                &[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18],
                            ),
                            (
                                "tvm_state_pages",
                                &[0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28],
                            ),
                            (
                                "tvm_max_vcpus",
                                &[0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38],
                            ),
                            (
                                "tvm_vcpu_state_pages",
                                &[0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48],
                            ),
                        ],
                    )?;
                }
                "tvm_create_params" => {
                    let value = TvmCreateParams::new(
                        ConfidentialPhysAddr::new(0x0807_0605_0403_0201),
                        ConfidentialPhysAddr::new(0x1817_1615_1413_1211),
                    );
                    let bytes = value.encode();
                    check_bytes(
                        st,
                        &bytes,
                        &[
                            ("tvm_page_directory_addr", &[1, 2, 3, 4, 5, 6, 7, 8]),
                            (
                                "tvm_state_addr",
                                &[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18],
                            ),
                        ],
                    )?;
                }
                "tvm_aia_params" => {
                    let value = TvmAiaParams::new(
                        GuestPhysAddr::new(0x0807_0605_0403_0201),
                        0x0C0B_0A09,
                        0x100F_0E0D,
                        0x1413_1211,
                        0x1817_1615,
                        0x1C1B_1A19,
                    );
                    let bytes = value.encode();
                    check_bytes(
                        st,
                        &bytes,
                        &[
                            ("imsic_base_addr", &[1, 2, 3, 4, 5, 6, 7, 8]),
                            ("group_index_bits", &[9, 10, 11, 12]),
                            ("group_index_shift", &[13, 14, 15, 16]),
                            ("hart_index_bits", &[17, 18, 19, 20]),
                            ("guest_index_bits", &[21, 22, 23, 24]),
                            ("guests_per_hart", &[25, 26, 27, 28]),
                        ],
                    )?;
                }
                "tsm_shmem_scratch" => {
                    let mut value = TsmShmemScratch::new();
                    for reg in 0..32 {
                        assert!(value.set_gpr(reg, 0x0102_0304_0506_0700 + reg as u64));
                    }
                    let bytes = value.encode();
                    if bytes.len() != st.size {
                        return Err(fail("tsm_shmem_scratch size mismatch"));
                    }
                    check_zero_padding(st, &bytes)?;
                    let first = u64::from_ne_bytes(bytes[0..8].try_into().unwrap());
                    let last = u64::from_ne_bytes(bytes[248..256].try_into().unwrap());
                    if first != 0x0102_0304_0506_0700 || last != 0x0102_0304_0506_071F {
                        return Err(fail("tsm_shmem_scratch guest_gprs byte order mismatch"));
                    }
                }
                "MeasurementRegisterDescriptor" => {
                    let value = MeasurementRegisterDescriptor::new(
                        HashAlgorithm::Sha3_512,
                        MeasurementType::Runtime,
                        0xAB,
                    );
                    let bytes = value.encode();
                    check_bytes(
                        st,
                        &bytes,
                        &[
                            ("hash_algorithm", &[3, 0, 0, 0]),
                            ("measurement_type", &[1, 0, 0, 0]),
                            ("tcg_pcr_index", &[0xAB]),
                        ],
                    )?;
                }
                "AttestationCapabilities" => {
                    let mut value = AttestationCapabilities::new(
                        0x0807_0605_0403_0201,
                        HashAlgorithm::Sha512,
                        0x100F_0E0D,
                        8,
                        18,
                    );
                    // Distinct byte patterns pin each header field's offset.
                    value.initial_measurements = 0x11;
                    value.runtime_measurements = 0x12;
                    for (i, reg) in value.msmt_regs.iter_mut().enumerate() {
                        *reg = MeasurementRegisterDescriptor::new(
                            HashAlgorithm::Sha384,
                            MeasurementType::Initial,
                            i as u8,
                        );
                    }
                    let bytes = value.encode();
                    check_bytes(
                        st,
                        &bytes,
                        &[
                            ("tcb_svn", &[1, 2, 3, 4, 5, 6, 7, 8]),
                            ("hash_algorithm", &[1, 0, 0, 0]),
                            ("certificate_formats", &[13, 14, 15, 16]),
                            ("initial_measurements", &[0x11]),
                            ("runtime_measurements", &[0x12]),
                        ],
                    )?;
                    let Some(reg_field) = st.fields.iter().find(|f| f.name == "msmt_regs") else {
                        return Err(fail("manifest missing msmt_regs"));
                    };
                    let reg_off = reg_field.offset;
                    for i in 0..26usize {
                        let base = reg_off + i * 12;
                        if bytes[base + 8] != i as u8 || bytes[base + 9..base + 12] != [0, 0, 0] {
                            return Err(fail(format!("msmt_regs[{i}] layout/padding mismatch")));
                        }
                    }
                }
                "nacl_shmem" => {
                    use opentsm::abi::nacl::*;
                    if NACL_SHMEM_SIZE != st.size
                        || NACL_SCRATCH_OFFSET != 0
                        || NACL_CSRS_OFFSET != 4096
                    {
                        return Err(fail("nacl_shmem layout mismatch"));
                    }
                }
                other => return Err(fail(format!("unknown golden struct {other}"))),
            }
        }
        Ok(())
    }

    fn check_bytes(
        st: &opentsm::conformance::golden::GoldenStruct,
        actual: &[u8],
        expected_fields: &[(&str, &[u8])],
    ) -> ConformanceResult {
        if actual.len() != st.size {
            return Err(fail(format!(
                "{} encoded size {} != manifest {}",
                st.name,
                actual.len(),
                st.size
            )));
        }
        for (name, expected) in expected_fields {
            let Some(field) = st.fields.iter().find(|f| f.name == *name) else {
                return Err(fail(format!("manifest missing {}.{name}", st.name)));
            };
            let actual_slice = &actual[field.offset..field.offset + expected.len()];
            if actual_slice != *expected {
                return Err(fail(format!(
                    "{}.{} offset {}: expected {:02x?}, got {:02x?}",
                    st.name, name, field.offset, expected, actual_slice
                )));
            }
        }
        check_zero_padding(st, actual)
    }

    fn check_zero_padding(
        st: &opentsm::conformance::golden::GoldenStruct,
        actual: &[u8],
    ) -> ConformanceResult {
        for &(offset, len) in st.padding {
            if actual[offset..offset + len].iter().any(|&b| b != 0) {
                return Err(fail(format!(
                    "{} padding [{}, {}) is not zero",
                    st.name,
                    offset,
                    offset + len
                )));
            }
        }
        Ok(())
    }

    /// Adapter exposing `opentsm::pages::transition` as a [`PageMachine`].
    #[derive(Default)]
    pub struct OpentsmPageMachine;

    impl OpentsmPageMachine {
        fn evidence(scope: EvidenceScope) -> Option<FenceEvidence> {
            use opentsm::{FenceState, HartMask};

            let mut fence = match scope {
                EvidenceScope::None => return None,
                EvidenceScope::Global => FenceState::new(),
                EvidenceScope::Tvm(tvm) => FenceState::for_tvm(TsmHandle::new(tvm), 1),
            };
            let ticket = fence.begin_conversion();
            let tok = fence.begin_with(HartMask::from_bits(0b11)).unwrap();
            assert!(fence.ack(tok, 0).unwrap().is_none());
            let proof = fence.ack(tok, 1).unwrap().unwrap();
            Some(FenceEvidence::new(ticket, proof).unwrap())
        }
    }

    impl PageMachine for OpentsmPageMachine {
        fn transition(
            &mut self,
            meta: u8,
            op: PageOp,
            requester: u8,
            evidence: EvidenceScope,
        ) -> Result<u8, PageError> {
            use opentsm::{PageMeta, PageOp as InnerOp, PageOwner, TransitionError};

            let op = match op {
                PageOp::Convert => InnerOp::Convert,
                PageOp::CompleteConversion => InnerOp::CompleteConversion,
                PageOp::AddZero => InnerOp::AddZero,
                PageOp::AddMeasured => InnerOp::AddMeasured,
                PageOp::AddPageTable => InnerOp::AddPageTable,
                PageOp::AddShared => InnerOp::AddShared,
                PageOp::Block => InnerOp::Block,
                PageOp::Unblock => InnerOp::Unblock,
                PageOp::Remove => InnerOp::Remove,
                PageOp::Reclaim => InnerOp::Reclaim,
                PageOp::AddTvmState => InnerOp::AddTvmState,
                PageOp::AddVcpuState => InnerOp::AddVcpuState,
                PageOp::ReleaseTvm => InnerOp::ReleaseTvm,
                PageOp::Scrub => InnerOp::Scrub,
            };
            let res = opentsm::transition(
                PageMeta::from_byte(meta),
                op,
                PageOwner::from_raw(requester),
                Self::evidence(evidence),
                &opentsm::GuestIdOwnerMap::handle_for,
            );
            match res {
                Ok(meta) => Ok(meta.to_byte()),
                Err(TransitionError::WrongState) => Err(PageError::WrongState),
                Err(TransitionError::WrongOwner) => Err(PageError::WrongOwner),
                Err(TransitionError::Corrupted) => Err(PageError::Corrupted),
                Err(TransitionError::NotFenced) => Err(PageError::NotFenced),
                Err(TransitionError::WrongFenceDomain) => Err(PageError::WrongFenceDomain),
                Err(other) => panic!("unexpected PageMachine error: {other:?}"),
            }
        }
    }

    /// Runs [`check_page_machine`] against `opentsm::pages::transition`.
    pub fn page_check_exhaustive() -> ConformanceResult<usize> {
        check_page_machine(&mut OpentsmPageMachine)
    }

    mod opentsm_adapter {
        use opentsm::abi::{Error, TsmHandle};
        use opentsm::{
            ConversionTicket, FenceDomain, FenceEvidence, FenceProof, FenceState, FenceToken,
            HartMask, PageOwner, TvmState,
        };

        use opentsm::conformance::fence::{FenceDomainId, FenceError, FenceModel};

        struct RunSet(Option<u64>);

        impl TvmState for RunSet {
            fn handle_for(&self, _owner: PageOwner) -> Option<TsmHandle> {
                None
            }
            fn is_destroying(&self, _tvm: TsmHandle) -> bool {
                false
            }
            fn is_finalized(&self, _tvm: TsmHandle) -> bool {
                false
            }
            fn running_harts(&self, _tvm: TsmHandle) -> Option<HartMask> {
                self.0.map(HartMask::from_bits)
            }
            fn fence_state(&self, _tvm: TsmHandle) -> Option<&FenceState> {
                None
            }
            fn global_fence(&self) -> Option<&FenceState> {
                None
            }
            fn online_harts(&self) -> Option<HartMask> {
                None
            }
        }

        fn map_err(e: Error) -> FenceError {
            match e {
                Error::AlreadyStarted => FenceError::AlreadyStarted,
                Error::InvalidState => FenceError::InvalidState,
                Error::InvalidParam => FenceError::InvalidParam,
                _ => FenceError::Other,
            }
        }

        fn to_inner(domain: FenceDomainId) -> FenceDomain {
            match domain {
                FenceDomainId::Global => FenceDomain::Global,
                FenceDomainId::Tvm(tvm) => FenceDomain::Tvm(TsmHandle::new(tvm)),
            }
        }

        /// Adapter exposing `opentsm::fence::FenceState` as a [`FenceModel`].
        pub struct OpentsmFenceModel {
            global: FenceState,
            tvms: Vec<(u64, FenceState)>,
            tickets: Vec<(FenceDomainId, u64, ConversionTicket)>,
            proofs: Vec<(FenceDomainId, u64, FenceProof)>,
        }

        impl Default for OpentsmFenceModel {
            fn default() -> Self {
                Self::new()
            }
        }

        impl OpentsmFenceModel {
            /// Creates an adapter with a global fence and no registered TVMs.
            pub fn new() -> Self {
                Self {
                    global: FenceState::new(),
                    tvms: Vec::new(),
                    tickets: Vec::new(),
                    proofs: Vec::new(),
                }
            }

            fn state_mut(&mut self, domain: FenceDomainId) -> &mut FenceState {
                match domain {
                    FenceDomainId::Global => &mut self.global,
                    FenceDomainId::Tvm(tvm) => {
                        if let Some(idx) = self.tvms.iter().position(|(h, _)| *h == tvm) {
                            return &mut self.tvms[idx].1;
                        }
                        self.tvms
                            .push((tvm, FenceState::for_tvm(TsmHandle::new(tvm), 1)));
                        &mut self.tvms.last_mut().expect("just pushed").1
                    }
                }
            }

            fn state(&self, domain: FenceDomainId) -> Option<&FenceState> {
                match domain {
                    FenceDomainId::Global => Some(&self.global),
                    FenceDomainId::Tvm(tvm) => {
                        self.tvms.iter().find(|(h, _)| *h == tvm).map(|(_, s)| s)
                    }
                }
            }
        }

        impl FenceModel for OpentsmFenceModel {
            fn begin_conversion(&mut self, domain: FenceDomainId) -> u64 {
                let ticket = self.state_mut(domain).begin_conversion();
                let epoch = ticket.epoch();
                self.tickets.push((domain, epoch, ticket));
                epoch
            }

            fn begin_global(&mut self, mask: u64) -> Result<u64, FenceError> {
                self.global
                    .begin_with(HartMask::from_bits(mask))
                    .map(|t| t.generation())
                    .map_err(map_err)
            }

            fn begin_tvm(
                &mut self,
                tvm: u64,
                running_harts: Option<u64>,
            ) -> Result<Option<u64>, FenceError> {
                let handle = TsmHandle::new(tvm);
                let res = self
                    .state_mut(FenceDomainId::Tvm(tvm))
                    .begin_tvm_fence(handle, &RunSet(running_harts))
                    .map_err(map_err)?;
                if let Some(proof) = res {
                    let proof_gen = proof.generation();
                    self.proofs
                        .push((FenceDomainId::Tvm(tvm), proof_gen, proof));
                    Ok(Some(proof_gen))
                } else {
                    Ok(None)
                }
            }

            fn ack(
                &mut self,
                domain: FenceDomainId,
                token: u64,
                hart: u32,
            ) -> Result<Option<u64>, FenceError> {
                let res = self
                    .state_mut(domain)
                    .ack(FenceToken::from_generation(token), hart)
                    .map_err(map_err)?;
                if let Some(proof) = res {
                    let proof_gen = proof.generation();
                    self.proofs.push((domain, proof_gen, proof));
                    Ok(Some(proof_gen))
                } else {
                    Ok(None)
                }
            }

            fn verify_evidence(
                &mut self,
                ticket_domain: FenceDomainId,
                ticket_epoch: u64,
                proof_domain: FenceDomainId,
                proof_generation: u64,
            ) -> Result<(), FenceError> {
                let Some(&(_, _, ticket)) = self
                    .tickets
                    .iter()
                    .rev()
                    .find(|(d, e, _)| *d == ticket_domain && *e == ticket_epoch)
                else {
                    return Err(FenceError::InvalidEvidence);
                };
                let Some(&(_, _, proof)) = self
                    .proofs
                    .iter()
                    .rev()
                    .find(|(d, g, _)| *d == proof_domain && *g == proof_generation)
                else {
                    return Err(FenceError::InvalidEvidence);
                };
                if ticket.domain() != to_inner(ticket_domain)
                    || proof.domain() != to_inner(proof_domain)
                {
                    return Err(FenceError::InvalidEvidence);
                }
                match FenceEvidence::new(ticket, proof) {
                    Ok(_) => Ok(()),
                    Err(_) => Err(FenceError::InvalidEvidence),
                }
            }

            fn is_pending(&self, domain: FenceDomainId) -> bool {
                match self.state(domain) {
                    Some(s) => s.is_pending(),
                    None => false,
                }
            }

            fn remaining(&self, domain: FenceDomainId) -> u32 {
                match self.state(domain) {
                    Some(s) => s.remaining(),
                    None => 0,
                }
            }

            fn generation(&self, domain: FenceDomainId) -> u64 {
                match self.state(domain) {
                    Some(s) => s.generation(),
                    None => 0,
                }
            }
        }
    }

    pub use opentsm_adapter::OpentsmFenceModel;

    /// Runs [`check_fence_sequences`] against `opentsm::fence::FenceState`.
    pub fn fence_check_sequences(steps: usize) -> ConformanceResult<usize> {
        opentsm::conformance::fence::check_fence_sequences(&mut OpentsmFenceModel::new(), steps)
    }
}
