//! Run `opentsm::conformance` against a foreign TSM implementing only
//! `TsmDriver`, `PageMachine`, and `FenceModel`, with no `opentsm` framework types.

#![forbid(unsafe_code)]

use external_tsm_conformance::{ForeignFenceModel, ForeignPageMachine};
use opentsm::abi::{
    CallHeader, EXT_COVG, EXT_COVH, EXT_COVI, Error, SbiRet, TsmCapabilities, TsmHandle, TsmInfo,
    TsmState, covg, covh,
};
use opentsm::conformance::golden::{GOLDEN_STRUCTS, replay_calls};
use opentsm::conformance::{
    DriverOutcome, GuestAction, GuestContext, TsmDriver, abi, dispatch, errors, fence, pages,
};

const HOST_BASE: u64 = 0x1000_0000;
const HOST_SIZE: usize = 4096;
const MOCK_TVM: u64 = 0x1001;

struct ForeignMockTsm {
    info: TsmInfo,
    host_mem: [u8; HOST_SIZE],
    global_fence_pending: bool,
    // Switches to inject bugs for negative tests.
    allow_guest_covi: bool,
    out_of_vocab_destroy: bool,
}

impl ForeignMockTsm {
    fn new() -> Self {
        Self {
            info: TsmInfo::new(
                TsmState::Ready,
                0x4652_474E, // "FRGN"
                0x0001_0000,
                TsmCapabilities::NONE,
                4,
                16,
                1,
            ),
            host_mem: [0; HOST_SIZE],
            global_fence_pending: false,
            allow_guest_covi: false,
            out_of_vocab_destroy: false,
        }
    }

    fn host_offset(&self, addr: u64, len: usize) -> Result<usize, Error> {
        let offset = addr.checked_sub(HOST_BASE).ok_or(Error::InvalidAddress)? as usize;
        if offset.checked_add(len).is_none_or(|end| end > HOST_SIZE) {
            return Err(Error::InvalidAddress);
        }
        Ok(offset)
    }

    fn get_tsm_info(&mut self, dest: u64, len: u64) -> SbiRet {
        if dest & 3 != 0 {
            return SbiRet::err(Error::InvalidAddress);
        }
        let mut info = self.info;
        if info.tsm_state != TsmState::Ready {
            info = TsmInfo {
                tsm_state: info.tsm_state,
                ..TsmInfo::default()
            };
        }
        let bytes = info.encode();
        if len < bytes.len() as u64 {
            return SbiRet::err(Error::InvalidParam);
        }
        let Ok(off) = self.host_offset(dest, bytes.len()) else {
            return SbiRet::err(Error::InvalidAddress);
        };
        self.host_mem[off..off + bytes.len()].copy_from_slice(&bytes);
        SbiRet::ok(bytes.len() as u64)
    }
}

impl TsmDriver for ForeignMockTsm {
    fn ecall(
        &mut self,
        eid: u64,
        a6: u64,
        args: [u64; 6],
        guest: Option<GuestContext>,
    ) -> DriverOutcome {
        let mut action = None;
        let ret = (|| {
            let Ok(header) = CallHeader::parse(a6) else {
                return SbiRet::err(Error::InvalidParam);
            };
            if header.sdid != 0 {
                return SbiRet::err(Error::InvalidParam);
            }
            if guest.is_some() && eid != EXT_COVG {
                if self.allow_guest_covi && eid == EXT_COVI {
                    return SbiRet::unit();
                }
                return SbiRet::err(Error::NotSupported);
            }
            if eid == EXT_COVG {
                if guest.is_none() {
                    action = Some(GuestAction::Resume);
                    return SbiRet::err(Error::InvalidState);
                }
                action = Some(GuestAction::Resume);
            }

            match (eid, header.fid as u64) {
                (EXT_COVH, covh::GET_TSM_INFO) => self.get_tsm_info(args[0], args[1]),
                (EXT_COVH, covh::CONVERT_PAGES) => {
                    if args[0] & 0xFFF != 0 || args[1] == 0 || args[1] > 1024 {
                        SbiRet::err(Error::InvalidParam)
                    } else {
                        SbiRet::unit()
                    }
                }
                (EXT_COVH, covh::GLOBAL_FENCE) => {
                    if self.global_fence_pending {
                        SbiRet::err(Error::AlreadyStarted)
                    } else {
                        self.global_fence_pending = true;
                        SbiRet::unit()
                    }
                }
                (EXT_COVH, covh::LOCAL_FENCE) => {
                    self.global_fence_pending = false;
                    SbiRet::unit()
                }
                (EXT_COVH, covh::DESTROY_TVM) => {
                    if self.out_of_vocab_destroy {
                        // Injected bug: DestroyTvm only allows SUCCESS,
                        // INVALID_PARAM, FAILED.
                        SbiRet::err(Error::Busy)
                    } else if args[0] == MOCK_TVM {
                        SbiRet::unit()
                    } else {
                        SbiRet::err(Error::InvalidParam)
                    }
                }
                (EXT_COVG, covg::ALLOW_EXTERNAL_INTERRUPT | covg::DENY_EXTERNAL_INTERRUPT) => {
                    let known_guest = guest.is_some_and(|g| g.tvm == TsmHandle::new(MOCK_TVM));
                    if known_guest && (args[0] <= 31 || args[0] == u64::MAX) {
                        SbiRet::unit()
                    } else {
                        SbiRet::err(Error::InvalidParam)
                    }
                }
                _ => SbiRet::err(Error::NotSupported),
            }
        })();
        DriverOutcome { ret, action }
    }

    fn read_host_memory(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), ()> {
        let off = self.host_offset(addr, buf.len()).map_err(|_| ())?;
        buf.copy_from_slice(&self.host_mem[off..off + buf.len()]);
        Ok(())
    }

    fn tsm_info(&mut self) -> Option<TsmInfo> {
        Some(self.info)
    }
}

#[test]
fn test_foreign_tsm_dispatch_and_golden() {
    // Foreign TSM passes dispatch, ABI, and golden checks.
    let mut tsm = ForeignMockTsm::new();

    dispatch::check_properties(&mut tsm, 2048).expect("dispatcher properties hold");
    dispatch::check_role_isolation(&mut tsm).expect("role isolation holds");
    let probes = errors::check_raw_vocabulary(&mut tsm, errors::RawNotSupported::Allowed)
        .expect("raw error vocabulary");
    assert!(probes >= 42 * 3);
    errors::check_error_vocabulary(&mut tsm).expect("error vocabulary");
    abi::check_get_tsm_info(&mut tsm).expect("GetTsmInfo contract holds");

    let replayed = replay_calls(&mut tsm).expect("golden call replay");
    assert_eq!(replayed, 42);

    let tsm_info = GOLDEN_STRUCTS
        .iter()
        .find(|s| s.name == "tsm_info")
        .expect("tsm_info golden layout");
    assert_eq!(tsm_info.size, core::mem::size_of::<TsmInfo>());
    assert_eq!(tsm_info.fields[0].name, "tsm_state");
    assert_eq!(tsm_info.fields[0].offset, 0);
}

#[test]
fn test_foreign_page_and_fence_machines() {
    let checked = pages::check_page_machine(&mut ForeignPageMachine::new())
        .expect("foreign PageMachine oracle");
    assert_eq!(checked, 256 * 16 * 14 * 7);

    let steps = fence::check_fence_sequences(&mut ForeignFenceModel::new(), 16_384)
        .expect("foreign FenceModel invariants");
    assert_eq!(steps, 16_384);
}

#[test]
fn test_non_ready_foreign_tsm_info_zeroed() {
    let mut tsm = ForeignMockTsm::new();
    tsm.info.tsm_state = TsmState::Loaded;
    tsm.info.tsm_capabilities = TsmCapabilities::AIA;
    tsm.info.tvm_max_vcpus = 256;

    abi::check_get_tsm_info(&mut tsm).expect("non-READY GetTsmInfo fields");
    assert_eq!(
        &tsm.host_mem[0..4],
        &(TsmState::Loaded as u32).to_le_bytes()
    );
    assert!(tsm.host_mem[4..48].iter().all(|&b| b == 0));
}

#[test]
fn test_bad_vocabulary_is_caught() {
    let mut tsm = ForeignMockTsm::new();
    tsm.out_of_vocab_destroy = true;
    let err = errors::check_raw_vocabulary(&mut tsm, errors::RawNotSupported::Allowed)
        .expect_err("Busy raw vocabulary check");
    assert!(
        err.detail.contains("sbi_covh_destroy_tvm"),
        "{}",
        err.detail
    );
    assert!(err.detail.contains("Busy"), "{}", err.detail);
}

#[test]
fn test_broken_role_isolation_is_caught() {
    let mut tsm = ForeignMockTsm::new();
    tsm.allow_guest_covi = true;
    let err = dispatch::check_role_isolation(&mut tsm).expect_err("guest COVI role isolation");
    assert!(err.detail.contains("guest context"), "{}", err.detail);
    assert!(dispatch::check_properties(&mut tsm, 256).is_err());
}

#[test]
fn test_oracle_foreign_tvm_fence_bug() {
    // The page machine check catches a foreign cross-TVM fence bug.
    use opentsm::conformance::pages::{
        EvidenceScope, PageError, PageMachine, PageOp, check_page_machine, reference_transition,
    };

    struct ForeignCrossTvmBug;
    impl PageMachine for ForeignCrossTvmBug {
        fn transition(
            &mut self,
            meta: u8,
            op: PageOp,
            requester: u8,
            evidence: EvidenceScope,
        ) -> Result<u8, PageError> {
            let res = reference_transition(meta, op, requester, evidence);
            if res == Err(PageError::WrongFenceDomain) {
                let st = meta & 0xF;
                return Ok(if st == 3 || st == 4 || st == 6 {
                    0x02
                } else {
                    0x00
                });
            }
            res
        }
    }
    assert!(check_page_machine(&mut ForeignCrossTvmBug).is_err());
}

/// Foreign driver that answers success to every COVH and COVG call.
struct ForeignYesTsm;

impl TsmDriver for ForeignYesTsm {
    fn ecall(
        &mut self,
        eid: u64,
        a6: u64,
        _args: [u64; 6],
        guest: Option<GuestContext>,
    ) -> DriverOutcome {
        let ok = matches!(eid, EXT_COVH | EXT_COVI | EXT_COVG) && a6 <= 19;
        let ret = if ok {
            SbiRet::ok(0)
        } else {
            SbiRet::err(Error::NotSupported)
        };
        DriverOutcome {
            ret,
            action: guest.map(|_| GuestAction::Resume),
        }
    }
}

#[test]
fn test_foreign_yes_tsm_fails_default_conformance() {
    let mut tsm = ForeignYesTsm;
    let err = errors::check_error_vocabulary(&mut tsm).unwrap_err();
    assert!(err.detail.contains("accepted malformed input"), "{err}");
    assert!(errors::check_raw_vocabulary(&mut tsm, errors::RawNotSupported::Allowed).is_err());
}
