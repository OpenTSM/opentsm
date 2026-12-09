use core::mem::{offset_of, size_of};

use opentsm::abi::*;

#[test]
fn test_layouts_match_cove_v07() {
    assert_eq!(size_of::<TsmInfo>(), 48);
    assert_eq!(offset_of!(TsmInfo, tsm_state), 0);
    assert_eq!(offset_of!(TsmInfo, tsm_capabilities), 16);
    assert_eq!(offset_of!(TsmInfo, tvm_vcpu_state_pages), 40);

    assert_eq!(size_of::<TvmCreateParams>(), 16);
    assert_eq!(size_of::<TvmAiaParams>(), 32);
    assert_eq!(size_of::<TsmShmemScratch>(), 2048);
    assert_eq!(size_of::<MeasurementRegisterDescriptor>(), 12);
    assert_eq!(size_of::<AttestationCapabilities>(), 336);
}

#[test]
fn test_tsm_info_roundtrip_zeroes_padding() {
    let info = TsmInfo::new(
        TsmState::Ready,
        1,
        TsmInfo::version(2, 3),
        TsmCapabilities::AIA | TsmCapabilities::ATTESTATION_REMOTE,
        2,
        4,
        1,
    );

    let bytes = info.encode();
    assert_eq!(bytes[12..16], [0, 0, 0, 0]);
    assert_eq!(TsmInfo::decode(&bytes).unwrap(), info);
    assert_eq!(TsmInfo::version(2, 3), 0x0002_0003);
}

#[test]
fn test_tsm_info_rejects_bad_inputs() {
    assert_eq!(
        TsmInfo::decode(&[0u8; 47]).unwrap_err(),
        Error::InvalidParam
    );

    let mut bytes = TsmInfo::default().encode();
    bytes[0] = 0xFF;
    assert_eq!(TsmInfo::decode(&bytes).unwrap_err(), Error::InvalidParam);
}

#[test]
fn test_capabilities_preserve_unknown_bits() {
    let caps = TsmCapabilities::from_bits(0xFFFF_FFFF_FFFF_FFFF);
    assert!(caps.contains(TsmCapabilities::AIA));
    assert_eq!(caps.bits(), u64::MAX);
    assert!(TsmCapabilities::NONE.is_empty());
}

#[test]
fn test_page_type_matches_spec_encoding() {
    assert_eq!(TsmPageType::try_from(0).unwrap(), TsmPageType::Page4k);
    assert_eq!(TsmPageType::try_from(3).unwrap(), TsmPageType::Page512G);
    assert_eq!(TsmPageType::try_from(4).unwrap_err(), Error::InvalidParam);
    assert_eq!(TsmPageType::Page2M.size_bytes(), 2 * 1024 * 1024);
}

#[test]
fn test_shmem_scratch_checks_gpr_bounds() {
    let mut scratch = TsmShmemScratch::default();
    assert_eq!(scratch.gpr(31), Some(0));
    assert!(scratch.set_gpr(31, 7));
    assert_eq!(scratch.gpr(31), Some(7));
    assert!(!scratch.set_gpr(32, 7));
    assert_eq!(scratch.gpr(32), None);
}

#[test]
fn test_create_params_layout_roundtrip() {
    let params = TvmCreateParams::new(
        ConfidentialPhysAddr::new(0x4000_0000),
        ConfidentialPhysAddr::new(0x4000_4000),
    );
    assert!(params.is_page_directory_aligned());
    assert_eq!(TvmCreateParams::decode(&params.encode()).unwrap(), params);

    let misaligned = TvmCreateParams::new(
        ConfidentialPhysAddr::new(0x4000_1000),
        ConfidentialPhysAddr::new(0x4000_4000),
    );
    assert!(!misaligned.is_page_directory_aligned());
}

#[test]
fn test_aia_params_roundtrip() {
    let params = TvmAiaParams::new(GuestPhysAddr::new(0x8000_0000), 4, 24, 8, 6, 1);
    assert_eq!(TvmAiaParams::decode(&params.encode()).unwrap(), params);
    assert_eq!(params.encode()[28..32], [0, 0, 0, 0]);
}

#[test]
fn test_attestation_capabilities_roundtrip() {
    let mut caps = AttestationCapabilities::new(
        1,
        HashAlgorithm::Sha512,
        ATTESTATION_CERTIFICATE_X509,
        MAX_INITIAL_MEASUREMENT_REGISTERS as u8,
        MAX_RUNTIME_MEASUREMENT_REGISTERS as u8,
    );
    caps.msmt_regs[0] =
        MeasurementRegisterDescriptor::new(HashAlgorithm::Sha512, MeasurementType::Runtime, 5);

    let bytes = caps.encode();
    assert_eq!(bytes[332..336], [0, 0, 0, 0]);
    assert_eq!(AttestationCapabilities::decode(&bytes).unwrap(), caps);
    assert_eq!(HashAlgorithm::Sha384.output_len(), 48);
    assert_eq!(HashAlgorithm::Sha512.output_len(), 64);
}

fn host_calls() -> [CoveHostCall; 20] {
    use CoveHostCall::*;
    [
        GetTsmInfo {
            dest_addr: HostPhysAddr::new(0x1000),
            len: 48,
        },
        ConvertPages {
            base_page_address: HostPhysAddr::new(0x2000),
            num_pages: 2,
        },
        ReclaimPages {
            base_page_address: ConfidentialPhysAddr::new(0x3000),
            num_pages: 2,
        },
        InitiateGlobalFence,
        LocalFence,
        CreateTvm {
            tvm_create_params_addr: HostPhysAddr::new(0x4000),
            tvm_create_params_len: 16,
        },
        FinalizeTvm {
            tvm_guest_id: TsmHandle::new(1),
            entry_sepc: 0x5000,
            entry_arg: 0x6000,
            tvm_identity_addr: HostPhysAddr::new(0x7000),
        },
        PromoteToTvm {
            fdt_addr: GuestPhysAddr::new(0x8000),
            tap_addr: GuestPhysAddr::new(0x9000),
            entry_sepc: 0xA000,
            tvm_identity_addr: HostPhysAddr::new(0xB000),
        },
        DestroyTvm {
            tvm_guest_id: TsmHandle::new(1),
        },
        AddTvmMemoryRegion {
            tvm_guest_id: TsmHandle::new(1),
            tvm_gpa_addr: GuestPhysAddr::new(0xC000),
            region_len: 0x1000,
        },
        AddTvmPageTablePages {
            tvm_guest_id: TsmHandle::new(1),
            base_page_address: ConfidentialPhysAddr::new(0xD000),
            num_pages: 1,
        },
        AddTvmMeasuredPages {
            tvm_guest_id: TsmHandle::new(1),
            source_address: HostPhysAddr::new(0xE000),
            dest_address: ConfidentialPhysAddr::new(0xF000),
            tsm_page_type: TsmPageType::Page4k,
            num_pages: 1,
            tvm_guest_gpa: GuestPhysAddr::new(0x1_0000),
        },
        AddTvmZeroPages {
            tvm_guest_id: TsmHandle::new(1),
            base_page_address: ConfidentialPhysAddr::new(0x1_1000),
            tsm_page_type: TsmPageType::Page4k,
            num_pages: 1,
            tvm_base_page_address: GuestPhysAddr::new(0x1_2000),
        },
        AddTvmSharedPages {
            tvm_guest_id: TsmHandle::new(1),
            base_page_address: HostPhysAddr::new(0x1_3000),
            tsm_page_type: TsmPageType::Page4k,
            num_pages: 1,
            tvm_base_page_address: GuestPhysAddr::new(0x1_4000),
        },
        CreateTvmVcpu {
            tvm_guest_id: TsmHandle::new(1),
            tvm_vcpu_id: VcpuId::new(0),
            tvm_state_page_addr: ConfidentialPhysAddr::new(0x1_5000),
        },
        RunTvmVcpu {
            tvm_guest_id: TsmHandle::new(1),
            tvm_vcpu_id: VcpuId::new(0),
        },
        TvmFence {
            tvm_guest_id: TsmHandle::new(1),
        },
        TvmInvalidatePages {
            tvm_guest_id: TsmHandle::new(1),
            gpa: GuestPhysAddr::new(0x1_6000),
            length: 0x1000,
        },
        TvmValidatePages {
            tvm_guest_id: TsmHandle::new(1),
            gpa: GuestPhysAddr::new(0x1_7000),
            length: 0x1000,
        },
        TvmRemovePages {
            tvm_guest_id: TsmHandle::new(1),
            gpa: GuestPhysAddr::new(0x1_8000),
            length: 0x1000,
        },
    ]
}

fn guest_calls() -> [CoveGuestCall; 11] {
    use CoveGuestCall::*;
    [
        AddMmioRegion {
            tvm_gpa_addr: GuestPhysAddr::new(0x1000),
            region_len: 0x1000,
        },
        RemoveMmioRegion {
            tvm_gpa_addr: GuestPhysAddr::new(0x2000),
            region_len: 0x1000,
        },
        ShareMemoryRegion {
            tvm_gpa_addr: GuestPhysAddr::new(0x3000),
            region_len: 0x1000,
        },
        UnshareMemoryRegion {
            tvm_gpa_addr: GuestPhysAddr::new(0x4000),
            region_len: 0x1000,
        },
        AllowExternalInterrupt {
            interrupt_id: InterruptId::new(5),
        },
        DenyExternalInterrupt {
            interrupt_id: InterruptId::ALL,
        },
        GetAttestationCapabilities {
            tvm_gpa_cap_addr: GuestPhysAddr::new(0x5000),
            caps_size: 336,
        },
        ExtendMeasurement {
            msmt_buf_addr: GuestPhysAddr::new(0x6000),
            msmt_buf_len: 48,
            msmt_index: 8,
        },
        GetEvidence {
            pub_key_addr: GuestPhysAddr::new(0x7000),
            pub_key_size: 64,
            challenge_data_addr: GuestPhysAddr::new(0x8000),
            cert_format: 1,
            cert_addr_out: GuestPhysAddr::new(0x9000),
            cert_size: 0x1000,
        },
        RetrieveSecret {
            buf_addr: GuestPhysAddr::new(0xA000),
            buf_size: 64,
        },
        ReadMeasurement {
            msmt_buf_addr_out: GuestPhysAddr::new(0xB000),
            msmt_buf_size: 48,
            msmt_index: 0,
        },
    ]
}

fn interrupt_calls() -> [CoveInterruptCall; 11] {
    use CoveInterruptCall::*;
    [
        InitTvmAia {
            tvm_guest_id: TsmHandle::new(1),
            tvm_aia_params_addr: HostPhysAddr::new(0x1000),
            tvm_aia_params_len: 32,
        },
        SetTvmAiaCpuImsicAddr {
            tvm_guest_id: TsmHandle::new(1),
            tvm_vcpu_id: VcpuId::new(0),
            tvm_vcpu_imsic_gpa: GuestPhysAddr::new(0x2000),
        },
        ConvertAiaImsic {
            imsic_page_addr: HostPhysAddr::new(0x3000),
        },
        ReclaimTvmAiaImsic {
            imsic_page_addr: HostPhysAddr::new(0x4000),
        },
        BindAiaImsic {
            tvm_guest_id: TsmHandle::new(1),
            tvm_vcpu_id: VcpuId::new(0),
            imsic_mask: 1,
        },
        UnbindAiaImsicBegin {
            tvm_guest_id: TsmHandle::new(1),
            tvm_vcpu_id: VcpuId::new(0),
        },
        UnbindAiaImsicEnd {
            tvm_guest_id: TsmHandle::new(1),
            tvm_vcpu_id: VcpuId::new(0),
        },
        InjectTvmCpu {
            tvm_guest_id: TsmHandle::new(1),
            tvm_vcpu_id: VcpuId::new(0),
            interrupt_id: InterruptId::new(7),
        },
        RebindAiaImsicBegin {
            tvm_guest_id: TsmHandle::new(1),
            tvm_vcpu_id: VcpuId::new(0),
            imsic_mask: 1,
        },
        RebindAiaImsicClone {
            tvm_guest_id: TsmHandle::new(1),
            tvm_vcpu_id: VcpuId::new(0),
        },
        RebindAiaImsicEnd {
            tvm_guest_id: TsmHandle::new(1),
            tvm_vcpu_id: VcpuId::new(0),
        },
    ]
}

#[test]
fn test_every_covh_call_roundtrips() {
    for call in host_calls() {
        let fid = call.fid();
        let args = call.to_args();
        let decoded = <CoveHostCall as CoveCall>::from_args(fid, args).unwrap();
        assert_eq!(decoded, call, "FID {fid} round-trip mismatch");
    }
    assert_eq!(host_calls().len(), covh::ALL.len());
}

#[test]
fn test_every_covg_call_roundtrips() {
    for call in guest_calls() {
        let fid = call.fid();
        let args = call.to_args();
        let decoded = <CoveGuestCall as CoveCall>::from_args(fid, args).unwrap();
        assert_eq!(decoded, call, "FID {fid} round-trip mismatch");
    }
    assert_eq!(guest_calls().len(), covg::ALL.len());
}

#[test]
fn test_every_covi_call_roundtrips() {
    for call in interrupt_calls() {
        let fid = call.fid();
        let args = call.to_args();
        let decoded = <CoveInterruptCall as CoveCall>::from_args(fid, args).unwrap();
        assert_eq!(decoded, call, "FID {fid} round-trip mismatch");
    }
    assert_eq!(interrupt_calls().len(), covi::ALL.len());
}

#[test]
fn test_fids_match_spec_numbering() {
    assert_eq!(host_calls()[0].fid(), 0);
    assert_eq!(host_calls()[19].fid(), 19);
    assert_eq!(guest_calls()[10].fid(), 10);
    assert_eq!(interrupt_calls()[10].fid(), 10);
}

#[test]
fn test_decode_routes_by_eid() {
    let call = decode(EXT_COVH, covh::GET_TSM_INFO, [0x1000, 48, 0, 0, 0, 0]).unwrap();
    assert_eq!(
        call,
        CoveCallSet::Host(CoveHostCall::GetTsmInfo {
            dest_addr: HostPhysAddr::new(0x1000),
            len: 48,
        })
    );

    let call = decode(
        EXT_COVG,
        covg::ADD_MMIO_REGION,
        [0x2000, 0x1000, 0, 0, 0, 0],
    )
    .unwrap();
    assert_eq!(call.eid(), EXT_COVG);

    let call = decode(EXT_COVI, covi::CONVERT_AIA_IMSIC, [0x3000, 0, 0, 0, 0, 0]).unwrap();
    assert_eq!(call.eid(), EXT_COVI);
}

#[test]
fn test_decode_rejects_bad_calls() {
    assert_eq!(
        decode(0x1234_5678, 0, [0; 6]).unwrap_err(),
        Error::NotSupported
    );
    assert_eq!(
        decode(EXT_COVH, 99, [0; 6]).unwrap_err(),
        Error::NotSupported
    );
    assert_eq!(
        decode(EXT_COVH, 1 << 16, [0; 6]).unwrap_err(),
        Error::InvalidParam
    );
    assert_eq!(
        decode(EXT_COVH, 1 << SDID_SHIFT, [0; 6]).unwrap_err(),
        Error::InvalidParam
    );
}

#[test]
fn test_decode_checks_requested_domain() {
    let a6 = (2 << SDID_SHIFT) | covh::LOCAL_FENCE;
    assert_eq!(
        decode_with_sdid(EXT_COVH, a6, [0; 6], 2).unwrap(),
        CoveCallSet::Host(CoveHostCall::LocalFence)
    );
    assert_eq!(
        decode_with_sdid(EXT_COVH, a6, [0; 6], 0).unwrap_err(),
        Error::InvalidParam
    );
}

#[test]
fn test_decode_rejects_invalid_page_type() {
    // AddTvmZeroPages: a2 is the page type; 4 is reserved.
    let a6 = covh::ADD_TVM_ZERO_PAGES;
    assert_eq!(
        decode(EXT_COVH, a6, [1, 0x4000, 4, 1, 0x8000, 0]).unwrap_err(),
        Error::InvalidParam
    );
}

#[test]
fn test_sbi_ret_encoding() {
    let ret = SbiRet::err(Error::InvalidAddress);
    assert_eq!(ret.into_regs(), [(-5i64) as u64, 0]);
    assert_eq!(SbiRet::from_regs([0, 7]).value, 7);
    assert!(SbiRet::ok(1).is_success());
    assert_eq!(Error::from_code(-3), Error::InvalidParam);
    assert_eq!(Error::from_code(-999), Error::Failed);
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum VendorCall {
    Ping { value: u64 },
    Reset,
}

impl CoveCall for VendorCall {
    const EID: u64 = 0x1234_5678;

    fn fid(&self) -> u64 {
        match self {
            Self::Ping { .. } => 0,
            Self::Reset => 1,
        }
    }

    fn from_args(fid: u64, args: [u64; 6]) -> Result<Self> {
        match fid {
            0 => Ok(Self::Ping {
                value: FromArg::from_arg(args[0])?,
            }),
            1 => Ok(Self::Reset),
            _ => Err(Error::NotSupported),
        }
    }

    fn to_args(&self) -> [u64; 6] {
        match self {
            Self::Ping { value } => [value.into_arg(), 0, 0, 0, 0, 0],
            Self::Reset => [0; 6],
        }
    }
}

#[test]
fn test_vendor_call_trait_plumbing() {
    let call = VendorCall::Ping { value: 7 };
    assert_eq!(call.fid(), 0);
    assert_eq!(call.to_args(), [7, 0, 0, 0, 0, 0]);
    assert_eq!(
        <VendorCall as CoveCall>::from_args(0, [7, 0, 0, 0, 0, 0]).unwrap(),
        call
    );
    assert_eq!(
        <VendorCall as CoveCall>::from_args(9, [0; 6]).unwrap_err(),
        Error::NotSupported
    );
    assert_eq!(<VendorCall as CoveCall>::EID, 0x1234_5678);
    assert_eq!(VendorCall::Reset.to_args(), [0; 6]);
}

#[cfg(feature = "supd")]
#[test]
fn test_supd_bitmap() {
    assert!(ActiveDomains::default().contains(0));
    assert_eq!(ActiveDomains::default().bits(), 1);
    assert!(ActiveDomains::from_bits(0).contains(0));

    let domains = ActiveDomains::from_bits(0b101);
    assert!(domains.contains(0));
    assert!(!domains.contains(1));
    assert!(domains.contains(2));
    assert_eq!(domains.count(), 2);
}

#[test]
fn test_aia_params_rejects_bad_geometry() {
    let base = 0x8000_0000u64;
    let valid = TvmAiaParams::new(GuestPhysAddr::new(base), 0, 24, 12, 4, 1);
    assert_eq!(valid.validate(), Ok(()));

    // Group index shift below the minimum IMSIC stride (24).
    let bad_shift = TvmAiaParams::new(GuestPhysAddr::new(base), 0, 16, 12, 4, 1);
    assert!(bad_shift.validate().is_err());
    // Guests per hart exceeding the guest index field width.
    let bad_guests = TvmAiaParams::new(GuestPhysAddr::new(base), 0, 24, 12, 1, 4);
    assert!(bad_guests.validate().is_err());
    // Misaligned IMSIC base address.
    let bad_base = TvmAiaParams::new(GuestPhysAddr::new(base + 0x100), 0, 24, 12, 4, 1);
    assert!(bad_base.validate().is_err());
}

#[test]
fn test_error_codes_match_sbi_numbers() {
    let table = [
        (Error::Failed, -1),
        (Error::NotSupported, -2),
        (Error::InvalidParam, -3),
        (Error::Denied, -4),
        (Error::InvalidAddress, -5),
        (Error::AlreadyAvailable, -6),
        (Error::AlreadyStarted, -7),
        (Error::AlreadyStopped, -8),
        (Error::NoShmem, -9),
        (Error::InvalidState, -10),
        (Error::BadRange, -11),
        (Error::Timeout, -12),
        (Error::Io, -13),
        (Error::DeniedLocked, -14),
        (Error::Auth, -15),
        (Error::OutOfMemory, -16),
        (Error::OutOfPtpPages, -17),
        (Error::Busy, -18),
        (Error::InsufficientBufferCapacity, -19),
    ];
    for (err, code) in table {
        assert_eq!(err.code(), code, "{err:?}");
        assert_eq!(err as i64, code, "{err:?}");
        assert_eq!(Error::from_code(code), err, "{err:?}");
        assert_eq!(Error::try_from_code(code), Some(err), "{err:?}");
        assert_eq!(SbiRet::err(err).error, code, "{err:?}");
        assert_eq!(
            SbiRet {
                error: code,
                value: 0
            }
            .error(),
            Some(err)
        );
    }
    for unknown in [0, 1, -20, -100, i64::MIN, i64::MAX] {
        assert_eq!(Error::from_code(unknown), Error::Failed);
        assert_eq!(Error::try_from_code(unknown), None);
    }
}

#[test]
fn test_tvm_aia_params_validate_boundaries() {
    let aia = |base: u64,
               group_bits: u32,
               group_shift: u32,
               hart_bits: u32,
               guest_bits: u32,
               guests: u32| {
        TvmAiaParams::new(
            GuestPhysAddr::new(base),
            group_bits,
            group_shift,
            hart_bits,
            guest_bits,
            guests,
        )
        .validate()
    };

    let valid = [
        // No groups, no guests: only the 4 KiB base alignment applies.
        aia(0x8000_0000, 0, 24, 0, 0, 0),
        // Group field at bit 24, immediately above [guest | hart] at bits 12..24.
        aia(0x8000_0000, 4, 24, 4, 2, 3),
        aia(0x8000_0000, 4, 24, 12, 0, 0),
        aia(0x8000_0000, 4, 24, 10, 2, 1),
        // Group field reaching bit 63, with a gap at bits 18..24.
        aia(1 << 18, 40, 24, 4, 2, 1),
        // Base bit above the group field is unconstrained.
        aia(1 << 28, 4, 24, 4, 2, 1),
        // group_index_bits == 0 allows group_index_shift up to 64.
        aia(0x8000_0000, 0, 64, 4, 2, 0),
        // guest_index_bits == 32 lifts the guests_per_hart shift limit.
        aia(0, 0, 24, 0, 32, u32::MAX),
        // hart_index_bits == 52 fills bits 12..64 when guest_index_bits == 0.
        aia(0, 0, 24, 52, 0, 0),
        // low_top == 64 exactly (12 + 32 + 20).
        aia(0, 0, 24, 20, 32, 0),
    ];
    for (idx, res) in valid.into_iter().enumerate() {
        assert_eq!(res, Ok(()), "valid case {idx}");
    }

    let invalid = [
        // Base alignment: 4 KiB - 1.
        (aia(0x8000_0FFF, 0, 24, 0, 0, 0), Error::InvalidAddress),
        // group_index_shift < 24 is rejected even with group_index_bits == 0.
        (aia(0x8000_0000, 0, 23, 0, 0, 0), Error::InvalidParam),
        (aia(0x8000_0000, 4, 23, 4, 2, 1), Error::InvalidParam),
        // hart_index_bits > 52 and guest_index_bits > 32.
        (aia(0, 0, 24, 53, 0, 0), Error::InvalidParam),
        (aia(0, 0, 24, 0, 33, 0), Error::InvalidParam),
        // group_index_bits > 64, and group_shift + group_bits > 64.
        (aia(0x8000_0000, 65, 24, 0, 0, 0), Error::InvalidParam),
        (aia(0x8000_0000, 41, 24, 0, 0, 0), Error::InvalidParam),
        // guests_per_hart + 1 must fit in guest_index_bits.
        (aia(0x8000_0000, 0, 24, 4, 0, 1), Error::InvalidParam),
        (aia(0x8000_0000, 0, 24, 4, 1, 2), Error::InvalidParam),
        (aia(0x8000_0000, 0, 24, 4, 2, 4), Error::InvalidParam),
        // low_top > 64.
        (aia(0, 0, 24, 21, 32, 0), Error::InvalidParam),
        // Group field overlapping [guest | hart]: low_top 25 > shift 24.
        (aia(0x8000_0000, 4, 24, 11, 2, 1), Error::InvalidParam),
        // Non-zero hart, guest, or group IDs in imsic_base_addr.
        (aia(0x8000_1000, 0, 24, 1, 0, 0), Error::InvalidAddress),
        (aia(1 << 17, 0, 24, 4, 2, 1), Error::InvalidAddress),
        (
            aia((1 << 24) | (1 << 27), 4, 24, 4, 2, 1),
            Error::InvalidAddress,
        ),
        (aia(1 << 63, 40, 24, 0, 0, 0), Error::InvalidAddress),
    ];
    for (idx, (res, expected)) in invalid.into_iter().enumerate() {
        assert_eq!(res, Err(expected), "invalid case {idx}");
    }
}

#[test]
fn test_attestation_capabilities_descriptors_match_header() {
    let caps = AttestationCapabilities::new(7, HashAlgorithm::Sha512, 0, 2, 4);
    assert_eq!(caps.hash_algorithm, HashAlgorithm::Sha512);
    for (i, desc) in caps.msmt_regs.iter().enumerate() {
        assert_eq!(desc.hash_algorithm, HashAlgorithm::Sha512, "register {i}");
        assert_eq!(desc.tcg_pcr_index, UNMAPPED_TCG_PCR);
        let expected = if i < 2 {
            MeasurementType::Initial
        } else if i < 6 {
            MeasurementType::Runtime
        } else {
            MeasurementType::Initial
        };
        assert_eq!(desc.measurement_type, expected, "register {i}");
    }

    // Out-of-range register counts clamp instead of indexing past msmt_regs.
    let clamped = AttestationCapabilities::new(0, HashAlgorithm::Sha3_384, 0, u8::MAX, u8::MAX);
    assert_eq!(
        clamped.initial_measurements as usize,
        MAX_INITIAL_MEASUREMENT_REGISTERS
    );
    assert_eq!(
        clamped.runtime_measurements as usize,
        MAX_RUNTIME_MEASUREMENT_REGISTERS
    );
    assert!(
        clamped.msmt_regs[..MAX_INITIAL_MEASUREMENT_REGISTERS]
            .iter()
            .all(|d| d.measurement_type == MeasurementType::Initial)
    );
    assert!(
        clamped.msmt_regs[MAX_INITIAL_MEASUREMENT_REGISTERS..MAX_MEASUREMENT_REGISTERS]
            .iter()
            .take(MAX_RUNTIME_MEASUREMENT_REGISTERS)
            .all(|d| d.measurement_type == MeasurementType::Runtime)
    );
    assert!(
        clamped
            .msmt_regs
            .iter()
            .all(|d| d.hash_algorithm == HashAlgorithm::Sha3_384)
    );
}

#[test]
fn test_error_all_lists_every_variant_once() {
    let mut seen = opentsm::abi::Error::ALL.to_vec();
    assert_eq!(seen.len(), 19);
    seen.sort_by_key(|e| *e as i64);
    seen.dedup();
    assert_eq!(seen.len(), 19);
    for e in seen {
        // Exhaustive match: a new variant must be added to Error::ALL and here.
        match e {
            Error::Failed
            | Error::NotSupported
            | Error::InvalidParam
            | Error::Denied
            | Error::InvalidAddress
            | Error::AlreadyAvailable
            | Error::AlreadyStarted
            | Error::AlreadyStopped
            | Error::NoShmem
            | Error::InvalidState
            | Error::BadRange
            | Error::Timeout
            | Error::Io
            | Error::DeniedLocked
            | Error::Auth
            | Error::OutOfMemory
            | Error::OutOfPtpPages
            | Error::Busy
            | Error::InsufficientBufferCapacity => (),
        }
    }
}
