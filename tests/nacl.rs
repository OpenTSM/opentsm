//! NACL shared-memory layout, forwarded ECALL, MMIO fault, CSR permission,
//! and bounds tests.

use opentsm::HostMemory;
use opentsm::abi::nacl::{
    NACL_CSRS_OFFSET, NACL_SCRATCH_OFFSET, NACL_SHMEM_SIZE, csr_to_nacl_index,
};
use opentsm::abi::{
    CoveCall, CoveGuestCall, EXT_COVG, Error, GuestPhysAddr, HostPhysAddr, Result, SbiRet, covg,
};
use opentsm::nacl::{HostNaclRegion, NaclBacking, NaclExitWriter, NaclResumeReader, csr};
#[cfg(feature = "covh-promote")]
use opentsm::nacl::{NaclPromoteReader, is_promote_reflected_csr};

struct NaclMemory([u8; NACL_SHMEM_SIZE]);

impl HostMemory for NaclMemory {
    fn read_host(&mut self, addr: HostPhysAddr, dst: &mut [u8]) -> Result<()> {
        let off = usize::try_from(addr.get()).map_err(|_| Error::InvalidAddress)?;
        let src = self
            .0
            .get(off..off + dst.len())
            .ok_or(Error::InvalidAddress)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn write_host(&mut self, addr: HostPhysAddr, src: &[u8]) -> Result<()> {
        let off = usize::try_from(addr.get()).map_err(|_| Error::InvalidAddress)?;
        let dst = self
            .0
            .get_mut(off..off + src.len())
            .ok_or(Error::InvalidAddress)?;
        dst.copy_from_slice(src);
        Ok(())
    }
}

fn word(buf: &[u8], reg: usize) -> u64 {
    let off = NACL_SCRATCH_OFFSET + reg * 8;
    read_at(buf, off)
}

fn read_at(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

#[test]
fn test_nacl_exit_and_resume_permissions() {
    let mut mem = NaclMemory([0u8; NACL_SHMEM_SIZE]);
    let base = HostPhysAddr::new(0);

    let call = CoveGuestCall::ShareMemoryRegion {
        tvm_gpa_addr: GuestPhysAddr::new(11),
        region_len: 22,
    };
    {
        let mut region = HostNaclRegion::new(&mut mem, base).unwrap();
        let mut exit = NaclExitWriter::new(&mut region);
        exit.write_forwarded_ecall(&call).unwrap();
    }
    for (reg, expected) in [(10, 11), (11, 22), (12, 0), (13, 0), (14, 0), (15, 0)] {
        assert_eq!(word(&mem.0, reg), expected);
    }
    assert_eq!(word(&mem.0, 16), covg::SHARE_MEMORY_REGION);
    assert_eq!(word(&mem.0, 17), EXT_COVG);
    // Exit writes to x0 are rejected; resume reads of x0 yield zero.
    {
        let mut region = HostNaclRegion::new(&mut mem, base).unwrap();
        assert_eq!(
            NaclExitWriter::new(&mut region).write_mmio_store_gpr(0, 0xDEAD),
            Err(Error::InvalidParam)
        );
        assert_eq!(
            NaclResumeReader::new(&mut region).read_mmio_load_gpr(0),
            Ok(0)
        );
    }
    assert_eq!(word(&mem.0, 0), 0);

    // Host writes a2..a7 along with the a0/a1 return pair; resume reads
    // only a0/a1 as the ECALL result.
    mem.0[NACL_SCRATCH_OFFSET + 10 * 8..NACL_SCRATCH_OFFSET + 11 * 8]
        .copy_from_slice(&0i64.to_le_bytes());
    mem.0[NACL_SCRATCH_OFFSET + 11 * 8..NACL_SCRATCH_OFFSET + 12 * 8]
        .copy_from_slice(&0x1000u64.to_le_bytes());
    for reg in 12..=17usize {
        let off = NACL_SCRATCH_OFFSET + reg * 8;
        mem.0[off..off + 8].copy_from_slice(&0xDEAD_BEEFu64.to_le_bytes());
    }
    {
        let mut region = HostNaclRegion::new(&mut mem, base).unwrap();
        let mut resume = NaclResumeReader::new(&mut region);
        let ret = resume.read_ecall_return().unwrap();
        assert_eq!(ret, [0, 0x1000]);
        assert_eq!(
            SbiRet {
                error: ret[0] as i64,
                value: ret[1],
            },
            SbiRet::ok(0x1000)
        );
    }

    // Host-owned hgatp and vsatp are readable only during PromoteToTvm;
    // TSM-owned trap CSRs are written only through the exit helpers.
    let htval_off = NACL_CSRS_OFFSET + csr_to_nacl_index(csr::HTVAL).unwrap() * 8;
    let hgatp_off = NACL_CSRS_OFFSET + csr_to_nacl_index(csr::HGATP).unwrap() * 8;
    let htimedelta_off = NACL_CSRS_OFFSET + csr_to_nacl_index(csr::HTIMEDELTA).unwrap() * 8;
    mem.0[htval_off..htval_off + 8].copy_from_slice(&0xBAD0u64.to_le_bytes());
    mem.0[hgatp_off..hgatp_off + 8].copy_from_slice(&0x8000_0000_0000_0040u64.to_le_bytes());

    {
        let mut region = HostNaclRegion::new(&mut mem, base).unwrap();
        #[cfg(feature = "covh-promote")]
        {
            let mut promote = NaclPromoteReader::new(&mut region);
            assert_eq!(
                promote.read_reflected_csr(csr::HGATP),
                Ok(0x8000_0000_0000_0040)
            );
            assert!(is_promote_reflected_csr(0x280)); // vsatp
            assert_eq!(
                promote.read_reflected_csr(0x602), // hedeleg
                Err(Error::InvalidParam)
            );
            assert_eq!(
                promote.read_reflected_csr(csr::HTVAL),
                Err(Error::InvalidParam)
            );
            assert_eq!(
                promote.read_reflected_csr(csr::VSTIMECMP),
                Err(Error::InvalidParam)
            );
            assert_eq!(promote.read_reflected_csr(0x1600), Err(Error::InvalidParam));
            assert_eq!(promote.read_gpr(0), Ok(0));
            assert_eq!(promote.read_gpr(11), Ok(0x1000));
            assert_eq!(promote.read_gpr(32), Err(Error::InvalidParam));
        }
        let mut exit = NaclExitWriter::new(&mut region);
        for refused in [csr::HGATP, csr::HTVAL, csr::HTINST, 0x1600] {
            assert_eq!(exit.write_trap_csr(refused, 0), Err(Error::InvalidParam));
        }
        for allowed in [csr::HTIMEDELTA, csr::VSTIMECMP, csr::VSIE] {
            assert_eq!(exit.write_trap_csr(allowed, 0x40), Ok(()));
        }
    }
    assert_eq!(read_at(&mem.0, htimedelta_off), 0x40);
}

#[test]
fn test_forwarded_ecall_zeroes_unused_args() {
    let base = HostPhysAddr::new(0);
    let mut mem = NaclMemory([0xFFu8; NACL_SHMEM_SIZE]);

    // A two-argument COVG call leaves a2..a5 zero even when the guest left
    // secrets in them.
    let share = CoveGuestCall::ShareMemoryRegion {
        tvm_gpa_addr: GuestPhysAddr::new(0x8000_0000),
        region_len: 0x2000,
    };
    assert_eq!(share.to_args(), [0x8000_0000, 0x2000, 0, 0, 0, 0]);
    {
        let mut region = HostNaclRegion::new(&mut mem, base).unwrap();
        NaclExitWriter::new(&mut region)
            .write_forwarded_ecall(&share)
            .unwrap();
    }
    for (reg, expected) in [
        (10, 0x8000_0000),
        (11, 0x2000),
        (12, 0),
        (13, 0),
        (14, 0),
        (15, 0),
        (16, covg::SHARE_MEMORY_REGION),
        (17, EXT_COVG),
    ] {
        assert_eq!(word(&mem.0, reg), expected, "reg {reg}");
    }

    // A three-argument call zeroes a3..a5.
    let mut mem = NaclMemory([0xFFu8; NACL_SHMEM_SIZE]);
    let read_msmt = CoveGuestCall::ReadMeasurement {
        msmt_buf_addr_out: GuestPhysAddr::new(0x9000_0000),
        msmt_buf_size: 0x1000,
        msmt_index: 3,
    };
    {
        let mut region = HostNaclRegion::new(&mut mem, base).unwrap();
        NaclExitWriter::new(&mut region)
            .write_forwarded_ecall(&read_msmt)
            .unwrap();
    }
    for (reg, expected) in [
        (10, 0x9000_0000),
        (11, 0x1000),
        (12, 3),
        (13, 0),
        (14, 0),
        (15, 0),
        (16, covg::READ_MEASUREMENT),
        (17, EXT_COVG),
    ] {
        assert_eq!(word(&mem.0, reg), expected, "reg {reg}");
    }

    // Calls outside CoVE implement CoveCall with their own EID and zero the
    // argument slots they do not declare.
    enum VendorCall {
        Read { addr: u64 },
    }
    impl CoveCall for VendorCall {
        const EID: u64 = 0x564E_4452;
        fn fid(&self) -> u64 {
            match self {
                Self::Read { .. } => 7,
            }
        }
        fn from_args(fid: u64, args: [u64; 6]) -> Result<Self> {
            match fid {
                7 => Ok(Self::Read { addr: args[0] }),
                _ => Err(Error::NotSupported),
            }
        }
        fn to_args(&self) -> [u64; 6] {
            match self {
                Self::Read { addr } => [*addr, 0, 0, 0, 0, 0],
            }
        }
    }
    let mut mem = NaclMemory([0xFFu8; NACL_SHMEM_SIZE]);
    {
        let mut region = HostNaclRegion::new(&mut mem, base).unwrap();
        NaclExitWriter::new(&mut region)
            .write_forwarded_ecall(&VendorCall::Read { addr: 0x1234 })
            .unwrap();
    }
    for (reg, expected) in [
        (10, 0x1234),
        (11, 0),
        (12, 0),
        (13, 0),
        (14, 0),
        (15, 0),
        (16, 7),
        (17, 0x564E_4452),
    ] {
        assert_eq!(word(&mem.0, reg), expected, "reg {reg}");
    }
}

#[test]
fn test_nacl_forwarded_ecall_register_slots() {
    let args = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
    let call = CoveGuestCall::GetEvidence {
        pub_key_addr: GuestPhysAddr::new(args[0]),
        pub_key_size: args[1],
        challenge_data_addr: GuestPhysAddr::new(args[2]),
        cert_format: args[3],
        cert_addr_out: GuestPhysAddr::new(args[4]),
        cert_size: args[5],
    };
    let eid = EXT_COVG;
    let base = HostPhysAddr::new(0);

    // NaclExitWriter over HostNaclRegion writes exact GPR slots and leaves
    // neighboring registers untouched.
    let mut mem = NaclMemory([0xFFu8; NACL_SHMEM_SIZE]);
    {
        let mut region = HostNaclRegion::new(&mut mem, base).unwrap();
        let mut exit = NaclExitWriter::new(&mut region);
        exit.write_forwarded_ecall(&call).unwrap();
    }
    for (i, expected) in args.iter().enumerate() {
        assert_eq!(word(&mem.0, 10 + i), *expected, "a{i}");
    }
    assert_eq!(
        word(&mem.0, 16),
        covg::GET_EVIDENCE,
        "a6 carries only the 16-bit FID"
    );
    assert_eq!(word(&mem.0, 17), eid, "a7 carries the EID");
    assert_eq!(word(&mem.0, 0), u64::MAX);
    assert_eq!(word(&mem.0, 9), u64::MAX);
    assert_eq!(word(&mem.0, 18), u64::MAX);

    // Host writes sbiret into a0/a1 and junk into a2..a7; resume reads only
    // a0/a1 as the ECALL return.
    for reg in 10..=17 {
        let off = NACL_SCRATCH_OFFSET + reg * 8;
        mem.0[off..off + 8].copy_from_slice(&(0xDEAD_0000 + reg as u64).to_le_bytes());
    }
    mem.0[NACL_SCRATCH_OFFSET + 10 * 8..NACL_SCRATCH_OFFSET + 11 * 8]
        .copy_from_slice(&(-3i64).to_le_bytes());
    mem.0[NACL_SCRATCH_OFFSET + 11 * 8..NACL_SCRATCH_OFFSET + 12 * 8]
        .copy_from_slice(&0xCAFE_F00Du64.to_le_bytes());
    {
        let mut region = HostNaclRegion::new(&mut mem, base).unwrap();
        let mut resume = NaclResumeReader::new(&mut region);
        assert_eq!(
            resume.read_ecall_return(),
            Ok([(-3i64) as u64, 0xCAFE_F00D])
        );
    }

    // NaclExitWriter over HostNaclRegion writes exact GPR and CSR slots.
    let mut mem = NaclMemory([0u8; NACL_SHMEM_SIZE]);
    {
        let mut region = HostNaclRegion::new(&mut mem, base).unwrap();
        let mut exit = NaclExitWriter::new(&mut region);
        exit.write_forwarded_ecall(&call).unwrap();
        exit.write_mmio_store_gpr(5, 0x5555_1234).unwrap();
        assert_eq!(exit.write_mmio_store_gpr(0, 1), Err(Error::InvalidParam));
        assert_eq!(exit.write_mmio_store_gpr(32, 1), Err(Error::InvalidParam));
        exit.write_mmio_fault(GuestPhysAddr::new(0xBAD0_1234 << 2), 0x3023)
            .unwrap();
    }
    for (reg, expected) in [
        (10usize, 0xA0),
        (11, 0xA1),
        (12, 0xA2),
        (13, 0xA3),
        (14, 0xA4),
        (15, 0xA5),
        (16, covg::GET_EVIDENCE),
        (17, eid),
        (5, 0x5555_1234),
    ] {
        assert_eq!(word(&mem.0, reg), expected, "reg {reg}");
    }
    let htval_idx = csr_to_nacl_index(csr::HTVAL).unwrap();
    let off = NACL_CSRS_OFFSET + htval_idx * 8;
    assert_eq!(read_at(&mem.0, off), 0xBAD0_1234);

    // Overwrite a0..a7 through HostMemory, then read back on the resume path.
    for reg in 10..=17 {
        mem.write_host(
            HostPhysAddr::new((reg * 8) as u64),
            &(0x7777_0000 + reg as u64).to_le_bytes(),
        )
        .unwrap();
    }
    mem.write_host(HostPhysAddr::new(10 * 8), &0u64.to_le_bytes())
        .unwrap();
    mem.write_host(HostPhysAddr::new(11 * 8), &0x1234_5678u64.to_le_bytes())
        .unwrap();
    let mut region = HostNaclRegion::new(&mut mem, base).unwrap();
    let mut resume = NaclResumeReader::new(&mut region);
    assert_eq!(resume.read_ecall_return(), Ok([0, 0x1234_5678]));
    assert_eq!(resume.read_mmio_load_gpr(0), Ok(0));
    assert_eq!(resume.read_mmio_load_gpr(5), Ok(0x5555_1234));
    assert_eq!(resume.read_mmio_load_gpr(12), Ok(0x7777_000C));
    assert_eq!(resume.read_mmio_load_gpr(32), Err(Error::InvalidParam));
}

#[test]
fn test_nacl_page_fault_and_mmio_fault_helpers() {
    let mut mem = NaclMemory([0u8; NACL_SHMEM_SIZE]);
    let base = HostPhysAddr::new(0);
    let htval_off = NACL_CSRS_OFFSET + csr_to_nacl_index(csr::HTVAL).unwrap() * 8;
    let htinst_off = NACL_CSRS_OFFSET + csr_to_nacl_index(csr::HTINST).unwrap() * 8;

    {
        let mut region = HostNaclRegion::new(&mut mem, base).unwrap();
        let mut exit = NaclExitWriter::new(&mut region);
        exit.write_mmio_fault(GuestPhysAddr::new(0x8012_3ABC), 0x0000_3023)
            .unwrap();
    }
    assert_eq!(read_at(&mem.0, htval_off), 0x8012_3ABC >> 2);
    assert_eq!(read_at(&mem.0, htinst_off), 0x0000_3023);

    {
        let mut region = HostNaclRegion::new(&mut mem, base).unwrap();
        let mut exit = NaclExitWriter::new(&mut region);
        exit.write_page_fault(GuestPhysAddr::new(0x8012_3ABC))
            .unwrap();
    }
    assert_eq!(read_at(&mem.0, htval_off), 0x8012_3000 >> 2);
    assert_eq!(read_at(&mem.0, htinst_off), 0);
}

#[test]
fn test_nacl_virtual_instruction_helper() {
    // Virtual-instruction traps expose only htinst, with htval cleared.
    let mut mem = NaclMemory([0xFFu8; NACL_SHMEM_SIZE]);
    let base = HostPhysAddr::new(0);
    let htval_off = NACL_CSRS_OFFSET + csr_to_nacl_index(csr::HTVAL).unwrap() * 8;
    let htinst_off = NACL_CSRS_OFFSET + csr_to_nacl_index(csr::HTINST).unwrap() * 8;

    // WFI = 0x1050_0073.
    {
        let mut region = HostNaclRegion::new(&mut mem, base).unwrap();
        let mut exit = NaclExitWriter::new(&mut region);
        exit.write_virtual_instruction(0x1050_0073).unwrap();
    }
    assert_eq!(read_at(&mem.0, htval_off), 0);
    assert_eq!(read_at(&mem.0, htinst_off), 0x1050_0073);
}

#[test]
fn test_nacl_region_bounds_and_private_backing() {
    // HostNaclRegion rejects misaligned bases, unaligned or out-of-window
    // word offsets, and base + offset overflow.
    let mut mem = NaclMemory([0u8; NACL_SHMEM_SIZE]);
    assert!(matches!(
        HostNaclRegion::new(&mut mem, HostPhysAddr::new(1)),
        Err(Error::InvalidAddress)
    ));
    {
        let mut region = HostNaclRegion::new(&mut mem, HostPhysAddr::new(0)).unwrap();
        for bad in [3, NACL_SHMEM_SIZE, NACL_SHMEM_SIZE + 8] {
            assert_eq!(region.read_word(bad), Err(Error::InvalidAddress));
            assert_eq!(region.write_word(bad, 1), Err(Error::InvalidAddress));
        }
        region.write_word(NACL_SHMEM_SIZE - 8, 0x1122_3344).unwrap();
        assert_eq!(region.read_word(NACL_SHMEM_SIZE - 8), Ok(0x1122_3344));
    }
    {
        let mut region = HostNaclRegion::new(&mut mem, HostPhysAddr::new(!0xFFFu64)).unwrap();
        assert_eq!(region.read_word(0x1000), Err(Error::InvalidAddress));
        assert_eq!(region.write_word(0x1000, 1), Err(Error::InvalidAddress));
    }

    // A TSM working on a private copy implements the two NaclBacking methods.
    struct PrivateCopy([u8; NACL_SHMEM_SIZE]);

    impl NaclBacking for PrivateCopy {
        fn read_word(&mut self, offset: usize) -> Result<u64> {
            let end = offset.checked_add(8).ok_or(Error::InvalidAddress)?;
            let bytes = self.0.get(offset..end).ok_or(Error::InvalidAddress)?;
            Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
        }

        fn write_word(&mut self, offset: usize, value: u64) -> Result<()> {
            let end = offset.checked_add(8).ok_or(Error::InvalidAddress)?;
            let dst = self.0.get_mut(offset..end).ok_or(Error::InvalidAddress)?;
            dst.copy_from_slice(&value.to_le_bytes());
            Ok(())
        }
    }

    let mut copy = PrivateCopy([0u8; NACL_SHMEM_SIZE]);
    {
        let mut exit = NaclExitWriter::new(&mut copy);
        let call = CoveGuestCall::ShareMemoryRegion {
            tvm_gpa_addr: GuestPhysAddr::new(1),
            region_len: 2,
        };
        exit.write_forwarded_ecall(&call).unwrap();
        exit.write_mmio_store_gpr(7, 0x7777).unwrap();
    }
    assert_eq!(word(&copy.0, 10), 1);
    assert_eq!(word(&copy.0, 11), 2);
    assert_eq!(word(&copy.0, 12), 0);
    assert_eq!(word(&copy.0, 16), covg::SHARE_MEMORY_REGION);
    assert_eq!(word(&copy.0, 17), EXT_COVG);
    assert_eq!(word(&copy.0, 7), 0x7777);

    copy.0[NACL_SCRATCH_OFFSET + 10 * 8..NACL_SCRATCH_OFFSET + 11 * 8]
        .copy_from_slice(&0u64.to_le_bytes());
    copy.0[NACL_SCRATCH_OFFSET + 11 * 8..NACL_SCRATCH_OFFSET + 12 * 8]
        .copy_from_slice(&0xABCDu64.to_le_bytes());
    let mut resume = NaclResumeReader::new(&mut copy);
    assert_eq!(resume.read_ecall_return(), Ok([0, 0xABCD]));
    assert_eq!(resume.read_mmio_load_gpr(7), Ok(0x7777));
}
