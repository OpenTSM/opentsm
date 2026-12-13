//! Permission-checked access to the 12 KiB NACL shared-memory region
//! (CoVE v0.7 `S:216-318`, `S:1452-1463`).
//!
//! * Forwarded ECALLs: [`NaclExitWriter::write_forwarded_ecall`] writes the
//!   decoded call's arguments to `guest_gprs[10..=15]` (zero in unused slots),
//!   its FID to `a6` and its EID to `a7`; the TSM sets `scause` to 10. On
//!   resume the TSM only reads `a0` (`error`) and `a1` (`value`), ignoring
//!   host writes to `a2`-`a7` (`S:301-304`).
//!
//! * MMIO emulation: on a store guest page fault the TSM writes the source
//!   GPR, and on a load guest page fault it reads the host-written
//!   destination GPR (`S:248-260`).
//!
//! * CSRs (`S:277-299`): the TSM writes `htinst`, `htval`, `htimedelta`,
//!   `vstimecmp`, and `vsie`, and reads host-written `hgatp` and `vs*`.
//!   Host writes to TSM-write-only CSRs are ignored (`S:270-273`).

use crate::abi::nacl::{NACL_CSRS_OFFSET, NACL_SCRATCH_OFFSET, NACL_SHMEM_SIZE, csr_to_nacl_index};
use crate::abi::{CoveCall, Error, FID_MASK, GuestPhysAddr, HostPhysAddr, PAGE_SIZE_4K, Result};

use crate::platform::HostMemory;

/// Returns `true` for `hgatp` and standard VS CSRs that the host reflects
/// during single-step TVM creation (`PromoteToTvm`, `S:296-299`).
///
/// During promotion the host initializes the VM's `vs*` state (including
/// `vsie`, per the `vs*` row at `S:296-299`) before the TSM runs it; after
/// promotion the TSM owns trap-time writes to CSRs whose rows mark TSM `W`
/// (`S:285-289`, e.g. `vsie`). Only the base VS CSRs are covered:
/// `vsiselect` is accepted without the `vsireg*` indirect data CSRs
/// (`0x251`-`0x256`), and Sstc `vstimecmp` (`0x24D`) is not reflected here.
/// Integrators that use Sscsrind or Sstc must reflect those registers in
/// their own `PromoteToTvm` path.
#[cfg(feature = "covh-promote")]
pub const fn is_promote_reflected_csr(csr: u16) -> bool {
    matches!(
        csr,
        csr::HGATP
            | csr::VSSTATUS
            | csr::VSIE
            | csr::VSTVEC
            | csr::VSSCRATCH
            | csr::VSEPC
            | csr::VSCAUSE
            | csr::VSTVAL
            | csr::VSIP
            | csr::VSISELECT
            | csr::VSATP
    )
}

/// CSR addresses referenced by the CoVE NACL table (`S:279-299`),
/// including the base VS CSRs reflected during single-step promotion.
pub mod csr {
    /// `htval` (`0x643`): TSM writes, host reads.
    pub const HTVAL: u16 = 0x643;
    /// `htinst` (`0x64A`): TSM writes, host reads.
    pub const HTINST: u16 = 0x64A;
    /// `htimedelta` (`0x605`): TSM writes, host reads.
    pub const HTIMEDELTA: u16 = 0x605;
    /// `vstimecmp` (`0x24D`): TSM writes, host reads.
    pub const VSTIMECMP: u16 = 0x24D;
    /// `vsie` (`0x204`): TSM writes on trap delivery (host reads); reflected by the host during promotion.
    pub const VSIE: u16 = 0x204;
    /// `hgatp` (`0x680`): host writes, TSM reads (single-step promotion).
    pub const HGATP: u16 = 0x680;
    /// `vsstatus` (`0x200`): host writes, TSM reads (single-step promotion).
    pub const VSSTATUS: u16 = 0x200;
    /// `vstvec` (`0x205`): host writes, TSM reads (single-step promotion).
    pub const VSTVEC: u16 = 0x205;
    /// `vsscratch` (`0x240`): host writes, TSM reads (single-step promotion).
    pub const VSSCRATCH: u16 = 0x240;
    /// `vsepc` (`0x241`): host writes, TSM reads (single-step promotion).
    pub const VSEPC: u16 = 0x241;
    /// `vscause` (`0x242`): host writes, TSM reads (single-step promotion).
    pub const VSCAUSE: u16 = 0x242;
    /// `vstval` (`0x243`): host writes, TSM reads (single-step promotion).
    pub const VSTVAL: u16 = 0x243;
    /// `vsip` (`0x244`): host writes, TSM reads (single-step promotion).
    pub const VSIP: u16 = 0x244;
    /// `vsiselect` (`0x250`, Sscsrind): host writes, TSM reads (promotion).
    pub const VSISELECT: u16 = 0x250;
    /// `vsatp` (`0x280`): host writes, TSM reads (single-step promotion).
    pub const VSATP: u16 = 0x280;
}

/// Word-oriented little-endian access to a 12 KiB NACL shared-memory region.
///
/// `read_word` takes `&mut self` to match [`HostMemory::read_host`].
pub trait NaclBacking {
    /// Reads the little-endian `u64` at 8-byte-aligned `offset < 12288`.
    fn read_word(&mut self, offset: usize) -> Result<u64>;
    /// Writes `value` as little-endian at 8-byte-aligned `offset < 12288`.
    fn write_word(&mut self, offset: usize, value: u64) -> Result<()>;
}

/// NACL region accessed through the platform's [`HostMemory`] service.
pub struct HostNaclRegion<'a, M: HostMemory> {
    memory: &'a mut M,
    base: HostPhysAddr,
}

impl<'a, M: HostMemory> HostNaclRegion<'a, M> {
    /// Wraps the 12 KiB NACL region starting at page-aligned `base`.
    pub fn new(memory: &'a mut M, base: HostPhysAddr) -> Result<Self> {
        if !base.is_aligned(PAGE_SIZE_4K) {
            return Err(Error::InvalidAddress);
        }
        Ok(Self { memory, base })
    }

    fn checked_addr(&self, offset: usize) -> Result<HostPhysAddr> {
        if offset >= NACL_SHMEM_SIZE || offset & 7 != 0 {
            return Err(Error::InvalidAddress);
        }
        self.base
            .checked_add(offset as u64)
            .ok_or(Error::InvalidAddress)
    }
}

impl<M: HostMemory> NaclBacking for HostNaclRegion<'_, M> {
    fn read_word(&mut self, offset: usize) -> Result<u64> {
        let addr = self.checked_addr(offset)?;
        let mut buf = [0u8; 8];
        self.memory.read_host(addr, &mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn write_word(&mut self, offset: usize, value: u64) -> Result<()> {
        let addr = self.checked_addr(offset)?;
        self.memory.write_host(addr, &value.to_le_bytes())
    }
}

fn gpr_reg_offset(reg: u8) -> Result<usize> {
    if reg >= 32 {
        return Err(Error::InvalidParam);
    }
    Ok(NACL_SCRATCH_OFFSET + (reg as usize) * 8)
}

/// TSM exit-side writer (`RunTvmVcpu` returning to host).
pub struct NaclExitWriter<'a, B: NaclBacking> {
    backing: &'a mut B,
}

impl<'a, B: NaclBacking> NaclExitWriter<'a, B> {
    /// Creates an exit writer over `backing`.
    pub fn new(backing: &'a mut B) -> Self {
        Self { backing }
    }

    /// Writes `a0`-`a7` for `call`, an ECALL forwarded to the host
    /// (`S:248-250`, `S:2020-2023`).
    ///
    /// `a0`-`a5` come from [`CoveCall::to_args`], so argument slots the call
    /// does not use are zero rather than leftover guest registers. `a6`
    /// holds the bare 16-bit [`CoveCall::fid`] (masked to `FID_MASK`, with
    /// SDID 0 in bits 31:26, per `S:2020-2023`) and `a7` holds
    /// [`CoveCall::EID`].
    pub fn write_forwarded_ecall<C: CoveCall>(&mut self, call: &C) -> Result<()> {
        for (i, value) in call.to_args().iter().enumerate() {
            self.backing
                .write_word(gpr_reg_offset(10 + i as u8)?, *value)?;
        }
        self.backing
            .write_word(gpr_reg_offset(16)?, call.fid() & FID_MASK)?;
        self.backing.write_word(gpr_reg_offset(17)?, C::EID)?;
        Ok(())
    }

    /// Writes the single GPR value stored by an emulated MMIO store
    /// (`S:253-255`). Writes to `x0` are rejected.
    ///
    /// The host reads the full word, so callers must mask `value` to the
    /// bytes that the instruction stores.
    pub fn write_mmio_store_gpr(&mut self, reg: u8, value: u64) -> Result<()> {
        if reg == 0 {
            return Err(Error::InvalidParam);
        }
        self.backing.write_word(gpr_reg_offset(reg)?, value)
    }

    /// Writes a TSM-owned trap CSR (`htimedelta`, `vstimecmp`, `vsie`).
    ///
    /// `htval` and `htinst` are refused: report faults through
    /// [`Self::write_page_fault`], [`Self::write_mmio_fault`], or
    /// [`Self::write_virtual_instruction`], which limit the address and
    /// instruction bits exposed to the host.
    pub fn write_trap_csr(&mut self, csr: u16, value: u64) -> Result<()> {
        if matches!(csr, csr::HTIMEDELTA | csr::VSTIMECMP | csr::VSIE) {
            self.write_csr(csr, value)
        } else {
            Err(Error::InvalidParam)
        }
    }

    fn write_csr(&mut self, csr: u16, value: u64) -> Result<()> {
        let index = csr_to_nacl_index(csr).ok_or(Error::InvalidParam)?;
        self.backing.write_word(NACL_CSRS_OFFSET + index * 8, value)
    }

    /// Reports a confidential-memory guest page fault to the host (CoVE
    /// Appendix A:82-84).
    ///
    /// Writes NACL `htval = (gpa & !(PAGE_SIZE_4K - 1)) >> 2` (page offset
    /// cleared) and `htinst = 0`: the host needs the faulting page to add or
    /// validate it, not the byte offset inside it or the faulting
    /// instruction. The TSM must also clear the CPU's `stval` CSR (which is
    /// not in NACL) before returning to the host so no guest virtual address
    /// bits leak (`[D3]`).
    pub fn write_page_fault(&mut self, gpa: GuestPhysAddr) -> Result<()> {
        self.write_csr(csr::HTVAL, (gpa.get() & !(PAGE_SIZE_4K - 1)) >> 2)?;
        self.write_csr(csr::HTINST, 0)
    }

    /// Reports an MMIO guest page fault to the host so it can emulate the
    /// access.
    ///
    /// Writes NACL `htval = gpa >> 2` and `htinst = htinst as u64`. The host
    /// reconstructs the fault address as `(htval << 2) | (stval & 0x3)`
    /// (`S:1509-1513`), so beyond the page address in `htval` the host needs
    /// at most the low 2 bits of the CPU's `stval` CSR.
    pub fn write_mmio_fault(&mut self, gpa: GuestPhysAddr, htinst: u32) -> Result<()> {
        self.write_csr(csr::HTVAL, gpa.get() >> 2)?;
        self.write_csr(csr::HTINST, u64::from(htinst))
    }

    /// Reports a virtual-instruction trap (such as `WFI`) to the host so it
    /// can decode the instruction and resume the vCPU (`S:1520-1527`).
    ///
    /// Writes NACL `htval = 0` and `htinst = insn as u64`.
    pub fn write_virtual_instruction(&mut self, insn: u32) -> Result<()> {
        self.write_csr(csr::HTVAL, 0)?;
        self.write_csr(csr::HTINST, u64::from(insn))
    }
}

/// TSM resume-side reader (`RunTvmVcpu` re-entering the guest).
///
/// Follows `S:270-316`: this reader exposes only fields the TSM may read on
/// resume (`a0`, `a1`, and the MMIO load destination GPR). The TSM ignores
/// host writes to TSM-write-only fields (`a2`-`a7` and the trap CSRs
/// `htinst`, `htval`, `htimedelta`, `vstimecmp`, `vsie`, `S:270-299`).
/// Host-written `hgatp` and `vs*` CSRs are reflected to the TSM during
/// single-step promotion (`S:296-299`), not on resume.
pub struct NaclResumeReader<'a, B: NaclBacking> {
    backing: &'a mut B,
}

impl<'a, B: NaclBacking> NaclResumeReader<'a, B> {
    /// Creates a resume reader over `backing`.
    pub fn new(backing: &'a mut B) -> Self {
        Self { backing }
    }

    /// Reads back the `sbiret` pair (`a0`, `a1`) after a host-handled ECALL.
    pub fn read_ecall_return(&mut self) -> Result<[u64; 2]> {
        Ok([
            self.backing.read_word(gpr_reg_offset(10)?)?,
            self.backing.read_word(gpr_reg_offset(11)?)?,
        ])
    }

    /// Reads the value loaded by an emulated MMIO load into `reg`
    /// (`S:257-259`). Reading `x0` always yields `0`.
    ///
    /// The host can return any value, so callers must truncate the result
    /// to the width of the load.
    pub fn read_mmio_load_gpr(&mut self, reg: u8) -> Result<u64> {
        if reg == 0 {
            return Ok(0);
        }
        self.backing.read_word(gpr_reg_offset(reg)?)
    }
}

/// Reader for host-reflected VM state during single-step TVM creation
/// (`PromoteToTvm`, `S:296-299` and `S:317-320`).
#[cfg(feature = "covh-promote")]
pub struct NaclPromoteReader<'a, B: NaclBacking> {
    backing: &'a mut B,
}

#[cfg(feature = "covh-promote")]
impl<'a, B: NaclBacking> NaclPromoteReader<'a, B> {
    /// Creates a promotion-state reader.
    pub fn new(backing: &'a mut B) -> Self {
        Self { backing }
    }

    /// Reads a reflected GPR (`x0` returns 0).
    pub fn read_gpr(&mut self, reg: u8) -> Result<u64> {
        if reg == 0 {
            return Ok(0);
        }
        self.backing.read_word(gpr_reg_offset(reg)?)
    }

    /// Reads `hgatp` or a standard VS CSR reflected by the host during
    /// `PromoteToTvm` (`S:296-299`). HS CSRs (`hedeleg`, `hideleg`, ...) are
    /// rejected.
    pub fn read_reflected_csr(&mut self, csr: u16) -> Result<u64> {
        if !is_promote_reflected_csr(csr) {
            return Err(Error::InvalidParam);
        }
        let index = csr_to_nacl_index(csr).ok_or(Error::InvalidParam)?;
        self.backing.read_word(NACL_CSRS_OFFSET + index * 8)
    }
}
