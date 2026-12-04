//! NACL shared-memory layout and TVM exit causes.
//! Constants and offsets for the 12 KiB `nacl_shmem` region shared between
//! TSM and host (`S:218`); the TSM and host map and access the memory directly.

/// Byte size of the full NACL shared-memory region.
pub const NACL_SHMEM_SIZE: usize = 12288;

/// Byte offset of the `scratch[256]` word array.
pub const NACL_SCRATCH_OFFSET: usize = 0;
/// Number of u64 words in the scratch array.
pub const NACL_SCRATCH_WORDS: usize = 256;

/// Byte offset of the `_reserved[240]` pad array.
pub const NACL_RESERVED_OFFSET: usize = NACL_SCRATCH_OFFSET + NACL_SCRATCH_WORDS * 8;
/// Number of u64 words in the reserved pad array.
pub const NACL_RESERVED_WORDS: usize = 240;

/// Byte offset of the `dirty_bitmap[16]` array.
pub const NACL_DIRTY_BITMAP_OFFSET: usize = NACL_RESERVED_OFFSET + NACL_RESERVED_WORDS * 8;
/// Number of u64 words in the dirty-bitmap array.
pub const NACL_DIRTY_BITMAP_WORDS: usize = 16;

/// Byte offset of the `csrs[1024]` array.
pub const NACL_CSRS_OFFSET: usize = NACL_DIRTY_BITMAP_OFFSET + NACL_DIRTY_BITMAP_WORDS * 8;
/// Number of u64 words in the CSR array.
pub const NACL_CSRS_WORDS: usize = 1024;

const _: () = assert!(
    NACL_CSRS_OFFSET + NACL_CSRS_WORDS * 8 == NACL_SHMEM_SIZE,
    "NACL layout must be exactly 12 KiB"
);

/// Converts an HS/VS CSR address (bits 9:8 == 0b10) to its NACL `csrs[]`
/// index `{csr[11:10], csr[7:0]}`, or `None` for other CSRs.
#[inline]
pub const fn csr_to_nacl_index(csr: u16) -> Option<usize> {
    // CSR addresses are 12-bit; values >= 0x1000 would alias valid HS/VS CSRs.
    if csr >= 0x1000 || (csr >> 8) & 0x3 != 2 {
        return None;
    }
    let index = (((csr >> 10) & 0x3) << 8) | (csr & 0xFF);
    Some(index as usize)
}

/// TVM interrupt exit cause (`enum tvm_interrupt_exit`, `S:1465`), stored in
/// `scause` with the MSB (`INTERRUPT_BIT`) set.
#[repr(u64)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum TvmInterruptExit {
    /// User software interrupt.
    UserSoft = 0,
    /// Supervisor software interrupt.
    SupervisorSoft = 1,
    /// Virtual supervisor software interrupt.
    VirtualSupervisorSoft = 2,
    /// Machine software interrupt.
    MachineSoft = 3,
    /// User timer interrupt.
    UserTimer = 4,
    /// Supervisor timer interrupt.
    SupervisorTimer = 5,
    /// Virtual supervisor timer interrupt.
    VirtualSupervisorTimer = 6,
    /// Machine timer interrupt.
    MachineTimer = 7,
    /// User external interrupt.
    UserExternal = 8,
    /// Supervisor external interrupt.
    SupervisorExternal = 9,
    /// Virtual supervisor external interrupt.
    VirtualSupervisorExternal = 10,
    /// Machine external interrupt.
    MachineExternal = 11,
    /// Supervisor guest external interrupt.
    SupervisorGuestExternal = 12,
}

/// The MSB of `scause` on RV64 when the cause is an interrupt.
pub const INTERRUPT_BIT: u64 = 1u64 << 63;

impl TvmInterruptExit {
    /// Decodes an interrupt cause from `scause`, or `None` if the MSB is clear
    /// or the interrupt code is not defined by the spec.
    pub fn from_scause(scause: u64) -> Option<Self> {
        if scause & INTERRUPT_BIT == 0 {
            return None;
        }
        let code = scause & !INTERRUPT_BIT;
        match code {
            0 => Some(Self::UserSoft),
            1 => Some(Self::SupervisorSoft),
            2 => Some(Self::VirtualSupervisorSoft),
            3 => Some(Self::MachineSoft),
            4 => Some(Self::UserTimer),
            5 => Some(Self::SupervisorTimer),
            6 => Some(Self::VirtualSupervisorTimer),
            7 => Some(Self::MachineTimer),
            8 => Some(Self::UserExternal),
            9 => Some(Self::SupervisorExternal),
            10 => Some(Self::VirtualSupervisorExternal),
            11 => Some(Self::MachineExternal),
            12 => Some(Self::SupervisorGuestExternal),
            _ => None,
        }
    }
}

/// TVM exception exit cause (`enum Exception`, `S:1485`), stored in `scause`
/// with the MSB clear.
#[repr(u64)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum TvmException {
    /// Instruction address misaligned.
    InstructionMisaligned = 0,
    /// Instruction access fault.
    InstructionFault = 1,
    /// Illegal instruction.
    IllegalInstruction = 2,
    /// Breakpoint.
    Breakpoint = 3,
    /// Load address misaligned.
    LoadMisaligned = 4,
    /// Load access fault.
    LoadFault = 5,
    /// Store/AMO address misaligned.
    StoreMisaligned = 6,
    /// Store/AMO access fault.
    StoreFault = 7,
    /// Environment call from U-mode.
    UserEnvcall = 8,
    /// Environment call from S-mode.
    SupervisorEnvcall = 9,
    /// Virtual supervisor ECALL forwarded to the host (see `a0-a7` in NACL).
    VirtualSupervisorEnvCall = 10,
    /// Environment call from M-mode.
    MachineEnvcall = 11,
    /// Instruction page fault.
    InstructionPageFault = 12,
    /// Load page fault.
    LoadPageFault = 13,
    /// Store/AMO page fault.
    StorePageFault = 15,
    /// Guest instruction page fault.
    GuestInstructionPageFault = 20,
    /// Guest load page fault (confidential, MMIO, or shared region; decode
    /// via `htval`/`stval`).
    GuestLoadPageFault = 21,
    /// Virtual instruction exit (decode via `htinst`).
    VirtualInstruction = 22,
    /// Guest store page fault (confidential, MMIO, or shared region; decode
    /// via `htval`/`stval`).
    GuestStorePageFault = 23,
}

impl TvmException {
    /// Decodes an exception cause from `scause`, or `None` if the MSB is set
    /// or the exception code is not defined by the spec.
    pub fn from_scause(scause: u64) -> Option<Self> {
        if scause & INTERRUPT_BIT != 0 {
            return None;
        }
        match scause {
            0 => Some(Self::InstructionMisaligned),
            1 => Some(Self::InstructionFault),
            2 => Some(Self::IllegalInstruction),
            3 => Some(Self::Breakpoint),
            4 => Some(Self::LoadMisaligned),
            5 => Some(Self::LoadFault),
            6 => Some(Self::StoreMisaligned),
            7 => Some(Self::StoreFault),
            8 => Some(Self::UserEnvcall),
            9 => Some(Self::SupervisorEnvcall),
            10 => Some(Self::VirtualSupervisorEnvCall),
            11 => Some(Self::MachineEnvcall),
            12 => Some(Self::InstructionPageFault),
            13 => Some(Self::LoadPageFault),
            15 => Some(Self::StorePageFault),
            20 => Some(Self::GuestInstructionPageFault),
            21 => Some(Self::GuestLoadPageFault),
            22 => Some(Self::VirtualInstruction),
            23 => Some(Self::GuestStorePageFault),
            _ => None,
        }
    }
}
