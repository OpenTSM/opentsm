use opentsm::abi::nacl::*;

#[test]
fn test_nacl_layout_is_twelve_kib() {
    assert_eq!(NACL_SHMEM_SIZE, 12 * 1024);
    assert_eq!(NACL_SCRATCH_OFFSET, 0);
    assert_eq!(NACL_RESERVED_OFFSET, 2048);
    assert_eq!(NACL_DIRTY_BITMAP_OFFSET, 2048 + 1920);
    assert_eq!(NACL_CSRS_OFFSET, 2048 + 1920 + 128);
    assert_eq!(NACL_CSRS_OFFSET + NACL_CSRS_WORDS * 8, NACL_SHMEM_SIZE);
}

#[test]
fn test_csr_index_extracts_documented_bits() {
    // Bits 9:8 must be 0b10 for a NACL-mapped CSR.
    assert_eq!(csr_to_nacl_index(0x200), Some(0));
    assert_eq!(csr_to_nacl_index(0x204), Some(4));
    assert_eq!(csr_to_nacl_index(0x2FF), Some(0xFF));
    // csr[11:10] become bits 9:8 of the index.
    assert_eq!(csr_to_nacl_index(0x600), Some(0x100));
    assert_eq!(csr_to_nacl_index(0xA04), Some(0x204));
    // Anything outside HS/VS (bits 9:8 != 0b10) is not indexable.
    assert_eq!(csr_to_nacl_index(0x100), None);
    assert_eq!(csr_to_nacl_index(0x300), None);
    assert_eq!(csr_to_nacl_index(0x000), None);
}

#[test]
fn test_interrupt_causes_decode() {
    assert_eq!(
        TvmInterruptExit::from_scause(INTERRUPT_BIT | 5),
        Some(TvmInterruptExit::SupervisorTimer)
    );
    assert_eq!(
        TvmInterruptExit::from_scause(INTERRUPT_BIT | 10),
        Some(TvmInterruptExit::VirtualSupervisorExternal)
    );
    // The complete spec enumeration (0..=12) is representable.
    for code in 0..=12u64 {
        assert!(
            TvmInterruptExit::from_scause(INTERRUPT_BIT | code).is_some(),
            "cause {code}"
        );
    }
    assert_eq!(
        TvmInterruptExit::from_scause(INTERRUPT_BIT),
        Some(TvmInterruptExit::UserSoft)
    );
    assert_eq!(
        TvmInterruptExit::from_scause(INTERRUPT_BIT | 3),
        Some(TvmInterruptExit::MachineSoft)
    );
    assert_eq!(
        TvmInterruptExit::from_scause(INTERRUPT_BIT | 11),
        Some(TvmInterruptExit::MachineExternal)
    );
    // An exception is not an interrupt.
    assert_eq!(TvmInterruptExit::from_scause(5), None);
    // Undefined interrupt code.
    assert_eq!(TvmInterruptExit::from_scause(INTERRUPT_BIT | 13), None);
}

#[test]
fn test_exception_causes_decode() {
    assert_eq!(
        TvmException::from_scause(8),
        Some(TvmException::UserEnvcall)
    );
    assert_eq!(
        TvmException::from_scause(21),
        Some(TvmException::GuestLoadPageFault)
    );
    assert_eq!(
        TvmException::from_scause(22),
        Some(TvmException::VirtualInstruction)
    );
    // An interrupt is not an exception.
    assert_eq!(TvmException::from_scause(INTERRUPT_BIT | 8), None);
    // Undefined exception code.
    assert_eq!(TvmException::from_scause(14), None);
}
