//! ABI conformance checks against a [`TsmDriver`].

use alloc::format;
use alloc::string::String;

use crate::abi::{EXT_COVH, Error, TsmInfo, TsmState, covh};

use crate::conformance::driver::TsmDriver;
use crate::conformance::{ConformanceError, ConformanceResult};

const INFO_LEN: usize = TsmInfo::SIZE;

fn fail(detail: impl Into<String>) -> ConformanceError {
    ConformanceError::new("abi", detail)
}

/// Checks the `COVH.GetTsmInfo` contract: misaligned or short buffers fail,
/// and a valid call writes 48 bytes with zeroed padding and state fields.
/// Write-back checks run if [`TsmDriver::read_host_memory`] is available.
pub fn check_get_tsm_info<D: TsmDriver>(driver: &mut D) -> ConformanceResult {
    let short_len = (INFO_LEN - 1) as u64;
    let full_len = INFO_LEN as u64;
    let misaligned = driver.ecall(
        EXT_COVH,
        covh::GET_TSM_INFO,
        [0x1001, full_len, 0, 0, 0, 0],
        None,
    );
    if misaligned.ret.error() != Some(Error::InvalidAddress) {
        return Err(fail(format!(
            "GetTsmInfo(misaligned 0x1001) returned {:?}, expected INVALID_ADDRESS",
            misaligned.ret
        )));
    }

    let info = driver.tsm_info();

    let candidates = [
        0x1000_0000u64,
        0x1000_0004,
        0x1000_0100,
        0x1000,
        0x10_0000,
        0x4000_0000,
        0x8000_0000,
        0x1_0000_0000,
    ];
    let mut probe = [0u8; INFO_LEN];
    let readable = candidates
        .iter()
        .copied()
        .find(|&addr| driver.read_host_memory(addr, &mut probe).is_ok());

    let Some(addr) = readable else {
        // Without memory read-back, check the length contract: INFO_LEN - 1
        // gives InvalidParam, INFO_LEN succeeds.
        for addr in candidates {
            let short = driver.ecall(
                EXT_COVH,
                covh::GET_TSM_INFO,
                [addr, short_len, 0, 0, 0, 0],
                None,
            );
            let full = driver.ecall(
                EXT_COVH,
                covh::GET_TSM_INFO,
                [addr, full_len, 0, 0, 0, 0],
                None,
            );
            if short.ret.error() == Some(Error::InvalidParam)
                && full.ret.is_success()
                && full.ret.value == full_len
            {
                return Ok(());
            }
        }
        return Err(fail("GetTsmInfo length check needs host memory read-back"));
    };

    let short = driver.ecall(
        EXT_COVH,
        covh::GET_TSM_INFO,
        [addr, short_len, 0, 0, 0, 0],
        None,
    );
    if short.ret.error() != Some(Error::InvalidParam) {
        return Err(fail(format!(
            "GetTsmInfo({addr:#x}, len={short_len}) returned {:?}, expected INVALID_PARAM",
            short.ret
        )));
    }

    let out = driver.ecall(
        EXT_COVH,
        covh::GET_TSM_INFO,
        [addr, full_len, 0, 0, 0, 0],
        None,
    );
    if !out.ret.is_success() || out.ret.value != full_len {
        return Err(fail(format!(
            "GetTsmInfo({addr:#x}, len={full_len}) returned {:?}, expected success with value {INFO_LEN}",
            out.ret
        )));
    }

    let mut buf = [0xFFu8; INFO_LEN];
    if driver.read_host_memory(addr, &mut buf).is_err() {
        return Err(fail("TsmInfo read-back failed"));
    }
    // Bytes 12..16 are padding between `tsm_version` and `tsm_capabilities`.
    if buf[12..16] != [0, 0, 0, 0] {
        return Err(fail("written TsmInfo padding [12..16) is non-zero"));
    }
    let decoded = match TsmInfo::decode(&buf) {
        Ok(info) => info,
        Err(e) => return Err(fail(format!("written TsmInfo decode failed: {e}"))),
    };
    if let Some(reported) = info
        && decoded.tsm_state != reported.tsm_state
    {
        return Err(fail(format!(
            "written TsmInfo state {:?} != reported {:?}",
            decoded.tsm_state, reported.tsm_state
        )));
    }
    if decoded.tsm_state != TsmState::Ready && buf[4..].iter().any(|&b| b != 0) {
        return Err(fail(
            "non-READY TsmInfo leaked non-zero fields after tsm_state",
        ));
    }
    Ok(())
}
