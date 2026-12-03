//! SBI error codes and the `sbiret` return pair. Values `-1`..`-14` are
//! standard SBI; `-15`..`-18` are provisional numbers for CoVE symbols
//! (`riscv-ap-tee#155`) and `-19` is a local OpenTSM extension, all of which
//! implementations may remap to platform-assigned numbers.

use core::fmt;

/// Result type used throughout the CoVE ABI.
pub type Result<T> = core::result::Result<T, Error>;

/// An error returned in `sbiret.error`. Values -15..-18 are provisional
/// numbers for CoVE symbols; -19 is a local OpenTSM extension.
#[repr(i64)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Error {
    /// Generic failure in execution of the SBI call.
    Failed = -1,
    /// Extension or function is not supported.
    NotSupported = -2,
    /// A parameter passed is not valid.
    InvalidParam = -3,
    /// Permission denied.
    Denied = -4,
    /// An address passed is invalid.
    InvalidAddress = -5,
    /// The given resource is already available.
    AlreadyAvailable = -6,
    /// The operation was already started.
    AlreadyStarted = -7,
    /// The operation was already stopped.
    AlreadyStopped = -8,
    /// Shared memory is not available.
    NoShmem = -9,
    /// The object is not in a state that permits the operation.
    InvalidState = -10,
    /// A bad or invalid range was supplied.
    BadRange = -11,
    /// The operation timed out.
    Timeout = -12,
    /// An input/output error occurred.
    Io = -13,
    /// The operation was denied because a lock is held.
    DeniedLocked = -14,
    /// Local attestation failed. Provisional numeric value.
    Auth = -15,
    /// Not enough confidential memory. Provisional numeric value.
    OutOfMemory = -16,
    /// Not enough page-table pages. Provisional numeric value.
    OutOfPtpPages = -17,
    /// Resource busy; the request may be retried. Provisional numeric value.
    Busy = -18,
    /// Buffer too small for the result. Local OpenTSM extension (not part
    /// of CoVE v0.7); provisional numeric value.
    InsufficientBufferCapacity = -19,
}

impl Error {
    /// All defined error variants (exhaustiveness is checked in tests/abi_wire.rs).
    pub const ALL: [Self; 19] = [
        Self::Failed,
        Self::NotSupported,
        Self::InvalidParam,
        Self::Denied,
        Self::InvalidAddress,
        Self::AlreadyAvailable,
        Self::AlreadyStarted,
        Self::AlreadyStopped,
        Self::NoShmem,
        Self::InvalidState,
        Self::BadRange,
        Self::Timeout,
        Self::Io,
        Self::DeniedLocked,
        Self::Auth,
        Self::OutOfMemory,
        Self::OutOfPtpPages,
        Self::Busy,
        Self::InsufficientBufferCapacity,
    ];

    /// Decodes a known non-zero SBI error code. Returns `None` for success
    /// (0) and unrecognized values.
    pub const fn try_from_code(code: i64) -> Option<Self> {
        match code {
            -1 => Some(Error::Failed),
            -2 => Some(Error::NotSupported),
            -3 => Some(Error::InvalidParam),
            -4 => Some(Error::Denied),
            -5 => Some(Error::InvalidAddress),
            -6 => Some(Error::AlreadyAvailable),
            -7 => Some(Error::AlreadyStarted),
            -8 => Some(Error::AlreadyStopped),
            -9 => Some(Error::NoShmem),
            -10 => Some(Error::InvalidState),
            -11 => Some(Error::BadRange),
            -12 => Some(Error::Timeout),
            -13 => Some(Error::Io),
            -14 => Some(Error::DeniedLocked),
            -15 => Some(Error::Auth),
            -16 => Some(Error::OutOfMemory),
            -17 => Some(Error::OutOfPtpPages),
            -18 => Some(Error::Busy),
            -19 => Some(Error::InsufficientBufferCapacity),
            _ => None,
        }
    }

    /// Decodes an SBI error code, mapping unknown values to [`Error::Failed`].
    pub const fn from_code(code: i64) -> Self {
        match Self::try_from_code(code) {
            Some(error) => error,
            None => Error::Failed,
        }
    }

    /// Returns the wire encoding of this error.
    pub const fn code(self) -> i64 {
        self as i64
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Error::Failed => "failed",
            Error::NotSupported => "not supported",
            Error::InvalidParam => "invalid parameter",
            Error::Denied => "denied",
            Error::InvalidAddress => "invalid address",
            Error::AlreadyAvailable => "already available",
            Error::AlreadyStarted => "already started",
            Error::AlreadyStopped => "already stopped",
            Error::NoShmem => "no shared memory",
            Error::InvalidState => "invalid state",
            Error::BadRange => "bad range",
            Error::Timeout => "timeout",
            Error::Io => "i/o error",
            Error::DeniedLocked => "denied (locked)",
            Error::Auth => "local attestation failed",
            Error::OutOfMemory => "out of memory",
            Error::OutOfPtpPages => "out of page-table pages",
            Error::Busy => "busy",
            Error::InsufficientBufferCapacity => "insufficient buffer capacity",
        };
        f.write_str(text)
    }
}

impl core::error::Error for Error {}

/// The `sbiret` register pair: `error` in `a0` and `value` in `a1`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SbiRet {
    /// The error code (`a0`).
    pub error: i64,
    /// The value (`a1`).
    pub value: u64,
}

impl SbiRet {
    /// A successful result with the given value.
    pub const fn ok(value: u64) -> Self {
        Self { error: 0, value }
    }

    /// A successful result with no value.
    pub const fn unit() -> Self {
        Self { error: 0, value: 0 }
    }

    /// A failed result.
    pub const fn err(error: Error) -> Self {
        Self {
            error: error.code(),
            value: 0,
        }
    }

    /// Returns `true` if the call succeeded.
    pub const fn is_success(self) -> bool {
        self.error == 0
    }

    /// Returns the error as a typed [`Error`], or `None` on success (0).
    pub const fn error(self) -> Option<Error> {
        if self.error == 0 {
            None
        } else {
            Some(Error::from_code(self.error))
        }
    }

    /// Splits the pair into `(a0, a1)` register values.
    pub const fn into_regs(self) -> [u64; 2] {
        [self.error as u64, self.value]
    }

    /// Builds a pair from `(a0, a1)` register values.
    pub const fn from_regs(regs: [u64; 2]) -> Self {
        Self {
            error: regs[0] as i64,
            value: regs[1],
        }
    }
}
