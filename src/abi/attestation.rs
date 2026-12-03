//! Attestation structures defined by the COVG extension.

use core::mem::{offset_of, size_of};

use crate::abi::error::{Error, Result};
use crate::abi::wire::{Wire, ensure_len, read_u32, read_u64, write_u32, write_u64};

/// Number of initial measurement registers defined by CoVE v0.7.
pub const MAX_INITIAL_MEASUREMENT_REGISTERS: usize = 8;

/// Number of runtime measurement registers defined by CoVE v0.7.
pub const MAX_RUNTIME_MEASUREMENT_REGISTERS: usize = 18;

/// Total number of measurement registers.
pub const MAX_MEASUREMENT_REGISTERS: usize =
    MAX_INITIAL_MEASUREMENT_REGISTERS + MAX_RUNTIME_MEASUREMENT_REGISTERS;

/// CBOR-formatted attestation certificate.
pub const ATTESTATION_CERTIFICATE_CBOR: u32 = 1 << 0;

/// X.509 attestation certificate with a TCG DICE UCCS extension.
pub const ATTESTATION_CERTIFICATE_X509: u32 = 1 << 1;

/// Sentinel for a measurement register not mapped to a TCG PCR.
pub const UNMAPPED_TCG_PCR: u8 = 0xFF;

/// Hash algorithm used for measurement registers.
#[repr(u32)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum HashAlgorithm {
    /// SHA-384.
    #[default]
    Sha384 = 0,
    /// SHA-512.
    Sha512 = 1,
    /// SHA3-384.
    Sha3_384 = 2,
    /// SHA3-512.
    Sha3_512 = 3,
}

impl HashAlgorithm {
    /// Returns the digest length in bytes.
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha384 | Self::Sha3_384 => 48,
            Self::Sha512 | Self::Sha3_512 => 64,
        }
    }
}

impl TryFrom<u32> for HashAlgorithm {
    type Error = Error;

    fn try_from(value: u32) -> Result<Self> {
        match value {
            0 => Ok(Self::Sha384),
            1 => Ok(Self::Sha512),
            2 => Ok(Self::Sha3_384),
            3 => Ok(Self::Sha3_512),
            _ => Err(Error::InvalidParam),
        }
    }
}

/// Initial or runtime measurement register.
#[repr(u32)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum MeasurementType {
    /// Initial measurement, committed by `COVH.FinalizeTvm`.
    #[default]
    Initial = 0,
    /// Runtime measurement, extendable by the TVM.
    Runtime = 1,
}

impl TryFrom<u32> for MeasurementType {
    type Error = Error;

    fn try_from(value: u32) -> Result<Self> {
        match value {
            0 => Ok(Self::Initial),
            1 => Ok(Self::Runtime),
            _ => Err(Error::InvalidParam),
        }
    }
}

/// Descriptor for one measurement register. C layout on RV64/LP64 is 12 bytes:
/// two `uint32_t` fields, one `uint8_t`, and three bytes of trailing padding.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MeasurementRegisterDescriptor {
    /// Hash algorithm used by this register.
    pub hash_algorithm: HashAlgorithm,
    /// Initial or runtime register.
    pub measurement_type: MeasurementType,
    /// TCG PCR index, or [`UNMAPPED_TCG_PCR`].
    pub tcg_pcr_index: u8,
}

impl MeasurementRegisterDescriptor {
    /// Encoded size of this structure.
    pub const SIZE: usize = 12;

    /// A descriptor that is not mapped to a TCG PCR.
    pub const UNMAPPED: Self = Self {
        hash_algorithm: HashAlgorithm::Sha384,
        measurement_type: MeasurementType::Initial,
        tcg_pcr_index: UNMAPPED_TCG_PCR,
    };

    /// Creates a descriptor.
    pub const fn new(
        hash_algorithm: HashAlgorithm,
        measurement_type: MeasurementType,
        tcg_pcr_index: u8,
    ) -> Self {
        Self {
            hash_algorithm,
            measurement_type,
            tcg_pcr_index,
        }
    }

    /// Encodes the descriptor, zeroing its trailing padding.
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        write_u32(&mut out, 0, self.hash_algorithm as u32);
        write_u32(&mut out, 4, self.measurement_type as u32);
        out[8] = self.tcg_pcr_index;
        out
    }

    /// Decodes the descriptor.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure_len(bytes, Self::SIZE)?;
        Ok(Self {
            hash_algorithm: HashAlgorithm::try_from(read_u32(bytes, 0))?,
            measurement_type: MeasurementType::try_from(read_u32(bytes, 4))?,
            tcg_pcr_index: bytes[8],
        })
    }
}

impl Default for MeasurementRegisterDescriptor {
    fn default() -> Self {
        Self::UNMAPPED
    }
}

impl Wire for MeasurementRegisterDescriptor {
    const SIZE: usize = 12;

    fn encode_into(&self, out: &mut [u8]) -> Result<()> {
        ensure_len(out, Self::SIZE)?;
        out[..Self::SIZE].copy_from_slice(&self.encode());
        Ok(())
    }

    fn decode_from(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
}

/// Result of `COVG.GetAttestationCapabilities`.
/// C layout on RV64/LP64 (336 bytes):
///
/// | Offset | Field |
/// |---|---|
/// | 0 | `tcb_svn` (`uint64_t`) |
/// | 8 | `hash_algorithm` (`uint32_t`) |
/// | 12 | `certificate_formats` (`uint32_t`) |
/// | 16 | `initial_measurements` (`uint8_t`) |
/// | 17 | `runtime_measurements` (`uint8_t`) |
/// | 18 | padding |
/// | 20 | `msmt_regs[26]` (12 bytes each) |
/// | 332 | trailing padding to 8-byte alignment |
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AttestationCapabilities {
    /// TCB secure version number.
    pub tcb_svn: u64,
    /// Hash algorithm used for all measurement registers.
    pub hash_algorithm: HashAlgorithm,
    /// Bitmap of supported `ATTESTATION_CERTIFICATE_*` formats.
    pub certificate_formats: u32,
    /// Number of initial measurement registers.
    pub initial_measurements: u8,
    /// Number of runtime measurement registers.
    pub runtime_measurements: u8,
    /// Descriptors for all measurement registers.
    pub msmt_regs: [MeasurementRegisterDescriptor; MAX_MEASUREMENT_REGISTERS],
}

impl AttestationCapabilities {
    /// Encoded size of this structure.
    pub const SIZE: usize = 336;

    /// Creates a capabilities structure with all registers unmapped to TCG
    /// PCRs.
    ///
    /// The first `initial_measurements` descriptors (clamped to
    /// [`MAX_INITIAL_MEASUREMENT_REGISTERS`]) are [`MeasurementType::Initial`]
    /// and the following `runtime_measurements` (clamped to
    /// [`MAX_RUNTIME_MEASUREMENT_REGISTERS`]) are [`MeasurementType::Runtime`].
    /// Every descriptor carries `hash_algorithm` so it matches the
    /// structure's `hash_algorithm` field (`S:2299-2303`).
    pub const fn new(
        tcb_svn: u64,
        hash_algorithm: HashAlgorithm,
        certificate_formats: u32,
        initial_measurements: u8,
        runtime_measurements: u8,
    ) -> Self {
        let initial = if (initial_measurements as usize) < MAX_INITIAL_MEASUREMENT_REGISTERS {
            initial_measurements as usize
        } else {
            MAX_INITIAL_MEASUREMENT_REGISTERS
        };
        let runtime = if (runtime_measurements as usize) < MAX_RUNTIME_MEASUREMENT_REGISTERS {
            runtime_measurements as usize
        } else {
            MAX_RUNTIME_MEASUREMENT_REGISTERS
        };
        let mut msmt_regs = [MeasurementRegisterDescriptor::new(
            hash_algorithm,
            MeasurementType::Initial,
            UNMAPPED_TCG_PCR,
        ); MAX_MEASUREMENT_REGISTERS];
        let mut i = initial;
        while i < initial + runtime {
            msmt_regs[i] = MeasurementRegisterDescriptor::new(
                hash_algorithm,
                MeasurementType::Runtime,
                UNMAPPED_TCG_PCR,
            );
            i += 1;
        }
        Self {
            tcb_svn,
            hash_algorithm,
            certificate_formats,
            initial_measurements: initial as u8,
            runtime_measurements: runtime as u8,
            msmt_regs,
        }
    }

    /// Encodes the structure field by field, including zeroed padding.
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        write_u64(&mut out, 0, self.tcb_svn);
        write_u32(&mut out, 8, self.hash_algorithm as u32);
        write_u32(&mut out, 12, self.certificate_formats);
        out[16] = self.initial_measurements;
        out[17] = self.runtime_measurements;

        let mut offset = 20;
        for descriptor in &self.msmt_regs {
            out[offset..offset + MeasurementRegisterDescriptor::SIZE]
                .copy_from_slice(&descriptor.encode());
            offset += MeasurementRegisterDescriptor::SIZE;
        }
        out
    }

    /// Decodes the structure as encoded, without clamping: the two register
    /// count bytes are returned verbatim (check them against
    /// `MAX_INITIAL_MEASUREMENT_REGISTERS` /
    /// `MAX_RUNTIME_MEASUREMENT_REGISTERS` and the descriptor types before
    /// relying on them, unlike [`Self::new`], which clamps them).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure_len(bytes, Self::SIZE)?;

        let mut msmt_regs = [MeasurementRegisterDescriptor::UNMAPPED; MAX_MEASUREMENT_REGISTERS];
        let mut offset = 20;
        for descriptor in &mut msmt_regs {
            *descriptor = MeasurementRegisterDescriptor::decode(
                &bytes[offset..offset + MeasurementRegisterDescriptor::SIZE],
            )?;
            offset += MeasurementRegisterDescriptor::SIZE;
        }

        Ok(Self {
            tcb_svn: read_u64(bytes, 0),
            hash_algorithm: HashAlgorithm::try_from(read_u32(bytes, 8))?,
            certificate_formats: read_u32(bytes, 12),
            initial_measurements: bytes[16],
            runtime_measurements: bytes[17],
            msmt_regs,
        })
    }
}

impl Default for AttestationCapabilities {
    fn default() -> Self {
        Self::new(0, HashAlgorithm::Sha384, 0, 0, 0)
    }
}

impl Wire for AttestationCapabilities {
    const SIZE: usize = 336;

    fn encode_into(&self, out: &mut [u8]) -> Result<()> {
        ensure_len(out, Self::SIZE)?;
        out[..Self::SIZE].copy_from_slice(&self.encode());
        Ok(())
    }

    fn decode_from(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
}

const _: () = {
    assert!(size_of::<MeasurementRegisterDescriptor>() == 12);
    assert!(offset_of!(MeasurementRegisterDescriptor, hash_algorithm) == 0);
    assert!(offset_of!(MeasurementRegisterDescriptor, measurement_type) == 4);
    assert!(offset_of!(MeasurementRegisterDescriptor, tcg_pcr_index) == 8);
};

const _: () = {
    assert!(size_of::<AttestationCapabilities>() == 336);
    assert!(offset_of!(AttestationCapabilities, tcb_svn) == 0);
    assert!(offset_of!(AttestationCapabilities, hash_algorithm) == 8);
    assert!(offset_of!(AttestationCapabilities, certificate_formats) == 12);
    assert!(offset_of!(AttestationCapabilities, initial_measurements) == 16);
    assert!(offset_of!(AttestationCapabilities, runtime_measurements) == 17);
    assert!(offset_of!(AttestationCapabilities, msmt_regs) == 20);
};

const _: () = assert!(AttestationCapabilities::SIZE == <AttestationCapabilities as Wire>::SIZE);
const _: () =
    assert!(MeasurementRegisterDescriptor::SIZE == <MeasurementRegisterDescriptor as Wire>::SIZE);
