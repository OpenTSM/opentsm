//! SUPD: supervisor-domain enumeration.
//! The RDSM implements SUPD; a host calls it to find CoVE domains before COVH.

/// `sbi_supd_get_active_domains`.
pub const FID_GET_ACTIVE_DOMAINS: u64 = 0;

/// Bitmap of active supervisor-domain IDs.
///
/// Bit `n` set means SDID `n` is active. Bit 0 (hosting domain) is always set.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ActiveDomains(u64);

impl Default for ActiveDomains {
    fn default() -> Self {
        Self(1)
    }
}

impl ActiveDomains {
    /// Creates a bitmap from raw bits, always setting bit 0 (hosting domain).
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits | 1)
    }

    /// Returns the raw bits.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns `true` if `sdid` is active.
    pub const fn contains(self, sdid: u8) -> bool {
        sdid < 64 && (self.0 & (1u64 << sdid)) != 0
    }

    /// Returns the number of active domains.
    pub const fn count(self) -> u32 {
        self.0.count_ones()
    }
}
