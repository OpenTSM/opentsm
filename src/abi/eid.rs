//! Extension IDs, function IDs and the `a6` encoding. CoVE v0.7 extensions:
//!
//! | Extension | EID | Purpose |
//! |---|---|---|
//! | `SUPD` | `0x53555044` | Enumerate active supervisor domains |
//! | `COVH` | `0x434F5648` | Host/VMM to TSM |
//! | `COVI` | `0x434F5649` | Host/VMM to TSM, AIA interrupt virtualization |
//! | `COVG` | `0x434F5647` | TVM guest to TSM |
//!
//! `a6` holds `[31:26] SDID | [25:16] reserved | [15:0] FID`.
//! [`crate::abi::decode()`] requires SDID 0 (single-domain headers);
//! [`crate::abi::decode_with_sdid()`] selects another domain. The RDSM, not
//! the TSM, implements `SUPD`.

/// Supervisor Domains Enumeration extension (`"SUPD"`).
pub const EXT_SUPD: u64 = 0x5355_5044;

/// CoVE Host extension (`"COVH"`).
pub const EXT_COVH: u64 = 0x434F_5648;

/// CoVE Interrupt extension (`"COVI"`).
pub const EXT_COVI: u64 = 0x434F_5649;

/// CoVE Guest extension (`"COVG"`).
pub const EXT_COVG: u64 = 0x434F_5647;

/// Mask extracting the 16-bit FID from `a6`.
pub const FID_MASK: u64 = 0xFFFF;

/// Shift of the 6-bit supervisor-domain ID in `a6`.
pub const SDID_SHIFT: u32 = 26;

/// Mask of the 6-bit supervisor-domain ID after shifting right by `SDID_SHIFT`.
pub const SDID_MASK: u64 = 0x3F;

/// Mask of reserved `a6` bits: `[25:16]` plus `[63:32]`.
/// CoVE v0.7 (`S:24-35`) leaves the upper 32 bits of `a6` unspecified;
/// rejecting them stops bits shifted past bit 31 from aliasing SDID 0.
pub const RESERVED_MASK: u64 = 0xFFFF_FFFF_03FF_0000;

/// Last FID reserved for the core CoVE specification.
pub const COVE_FID_END: u64 = 1023;

/// COVH function IDs.
pub mod covh {
    /// `sbi_covh_get_tsm_info`
    pub const GET_TSM_INFO: u64 = 0;
    /// `sbi_covh_convert_pages`
    pub const CONVERT_PAGES: u64 = 1;
    /// `sbi_covh_reclaim_pages`
    pub const RECLAIM_PAGES: u64 = 2;
    /// `sbi_covh_global_fence`
    pub const GLOBAL_FENCE: u64 = 3;
    /// `sbi_covh_local_fence`
    pub const LOCAL_FENCE: u64 = 4;
    /// `sbi_covh_create_tvm`
    pub const CREATE_TVM: u64 = 5;
    /// `sbi_covh_finalize_tvm`
    pub const FINALIZE_TVM: u64 = 6;
    /// `sbi_covh_promote_to_tvm`
    pub const PROMOTE_TO_TVM: u64 = 7;
    /// `sbi_covh_destroy_tvm`
    pub const DESTROY_TVM: u64 = 8;
    /// `sbi_covh_add_tvm_memory_region`
    pub const ADD_TVM_MEMORY_REGION: u64 = 9;
    /// `sbi_covh_add_tvm_page_table_pages`
    pub const ADD_TVM_PAGE_TABLE_PAGES: u64 = 10;
    /// `sbi_covh_add_tvm_measured_pages`
    pub const ADD_TVM_MEASURED_PAGES: u64 = 11;
    /// `sbi_covh_add_tvm_zero_pages`
    pub const ADD_TVM_ZERO_PAGES: u64 = 12;
    /// `sbi_covh_add_tvm_shared_pages`
    pub const ADD_TVM_SHARED_PAGES: u64 = 13;
    /// `sbi_covh_create_tvm_vcpu`
    pub const CREATE_TVM_VCPU: u64 = 14;
    /// `sbi_covh_run_tvm_vcpu`
    pub const RUN_TVM_VCPU: u64 = 15;
    /// `sbi_covh_tvm_fence`
    pub const TVM_FENCE: u64 = 16;
    /// `sbi_covh_tvm_invalidate_pages`
    pub const TVM_INVALIDATE_PAGES: u64 = 17;
    /// `sbi_covh_tvm_validate_pages`
    pub const TVM_VALIDATE_PAGES: u64 = 18;
    /// `sbi_covh_tvm_remove_pages`
    pub const TVM_REMOVE_PAGES: u64 = 19;

    /// All FIDs defined by CoVE v0.7 for this extension.
    pub const ALL: &[u64] = &[
        GET_TSM_INFO,
        CONVERT_PAGES,
        RECLAIM_PAGES,
        GLOBAL_FENCE,
        LOCAL_FENCE,
        CREATE_TVM,
        FINALIZE_TVM,
        PROMOTE_TO_TVM,
        DESTROY_TVM,
        ADD_TVM_MEMORY_REGION,
        ADD_TVM_PAGE_TABLE_PAGES,
        ADD_TVM_MEASURED_PAGES,
        ADD_TVM_ZERO_PAGES,
        ADD_TVM_SHARED_PAGES,
        CREATE_TVM_VCPU,
        RUN_TVM_VCPU,
        TVM_FENCE,
        TVM_INVALIDATE_PAGES,
        TVM_VALIDATE_PAGES,
        TVM_REMOVE_PAGES,
    ];
}

/// COVI function IDs.
pub mod covi {
    /// `sbi_covi_init_tvm_aia`
    pub const INIT_TVM_AIA: u64 = 0;
    /// `sbi_covi_set_tvm_aia_cpu_imsic_addr`
    pub const SET_TVM_AIA_CPU_IMSIC_ADDR: u64 = 1;
    /// `sbi_covi_convert_aia_imsic`
    pub const CONVERT_AIA_IMSIC: u64 = 2;
    /// `sbi_covi_reclaim_tvm_aia_imsic`
    pub const RECLAIM_TVM_AIA_IMSIC: u64 = 3;
    /// `sbi_covi_bind_aia_imsic`
    pub const BIND_AIA_IMSIC: u64 = 4;
    /// `sbi_covi_unbind_aia_imsic_begin`
    pub const UNBIND_AIA_IMSIC_BEGIN: u64 = 5;
    /// `sbi_covi_unbind_aia_imsic_end`
    pub const UNBIND_AIA_IMSIC_END: u64 = 6;
    /// `sbi_covi_inject_tvm_cpu`
    pub const INJECT_TVM_CPU: u64 = 7;
    /// `sbi_covi_rebind_aia_imsic_begin`
    pub const REBIND_AIA_IMSIC_BEGIN: u64 = 8;
    /// `sbi_covi_rebind_aia_imsic_clone`
    pub const REBIND_AIA_IMSIC_CLONE: u64 = 9;
    /// `sbi_covi_rebind_aia_imsic_end`
    pub const REBIND_AIA_IMSIC_END: u64 = 10;

    /// All FIDs defined by CoVE v0.7 for this extension.
    pub const ALL: &[u64] = &[
        INIT_TVM_AIA,
        SET_TVM_AIA_CPU_IMSIC_ADDR,
        CONVERT_AIA_IMSIC,
        RECLAIM_TVM_AIA_IMSIC,
        BIND_AIA_IMSIC,
        UNBIND_AIA_IMSIC_BEGIN,
        UNBIND_AIA_IMSIC_END,
        INJECT_TVM_CPU,
        REBIND_AIA_IMSIC_BEGIN,
        REBIND_AIA_IMSIC_CLONE,
        REBIND_AIA_IMSIC_END,
    ];
}

/// COVG function IDs.
pub mod covg {
    /// `sbi_covg_add_mmio_region`
    pub const ADD_MMIO_REGION: u64 = 0;
    /// `sbi_covg_remove_mmio_region`
    pub const REMOVE_MMIO_REGION: u64 = 1;
    /// `sbi_covg_share_memory_region`
    pub const SHARE_MEMORY_REGION: u64 = 2;
    /// `sbi_covg_unshare_memory_region`
    pub const UNSHARE_MEMORY_REGION: u64 = 3;
    /// `sbi_covg_allow_external_interrupt`
    pub const ALLOW_EXTERNAL_INTERRUPT: u64 = 4;
    /// `sbi_covg_deny_external_interrupt`
    pub const DENY_EXTERNAL_INTERRUPT: u64 = 5;
    /// `sbi_covg_get_attcaps`
    pub const GET_ATTESTATION_CAPABILITIES: u64 = 6;
    /// `sbi_covg_extend_measurement`
    pub const EXTEND_MEASUREMENT: u64 = 7;
    /// `sbi_covg_get_evidence`
    pub const GET_EVIDENCE: u64 = 8;
    /// `sbi_covg_retrieve_secret`
    pub const RETRIEVE_SECRET: u64 = 9;
    /// `sbi_covg_read_measurement`
    pub const READ_MEASUREMENT: u64 = 10;

    /// All FIDs defined by CoVE v0.7 for this extension.
    pub const ALL: &[u64] = &[
        ADD_MMIO_REGION,
        REMOVE_MMIO_REGION,
        SHARE_MEMORY_REGION,
        UNSHARE_MEMORY_REGION,
        ALLOW_EXTERNAL_INTERRUPT,
        DENY_EXTERNAL_INTERRUPT,
        GET_ATTESTATION_CAPABILITIES,
        EXTEND_MEASUREMENT,
        GET_EVIDENCE,
        RETRIEVE_SECRET,
        READ_MEASUREMENT,
    ];
}
