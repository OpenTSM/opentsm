# CoVE v0.7 specification map

These tables map `sbi_cove.adoc` (rev 0.7 @ `f9ff6c63`) from `riscv-non-isa/riscv-ap-tee` to OpenTSM types and handlers; `refarch.adoc`, `appendix_a.adoc`, and `threatmodel.adoc` from the same pinned revision are vendored alongside it in `spec/ref/`.

The "Default" column shows what an unoverridden trait method returns. `NotSupported` comes from the generic SBI error table rather than the per-FID CoVE error tables; it lets the host probe optional features and handles unknown FIDs. Capability features (`covh-*`, `covi`, `attestation-*`) are enabled by `full`; the `dm1` and `dm3` presets select deployment-model subsets, and disabled FIDs return `NotSupported` without reading parameter blocks.

## SUPD (implemented by RDSM, not the TSM)

| EID | FID | Spec function | ABI type | Notes |
|---|---:|---|---|---|
| `0x53555044` | 0 | `sbi_supd_get_active_domains` | `ActiveDomains` | Implemented by RDSM; the TSM only consumes the result. OpenTSM provides only the bitmap type (non-default `supd` feature in `opentsm::abi`). |

## COVH (EID `0x434F5648`)

The `Duties` column lists the integrator duties (`D1`-`D8`, defined in `docs/architecture.md` section 9.6) for each call. For FID 0 (`GetTsmInfo`), `--` reflects that the full framework default implementation carries no per-handler duty; for other calls marked `--`, `PageTable::apply` and `TvmRegistry` enforce the page, fence, and lifecycle ordering and drive the `PageHardware` callbacks (the Section 9.6 platform obligations still apply overall).

| FID | Spec function | ABI variant | Handler | Default | Duties |
|---:|---|---|---|---|---|
| 0 | `sbi_covh_get_tsm_info` | `GetTsmInfo` | `get_tsm_info` | Full implementation | -- |
| 1 | `sbi_covh_convert_pages` | `ConvertPages` | `convert_pages` | `NotSupported` | D1, D6 |
| 2 | `sbi_covh_reclaim_pages` | `ReclaimPages` | `reclaim_pages` | `NotSupported` | D5, D6 |
| 3 | `sbi_covh_global_fence` | `InitiateGlobalFence` | `initiate_global_fence` | `NotSupported` | D1 |
| 4 | `sbi_covh_local_fence` | `LocalFence` | `local_fence` | `NotSupported` | -- |
| 5 | `sbi_covh_create_tvm` | `CreateTvm` | `create_tvm` | `NotSupported` | D4, D6 |
| 6 | `sbi_covh_finalize_tvm` | `FinalizeTvm` | `finalize_tvm` | `NotSupported` | D4, D8 |
| 7 | `sbi_covh_promote_to_tvm` | `PromoteToTvm` | `promote_to_tvm` | `NotSupported` | D4, D6, D8 |
| 8 | `sbi_covh_destroy_tvm` | `DestroyTvm` | `destroy_tvm` | `NotSupported` | D3, D5, D6 |
| 9 | `sbi_covh_add_tvm_memory_region` | `AddTvmMemoryRegion` | `add_tvm_memory_region` | `NotSupported` | D2, D4 |
| 10 | `sbi_covh_add_tvm_page_table_pages` | `AddTvmPageTablePages` | `add_tvm_page_table_pages` | `NotSupported` | D6 |
| 11 | `sbi_covh_add_tvm_measured_pages` | `AddTvmMeasuredPages` | `add_tvm_measured_pages` | `NotSupported` | D6 |
| 12 | `sbi_covh_add_tvm_zero_pages` | `AddTvmZeroPages` | `add_tvm_zero_pages` | `NotSupported` | D6 |
| 13 | `sbi_covh_add_tvm_shared_pages` | `AddTvmSharedPages` | `add_tvm_shared_pages` | `NotSupported` | D6 |
| 14 | `sbi_covh_create_tvm_vcpu` | `CreateTvmVcpu` | `create_tvm_vcpu` | `NotSupported` | D4, D6 |
| 15 | `sbi_covh_run_tvm_vcpu` | `RunTvmVcpu` | `run_tvm_vcpu` | `NotSupported` | D3 |
| 16 | `sbi_covh_tvm_fence` | `TvmFence` | `initiate_tvm_fence` | `NotSupported` | D3 |
| 17 | `sbi_covh_tvm_invalidate_pages` | `TvmInvalidatePages` | `tvm_invalidate_pages` | `NotSupported` | -- |
| 18 | `sbi_covh_tvm_validate_pages` | `TvmValidatePages` | `tvm_validate_pages` | `NotSupported` | -- |
| 19 | `sbi_covh_tvm_remove_pages` | `TvmRemovePages` | `tvm_remove_pages` | `NotSupported` | -- |

Page handlers call `PageTable::apply` to check ownership, fence domains, and per-page epochs atomically and drive the paired `PageHardware` callbacks; see [architecture.md](architecture.md) Section 8.2. `CompleteConversion`, `TvmRemovePages` (confidential), and `DestroyTvm` (confidential) leave pages in `ConfidentialDirty`; applying `PageOp::Scrub` zeroes each page via `PageHardware::zero_page` before marking it `ConfidentialUnassigned` for assignment or reclaim.

## COVI (EID `0x434F5649`)

| FID | Spec function | ABI variant | Handler | Default | Duties |
|---:|---|---|---|---|---|
| 0 | `sbi_covi_init_tvm_aia` | `InitTvmAia` | `init_tvm_aia` | `NotSupported` | D4, D5 |
| 1 | `sbi_covi_set_tvm_aia_cpu_imsic_addr` | `SetTvmAiaCpuImsicAddr` | `set_tvm_aia_cpu_imsic_addr` | `NotSupported` | D4, D5 |
| 2 | `sbi_covi_convert_aia_imsic` | `ConvertAiaImsic` | `convert_aia_imsic` | `NotSupported` | D1, D5, D6 |
| 3 | `sbi_covi_reclaim_tvm_aia_imsic` | `ReclaimTvmAiaImsic` | `reclaim_tvm_aia_imsic` | `NotSupported` | D5 |
| 4 | `sbi_covi_bind_aia_imsic` | `BindAiaImsic` | `bind_aia_imsic` | `NotSupported` | D5 |
| 5 | `sbi_covi_unbind_aia_imsic_begin` | `UnbindAiaImsicBegin` | `unbind_aia_imsic_begin` | `NotSupported` | D5 |
| 6 | `sbi_covi_unbind_aia_imsic_end` | `UnbindAiaImsicEnd` | `unbind_aia_imsic_end` | `NotSupported` | D3, D5 |
| 7 | `sbi_covi_inject_tvm_cpu` | `InjectTvmCpu` | `inject_tvm_cpu` | `NotSupported` | D7 |
| 8 | `sbi_covi_rebind_aia_imsic_begin` | `RebindAiaImsicBegin` | `rebind_aia_imsic_begin` | `NotSupported` | D5 |
| 9 | `sbi_covi_rebind_aia_imsic_clone` | `RebindAiaImsicClone` | `rebind_aia_imsic_clone` | `NotSupported` | D5 |
| 10 | `sbi_covi_rebind_aia_imsic_end` | `RebindAiaImsicEnd` | `rebind_aia_imsic_end` | `NotSupported` | D3, D5 |

The dispatcher reads the 32-byte `TvmAiaParams` block from host memory with `read_wire` and validates it with `TvmAiaParams::validate()` before calling `CoveInterrupt::init_tvm_aia(tvm, params)`. `read_wire` requires `len >= 32` and does not require 8-byte alignment; `HostMemory::read_host` checks address validity.

## COVG (EID `0x434F5647`)

| FID | Spec function | ABI variant | Handler | Default | Duties |
|---:|---|---|---|---|---|
| 0 | `sbi_covg_add_mmio_region` | `AddMmioRegion` | `add_mmio_region` | `NotSupported` | D2 |
| 1 | `sbi_covg_remove_mmio_region` | `RemoveMmioRegion` | `remove_mmio_region` | `NotSupported` | D2 |
| 2 | `sbi_covg_share_memory_region` | `ShareMemoryRegion` | `share_memory_region` | `NotSupported` | D2 |
| 3 | `sbi_covg_unshare_memory_region` | `UnshareMemoryRegion` | `unshare_memory_region` | `NotSupported` | D2 |
| 4 | `sbi_covg_allow_external_interrupt` | `AllowExternalInterrupt` | `allow_external_interrupt` | `NotSupported` | D7 |
| 5 | `sbi_covg_deny_external_interrupt` | `DenyExternalInterrupt` | `deny_external_interrupt` | `NotSupported` | D7 |
| 6 | `sbi_covg_get_attcaps` | `GetAttestationCapabilities` | `get_attestation_capabilities` | `NotSupported` | D8 |
| 7 | `sbi_covg_extend_measurement` | `ExtendMeasurement` | `extend_measurement` | `NotSupported` | D8 |
| 8 | `sbi_covg_get_evidence` | `GetEvidence` | `get_evidence` | `NotSupported` | D8 |
| 9 | `sbi_covg_retrieve_secret` | `RetrieveSecret` | `retrieve_secret` | `NotSupported` | D8 |
| 10 | `sbi_covg_read_measurement` | `ReadMeasurement` | `read_measurement` | `NotSupported` | D8 |

With `measurement` disabled, COVG FIDs 6, 7, and 10 return `NotSupported`; FID 9 (`RetrieveSecret`) is gated by `attestation-local`, FID 8 (`GetEvidence`) by `attestation-remote`, and FIDs 2 and 3 by `covh-shared`. `CoveGuest` handlers return `Result<GuestOutcome>`, not `Result<()>`: `value` is the `a1` written back on `Resume` (for example, the length returned by `ReadMeasurement`), and `action` selects `Resume` or `ForwardToHost`. When a handler returns `Err`, the dispatcher builds an `SbiRet` and selects `Resume`; the dispatcher itself neither writes NACL shared memory nor sets `scause`.

## Structs and spec locations

| Struct | Spec location | Size (RV64) | Assertions |
|---|---|---:|---|
| `TsmInfo` | COVH Get TSM Info | 48 | `size_of` + 7 offsets |
| `TvmCreateParams` | COVH Create TVM | 16 | `size_of` + 2 offsets |
| `TsmShmemScratch` | `tsm_shmem_scratch` (`S:245-262`) | 2048 | `size_of` + 2 offsets |
| `TvmAiaParams` | COVI Init TVM AIA | 32 | `size_of` + 6 offsets |
| `MeasurementRegisterDescriptor` | COVG Get AttCaps | 12 | `size_of` + 3 offsets |
| `AttestationCapabilities` | COVG Get AttCaps | 336 | `size_of` + 6 offsets |
| `nacl_shmem` | COVH Operational model (`S:218-243`) | 12288 (12 KiB) | `NACL_*` layout constant assertions |

## Error codes

CoVE v0.7 uses symbolic names without numeric values for CoVE-specific errors. `-15..-19` below are provisional numbers in OpenTSM. `Tsm::error_code` can map the `Error` enum to different numbers.

| Name | Value | Source |
|---|---:|---|
| `SBI_SUCCESS` | 0 | SBI |
| `SBI_ERR_FAILED` ... `SBI_ERR_DENIED_LOCKED` | -1 ... -14 | SBI |
| `SBI_ERR_AUTH` | -15 | Provisional, not assigned by the spec |
| `SBI_ERR_OUT_OF_MEMORY` | -16 | Provisional, not assigned by the spec |
| `SBI_ERR_OUT_OF_PTPAGES` | -17 | Provisional, not assigned by the spec |
| `SBI_ERR_BUSY` | -18 | Provisional, not assigned by the spec |
| `SBI_ERR_INSUFFICIENT_BUFFER_CAPACITY` | -19 | Provisional local extension, not in CoVE v0.7 |

`Error::from_code` maps unknown values to `Failed` (`0` also maps to `Failed`). Use `SbiRet::is_success()` or `SbiRet::error()` (which returns `None` on success) to test for success.

## Spec items not in OpenTSM

| Item | Reason |
|---|---|
| `sbi_covh_page_relocate` / `page_promote` / `page_demote` | Left unassigned in CoVE v0.7 (deferred to v2) |
| `sbi_covg_enable_debug` / `enable_perfmon` | Left unassigned in CoVE v0.7 |
| COVH FID 20 `ConvertSharedPages` | Non-standard extension, not in the v0.7 text |
| G-stage page table format, IOMMU, RDSM MPT | Left to the implementation/platform by the spec |

## Generated spec function signatures and error tables

<!-- BEGIN GENERATED SPEC TABLES -->
> This section is generated by `cargo xtask spec-extract` from `spec/cove-v0.7.manifest.json` (CoVE rev 0.7 @ `f9ff6c63`). Do not edit it by hand.

| Extension | FID | Spec function | Duties | Arguments (`a0`-`a5` order) | Spec error table | Spec lines |
|---|---:|---|---|---|---|---|
| SUPD | 0 | `sbi_supd_get_active_domains` | -- | `a0` active_domains | `SUCCESS`, `FAILED` | `S:684-708` |
| COVH | 0 | `sbi_covh_get_tsm_info` | -- | `a0` tsm_info_address, `a1` tsm_info_len | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `FAILED` | `S:740-882` |
| COVH | 1 | `sbi_covh_convert_pages` | D1, D6 | `a0` base_page_address, `a1` num_pages | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `FAILED` | `S:884-913` |
| COVH | 2 | `sbi_covh_reclaim_pages` | D5, D6 | `a0` base_page_address, `a1` num_pages | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `FAILED` | `S:915-938` |
| COVH | 3 | `sbi_covh_global_fence` | D1 | -- | `SUCCESS`, `ALREADY_STARTED`, `FAILED` | `S:940-961` |
| COVH | 4 | `sbi_covh_local_fence` | -- | -- | `SUCCESS`, `FAILED` | `S:963-981` |
| COVH | 5 | `sbi_covh_create_tvm` | D4, D6 | `a0` tvm_create_params_addr, `a1` tvm_create_params_len | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `FAILED` | `S:983-1054` |
| COVH | 6 | `sbi_covh_finalize_tvm` | D4, D8 | `a0` tvm_guest_id, `a1` entry_sepc, `a2` entry_arg, `a3` tvm_identity_addr | `SUCCESS`, `INVALID_PARAM`, `FAILED` | `S:1056-1119` |
| COVH | 7 | `sbi_covh_promote_to_tvm` | D4, D6, D8 | `a0` fdt_addr, `a1` tap_addr, `a2` entry_sepc, `a3` tvm_identity_addr | `SUCCESS`, `INVALID_ADDRESS`, `AUTH`, `OUT_OF_MEMORY`, `FAILED` | `S:1121-1183` |
| COVH | 8 | `sbi_covh_destroy_tvm` | D3, D5, D6 | `a0` tvm_guest_id | `SUCCESS`, `INVALID_PARAM`, `FAILED` | `S:1185-1214` |
| COVH | 9 | `sbi_covh_add_tvm_memory_region` | D2, D4 | `a0` tvm_guest_id, `a1` tvm_gpa_addr, `a2` region_len | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `FAILED` | `S:1216-1245` |
| COVH | 10 | `sbi_covh_add_tvm_page_table_pages` | D6 | `a0` tvm_guest_id, `a1` base_page_address, `a2` num_pages | `SUCCESS`, `INVALID_ADDRESS`, `OUT_OF_PTPAGES`, `INVALID_PARAM`, `FAILED` | `S:1247-1274` |
| COVH | 11 | `sbi_covh_add_tvm_measured_pages` | D6 | `a0` tvm_guest_id, `a1` source_address, `a2` dest_address, `a3` tsm_page_type, `a4` num_pages, `a5` tvm_guest_gpa | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `FAILED` | `S:1276-1321` |
| COVH | 12 | `sbi_covh_add_tvm_zero_pages` | D6 | `a0` tvm_guest_id, `a1` base_page_address, `a2` tsm_page_type, `a3` num_pages, `a4` tvm_base_page_address | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `FAILED` | `S:1323-1356` |
| COVH | 13 | `sbi_covh_add_tvm_shared_pages` | D6 | `a0` tvm_guest_id, `a1` base_page_address, `a2` tsm_page_type, `a3` num_pages, `a4` tvm_base_page_address | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `FAILED` | `S:1358-1392` |
| COVH | 14 | `sbi_covh_create_tvm_vcpu` | D4, D6 | `a0` tvm_guest_id, `a1` tvm_vcpu_id, `a2` tvm_state_page_addr | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `FAILED` | `S:1394-1420` |
| COVH | 15 | `sbi_covh_run_tvm_vcpu` | D3 | `a0` tvm_guest_id, `a1` tvm_vcpu_id | `SUCCESS`, `INVALID_PARAM`, `FAILED` | `S:1422-1542` |
| COVH | 16 | `sbi_covh_tvm_fence` | D3 | `a0` tvm_guest_id | `SUCCESS`, `ALREADY_STARTED`, `FAILED` | `S:1544-1569` |
| COVH | 17 | `sbi_covh_tvm_invalidate_pages` | -- | `a0` tvm_guest_id, `a1` gpa, `a2` length | `SUCCESS`, `INVALID_PARAM`, `INVALID_ADDRESS`, `FAILED` | `S:1571-1610` |
| COVH | 18 | `sbi_covh_tvm_validate_pages` | -- | `a0` tvm_guest_id, `a1` gpa, `a2` length | `SUCCESS`, `INVALID_PARAM`, `INVALID_ADDRESS`, `FAILED` | `S:1612-1642` |
| COVH | 19 | `sbi_covh_tvm_remove_pages` | -- | `a0` tvm_guest_id, `a1` gpa, `a2` length | `SUCCESS`, `INVALID_PARAM`, `INVALID_ADDRESS`, `FAILED` | `S:1644-1670` |
| COVI | 0 | `sbi_covi_init_tvm_aia` | D4, D5 | `a0` tvm_guest_id, `a1` tvm_aia_params_addr, `a2` tvm_aia_params_len | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `FAILED` | `S:1678-1743` |
| COVI | 1 | `sbi_covi_set_tvm_aia_cpu_imsic_addr` | D4, D5 | `a0` tvm_guest_id, `a1` tvm_vcpu_id, `a2` tvm_vcpu_imsic_gpa | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `FAILED` | `S:1745-1775` |
| COVI | 2 | `sbi_covi_convert_aia_imsic` | D1, D5, D6 | `a0` imsic_page_addr | `SUCCESS`, `INVALID_ADDRESS`, `FAILED` | `S:1777-1799` |
| COVI | 3 | `sbi_covi_reclaim_tvm_aia_imsic` | D5 | `a0` imsic_page_addr | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `FAILED` | `S:1801-1822` |
| COVI | 4 | `sbi_covi_bind_aia_imsic` | D5 | `a0` tvm_guest_id, `a1` tvm_vcpu_id, `a2` imsic_mask | `SUCCESS`, `INVALID_PARAM`, `FAILED` | `S:1824-1854` |
| COVI | 5 | `sbi_covi_unbind_aia_imsic_begin` | D5 | `a0` tvm_guest_id, `a1` tvm_vcpu_id | `SUCCESS`, `INVALID_PARAM`, `FAILED` | `S:1856-1880` |
| COVI | 6 | `sbi_covi_unbind_aia_imsic_end` | D3, D5 | `a0` tvm_guest_id, `a1` tvm_vcpu_id | `SUCCESS`, `INVALID_PARAM`, `FAILED` | `S:1882-1908` |
| COVI | 7 | `sbi_covi_inject_tvm_cpu` | D7 | `a0` tvm_guest_id, `a1` tvm_vcpu_id, `a2` interrupt_id | `SUCCESS`, `INVALID_PARAM`, `FAILED` | `S:1910-1937` |
| COVI | 8 | `sbi_covi_rebind_aia_imsic_begin` | D5 | `a0` tvm_guest_id, `a1` tvm_vcpu_id, `a2` imsic_mask | `SUCCESS`, `INVALID_PARAM`, `FAILED` | `S:1939-1966` |
| COVI | 9 | `sbi_covi_rebind_aia_imsic_clone` | D5 | `a0` tvm_guest_id, `a1` tvm_vcpu_id | `SUCCESS`, `INVALID_PARAM`, `FAILED` | `S:1968-1991` |
| COVI | 10 | `sbi_covi_rebind_aia_imsic_end` | D3, D5 | `a0` tvm_guest_id, `a1` tvm_vcpu_id | `SUCCESS`, `INVALID_PARAM`, `FAILED` | `S:1993-2014` |
| COVG | 0 | `sbi_covg_add_mmio_region` | D2 | `a0` tvm_gpa_addr, `a1` region_len | `SUCCESS`, `INVALID_ADDRESS`, `FAILED` | `S:2026-2051` |
| COVG | 1 | `sbi_covg_remove_mmio_region` | D2 | `a0` tvm_gpa_addr, `a1` region_len | `SUCCESS`, `INVALID_ADDRESS`, `FAILED` | `S:2053-2078` |
| COVG | 2 | `sbi_covg_share_memory_region` | D2 | `a0` tvm_gpa_addr, `a1` region_len | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `FAILED` | `S:2080-2128` |
| COVG | 3 | `sbi_covg_unshare_memory_region` | D2 | `a0` tvm_gpa_addr, `a1` region_len | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `FAILED` | `S:2130-2169` |
| COVG | 4 | `sbi_covg_allow_external_interrupt` | D7 | `a0` interrupt_id | `SUCCESS`, `INVALID_PARAM`, `FAILED` | `S:2171-2194` |
| COVG | 5 | `sbi_covg_deny_external_interrupt` | D7 | `a0` interrupt_id | `SUCCESS`, `INVALID_PARAM`, `FAILED` | `S:2196-2218` |
| COVG | 6 | `sbi_covg_get_attcaps` | D8 | `a0` tvm_gpa_cap_addr, `a1` caps_size | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `FAILED` | `S:2220-2334` |
| COVG | 7 | `sbi_covg_extend_measurement` | D8 | `a0` msmt_buf_addr, `a1` msmt_buf_len, `a2` msmt_index | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `FAILED` | `S:2336-2371` |
| COVG | 8 | `sbi_covg_get_evidence` | D8 | `a0` pub_key_addr, `a1` pub_key_size, `a2` challenge_data_addr, `a3` cert_format, `a4` cert_addr_out, `a5` cert_size | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `BUSY`, `FAILED` | `S:2373-2426` |
| COVG | 9 | `sbi_covg_retrieve_secret` | D8 | `a0` buf_addr, `a1` buf_size | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `AUTH` | `S:2428-2462` |
| COVG | 10 | `sbi_covg_read_measurement` | D8 | `a0` msmt_buf_addr_out, `a1` msmt_buf_size, `a2` msmt_index | `SUCCESS`, `INVALID_ADDRESS`, `INVALID_PARAM`, `FAILED` | `S:2464-2496` |

### Spec structure layouts (generated)

| C struct | Rust type | Size | Align | Field offsets | Padding ranges |
|---|---|---:|---:|---|---|
| `nacl_shmem` | `nacl_shmem` | 12288 | 8 | `scratch`@0, `_reserved`@2048, `dirty_bitmap`@3968, `csrs`@4096 | none |
| `tsm_shmem_scratch` | `TsmShmemScratch` | 2048 | 8 | `guest_gprs`@0, `_reserved`@256 | none |
| `tsm_info` | `TsmInfo` | 48 | 8 | `tsm_state`@0, `tsm_impl_id`@4, `tsm_version`@8, `tsm_capabilities`@16, `tvm_state_pages`@24, `tvm_max_vcpus`@32, `tvm_vcpu_state_pages`@40 | [12, 16) |
| `tvm_create_params` | `TvmCreateParams` | 16 | 8 | `tvm_page_directory_addr`@0, `tvm_state_addr`@8 | none |
| `tvm_aia_params` | `TvmAiaParams` | 32 | 8 | `imsic_base_addr`@0, `group_index_bits`@8, `group_index_shift`@12, `hart_index_bits`@16, `guest_index_bits`@20, `guests_per_hart`@24 | [28, 32) |
| `AttestationCapabilities` | `AttestationCapabilities` | 336 | 8 | `tcb_svn`@0, `hash_algorithm`@8, `certificate_formats`@12, `initial_measurements`@16, `runtime_measurements`@17, `msmt_regs`@20 | [18, 20), [332, 336) |
| `MeasurementRegisterDescriptor` | `MeasurementRegisterDescriptor` | 12 | 4 | `hash_algorithm`@0, `measurement_type`@4, `tcg_pcr_index`@8 | [9, 12) |
<!-- END GENERATED SPEC TABLES -->
