//! Compile-time and runtime checks tying `opentsm::abi` to the generated
//! CoVE v0.7 specification tables (`cargo xtask spec-extract`).

use opentsm::abi::spec::{self, SPEC_COMMIT, SPEC_FUNCTIONS, SPEC_REV, SpecError, lookup_function};
use opentsm::abi::{EXT_COVG, EXT_COVH, EXT_COVI, EXT_SUPD, Error, covg, covh};

#[test]
fn test_spec_snapshot_pinned() {
    assert_eq!(SPEC_REV, "0.7");
    assert!(SPEC_COMMIT.starts_with("f9ff6c63"));
}

#[test]
fn test_all_43_spec_functions_present() {
    assert_eq!(SPEC_FUNCTIONS.len(), 43);
    let count = |ext: &str| SPEC_FUNCTIONS.iter().filter(|f| f.ext == ext).count();
    assert_eq!(count("SUPD"), 1);
    assert_eq!(count("COVH"), 20);
    assert_eq!(count("COVI"), 11);
    assert_eq!(count("COVG"), 11);
}

#[test]
fn test_function_args_decode_in_spec_order() {
    spec::verify_call_arg_positions().expect("spec argument order");
}

#[test]
fn test_per_fid_errors_match_spec() {
    let promote = lookup_function(EXT_COVH, covh::PROMOTE_TO_TVM).unwrap();
    assert_eq!(promote.name, "sbi_covh_promote_to_tvm");
    assert!(promote.allows_error(Error::InvalidAddress));
    assert!(promote.allows_error(Error::Auth));
    assert!(promote.allows_error(Error::OutOfMemory));
    assert!(promote.allows_error(Error::Failed));
    // FID 7 does not list INVALID_PARAM.
    assert!(!promote.allows_error(Error::InvalidParam));
    assert!(!promote.allows_error(Error::NotSupported));

    let finalize = lookup_function(EXT_COVH, covh::FINALIZE_TVM).unwrap();
    assert!(finalize.allows_error(Error::InvalidParam));
    assert!(!finalize.allows_error(Error::InvalidAddress));

    let global_fence = lookup_function(EXT_COVH, covh::GLOBAL_FENCE).unwrap();
    assert!(global_fence.allows_error(Error::AlreadyStarted));
    assert!(!global_fence.allows_error(Error::InvalidParam));

    // CoVE v0.7 omits SBI_ERR_FAILED from RetrieveSecret's error table.
    let secret = lookup_function(EXT_COVG, covg::RETRIEVE_SECRET).unwrap();
    assert_eq!(secret.implies_host_exit, Some(false));
    assert!(secret.allows_error(Error::Auth));
    assert!(!secret.allows_error(Error::Failed));
    assert!(!SpecError::table_has_symbol(
        secret.errors,
        SpecError::Failed
    ));

    let get_evidence = lookup_function(EXT_COVG, covg::GET_EVIDENCE).unwrap();
    assert_eq!(get_evidence.implies_host_exit, Some(true));

    assert!(lookup_function(EXT_COVI, 10).is_some());
    assert!(lookup_function(EXT_SUPD, 0).is_some());
    assert!(lookup_function(EXT_COVH, 20).is_none());
}
