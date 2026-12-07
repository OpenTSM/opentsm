//! Data model for the machine-readable CoVE v0.7 manifest.

use serde::{Deserialize, Serialize};

pub const PINNED_SPEC_REPO: &str = "riscv-non-isa/riscv-ap-tee";
pub const PINNED_SPEC_COMMIT: &str = "f9ff6c63f27cdbcc15cc8d8d839bae2f01ef539f";
/// CoVE specification revision number (`revnumber`) at [`PINNED_SPEC_COMMIT`].
pub const PINNED_SPEC_REV_NUMBER: &str = "0.7";
/// CoVE specification revision date (`revdate`) at [`PINNED_SPEC_COMMIT`].
pub const PINNED_SPEC_REV_DATE: &str = "8/2024";
pub const PINNED_SPEC_DOCUMENT: &str = "src/sbi_cove.adoc";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecManifest {
    pub schema_version: u32,
    pub spec: SpecSource,
    pub abi: AbiEncoding,
    pub extensions: Vec<ExtensionSpec>,
    pub functions: Vec<FunctionSpec>,
    pub structs: Vec<StructSpec>,
    pub enums: Vec<EnumSpec>,
    pub constants: Vec<ConstantSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecSource {
    pub repo: String,
    pub commit: String,
    pub document: String,
    pub rev_number: String,
    pub rev_date: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbiEncoding {
    pub a6_fid_bits: [u8; 2],
    pub a6_reserved_bits: [u8; 2],
    pub a6_sdid_bits: [u8; 2],
    pub cove_fid_range: [u64; 2],
    pub cove_io_fid_range: [u64; 2],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSpan {
    pub commit: String,
    pub lines: [usize; 2],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionSpec {
    pub name: String,
    pub eid: u64,
    pub eid_hex: String,
    pub title: String,
    pub source: SourceSpan,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionSpec {
    pub ext: String,
    pub eid_hex: String,
    pub fid: u64,
    pub name: String,
    pub title: String,
    pub prototype: String,
    pub args: Vec<ArgSpec>,
    pub returns: ReturnSpec,
    pub errors: Vec<ErrorSpec>,
    /// `Some(true)` if the success row says "This implies an exit to the
    /// host", `Some(false)` if a COVG success row omits it, `None` otherwise.
    pub implies_host_exit: Option<bool>,
    pub source: SourceSpan,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgSpec {
    pub reg: String,
    pub name: String,
    pub c_type: String,
    pub kind: String,
    pub align: Option<u64>,
    pub zero_allowed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReturnSpec {
    pub value: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorSpec {
    pub symbol: String,
    pub short_name: String,
    pub description: String,
    pub mentioned_idents: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructSpec {
    pub name: String,
    pub rust_type: String,
    pub size: usize,
    pub align: usize,
    pub fields: Vec<FieldSpec>,
    pub padding: Vec<PaddingRange>,
    pub source: SourceSpan,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldSpec {
    pub name: String,
    pub c_type: String,
    pub offset: usize,
    pub size: usize,
    pub align: usize,
    pub array_len: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaddingRange {
    pub offset: usize,
    pub len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnumSpec {
    pub name: String,
    pub variants: Vec<EnumVariant>,
    pub source: SourceSpan,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnumVariant {
    pub name: String,
    pub value: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstantSpec {
    pub name: String,
    pub value: u64,
    pub source: SourceSpan,
}

impl SpecManifest {
    pub fn to_pretty_json(&self) -> String {
        let mut out = serde_json::to_string_pretty(self).expect("manifest serializes");
        out.push('\n');
        out
    }
}
