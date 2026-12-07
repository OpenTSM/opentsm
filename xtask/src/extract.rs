//! Extractor for `src/sbi_cove.adoc` in `riscv-non-isa/riscv-ap-tee` (CoVE v0.7). Parses
//! function sections, C structs and enums, and `#define` constants.

use sha2::{Digest, Sha256};

use crate::model::*;

pub fn extract(adoc: &str, rev_number: &str, rev_date: &str) -> Result<SpecManifest, String> {
    let lines: Vec<&str> = adoc.lines().collect();

    let extensions = parse_extensions(&lines)?;
    if extensions.len() != 4 {
        return Err(format!(
            "expected 4 CoVE extensions, found {}",
            extensions.len()
        ));
    }

    let mut functions = Vec::new();
    let mut c_blocks: Vec<(usize, usize, String)> = Vec::new();

    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i].trim();
        if let Some((title, fid)) = parse_function_heading(line) {
            let start = i + 1;
            let mut end = lines.len();
            let mut j = i + 1;
            while j < lines.len() {
                let t = lines[j].trim_start();
                if t.starts_with("=== ") || t.starts_with("== ") {
                    end = j;
                    break;
                }
                j += 1;
            }
            let ext = extension_for_line(&extensions, start)
                .ok_or_else(|| format!("function at line {start} outside any extension"))?;
            let section = &lines[i..end];
            let func = parse_function(ext, &title, fid, start, end, section)?;
            functions.push(func);
            i = end;
            continue;
        }
        i += 1;
    }

    // Collect `[source, C]` blocks for structs, enums, and #defines.
    let mut idx = 0usize;
    while idx < lines.len() {
        if lines[idx].trim().eq_ignore_ascii_case("[source, c]")
            || lines[idx].trim().eq_ignore_ascii_case("[source,c]")
        {
            let mut j = idx + 1;
            while j < lines.len() && !is_delim(lines[j]) {
                j += 1;
            }
            if j < lines.len() {
                // `lines[j + 1]` is 1-based line `j + 2`: the first line
                // inside the `----` fence, not the `[source, C]` tag.
                let block_start = j + 2;
                let mut k = j + 1;
                while k < lines.len() && !is_delim(lines[k]) {
                    k += 1;
                }
                if k < lines.len() {
                    let body = strip_c_comments(&lines[j + 1..k].join("\n"));
                    c_blocks.push((block_start, k + 1, body));
                    idx = k + 1;
                    continue;
                }
            }
        }
        idx += 1;
    }

    let mut structs = Vec::new();
    let mut enums = Vec::new();
    let mut constants = Vec::new();

    for (start, end, body) in &c_blocks {
        for (name, value) in parse_defines(body)? {
            constants.push(ConstantSpec {
                name,
                value,
                source: span(*start, *end),
            });
        }
    }
    let mut seen_consts = std::collections::BTreeSet::new();
    constants.retain(|c| seen_consts.insert(c.name.clone()));
    // Evaluate derived constants such as `MAX_MEASUREMENT_REGISTERS`.
    let const_val = |name: &str| constants.iter().find(|c| c.name == name).map(|c| c.value);
    let max_msmt_regs = match (
        const_val("MAX_INITIAL_MEASUREMENT_REGISTERS"),
        const_val("MAX_RUNTIME_MEASUREMENT_REGISTERS"),
    ) {
        (Some(init), Some(rt)) => (init + rt) as usize,
        _ => return Err("missing MAX_INITIAL/RUNTIME_MEASUREMENT_REGISTERS defines".into()),
    };
    for c in &mut constants {
        if c.name == "MAX_MEASUREMENT_REGISTERS" {
            c.value = max_msmt_regs as u64;
        }
    }

    for (start, _end, body) in &c_blocks {
        for en in parse_enums(body, *start)? {
            enums.push(en);
        }
        for st in parse_structs(body, *start, max_msmt_regs)? {
            structs.push(st);
        }
    }
    let mut seen_structs = std::collections::BTreeSet::new();
    structs.retain(|s| seen_structs.insert(s.name.clone()));
    let mut seen_enums = std::collections::BTreeSet::new();
    enums.retain(|e| seen_enums.insert(e.name.clone()));

    let sha256 = format!("{:x}", Sha256::digest(adoc.as_bytes()));

    Ok(SpecManifest {
        schema_version: 1,
        spec: SpecSource {
            repo: PINNED_SPEC_REPO.into(),
            commit: PINNED_SPEC_COMMIT.into(),
            document: PINNED_SPEC_DOCUMENT.into(),
            rev_number: rev_number.into(),
            rev_date: rev_date.into(),
            sha256,
        },
        abi: AbiEncoding {
            // Protocol constants from the `a6` format (`S:16-34`) and the
            // CoVE FID namespace table (`S:53-55`).
            a6_fid_bits: [0, 15],
            a6_reserved_bits: [16, 25],
            a6_sdid_bits: [26, 31],
            cove_fid_range: [0, 1023],
            cove_io_fid_range: [1024, 1087],
        },
        extensions,
        functions,
        structs,
        enums,
        constants,
    })
}

fn span(start: usize, end: usize) -> SourceSpan {
    SourceSpan {
        commit: PINNED_SPEC_COMMIT
            .get(..8)
            .unwrap_or(PINNED_SPEC_COMMIT)
            .into(),
        lines: [start, end.max(start).saturating_sub(1).max(start)],
    }
}

fn is_delim(line: &str) -> bool {
    let t = line.trim();
    t.len() >= 4 && t.chars().all(|c| c == '-')
}

fn parse_extensions(lines: &[&str]) -> Result<Vec<ExtensionSpec>, String> {
    let mut out = Vec::new();
    for (idx, raw) in lines.iter().enumerate() {
        let line = raw.trim();
        if !line.starts_with("== ") || line.starts_with("=== ") {
            continue;
        }
        let Some(eid_pos) = line.find("(EID #0x") else {
            continue;
        };
        let rest = &line[eid_pos + 8..];
        let hex_end = rest.find(' ').ok_or("malformed EID heading")?;
        let eid = u64::from_str_radix(&rest[..hex_end], 16).map_err(|e| e.to_string())?;
        let q1 = rest
            .find('"')
            .ok_or("missing opening quote in EID heading")?;
        let q2 = rest[q1 + 1..].find('"').ok_or("missing closing quote")? + q1 + 1;
        let name = rest[q1 + 1..q2].to_string();
        let title = line[3..eid_pos].trim().to_string();
        out.push(ExtensionSpec {
            name,
            eid,
            eid_hex: format!("0x{eid:08X}"),
            title,
            source: span(idx + 1, idx + 2),
        });
    }
    Ok(out)
}

fn extension_for_line(exts: &[ExtensionSpec], line: usize) -> Option<&ExtensionSpec> {
    exts.iter().rev().find(|e| e.source.lines[0] <= line)
}

fn parse_function_heading(line: &str) -> Option<(String, u64)> {
    let rest = line.strip_prefix("=== Function: ")?;
    let fid_pos = rest.rfind("(FID #")?;
    let title = rest[..fid_pos].trim().to_string();
    let fid_str = rest[fid_pos + 6..].trim_end_matches(')').trim();
    let fid = fid_str.parse().ok()?;
    Some((title, fid))
}

fn parse_function(
    ext: &ExtensionSpec,
    title: &str,
    fid: u64,
    start: usize,
    end: usize,
    section: &[&str],
) -> Result<FunctionSpec, String> {
    let section_text = section.join("\n");
    let prototype = extract_prototype(&section_text)
        .ok_or_else(|| format!("no sbiret prototype found for FID {fid} at line {start}"))?;
    let (fn_name, raw_params) = split_prototype(&prototype)?;

    let expected_prefix = format!("sbi_{}_", ext.name.to_ascii_lowercase());
    if !fn_name.starts_with(&expected_prefix) {
        return Err(format!(
            "unexpected function name {fn_name} in {}",
            ext.name
        ));
    }

    let mut args = Vec::new();
    if raw_params.trim() != "void" && !raw_params.trim().is_empty() {
        for chunk in split_params_lenient(&raw_params) {
            let tokens: Vec<&str> = chunk.split_whitespace().collect();
            if tokens.len() < 2 {
                return Err(format!("cannot parse parameter '{chunk}' in {fn_name}"));
            }
            let name = tokens[tokens.len() - 1].to_string();
            let c_type = tokens[..tokens.len() - 1].join(" ");
            let reg = format!("a{}", args.len());
            let kind = classify_arg(&name, &ext.name);
            let (align, zero_allowed) = infer_arg_constraints(&name, &section_text);
            args.push(ArgSpec {
                reg,
                name,
                c_type,
                kind,
                align,
                zero_allowed,
            });
        }
    }

    let errors = parse_error_table(section);
    if errors.is_empty() {
        return Err(format!(
            "no error table parsed for {fn_name} at line {start}"
        ));
    }

    let implies_host_exit = if ext.name == "COVG" {
        Some(
            errors
                .iter()
                .find(|e| e.symbol == "SBI_SUCCESS")
                .is_some_and(|e| e.description.contains("implies an exit to the host")),
        )
    } else {
        None
    };

    let returns_desc = extract_returns_sentence(&section_text).unwrap_or_default();
    let ret_value = infer_return_value(&fn_name, &returns_desc);

    Ok(FunctionSpec {
        ext: ext.name.clone(),
        eid_hex: ext.eid_hex.clone(),
        fid,
        name: fn_name,
        title: title.into(),
        prototype: collapse_ws(&prototype),
        args,
        returns: ReturnSpec {
            value: ret_value,
            description: returns_desc,
        },
        errors,
        implies_host_exit,
        source: span(start, end),
    })
}

fn extract_prototype(section: &str) -> Option<String> {
    let pos = section.find("struct sbiret ")?;
    let rest = &section[pos..];
    let end = rest.find(");")? + 2;
    Some(rest[..end].to_string())
}

fn split_prototype(proto: &str) -> Result<(String, String), String> {
    let prefix = "struct sbiret ";
    if !proto.starts_with(prefix) {
        return Err("prototype missing 'struct sbiret ' prefix".into());
    }
    let open = proto.find('(').ok_or("missing '(' in prototype")?;
    let close = proto.rfind(')').ok_or("missing ')' in prototype")?;
    let head = proto
        .get(prefix.len()..open)
        .ok_or("malformed prototype head")?
        .trim()
        .to_string();
    let params = proto
        .get(open + 1..close)
        .ok_or("malformed prototype parameter list")?
        .to_string();
    Ok((head, params))
}

fn split_params_lenient(params: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in params.split(',') {
        let trimmed = part.trim();
        // Tolerate a missing comma between `unsigned long` parameters.
        if trimmed.matches("unsigned long").count() > 1 {
            let mut current = String::new();
            for tok in trimmed.split_whitespace() {
                if tok == "unsigned" && !current.is_empty() {
                    out.push(current.trim().to_string());
                    current.clear();
                }
                if !current.is_empty() {
                    current.push(' ');
                }
                current.push_str(tok);
            }
            if !current.is_empty() {
                out.push(current.trim().to_string());
            }
        } else if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn classify_arg(name: &str, ext: &str) -> String {
    if name.contains("gpa")
        || name == "fdt_addr"
        || name == "tap_addr"
        || name == "tvm_base_page_address"
    {
        return "guest_phys_addr".into();
    }
    if ext == "COVG" && (name.ends_with("_addr") || name.ends_with("_addr_out")) {
        return "guest_phys_addr".into();
    }
    if name.ends_with("_addr") || name.ends_with("_address") {
        return "host_phys_addr".into();
    }
    "u64".into()
}

fn infer_arg_constraints(name: &str, section: &str) -> (Option<u64>, bool) {
    // Join wrapped lines into paragraphs first so constraints across lines
    // (S:1101, S:1133-1137, S:2408-2409) are not missed.
    let mut paragraphs = Vec::new();
    let mut current = String::new();
    let mut in_code = false;
    for line in section.lines() {
        let t = line.trim();
        if is_delim(line) {
            in_code = !in_code;
            continue;
        }
        if in_code || t.starts_with('|') || t.starts_with("[source") {
            if !current.is_empty() {
                paragraphs.push(collapse_ws(&current));
                current.clear();
            }
            continue;
        }
        if t.is_empty() {
            if !current.is_empty() {
                paragraphs.push(collapse_ws(&current));
                current.clear();
            }
        } else {
            current.push(' ');
            current.push_str(t);
        }
    }
    if !current.is_empty() {
        paragraphs.push(collapse_ws(&current));
    }
    let prose = paragraphs.join("\n");

    let quoted = format!("`{name}`");
    // S:2238 and S:2328 spell `tvm_gpa_cap_addr` as `tvm_cap_addr`/`tvm_caps_addr`.
    let aliases: &[&str] = match name {
        "tvm_gpa_cap_addr" => &["`tvm_cap_addr`", "`tvm_caps_addr`"],
        _ => &[],
    };
    let is_size_or_len =
        name.ends_with("_len") || name.ends_with("_size") || name == "len" || name == "length";
    let mut align = None;
    let mut zero_allowed = false;
    for sentence in prose.split('.') {
        if !sentence.contains(&quoted) && !aliases.iter().any(|a| sentence.contains(a)) {
            continue;
        }
        // Sizes are byte counts: S:2238 says "caps_size must be page aligned"
        // alongside `tvm_cap_addr`; that is an address alignment, not a size rule.
        if !is_size_or_len {
            if sentence.contains("64B-aligned")
                || (sentence.contains("64-byte") && sentence.contains("align"))
            {
                align = Some(64);
            } else if sentence.contains("4B-aligned") {
                align = Some(4);
            } else if sentence.contains("8B-aligned")
                || sentence.contains("8-byte aligned")
                || sentence.contains("8-bytes aligned")
                || sentence.contains("8-byte-aligned")
                || sentence.contains("8-bytes-aligned")
            {
                align = Some(8);
            } else if sentence.contains("16 KiB") {
                align = Some(16384);
            } else if sentence.contains("4 KiB-aligned")
                || sentence.contains("page aligned")
                || sentence.contains("page-aligned")
            {
                align = Some(4096);
            }
        }
        if sentence.contains("set to 0")
            || sentence.contains("may be 0")
            || sentence.contains("optional")
            || sentence.contains("set to `0`")
        {
            zero_allowed = true;
        }
    }
    (align, zero_allowed)
}

fn extract_returns_sentence(section: &str) -> Option<String> {
    let mut lines = section.lines();
    while let Some(line) = lines.next() {
        if line.contains("*Returns*") {
            let mut text = line.trim().to_string();
            while !text.contains('.') {
                if let Some(next) = lines.next() {
                    if next.trim().is_empty() {
                        break;
                    }
                    text.push(' ');
                    text.push_str(next.trim());
                } else {
                    break;
                }
            }
            return Some(collapse_ws(&text));
        }
    }
    None
}

fn infer_return_value(fn_name: &str, desc: &str) -> Option<String> {
    if fn_name.ends_with("get_tsm_info") {
        Some("bytes_written".into())
    } else if fn_name.ends_with("create_tvm") || fn_name.ends_with("promote_to_tvm") {
        Some("tvm_guest_id".into())
    } else if fn_name.ends_with("run_tvm_vcpu") {
        Some("resumable_flag".into())
    } else if fn_name.ends_with("get_active_domains") {
        Some("active_domains_bitmap".into())
    } else if desc.contains("number of bytes") || fn_name.ends_with("read_measurement") {
        Some("bytes_written".into())
    } else {
        None
    }
}

fn parse_error_table(section: &[&str]) -> Vec<ErrorSpec> {
    let mut rows = Vec::new();
    let mut in_table = false;
    let mut is_error_table = false;
    let mut current: Option<(String, String)> = None;

    for raw in section {
        let line = raw.trim_end();
        let t = line.trim();
        if t == "|===" {
            if in_table {
                if let Some((sym, desc)) = current.take() {
                    push_error_row(&mut rows, sym, desc);
                }
                in_table = false;
                is_error_table = false;
            } else {
                in_table = true;
            }
            continue;
        }
        if !in_table {
            continue;
        }
        if t.starts_with("| Error code") && t.contains("Description") {
            is_error_table = true;
            continue;
        }
        if !is_error_table {
            continue;
        }
        if let Some(rest) = t.strip_prefix("| SBI_") {
            if let Some((sym, desc)) = current.take() {
                push_error_row(&mut rows, sym, desc);
            }
            let cell = format!("SBI_{rest}");
            if let Some(bar) = cell.find('|') {
                let sym = cell[..bar].trim().to_string();
                let desc = cell[bar + 1..].trim().to_string();
                current = Some((sym, desc));
            }
        } else if let Some((_, desc)) = current.as_mut() {
            let cont = t.strip_prefix('|').map(str::trim).unwrap_or(t);
            if !cont.is_empty() {
                desc.push(' ');
                desc.push_str(cont);
            }
        }
    }
    rows
}

fn push_error_row(rows: &mut Vec<ErrorSpec>, symbol: String, description: String) {
    let short_name = symbol
        .strip_prefix("SBI_ERR_")
        .or_else(|| symbol.strip_prefix("SBI_"))
        .unwrap_or(&symbol)
        .to_string();
    let description = collapse_ws(&description);
    let mentioned_idents = backtick_idents(&description);
    rows.push(ErrorSpec {
        symbol,
        short_name,
        description,
        mentioned_idents,
    });
}

fn backtick_idents(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('`') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('`') else { break };
        let ident = &rest[..end];
        if ident
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            out.push(ident.to_string());
        }
        rest = &rest[end + 1..];
    }
    out
}

pub fn strip_c_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i += 2;
            out.push(' ');
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else {
            let Some(ch) = input[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn parse_defines(body: &str) -> Result<Vec<(String, u64)>, String> {
    let joined = body.replace("\\\n", " ");
    let mut out = Vec::new();
    for line in joined.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix("#define ") else {
            continue;
        };
        let Some((name, val_part)) = rest.split_once(char::is_whitespace) else {
            continue;
        };
        let val_str = collapse_ws(val_part);
        let value = if name == "MAX_MEASUREMENT_REGISTERS" {
            // Evaluated from INITIAL + RUNTIME.
            0
        } else if let Some(hex) = val_str.trim_matches(['(', ')']).strip_prefix("0x") {
            u64::from_str_radix(hex, 16)
                .map_err(|e| format!("invalid hex #define {name} = {val_str}: {e}"))?
        } else if let Some(shift) = val_str.strip_prefix("(1 << ") {
            let bit: u32 = shift
                .trim_end_matches(')')
                .trim()
                .parse()
                .map_err(|e| format!("invalid shift #define {name} = {val_str}: {e}"))?;
            1u64.checked_shl(bit)
                .ok_or_else(|| format!("shift out of range in #define {name} = {val_str}"))?
        } else {
            val_str
                .parse()
                .map_err(|e| format!("unrecognized #define {name} = {val_str}: {e}"))?
        };
        out.push((name.to_string(), value));
    }
    Ok(out)
}

fn line_at(text: &str, byte_offset: usize, start_line: usize) -> usize {
    start_line
        + text[..byte_offset.min(text.len())]
            .bytes()
            .filter(|&b| b == b'\n')
            .count()
}

fn parse_enums(body: &str, start_line: usize) -> Result<Vec<EnumSpec>, String> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(pos) = rest.find("enum ") {
        let enum_byte = body.len() - rest.len() + pos;
        rest = &rest[pos..];
        // Skip field declarations such as `enum HashAlgorithm hash_algorithm;`.
        let open = match (rest.find('{'), rest.find(';')) {
            (Some(open), Some(semi)) if semi < open => {
                rest = &rest[semi + 1..];
                continue;
            }
            (Some(open), _) => open,
            (None, _) => break,
        };
        let Some(close) = rest[open..].find('}') else {
            break;
        };
        let header = rest.get(5..open).ok_or("malformed enum header")?.trim();
        let name = header.split([' ', ':']).next().unwrap_or("").to_string();
        let inner = rest
            .get(open + 1..open + close)
            .ok_or("malformed enum body")?;
        let close_line = line_at(body, enum_byte + open + close, start_line);
        let mut variants = Vec::new();
        let mut next_val = 0i64;
        // Tolerate a missing comma between variant lines (HashAlgorithm
        // Sha_512 / Sha3_384).
        let normalized = fix_missing_enum_commas(inner);
        for item in normalized.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            if let Some((vname, expr)) = item.split_once('=') {
                let vname = vname.trim().to_string();
                let expr = expr.trim();
                let val: i64 = expr
                    .parse()
                    .map_err(|e| format!("bad enum value '{expr}' for {name}.{vname}: {e}"))?;
                variants.push(EnumVariant {
                    name: vname,
                    value: val,
                });
                next_val = val + 1;
            } else {
                variants.push(EnumVariant {
                    name: item.to_string(),
                    value: next_val,
                });
                next_val += 1;
            }
        }
        let enum_line = line_at(body, enum_byte, start_line);
        out.push(EnumSpec {
            name,
            variants,
            source: span(enum_line, close_line + 1),
        });
        rest = &rest[open + close + 1..];
    }
    Ok(out)
}

fn fix_missing_enum_commas(inner: &str) -> String {
    let mut out = String::new();
    for (idx, line) in inner.lines().enumerate() {
        let t = line.trim();
        if !t.is_empty() && !t.ends_with(',') && !t.contains('=') {
            // If the next non-empty line starts another variant, insert
            // the missing comma.
            let next_non_empty = inner
                .lines()
                .skip(idx + 1)
                .map(str::trim)
                .find(|l| !l.is_empty());
            if let Some(next) = next_non_empty
                && next.starts_with(char::is_uppercase)
            {
                out.push_str(line);
                out.push(',');
                out.push('\n');
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn c_primitive_layout(ty: &str) -> Option<(usize, usize)> {
    let t = ty.trim();
    if t == "uint8_t" {
        Some((1, 1))
    } else if t == "uint32_t" || t.starts_with("enum ") {
        Some((4, 4))
    } else if t == "uint64_t" || t == "unsigned long" {
        Some((8, 8))
    } else {
        None
    }
}

fn parse_structs(
    body: &str,
    start_line: usize,
    max_msmt_regs: usize,
) -> Result<Vec<StructSpec>, String> {
    struct RawField {
        c_type: String,
        name: String,
        array_len: Option<usize>,
        line: usize,
    }
    struct RawStruct {
        name: String,
        fields: Vec<RawField>,
        struct_line: usize,
        close_line: usize,
    }

    let mut raw_structs = Vec::new();
    let mut rest = body;
    while let Some(pos) = rest.find("struct ") {
        rest = &rest[pos..];
        let open = match (rest.find('{'), rest.find(';')) {
            (Some(open), Some(semi)) if semi < open => {
                rest = &rest[semi + 1..];
                continue;
            }
            (Some(open), _) => open,
            (None, _) => break,
        };
        let Some(close) = rest[open..].find('}') else {
            break;
        };
        let header = rest.get(7..open).ok_or("malformed struct header")?.trim();
        if header.contains('(') || header.is_empty() {
            rest = rest.get(open + close + 1..).unwrap_or("");
            continue;
        }
        let name = header.to_string();
        let struct_byte = body.len() - rest.len();
        let inner = rest
            .get(open + 1..open + close)
            .ok_or("malformed struct body")?;

        let mut raw_fields = Vec::new();
        let mut field_cursor = 0usize;

        for raw_field in inner.split(';') {
            let raw_start = field_cursor;
            field_cursor += raw_field.len() + 1;
            let lead = raw_field.len() - raw_field.trim_start().len();
            let field_line = line_at(body, struct_byte + open + 1 + raw_start + lead, start_line);
            let f = collapse_ws(raw_field);
            if f.is_empty() {
                continue;
            }
            let (c_type, fname, array_len): (String, String, Option<usize>) =
                if let Some(bracket) = f.find('[') {
                    let Some(close_b) = f[bracket..].find(']').map(|i| bracket + i) else {
                        return Err(format!("unclosed '[' in struct {name} field '{f}'"));
                    };
                    let len_str = &f[bracket + 1..close_b];
                    let array_len = if len_str == "MAX_MEASUREMENT_REGISTERS" {
                        max_msmt_regs
                    } else {
                        len_str.parse::<usize>().map_err(|e| {
                            format!("bad array length '{len_str}' in struct {name}: {e}")
                        })?
                    };
                    let before = f[..bracket].trim();
                    let after = f[close_b + 1..].trim();
                    if after.is_empty() && before.contains(' ') {
                        // Standard C: `uint64_t scratch[256]`
                        let mut it = before.rsplitn(2, ' ');
                        let var = it.next().unwrap_or("").to_string();
                        let ty = it.next().unwrap_or("").to_string();
                        (ty, var, Some(array_len))
                    } else if !after.is_empty() && !before.contains(' ') {
                        // CoVE v0.7 `msmt_regs`: array size precedes the field name.
                        (before.to_string(), after.to_string(), Some(array_len))
                    } else {
                        continue;
                    }
                } else {
                    let mut it = f.rsplitn(2, ' ');
                    let var = it.next().unwrap_or("").to_string();
                    let ty = it.next().unwrap_or("").to_string();
                    (ty, var, None)
                };

            raw_fields.push(RawField {
                c_type,
                name: fname,
                array_len,
                line: field_line,
            });
        }

        raw_structs.push(RawStruct {
            name,
            fields: raw_fields,
            struct_line: line_at(body, struct_byte, start_line),
            close_line: line_at(body, struct_byte + open + close, start_line),
        });
        rest = &rest[open + close + 1..];
    }

    // Second pass: resolve struct field layouts once referenced struct types
    // (e.g. `MeasurementRegisterDescriptor` in `AttestationCapabilities`)
    // have been parsed.
    let mut resolved: std::collections::BTreeMap<String, (usize, usize)> =
        std::collections::BTreeMap::new();
    loop {
        let mut progressed = false;
        for raw in &raw_structs {
            if resolved.contains_key(&raw.name) {
                continue;
            }
            let mut offset = 0usize;
            let mut struct_align = 1usize;
            let mut ready = true;
            for field in &raw.fields {
                let key = field
                    .c_type
                    .trim()
                    .strip_prefix("struct ")
                    .unwrap_or(field.c_type.trim());
                let Some((elem_size, elem_align)) =
                    c_primitive_layout(&field.c_type).or_else(|| resolved.get(key).copied())
                else {
                    ready = false;
                    break;
                };
                struct_align = struct_align.max(elem_align);
                let aligned = align_up(offset, elem_align);
                offset = aligned + elem_size * field.array_len.unwrap_or(1);
            }
            if ready {
                resolved.insert(
                    raw.name.clone(),
                    (align_up(offset, struct_align), struct_align),
                );
                progressed = true;
            }
        }
        if resolved.len() == raw_structs.len() {
            break;
        }
        if !progressed {
            for raw in &raw_structs {
                if resolved.contains_key(&raw.name) {
                    continue;
                }
                for field in &raw.fields {
                    let key = field
                        .c_type
                        .trim()
                        .strip_prefix("struct ")
                        .unwrap_or(field.c_type.trim());
                    if c_primitive_layout(&field.c_type).is_none() && !resolved.contains_key(key) {
                        return Err(format!(
                            "unrecognized C field type `{}` in struct {}.{} (line {})",
                            field.c_type, raw.name, field.name, field.line
                        ));
                    }
                }
            }
            return Err("cyclic struct layout dependency".to_string());
        }
    }

    let mut out = Vec::with_capacity(raw_structs.len());
    for raw in raw_structs {
        let mut fields = Vec::with_capacity(raw.fields.len());
        let mut offset = 0usize;
        let mut struct_align = 1usize;
        for field in raw.fields {
            let key = field
                .c_type
                .trim()
                .strip_prefix("struct ")
                .unwrap_or(field.c_type.trim());
            let (elem_size, elem_align) = c_primitive_layout(&field.c_type)
                .or_else(|| resolved.get(key).copied())
                .ok_or_else(|| {
                    format!(
                        "unrecognized C field type `{}` in struct {}.{} (line {})",
                        field.c_type, raw.name, field.name, field.line
                    )
                })?;
            struct_align = struct_align.max(elem_align);
            let aligned = align_up(offset, elem_align);
            let total_size = elem_size * field.array_len.unwrap_or(1);
            fields.push(FieldSpec {
                name: field.name,
                c_type: field.c_type,
                offset: aligned,
                size: total_size,
                align: elem_align,
                array_len: field.array_len,
            });
            offset = aligned + total_size;
        }

        let size = align_up(offset, struct_align);
        let mut padding = Vec::new();
        let mut cursor = 0usize;
        for field in &fields {
            if field.offset > cursor {
                padding.push(PaddingRange {
                    offset: cursor,
                    len: field.offset - cursor,
                });
            }
            cursor = field.offset + field.size;
        }
        if size > cursor {
            padding.push(PaddingRange {
                offset: cursor,
                len: size - cursor,
            });
        }

        let rust_type = match raw.name.as_str() {
            "tsm_info" => "TsmInfo",
            "tvm_create_params" => "TvmCreateParams",
            "tvm_aia_params" => "TvmAiaParams",
            "tsm_shmem_scratch" => "TsmShmemScratch",
            other => other,
        }
        .to_string();

        out.push(StructSpec {
            name: raw.name,
            rust_type,
            size,
            align: struct_align,
            fields,
            padding,
            source: span(raw.struct_line, raw.close_line + 1),
        });
    }
    Ok(out)
}

fn align_up(value: usize, align: usize) -> usize {
    (value + align - 1) & !(align - 1)
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn test_extract_type_spans_match_spec_lines() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let adoc = std::fs::read_to_string(root.join("spec/ref/sbi_cove.adoc")).unwrap();
        let lines: Vec<&str> = adoc.lines().collect();
        let manifest = extract(&adoc, PINNED_SPEC_REV_NUMBER, PINNED_SPEC_REV_DATE).unwrap();
        for st in &manifest.structs {
            let [first, last] = st.source.lines;
            assert!(
                lines[first - 1].starts_with(&format!("struct {} {{", st.name)),
                "struct {} starts at {first}: {}",
                st.name,
                lines[first - 1]
            );
            assert_eq!(lines[last - 1].trim(), "};", "struct {} end", st.name);
        }
        for en in &manifest.enums {
            let [first, last] = en.source.lines;
            assert!(
                lines[first - 1].starts_with(&format!("enum {} ", en.name)),
                "enum {} starts at {first}: {}",
                en.name,
                lines[first - 1]
            );
            assert!(
                lines[last - 1].trim_start().starts_with('}'),
                "enum {} ends at {last}: {}",
                en.name,
                lines[last - 1]
            );
        }
    }
}
