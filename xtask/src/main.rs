//! `cargo xtask` pipeline for opentsm. `spec-extract` parses `sbi_cove.adoc`
//! and regenerates the manifest and assertions; `spec-check` verifies that
//! committed artifacts match the pinned spec snapshot.

mod codegen;
mod extract;
mod model;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use sha2::{Digest, Sha256};

use model::{PINNED_SPEC_COMMIT, PINNED_SPEC_REV_DATE, PINNED_SPEC_REV_NUMBER, SpecManifest};

/// SHA-256 of `sbi_cove.adoc` @ `f9ff6c63f27cdbcc15cc8d8d839bae2f01ef539f`
/// (rev 0.7, 2,809 lines). Verified when the vendored snapshot in `spec/ref/`
/// is used outside a git checkout of `riscv-ap-tee`.
const PINNED_SPEC_ADOC_SHA256: &str =
    "4111c5c8d3aea42d6b8dfd91eeb21433c9f9f3dadd8eea4bea581960a66a7d7d";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives in <workspace>/xtask")
        .to_path_buf()
}

fn default_spec_path(root: &Path) -> PathBuf {
    if let Ok(dir) = std::env::var("COVE_SPEC_DIR") {
        return PathBuf::from(dir).join("src/sbi_cove.adoc");
    }
    root.join("spec/ref/sbi_cove.adoc")
}

fn check_pinned_commit(spec_path: &Path, bytes: &[u8]) -> Result<(), String> {
    let digest = format!("{:x}", Sha256::digest(bytes));
    if digest != PINNED_SPEC_ADOC_SHA256 {
        return Err(format!(
            "spec {} SHA-256 is {digest}, expected {PINNED_SPEC_ADOC_SHA256} (rev 0.7 @ {PINNED_SPEC_COMMIT})",
            spec_path.display()
        ));
    }
    let Some(repo_dir) = spec_path.parent().and_then(Path::parent) else {
        return Ok(());
    };
    if !repo_dir.join(".git").exists() {
        return Ok(());
    }
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| format!("failed to run git rev-parse on spec repo: {e}"))?;
    if !output.status.success() {
        return Err("git rev-parse HEAD failed for CoVE spec repository".into());
    }
    let head = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if head != PINNED_SPEC_COMMIT {
        return Err(format!(
            "CoVE spec repository is at {head}, but manifest pins {PINNED_SPEC_COMMIT}. \
             Re-run `cargo xtask spec-extract` after reviewing the spec diff and updating PINNED_SPEC_COMMIT."
        ));
    }
    Ok(())
}

struct Artifacts {
    manifest_json: String,
    rust_spec: String,
    c_header: String,
    golden: String,
    golden_json: String,
    forwarding: String,
    doc_section: String,
}

fn build_artifacts(manifest: &SpecManifest) -> Artifacts {
    Artifacts {
        manifest_json: manifest.to_pretty_json(),
        rust_spec: codegen::generate_rust_spec(manifest),
        c_header: codegen::generate_c_header(manifest),
        golden: codegen::generate_conformance_golden(manifest),
        golden_json: codegen::generate_golden_json(manifest),
        forwarding: codegen::generate_dispatch_forwarding(manifest),
        doc_section: codegen::generate_spec_map_section(manifest),
    }
}

/// Formats generated Rust through `rustfmt` so `cargo fmt` and
/// `cargo xtask spec-check` agree byte for byte. Fails closed if `rustfmt`
/// is missing or rejects the input.
fn canonical_content(path: &Path, content: &str) -> Result<String, String> {
    if path.extension().and_then(|e| e.to_str()) != Some("rs") {
        return Ok(content.to_string());
    }
    let mut child = std::process::Command::new("rustfmt")
        .args(["--edition", "2024", "--emit", "stdout"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("rustfmt is required for {}: {e}", path.display()))?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write as _;
        stdin
            .write_all(content.as_bytes())
            .map_err(|e| format!("writing {} to rustfmt: {e}", path.display()))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("running rustfmt on {}: {e}", path.display()))?;
    if !out.status.success() {
        return Err(format!(
            "rustfmt failed on {} ({}): {}",
            path.display(),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("rustfmt output for {}: {e}", path.display()))
}

fn write_or_check(
    path: &Path,
    content: &str,
    check: bool,
    failures: &mut usize,
) -> Result<(), String> {
    let canonical = canonical_content(path, content)?;
    let content = canonical.as_str();
    if check {
        match std::fs::read_to_string(path) {
            Ok(existing) if existing == content => {
                println!("ok   {} (up to date)", path.display());
                Ok(())
            }
            Ok(_) => {
                eprintln!(
                    "FAIL {} is stale; run `cargo xtask spec-extract`",
                    path.display()
                );
                *failures += 1;
                Ok(())
            }
            Err(e) => {
                eprintln!(
                    "FAIL {} missing ({e}); run `cargo xtask spec-extract`",
                    path.display()
                );
                *failures += 1;
                Ok(())
            }
        }
    } else {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(path, content).map_err(|e| format!("writing {}: {e}", path.display()))?;
        println!("wrote {}", path.display());
        Ok(())
    }
}

fn update_doc_section(
    doc_path: &Path,
    section: &str,
    check: bool,
    failures: &mut usize,
) -> Result<(), String> {
    let existing = std::fs::read_to_string(doc_path)
        .map_err(|e| format!("reading {}: {e}", doc_path.display()))?;
    let begins: Vec<usize> = existing
        .match_indices(codegen::BEGIN_GENERATED)
        .map(|(i, _)| i)
        .collect();
    let ends: Vec<usize> = existing
        .match_indices(codegen::END_GENERATED)
        .map(|(i, _)| i)
        .collect();
    let markers = match (begins.as_slice(), ends.as_slice()) {
        ([], []) => None,
        ([start], [end]) if start < end => Some((*start, *end)),
        _ => {
            return Err(format!(
                "{}: malformed generated-section markers ({} begin, {} end; expected none or one ordered pair)",
                doc_path.display(),
                begins.len(),
                ends.len(),
            ));
        }
    };
    let rendered = if let Some((start, end)) = markers {
        let end = end + codegen::END_GENERATED.len();
        let mut s = String::with_capacity(existing.len() + section.len());
        s.push_str(&existing[..start]);
        s.push_str(section.trim_end());
        s.push_str(&existing[end..]);
        s
    } else {
        let mut s = existing;
        if !s.ends_with('\n') {
            s.push('\n');
        }
        s.push_str("\n## Generated spec function signatures and error tables\n\n");
        s.push_str(section);
        s
    };
    write_or_check(doc_path, &rendered, check, failures)
}

fn run(check: bool, spec_override: Option<PathBuf>) -> Result<(), String> {
    let root = workspace_root();
    let spec_path = spec_override.unwrap_or_else(|| default_spec_path(&root));
    let bytes = std::fs::read(&spec_path).map_err(|e| {
        format!(
            "cannot read spec {}: {e} (set COVE_SPEC_DIR or pass --spec)",
            spec_path.display()
        )
    })?;
    check_pinned_commit(&spec_path, &bytes)?;

    let adoc = String::from_utf8(bytes)
        .map_err(|e| format!("spec {} is not valid UTF-8: {e}", spec_path.display()))?;
    let manifest = extract::extract(&adoc, PINNED_SPEC_REV_NUMBER, PINNED_SPEC_REV_DATE)?;
    println!(
        "Extracted {} functions, {} structs, {} enums, {} constants from {}",
        manifest.functions.len(),
        manifest.structs.len(),
        manifest.enums.len(),
        manifest.constants.len(),
        spec_path.display()
    );

    if manifest.functions.len() != 43 {
        return Err(format!(
            "expected 43 functions (SUPD 1 + COVH 20 + COVI 11 + COVG 11), got {}",
            manifest.functions.len()
        ));
    }
    if manifest.structs.len() != 7 {
        return Err(format!(
            "expected 7 structs, got {}",
            manifest.structs.len()
        ));
    }

    let artifacts = build_artifacts(&manifest);
    let mut failures = 0usize;

    write_or_check(
        &root.join("spec/cove-v0.7.manifest.json"),
        &artifacts.manifest_json,
        check,
        &mut failures,
    )?;
    write_or_check(
        &root.join("src/abi/spec_generated.rs"),
        &artifacts.rust_spec,
        check,
        &mut failures,
    )?;
    write_or_check(
        &root.join("include/opentsm_cove.h"),
        &artifacts.c_header,
        check,
        &mut failures,
    )?;
    write_or_check(
        &root.join("src/conformance/golden_generated.rs"),
        &artifacts.golden,
        check,
        &mut failures,
    )?;
    write_or_check(
        &root.join("data/cove-v0.7.golden.json"),
        &artifacts.golden_json,
        check,
        &mut failures,
    )?;
    write_or_check(
        &root.join("tests/forwarding_generated.rs"),
        &artifacts.forwarding,
        check,
        &mut failures,
    )?;
    update_doc_section(
        &root.join("docs/spec-map.md"),
        &artifacts.doc_section,
        check,
        &mut failures,
    )?;

    if check && failures > 0 {
        return Err(format!("{failures} generated artifact(s) out of sync"));
    }
    check_duty_tags(&root, &manifest)?;

    Ok(())
}

fn main() -> ExitCode {
    const USAGE: &str =
        "usage: cargo xtask <spec-extract|spec-check> [--spec <path/to/sbi_cove.adoc>]";
    let usage = |err: &str| {
        eprintln!("{err}\n{USAGE}");
        ExitCode::from(2)
    };

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut spec_override = None;
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        let value = if arg == "--spec" {
            i += 1;
            match args.get(i) {
                Some(v) if !v.starts_with('-') => Some(v.as_str()),
                _ => return usage("--spec requires a path (use --spec=<path> if needed)"),
            }
        } else {
            arg.strip_prefix("--spec=").filter(|v| !v.is_empty())
        };
        if let Some(v) = value {
            if spec_override.is_some() {
                return usage("--spec given more than once");
            }
            spec_override = Some(PathBuf::from(v));
        } else if arg.starts_with("--spec=") {
            return usage("--spec= requires a path");
        } else if arg.starts_with('-') {
            return usage(&format!("unknown option: {arg}"));
        } else {
            positional.push(arg.to_string());
        }
        i += 1;
    }
    if positional.len() > 1 {
        return usage(&format!("unexpected extra argument: {}", positional[1]));
    }
    let Some(cmd) = positional.first().map(String::as_str) else {
        if spec_override.is_some() {
            return usage("--spec requires a subcommand (spec-extract or spec-check)");
        }
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    };

    let result = match cmd {
        "spec-extract" => run(false, spec_override),
        "spec-check" => run(true, spec_override),
        "help" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => return usage(&format!("unknown command: {cmd}")),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xtask error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Verifies that the per-extension tables in `docs/spec-map.md` and the
/// handler rustdocs in `src/traits.rs` cite the same duties as
/// `codegen::fid_duties`.
fn check_duty_tags(root: &Path, manifest: &SpecManifest) -> Result<(), String> {
    let spec_map = std::fs::read_to_string(root.join("docs/spec-map.md"))
        .map_err(|e| format!("reading spec-map.md: {e}"))?;
    let traits_rs = std::fs::read_to_string(root.join("src/traits.rs"))
        .map_err(|e| format!("reading traits.rs: {e}"))?;
    let mut mismatches = Vec::new();
    for f in &manifest.functions {
        if f.ext == "SUPD" {
            continue;
        }
        let expected = codegen::fid_duties(&f.ext, f.fid);
        let row_prefix = format!("| {} | `{}` |", f.fid, f.name);
        let Some(row) = spec_map.lines().find(|l| l.starts_with(&row_prefix)) else {
            mismatches.push(format!("spec-map.md missing row for {}", f.name));
            continue;
        };
        let cells: Vec<&str> = row.split('|').map(str::trim).collect();
        let handler = cells.get(4).copied().unwrap_or("").trim_matches('`');
        let got = cells.get(6).copied().unwrap_or("");
        if got != expected {
            mismatches.push(format!(
                "spec-map.md {}: expected {expected}, got {got}",
                f.name
            ));
        }
        let needle = format!("fn {handler}(");
        let Some(pos) = traits_rs.find(&needle) else {
            mismatches.push(format!("traits.rs missing handler {handler}"));
            continue;
        };
        // Walk up over doc comments and (possibly multi-line) attributes.
        let lines: Vec<&str> = traits_rs[..pos]
            .lines()
            .rev()
            .skip_while(|l| l.trim().is_empty())
            .collect();
        let mut i = 0;
        let mut tag = "";
        while i < lines.len() {
            let t = lines[i].trim();
            if t.starts_with("///") {
                if t.contains("Integrator dut") {
                    tag = lines[i];
                    break;
                }
                i += 1;
            } else if t.starts_with("#[") || t.contains(']') {
                let mut depth: isize = 0;
                loop {
                    let l = lines[i];
                    depth += l.matches(']').count() as isize - l.matches('[').count() as isize;
                    i += 1;
                    if depth <= 0 && l.trim_start().starts_with("#[") || i >= lines.len() {
                        break;
                    }
                }
            } else {
                break;
            }
        }
        let normalized = tag.replace(['`', '[', ']'], "");
        let duties_part = normalized
            .split_once(':')
            .map(|(_, r)| r.trim().trim_end_matches('.'))
            .filter(|r| !r.is_empty())
            .unwrap_or("--");
        if duties_part != expected {
            mismatches.push(format!(
                "traits.rs {handler}: expected {expected}, got {duties_part}"
            ));
        }
    }
    if !mismatches.is_empty() {
        return Err(format!(
            "integrator duty tags out of sync: {}",
            mismatches.join("; ")
        ));
    }
    println!("duty tags ok: spec-map.md and traits.rs match fid_duties");
    Ok(())
}
