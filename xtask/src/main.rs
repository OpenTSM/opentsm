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
}

fn build_artifacts(manifest: &SpecManifest) -> Artifacts {
    Artifacts {
        manifest_json: manifest.to_pretty_json(),
        rust_spec: codegen::generate_rust_spec(manifest),
        c_header: codegen::generate_c_header(manifest),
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

    if check && failures > 0 {
        return Err(format!("{failures} generated artifact(s) out of sync"));
    }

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
