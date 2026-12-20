#!/usr/bin/env python3
"""Non-Rust consumer for `data/cove-v0.7.golden.json`.

Cross-checks the portable golden ABI vectors against the C11 header
`include/opentsm_cove.h` without linking any Rust code:

1. Parses the golden JSON with the Python standard library and validates call
   register tuples, argument counts, struct field ranges and zero padding.
2. Generates a C11 probe (`$GOLDEN_PROBE_DIR/probe.c`, default
   `target/golden-c-probe/probe.c`, or `$TMPDIR` when not writable) that:
   - `_Static_assert`s every call vector's `SBI_EXT_*` and `*_FID` macro, and
     that the `a6` FID, reserved, and SDID masks match their pinned spec
     manifest values;
   - `_Static_assert`s every golden struct's `sizeof`, `_Alignof`, field
     `offsetof` and field `sizeof` against `struct cove_*`;
   - reconstructs every golden struct byte image by assigning its typed C
     members (element-wise for `uint64_t[]` arrays) and `memcmp`s the live
     C object (including padding) against the literal golden bytes.
3. Compiles and runs the probe with `${CC:-gcc} -std=c11 -Wall -Wextra -Werror`.

Both the C header and the golden JSON are generated from the same manifest
(`spec/cove-v0.7.manifest.json`), so this checks C compiler layout and typed
emission against the manifest; independence against the Rust types lives in
the conformance suite and Rust layout assertions. The probe is coupled to
the spec's `MeasurementRegisterDescriptor` layout (4/4/1-byte sub-fields)
when decoding `msmt_regs` elements.
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
GOLDEN_JSON = ROOT / "data/cove-v0.7.golden.json"
MANIFEST_JSON = ROOT / "spec/cove-v0.7.manifest.json"
INCLUDE_DIR = ROOT / "include"


def fail(msg: str) -> "SystemExit":
    return SystemExit(f"[check-golden-vectors] FAIL: {msg}")


def to_c_struct_name(name: str) -> str:
    """Mirror `to_snake` in `xtask/src/codegen.rs` (`FooBar` -> `cove_foo_bar`)."""
    if all(c.islower() or c == "_" for c in name):
        return f"cove_{name}"
    out = []
    for i, ch in enumerate(name):
        if ch.isupper() and i > 0:
            out.append("_")
        out.append(ch.lower())
    return "cove_" + "".join(out)


def parse_hex_u64(text: str) -> int:
    if not isinstance(text, str) or not text.startswith("0x"):
        raise fail(f"expected hex string, got {text!r}")
    value = int(text, 16)
    if not 0 <= value <= 0xFFFF_FFFF_FFFF_FFFF:
        raise fail(f"u64 out of range: {text!r}")
    return value


def validate_and_normalize(doc: dict) -> tuple[list[dict], list[dict]]:
    spec = doc.get("spec", {})
    if spec.get("rev") != "0.7":
        raise fail(f"unexpected spec revision {spec.get('rev')!r}")
    calls = doc.get("calls")
    structs = doc.get("structs")
    if not isinstance(calls, list) or not calls:
        raise fail("golden JSON has no call vectors")
    if not isinstance(structs, list) or not structs:
        raise fail("golden JSON has no struct vectors")

    seen_fids: set[tuple[str, int]] = set()
    for call in calls:
        ext = call["ext"]
        fid = call["fid"]
        eid = parse_hex_u64(call["eid"])
        a6 = parse_hex_u64(call["a6"])
        args = [parse_hex_u64(a) for a in call["args"]]
        arg_names = call["arg_names"]
        if (ext, fid) in seen_fids:
            raise fail(f"duplicate call vector {ext} FID {fid}")
        seen_fids.add((ext, fid))
        if a6 != fid:
            raise fail(f"{call['name']}: a6 ({a6:#x}) != fid ({fid:#x})")
        if len(args) != 6:
            raise fail(f"{call['name']}: expected 6 argument slots, got {len(args)}")
        argc = len(arg_names)
        if not 0 <= argc <= 6:
            raise fail(f"{call['name']}: invalid argument count {argc}")
        # Every declared parameter carries a distinct non-zero sentinel in the
        # golden vector; every undeclared register slot must be zero.
        declared = args[:argc]
        if any(a == 0 for a in declared):
            raise fail(f"{call['name']}: declared argument slot is zero")
        if len(set(declared)) != argc:
            raise fail(f"{call['name']}: declared argument sentinels are not distinct")
        if any(args[i] != 0 for i in range(argc, 6)):
            raise fail(f"{call['name']}: undeclared argument slot is non-zero")
        if not call.get("errors") or call["errors"][0] != "SUCCESS":
            raise fail(f"{call['name']}: first error must be SUCCESS")
        call["_eid"] = eid

    seen_structs: set[str] = set()
    desc_st = next(
        (st for st in structs if st["name"] == "MeasurementRegisterDescriptor"),
        None,
    )
    if desc_st is None:
        raise fail("missing MeasurementRegisterDescriptor struct")
    desc_size = desc_st["size"]
    desc_align = desc_st["align"]
    for st in structs:
        name = st["name"]
        if name in seen_structs:
            raise fail(f"duplicate struct vector {name}")
        seen_structs.add(name)
        size = st["size"]
        align = st["align"]
        raw = bytes.fromhex(st["bytes"])
        if len(raw) != size:
            raise fail(f"{name}: byte image length {len(raw)} != size {size}")
        if align not in (1, 2, 4, 8) or size % align != 0:
            raise fail(f"{name}: invalid size/align ({size}/{align})")

        non_reserved = [False] * size
        reserved_or_pad = [False] * size
        for field in st["fields"]:
            off, fsize = field["offset"], field["size"]
            # Mirror `generate_probe`: `msmt_regs` is an array of
            # MeasurementRegisterDescriptor; `_reserved*` and any non-scalar
            # field taking the `memcpy` path are `uint64_t[]`; remaining
            # fields of width 1, 4, or 8 are scalars aligned to their width.
            if field["name"] == "msmt_regs":
                elem_align = desc_align
                if fsize % desc_size != 0:
                    raise fail(
                        f"{name}.{field['name']}: size {fsize} is not a "
                        f"multiple of descriptor size {desc_size}"
                    )
            elif field["name"].startswith("_reserved") or fsize not in (1, 4, 8):
                elem_align = 8
                if fsize % 8 != 0:
                    raise fail(
                        f"{name}.{field['name']}: uint64_t array size {fsize} "
                        "is not a multiple of 8"
                    )
            else:
                elem_align = fsize
            if elem_align > align:
                raise fail(
                    f"{name}.{field['name']}: element alignment {elem_align} "
                    f"exceeds struct alignment {align}"
                )
            if off % elem_align != 0:
                raise fail(f"{name}.{field['name']}: offset {off} violates alignment")
            if fsize == 0 or off + fsize > size:
                raise fail(
                    f"{name}.{field['name']}: "
                    f"field range [{off}, {off + fsize}) out of bounds"
                )
            if field["name"].startswith("_reserved"):
                target = reserved_or_pad
                if any(raw[off : off + fsize]):
                    raise fail(f"{name}.{field['name']}: reserved bytes are not zero")
            else:
                target = non_reserved
            for b in range(off, off + fsize):
                if non_reserved[b] or reserved_or_pad[b]:
                    raise fail(f"{name}: overlapping field at byte {b}")
                target[b] = True

        for pad in st["padding"]:
            off, plen = pad["offset"], pad["len"]
            if plen <= 0 or off + plen > size:
                raise fail(f"{name}: padding range [{off}, {off + plen}) out of bounds")
            if any(non_reserved[off : off + plen]):
                raise fail(f"{name}: padding [{off}, {off + plen}) overlaps a field")
            if any(raw[off : off + plen]):
                raise fail(f"{name}: padding [{off}, {off + plen}) is not zero in byte image")
            for b in range(off, off + plen):
                reserved_or_pad[b] = True

        if not all(non_reserved[b] or reserved_or_pad[b] for b in range(size)):
            raise fail(f"{name}: byte image has bytes not covered by fields or padding")
        st["_bytes"] = raw
        st["_c_name"] = to_c_struct_name(name)

    return calls, structs


def c_byte_array(data: bytes) -> str:
    lines = []
    for i in range(0, len(data), 16):
        lines.append("    " + ", ".join(f"0x{b:02x}" for b in data[i : i + 16]) + ",")
    return "\n".join(lines)


def a6_constants_from_manifest(manifest: dict) -> tuple[int, int, int, int]:
    abi = manifest.get("abi", {})

    def bit_range_mask(key: str) -> tuple[int, int, int]:
        pair = abi.get(key)
        if (
            not isinstance(pair, list)
            or len(pair) != 2
            or not all(isinstance(b, int) for b in pair)
        ):
            raise fail(f"manifest abi.{key} must be [lo, hi]")
        lo, hi = pair
        if not 0 <= lo <= hi <= 63:
            raise fail(f"manifest abi.{key} out of range: {pair}")
        return lo, hi, ((1 << (hi - lo + 1)) - 1) << lo

    _, _, fid_mask = bit_range_mask("a6_fid_bits")
    _, _, reserved_low = bit_range_mask("a6_reserved_bits")
    sdid_shift, sdid_hi, sdid_field_mask = bit_range_mask("a6_sdid_bits")
    full_mask = (1 << 64) - 1
    reserved_mask = reserved_low | (full_mask ^ ((1 << (sdid_hi + 1)) - 1))
    sdid_mask = sdid_field_mask >> sdid_shift
    return fid_mask, reserved_mask, sdid_shift, sdid_mask


def generate_probe(
    calls: list[dict],
    structs: list[dict],
    a6_constants: tuple[int, int, int, int],
) -> str:
    fid_mask, reserved_mask, sdid_shift, sdid_mask = a6_constants
    out: list[str] = [
        "/* Generated by scripts/check-golden-vectors.py from cove-v0.7.golden.json. */",
        '#include "opentsm_cove.h"',
        "#include <stdio.h>",
        "#include <string.h>",
        "",
        "static int failures = 0;",
        "static int struct_checks = 0;",
        "",
        "#define CHECK(cond, ...) do { \\",
        "    if (!(cond)) { \\",
        '        fprintf(stderr, "[golden-c-probe] line %d: ", __LINE__); \\',
        "        fprintf(stderr, __VA_ARGS__); \\",
        '        fprintf(stderr, "\\n"); \\',
        "        failures++; \\",
        "    } \\",
        "} while (0)",
        "",
        f'_Static_assert(COVE_A6_FID_MASK == 0x{fid_mask:X}UL, "FID mask");',
        f"_Static_assert(COVE_A6_RESERVED_MASK == 0x{reserved_mask:X}UL,",
        '               "reserved a6 mask");',
        f'_Static_assert(COVE_A6_SDID_SHIFT == {sdid_shift}, "SDID shift");',
        f'_Static_assert(COVE_A6_SDID_MASK == 0x{sdid_mask:X}UL, "SDID mask");',
        "",
        "",
    ]

    # 1) Call vectors: compile-time EID/FID constant assertions against
    #    include/opentsm_cove.h.
    for call in calls:
        name = call["name"]
        eid_macro = f"SBI_EXT_{call['ext']}"
        fid_macro = f"{name.upper()}_FID"
        out.append(f"_Static_assert({eid_macro} == 0x{call['_eid']:x}UL, \"{eid_macro}\");")
        out.append(f"_Static_assert({fid_macro} == {call['fid']}UL, \"{fid_macro}\");")
    out.append("")

    # 2) Struct vectors: compile-time size/align/offset/field-size assertions
    #    plus byte-image reconstruction through the real C struct members.
    desc_st = next(
        st for st in structs if st["name"] == "MeasurementRegisterDescriptor"
    )
    desc_size = desc_st["size"]
    desc_fields = {f["name"]: f for f in desc_st["fields"]}
    ha_f = desc_fields["hash_algorithm"]
    mt_f = desc_fields["measurement_type"]
    pcr_f = desc_fields["tcg_pcr_index"]
    if (ha_f["size"], mt_f["size"], pcr_f["size"]) != (4, 4, 1):
        raise fail("MeasurementRegisterDescriptor: unexpected sub-field widths")
    struct_fillers = []
    for idx, st in enumerate(structs):
        cname = st["_c_name"]
        label = st["name"]
        out.append(f"_Static_assert(sizeof(struct {cname}) == {st['size']}, \"{label} size\");")
        out.append(f"_Static_assert(_Alignof(struct {cname}) == {st['align']}, \"{label} align\");")
        for field in st["fields"]:
            fname = field["name"]
            out.append(
                f"_Static_assert(offsetof(struct {cname}, {fname}) == {field['offset']}, "
                f"\"{label}.{fname} offset\");"
            )
            out.append(
                f"_Static_assert(sizeof(((struct {cname} *)0)->{fname}) == {field['size']}, "
                f"\"{label}.{fname} size\");"
            )
        out.append(f"static const uint8_t golden_{idx}[{st['size']}] = {{")
        out.append(c_byte_array(st["_bytes"]))
        out.append("};")

        fn_name = f"check_struct_{idx}"
        struct_fillers.append(fn_name)
        out.append(f"static void {fn_name}(void) {{")
        # Aligned red-zone buffer detects any C member write spilling before
        # or past the struct (alignment padding cannot hide an underrun).
        out.append(f"    _Alignas(struct {cname}) uint8_t buf[sizeof(struct {cname}) + 16];")
        out.append("    memset(buf, 0, sizeof(buf));")
        out.append("    memset(buf, 0xA5, 8);")
        out.append(f"    memset(buf + 8 + sizeof(struct {cname}), 0x5A, 8);")
        out.append(f"    struct {cname} *p = (struct {cname} *)(void *)(buf + 8);")
        raw = st["_bytes"]
        for field in st["fields"]:
            fname = field["name"]
            off, fsize = field["offset"], field["size"]
            if fname.startswith("_reserved"):
                continue
            if fname == "msmt_regs":
                out.append(
                    "    _Static_assert(sizeof(p->msmt_regs[0]) == "
                    "sizeof(struct cove_measurement_register_descriptor), "
                    f"\"{label}.msmt_regs element\");"
                )
                count = fsize // desc_size
                ha_off, ha_sz = ha_f["offset"], ha_f["size"]
                mt_off, mt_sz = mt_f["offset"], mt_f["size"]
                pcr_off, pcr_sz = pcr_f["offset"], pcr_f["size"]
                for i in range(count):
                    base = off + i * desc_size
                    ha = int.from_bytes(raw[base + ha_off : base + ha_off + ha_sz], "little")
                    mt = int.from_bytes(raw[base + mt_off : base + mt_off + mt_sz], "little")
                    pcr = int.from_bytes(raw[base + pcr_off : base + pcr_off + pcr_sz], "little")
                    out.append(f"    p->msmt_regs[{i}].hash_algorithm = UINT32_C({ha});")
                    out.append(f"    p->msmt_regs[{i}].measurement_type = UINT32_C({mt});")
                    out.append(f"    p->msmt_regs[{i}].tcg_pcr_index = {pcr};")
            elif fsize == 4:
                val = int.from_bytes(raw[off : off + 4], "little")
                out.append(f"    p->{fname} = UINT32_C(0x{val:08x});")
            elif fsize == 8:
                val = int.from_bytes(raw[off : off + 8], "little")
                out.append(f"    p->{fname} = UINT64_C(0x{val:016x});")
            elif fsize == 1:
                out.append(f"    p->{fname} = {raw[off]};")
            else:
                # uint64_t array (e.g. scratch[256], csrs[1024]): element-wise
                # typed writes; copying golden bytes into the member would
                # be tautological once the layout asserts above pass.
                if fsize % 8 != 0:
                    raise fail(f"{label}.{fname}: expected uint64_t array, got {fsize} bytes")
                out.append(
                    f"    _Static_assert(sizeof(p->{fname}[0]) == sizeof(uint64_t), "
                    f'"{label}.{fname} element");'
                )
                for elem in range(fsize // 8):
                    pos = off + elem * 8
                    val = int.from_bytes(raw[pos : pos + 8], "little")
                    out.append(f"    p->{fname}[{elem}] = UINT64_C(0x{val:016x});")
        out.append("    for (size_t i = 0; i < 8; i++) {")
        out.append(
            "        CHECK(buf[i] == 0xA5 && buf[8 + sizeof(*p) + i] == 0x5A, "
            "\"canary clobbered\");"
        )
        out.append("    }")
        out.append(
            f"    CHECK(memcmp(p, golden_{idx}, sizeof(*p)) == 0, "
            f"\"{label}: C struct image differs from golden bytes\");"
        )
        out.append("    struct_checks++;")
        out.append("}")
        out.append("")

    out.append("int main(void) {")
    for fn_name in struct_fillers:
        out.append(f"    {fn_name}();")
    out.append("    if (failures != 0) {")
    out.append('        fprintf(stderr, "[golden-c-probe] %d check(s) failed\\n", failures);')
    out.append("        return 1;")
    out.append("    }")
    out.append(
        f'    printf("[golden-c-probe] verified {len(calls)} EID/FID constant pairs, '
        'a6 masks, and %d struct byte images against opentsm_cove.h\\n",'
    )
    out.append("           struct_checks);")
    out.append("    return 0;")
    out.append("}")
    return "\n".join(out) + "\n"


def main() -> int:
    if len(sys.argv) > 1:
        print(f"usage: {sys.argv[0]}", file=sys.stderr)
        return 2
    if not GOLDEN_JSON.is_file():
        raise fail(f"missing {GOLDEN_JSON}")
    if not MANIFEST_JSON.is_file():
        raise fail(f"missing {MANIFEST_JSON}")
    if not (INCLUDE_DIR / "opentsm_cove.h").is_file():
        raise fail(f"missing {INCLUDE_DIR / 'opentsm_cove.h'}")

    doc = json.loads(GOLDEN_JSON.read_text(encoding="utf-8"))
    manifest = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
    a6_constants = a6_constants_from_manifest(manifest)
    calls, structs = validate_and_normalize(doc)
    probe_src = generate_probe(calls, structs, a6_constants)

    cc = os.environ.get("CC", "gcc")
    if shutil.which(cc) is None:
        raise fail(f"C compiler {cc!r} not found (set CC)")

    preferred = pathlib.Path(os.environ.get("GOLDEN_PROBE_DIR", ROOT / "target/golden-c-probe"))
    try:
        preferred.mkdir(parents=True, exist_ok=True)
        (preferred / "probe.c").write_text(probe_src, encoding="utf-8")
        work = preferred
        cleanup = False
    except OSError:
        work = pathlib.Path(tempfile.mkdtemp(prefix="golden-c-probe-"))
        cleanup = True
        (work / "probe.c").write_text(probe_src, encoding="utf-8")

    try:
        c_path = work / "probe.c"
        bin_path = work / "probe"
        cmd = [
            cc,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{INCLUDE_DIR}",
            str(c_path),
            "-o",
            str(bin_path),
        ]
        comp = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if comp.returncode != 0:
            sys.stderr.write(comp.stdout + comp.stderr)
            raise fail(f"C11 probe failed to compile ({c_path})")
        run = subprocess.run([str(bin_path)], capture_output=True, text=True, check=False)
        sys.stdout.write(run.stdout)
        sys.stderr.write(run.stderr)
        if run.returncode != 0:
            raise fail("C11 probe reported golden vector mismatches")
    finally:
        if cleanup:
            shutil.rmtree(work, ignore_errors=True)

    print(
        f"[check-golden-vectors] OK: {len(calls)} EID/FID vectors, a6 masks, "
        f"and {len(structs)} struct layouts/byte images cross-checked via "
        f"{cc} -std=c11 -Wall -Wextra -Werror"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
