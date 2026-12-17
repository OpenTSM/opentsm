#!/usr/bin/env python3
"""Export co-simulation traces from TLC simulation into JSONL.

Runs TLC's `-simulate` mode on `spec/tla/CoveProtocolTrace.tla` (which extends
the verified `CoveProtocol` model without modifying it) and converts each
emitted `<<"COSIM", ...>>` action-constraint record into one self-contained
JSON line containing:
  - action, outcome, actor, page, hart, flag
  - pre-state and post-state snapshots of pages, owners, epochs, and fences.

By default writes to `target/tla-traces/traces.jsonl` and keeps all TLC state
under `target/tla-sim/`, leaving tracked files untouched. Pass
`--update-fixture spec/tla/traces.jsonl` to also refresh the committed fixture.
A fixed `-seed` makes the export reproducible.
"""

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGES = ["p0", "p1", "p2"]
TVMS = ["t0", "t1"]
HARTS = ["h0", "h1"]
STATES = [
    "NonConfidential",
    "InTransition",
    "ConfidentialUnassigned",
    "ConfidentialMapped",
    "ConfidentialBlocked",
    "Shared",
    "TsmPrivate",
    "SharedBlocked",
    "ConfidentialDirty",
]
SNAPSHOT_FIELDS = 17


def split_top_level(s: str) -> list[str]:
    out = []
    depth = 0
    start = 0
    in_str = False
    i = 0
    while i < len(s):
        c = s[i]
        if c == '"':
            in_str = not in_str
        elif not in_str:
            if s[i : i + 2] == "<<":
                depth += 1
                i += 2
                continue
            if s[i : i + 2] == ">>":
                depth -= 1
                i += 2
                continue
            if c in "({":
                depth += 1
            elif c in ")}":
                depth -= 1
            elif c == "," and depth == 0:
                out.append(s[start:i].strip())
                start = i + 1
        i += 1
    out.append(s[start:].strip())
    return out


def parse_fn_map(body: str, keys: list[str] | None) -> dict[str, str]:
    inner = body.strip()
    if inner.startswith("(") and inner.endswith(")"):
        inner = inner[1:-1]
    out = {}
    for part in inner.split("@@"):
        if ":>" in part:
            k, v = part.split(":>", 1)
        elif "|->" in part:
            k, v = part.split("|->", 1)
        else:
            raise ValueError(f"unexpected function entry {part!r}")
        out[k.strip().strip('"')] = v.strip().strip('"')
    if keys is not None and set(out.keys()) != set(keys):
        raise ValueError(f"expected keys {keys}, got {list(out.keys())}")
    return out


def parse_set(body: str) -> list[str]:
    body = body.strip()
    if body == "{}":
        return []
    return [x.strip().strip('"') for x in body.strip("{}").split(",") if x.strip()]


def parse_set_map(body: str, keys: list[str], tuple_sep: str | None = None) -> dict[str, list[str]]:
    inner = body.strip()
    if inner.startswith("(") and inner.endswith(")"):
        inner = inner[1:-1]
    out = {}
    for part in inner.split("@@"):
        k, v = part.split(":>", 1) if ":>" in part else part.split("|->", 1)
        items = split_top_level(v.strip()[1:-1]) if v.strip() != "{}" else []
        if tuple_sep is not None:
            items = [
                tuple_sep.join(x.strip().strip('"') for x in split_top_level(item.strip()[2:-2]))
                for item in items
                if item
            ]
        else:
            items = [x.strip().strip('"') for x in items if x]
        out[k.strip().strip('"')] = items
    if set(out.keys()) != set(keys):
        raise ValueError(f"expected keys {keys}, got {list(out.keys())}")
    return out


def parse_snapshot(text: str) -> dict:
    inner = text.strip()[2:-2].strip()
    parts = split_top_level(inner)
    if len(parts) != SNAPSHOT_FIELDS:
        raise ValueError(f"expected {SNAPSHOT_FIELDS} snapshot fields, got {len(parts)}: {inner}")
    page_state = parse_fn_map(parts[0], PAGES)
    page_owner = parse_fn_map(parts[1], PAGES)
    conv_epoch = {k: int(v) for k, v in parse_fn_map(parts[2], PAGES).items()}
    conv_fenced = {k: v == "TRUE" for k, v in parse_fn_map(parts[3], PAGES).items()}
    inv_epoch = {k: int(v) for k, v in parse_fn_map(parts[4], PAGES).items()}
    tvm_alive = {k: v == "TRUE" for k, v in parse_fn_map(parts[5], TVMS).items()}
    tvm_destroying = {k: v == "TRUE" for k, v in parse_fn_map(parts[6], TVMS).items()}
    stop_observed = {k: v == "TRUE" for k, v in parse_fn_map(parts[7], TVMS).items()}
    stop_epoch = {k: int(v) for k, v in parse_fn_map(parts[8], TVMS).items()}
    global_gen = int(parts[9])
    global_pending = parse_set(parts[10])
    tvm_gen = {k: int(v) for k, v in parse_fn_map(parts[11], TVMS).items()}
    tvm_pending = parse_set_map(parts[12], TVMS)
    # A single-hart witness config emits only {h0}; pad absent harts with
    # "none" so every trace uses the full two-hart JSONL schema.
    running_raw = parse_fn_map(parts[13], None)
    unknown_harts = sorted(set(running_raw) - set(HARTS))
    if unknown_harts:
        raise ValueError(f"unexpected hart keys {unknown_harts}")
    running = {h: running_raw.get(h, "none") for h in HARTS}
    present = parse_set_map(parts[14], TVMS, tuple_sep=":")
    blocked = parse_set_map(parts[15], TVMS, tuple_sep=":")
    bound_gpa = parse_fn_map(parts[16], PAGES)

    metas = {}
    for p in PAGES:
        st = STATES.index(page_state[p])
        ow = 0 if page_owner[p] == "none" else TVMS.index(page_owner[p]) + 1
        metas[p] = (ow << 4) | st
    return {
        "metas": metas,
        "page_state": page_state,
        "page_owner": page_owner,
        "conv_epoch": conv_epoch,
        "conv_fenced": conv_fenced,
        "inv_epoch": inv_epoch,
        "tvm_alive": tvm_alive,
        "tvm_destroying": tvm_destroying,
        "stop_observed": stop_observed,
        "stop_epoch": stop_epoch,
        "global_gen": global_gen,
        "global_pending": global_pending,
        "tvm_gen": tvm_gen,
        "tvm_pending": tvm_pending,
        "running": running,
        "present": present,
        "blocked": blocked,
        "bound_gpa": bound_gpa,
    }


def parse_cosim_records(raw: str) -> list[dict]:
    # TLC prints nested tuples across lines; accumulate balanced << ... >> blocks.
    blocks = []
    buf = []
    depth = 0
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith('<< "COSIM"') or stripped.startswith('<<"COSIM"'):
            depth = 0
            buf = []
        if buf or '"COSIM"' in line:
            buf.append(stripped)
            depth += line.count("<<") - line.count(">>")
            if depth == 0 and stripped.endswith(">>"):
                blocks.append(" ".join(buf))
                buf = []

    records = []
    failures = []
    for b in blocks:
        inner = b[2:-2].strip()
        parts = split_top_level(inner)
        if len(parts) != 9:
            failures.append(f"expected 9 COSIM fields, got {len(parts)}")
            continue
        if parts[0].strip('"') != "COSIM":
            continue
        try:
            pre = parse_snapshot(parts[7])
            post = parse_snapshot(parts[8])
        except ValueError as exc:
            failures.append(str(exc))
            continue
        records.append({
            "action": parts[1].strip('"'),
            "outcome": parts[2].strip('"'),
            "actor": parts[3].strip('"'),
            "page": parts[4].strip('"'),
            "hart": parts[5].strip('"'),
            "flag": parts[6].strip('"'),
            "pre": pre,
            "post": post,
        })
    if failures:
        raise SystemExit(
            f"failed to parse {len(failures)} COSIM record(s); first error: {failures[0]}"
        )
    return records


def tlc_command_prefix() -> list[str]:
    tlc_bin = os.environ.get("TLC_BIN")
    if tlc_bin and pathlib.Path(tlc_bin).is_file():
        return [tlc_bin]

    on_path = shutil.which("tlc")
    if on_path:
        return [on_path]

    jar = os.environ.get("TLA2TOOLS_JAR")
    if jar and pathlib.Path(jar).is_file():
        return ["java", "-XX:+UseParallelGC", "-Xmx4g", "-jar", jar]

    raise SystemExit(
        "tla2tools.jar not found; set TLA2TOOLS_JAR or TLC_BIN to the TLC runner."
    )


def run_simulation(
    prefix: list[str],
    cfg_path: pathlib.Path,
    metadir: pathlib.Path,
    num: int,
    depth: int,
    seed: int,
    workers: int,
    timeout: int,
) -> str:
    metadir.mkdir(parents=True, exist_ok=True)
    # TLC resolves `-config` relative to the module argument's directory when
    # given an absolute spec path; run from ROOT with repo-relative paths so
    # out-of-tree configs (under target/) load `CoveProtocol.tla` correctly.
    cmd = prefix + [
        "-config", os.path.relpath(cfg_path, ROOT),
        "-metadir", os.path.relpath(metadir, ROOT),
        "-cleanup",
        "-workers", str(workers),
        "-seed", str(seed),
        "-aril", "0",
        "-simulate", f"num={num}",
        "-depth", str(depth),
        "spec/tla/CoveProtocolTrace.tla",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=ROOT)
    combined = proc.stdout + "\n" + proc.stderr
    if proc.returncode != 0 or "Error:" in combined or "***Parse Error***" in combined:
        print(combined[-3000:], file=sys.stderr)
        raise SystemExit(f"TLC simulation failed (seed={seed}, cfg={cfg_path})")
    return combined


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        type=pathlib.Path,
        default=ROOT / "target/tla-traces/traces.jsonl",
        help="output JSONL path (default: target/tla-traces/traces.jsonl)",
    )
    parser.add_argument(
        "--update-fixture",
        type=pathlib.Path,
        default=None,
        help="also write the exported traces to this tracked fixture path",
    )
    parser.add_argument("--seed", type=int, default=1, help="TLC random seed")
    parser.add_argument("--num", type=int, default=4000, help="main simulation trace count")
    parser.add_argument("--depth", type=int, default=40, help="main simulation trace depth")
    parser.add_argument("--workers", type=int, default=1, help="TLC simulation workers")
    parser.add_argument(
        "--max-per-pair",
        type=int,
        default=None,
        help="per-(action,outcome) unique-record cap (env: COSIM_MAX_PER_PAIR, default: 60)",
    )
    args = parser.parse_args()
    if args.max_per_pair is None:
        raw_max = os.environ.get("COSIM_MAX_PER_PAIR", "60")
        try:
            args.max_per_pair = int(raw_max)
        except ValueError:
            parser.error(f"COSIM_MAX_PER_PAIR must be an integer, got {raw_max!r}")

    prefix = tlc_command_prefix()
    sim_root = ROOT / "target/tla-sim"
    if sim_root.exists():
        shutil.rmtree(sim_root)
    sim_root.mkdir(parents=True, exist_ok=True)

    outputs = []
    # 1) Main 2-hart / 2-TVM / 3-page simulation using CoveProtocolTrace.cfg.
    outputs.append(run_simulation(
        prefix,
        ROOT / "spec/tla/CoveProtocolTrace.cfg",
        sim_root / "main",
        args.num,
        args.depth,
        args.seed,
        args.workers,
        timeout=600,
    ))

    # 2) Single-hart witness: an empty running-set TVM fence completes
    #    immediately, so deep Convert -> Add -> Invalidate -> Fence -> Remove
    #    and three-step teardown paths appear frequently.
    cfg_dir = sim_root / "cfg"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    witness_cfg = cfg_dir / "witness.cfg"
    witness_cfg.write_text(
        "SPECIFICATION TraceSpec\nCHECK_DEADLOCK FALSE\n"
        "CONSTANTS Harts = {h0} Tvms = {t0, t1} Pages = {p0, p1, p2} Gpas = {g0} MaxGen = 4\n"
        "ACTION_CONSTRAINT EmitTransition\n"
    )
    outputs.append(run_simulation(
        prefix,
        witness_cfg,
        sim_root / "witness",
        max(1500, args.num // 2),
        40,
        args.seed + 1,
        args.workers,
        timeout=300,
    ))

    # 3) Deeper generation horizon (MaxGen = 5) with 2 harts to exercise
    #    multi-epoch stale-proof and recycled-slot transitions.
    deep_cfg = cfg_dir / "deep.cfg"
    deep_cfg.write_text(
        "SPECIFICATION TraceSpec\nCHECK_DEADLOCK FALSE\n"
        "CONSTANTS Harts = {h0, h1} Tvms = {t0, t1} Pages = {p0, p1, p2} Gpas = {g0} MaxGen = 5\n"
        "ACTION_CONSTRAINT EmitTransition\n"
    )
    outputs.append(run_simulation(
        prefix,
        deep_cfg,
        sim_root / "deep",
        max(1500, args.num // 2),
        60,
        args.seed + 2,
        args.workers,
        timeout=600,
    ))

    combined = "\n".join(outputs)
    records = parse_cosim_records(combined)
    # Deduplicate identical transitions and stratify by (action, outcome) so
    # rare lifecycle transitions are all kept while high-frequency refusal
    # pairs are capped.
    seen = set()
    unique = []
    pair_counts: dict[str, int] = {}
    for r in records:
        key = json.dumps(r, sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        pair = f"{r['action']}:{r['outcome']}"
        if pair_counts.get(pair, 0) >= args.max_per_pair:
            continue
        pair_counts[pair] = pair_counts.get(pair, 0) + 1
        unique.append(r)

    unique.sort(key=lambda r: (r["action"], r["outcome"], json.dumps(r, sort_keys=True)))

    required_outcomes = {"Ok", "WrongState", "WrongOwner", "NotFenced", "EpochMismatch"}
    present_outcomes = {r["outcome"] for r in unique}
    if len(unique) < 1000 or not required_outcomes.issubset(present_outcomes):
        raise SystemExit(
            f"trace export incomplete: {len(unique)} unique transitions, "
            f"missing outcomes={sorted(required_outcomes - present_outcomes)}"
        )

    destinations = [args.out]
    if args.update_fixture is not None:
        destinations.append(args.update_fixture)
    for dest in destinations:
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("w") as f:
            for r in unique:
                f.write(json.dumps(r, sort_keys=True) + "\n")

    actions = {}
    outcomes = {}
    for r in unique:
        k = f"{r['action']}:{r['outcome']}"
        actions[k] = actions.get(k, 0) + 1
        outcomes[r["outcome"]] = outcomes.get(r["outcome"], 0) + 1
    print(f"[export-tla-traces] {len(records)} raw steps -> {len(unique)} unique transitions")
    for dest in destinations:
        print(f"[export-tla-traces] wrote {dest}")
    print(f"[export-tla-traces] outcomes: {dict(sorted(outcomes.items()))}")
    for k in sorted(actions):
        print(f"  {k}: {actions[k]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
