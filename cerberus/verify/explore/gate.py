"""The `exp` gate for C and Zephyr: run every function in the changed C files (or
every C file with --all, plus the ones listed in [explore]) over its input space.

    [explore]
    budget = 100000            # cases per function
    case_timeout = 5           # seconds before one input counts as a hang
    null_ok = false            # true: a crash only on a NULL input doesn't fail
    pure = false               # true: a different result on a second call fails
    fail_on_dead_code = false  # true: branches no input reaches fail
    cflags = []                # e.g. ["-Iinclude", "-DCONFIG_FOO=1"]
    sources = []               # extra .c files to link (otherwise missing calls are stubbed)
    compile_commands = ""      # default: build*/**/compile_commands.json
    exclude = "(^|/)(tests?|unity|ext|vendor)/"

    [[explore.function]]       # contracts and state machines
    file = "src/shelf.c"
    name = "shelf_fill_pct"
    returns = "-22, 0..100"

    [[explore.function]]
    file = "src/screens.c"
    name = "next_screen"
    state_machine = { initial = "ST_IDLE", home = "ST_IDLE", forbidden = ["ST_SAVED->ST_IDLE"] }
"""
from __future__ import annotations

import json
import re
import shutil
import sys
from pathlib import Path

from ..engine import FAILED, PASSED, Gate, Outcome, Step

DEFAULTS = {"budget": 100_000, "case_timeout": 5, "null_ok": False, "pure": False, "fail_on_dead_code": False,
            "cflags": [], "sources": [], "compile_commands": "", "exclude": r"(^|/)(tests?|unity|ext|vendor|build[^/]*)/",
            "function": [], "auto": True, "total_timeout": 1800}


def settings(cfg) -> dict:
    s = dict(DEFAULTS)
    s.update(cfg.data.get("explore", {}))
    return s


def explore_gate(ctx, base: str = "") -> Gate:
    s = settings(ctx.cfg)
    g = Gate(11, "Input-space exploration",
             "Every input gives a defined result: no crash, hang, UB, broken contract or trapped state",
             key="exp", required=False)
    if not (shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")):
        g.skip_reason = "needs clang (or gcc) on PATH"
        return g
    excl = re.compile(s["exclude"]) if s["exclude"] else None
    scoped = bool(ctx.changed) and not ctx.everything
    if scoped:
        files = [p for p in ctx.changed_files((".c",)) if not (excl and excl.search(p))]
    elif ctx.everything:
        files = sorted(p.relative_to(ctx.root).as_posix() for p in ctx.root.rglob("*.c")
                       if ".git" not in p.parts and "cerberus-out" not in p.parts)
        files = [p for p in files if not (excl and excl.search(p))]
    else:
        files = []
    if not s["auto"]:
        files = []
    funcs = list(s["function"])
    if not files and not funcs:
        g.skip_reason = "nothing selected: no changed C files and no [[explore.function]] entries"
        return g
    out = ctx.out("explore")
    job = {"root": str(ctx.root), "out": str(out), "base": base if scoped else "",
           "files": files, "functions": funcs,
           "settings": {k: v for k, v in s.items() if k not in ("function", "exclude", "auto")}}
    job_path = ctx.out("explore-job.json")
    job_path.write_text(json.dumps(job, indent=1), encoding="utf-8")
    g.steps = [Step([sys.executable, "-m", "cerberus.verify.explore", str(job_path)], cwd=ctx.root,
                    ok_codes=(0, 1))]

    def check(gate: Gate, o: Outcome) -> Outcome:
        rep = out / "explore.json"
        if not rep.exists():
            o.status, o.detail = FAILED, "exploration didn't produce a report"
            return o
        data = json.loads(rep.read_text(encoding="utf-8", errors="replace"))
        for r in data["failed"]:
            where = f"{r['file']}:{r.get('line', 0)}"
            if r.get("error"):
                o.findings.append(f"{where}: {r['error']}")
            for why in r.get("fail", []):
                o.findings.append(f"{where}: {r['function']}(): {why}")
        n = len(data["functions"])
        if data["failed"]:
            o.status = FAILED
            o.detail = f"{len(data['failed'])} of {n} function(s) fail; see {out / 'explore.md'}"
        elif o.status != FAILED:
            o.status = PASSED
            o.detail = f"{n} function(s) explored; see {out / 'explore.md'}"
        return o

    g.check = check
    return g
