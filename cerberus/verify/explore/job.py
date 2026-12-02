"""Pick the functions to explore, explore them, and write the reports.

Used by the `exp` gate (`python -m cerberus.verify.explore job.json`) and by
`cerberus explore`. A job is plain JSON so the gate's command line stays short:

    {"root": "...", "out": "...", "base": "origin/main" or "",
     "files": ["src/a.c", ...],            # auto mode: every function defined in these
     "functions": [{"file": "src/a.c", "name": "f", "returns": "-22, 0..100",
                    "state_machine": {...}}, ...],
     "settings": {budget, case_timeout, cflags, sources, compile_commands, ...}}
"""
from __future__ import annotations

import json
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from . import c_explore as cx


def functions_in(path: Path, cflags: list[str]) -> list[str]:
    """Functions with a body that are defined in this file (not in its headers)."""
    ast = cx.clang_ast(path, cflags)
    names, current = [], None
    for n in ast.get("inner", []):
        loc = n.get("loc", {})
        src = loc.get("expansionLoc", loc)
        if "file" in src:
            current = src["file"]
        if n.get("kind") != "FunctionDecl" or n.get("name") in (None, "main"):
            continue
        if "includedFrom" in src or (current and Path(current).resolve() != path.resolve()):
            continue
        if n.get("variadic") or "..." in n.get("type", {}).get("qualType", ""):
            continue
        if any(i.get("kind") == "CompoundStmt" for i in n.get("inner", [])) and n["name"] not in names:
            names.append(n["name"])
    return names


def compile_flags(root: Path, file: Path, cc_json: str) -> list[str]:
    """-I/-D/-include flags for this file from a compile_commands.json, so code that
    needs the project's headers (Zephyr's included) builds for the host. Target-only
    flags (-mcpu, --specs, ...) are left out: the harness runs here, not on the part."""
    cands = [root / cc_json] if cc_json else sorted(root.glob("build*/**/compile_commands.json"))[:5]
    for cc in cands:
        try:
            entries = json.loads(cc.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            continue
        for e in entries:
            f = Path(e.get("directory", "."), e.get("file", ""))
            if f.resolve() != file.resolve():
                continue
            args = e.get("arguments") or shlex.split(e.get("command", ""))
            out, it = [], iter(args)
            for a in it:
                if a in ("-I", "-D", "-isystem", "-include", "-iquote"):
                    v = next(it, "")
                    if a in ("-I", "-isystem", "-iquote", "-include") and not Path(v).is_absolute():
                        v = str(Path(e.get("directory", "."), v))
                    out += [a, v]
                elif a.startswith(("-I", "-D", "-isystem", "-iquote")):
                    if a.startswith("-I") and not Path(a[2:]).is_absolute():
                        a = "-I" + str(Path(e.get("directory", "."), a[2:]))
                    out.append(a)
            return out
    return []


def _git_show(root: Path, base: str, rel: str) -> str | None:
    p = subprocess.run(["git", "-C", str(root), "show", f"{base}:{rel}"], capture_output=True)
    return p.stdout.decode("utf-8", "replace") if p.returncode == 0 else None


def run_job(job: dict) -> dict:
    root = Path(job["root"])
    out = Path(job["out"])
    out.mkdir(parents=True, exist_ok=True)
    st = job.get("settings", {})
    base = job.get("base", "")
    targets: list[dict] = [dict(f) for f in job.get("functions", [])]
    listed = {(t["file"], t["name"]) for t in targets}
    notes: list[str] = []
    for rel in job.get("files", []):
        p = root / rel
        try:
            for name in functions_in(p, list(st.get("cflags", [])) + compile_flags(root, p, st.get("compile_commands", ""))):
                if (rel, name) not in listed:
                    targets.append({"file": rel, "name": name, "auto": True})
        except (RuntimeError, ValueError) as e:
            notes.append(f"{rel}: couldn't parse ({str(e).splitlines()[0][:200]})")
    reports, t0 = [], time.monotonic()
    tmp = tempfile.TemporaryDirectory(prefix="cerberus-explore-base-")
    try:
        for k, t in enumerate(targets):
            if time.monotonic() - t0 > float(st.get("total_timeout", 1800)):
                notes.append(f"time limit reached: {len(targets) - k} function(s) not explored")
                break
            p = root / t["file"]
            flags = list(st.get("cflags", [])) + compile_flags(root, p, st.get("compile_commands", ""))
            base_src = None
            if base:
                old = _git_show(root, base, t["file"])
                if old is not None:
                    base_src = Path(tmp.name) / f"{k}" / p.name
                    base_src.parent.mkdir(parents=True, exist_ok=True)
                    base_src.write_text(old, encoding="utf-8")
            try:
                rep = cx.explore(p, t["name"], cflags=flags,
                                 extra_sources=[root / s for s in st.get("sources", [])],
                                 work=out / "work" / f"{k}-{t['name']}", budget=int(st.get("budget", cx.CASE_BUDGET)),
                                 contract=t.get("returns", ""), state_machine=t.get("state_machine"),
                                 base_source=base_src, case_timeout=float(st.get("case_timeout", 5)))
            except (RuntimeError, LookupError, ValueError) as e:
                msg = f"{t['file']}: {t['name']}() couldn't be explored: {str(e).strip().splitlines()[-1][:300]}"
                if t.get("auto"):
                    notes.append(msg)
                else:
                    reports.append({"function": t["name"], "file": t["file"], "error": msg})
                continue
            rep["file"] = t["file"]
            rep["fail"] = cx.failed(rep, null_ok=bool(t.get("null_ok", st.get("null_ok", False))),
                                    pure=bool(t.get("pure", st.get("pure", False))),
                                    fail_on_dead=bool(t.get("fail_on_dead_code", st.get("fail_on_dead_code", False))))
            reports.append(rep)
    finally:
        tmp.cleanup()
    summary = {"functions": reports, "notes": notes,
               "failed": [r for r in reports if r.get("error") or r.get("fail")]}
    (out / "explore.json").write_text(json.dumps(summary, indent=1, default=str), encoding="utf-8")
    md = ["# Input-space exploration", ""]
    for n in notes:
        md.append(f"- Note: {n}")
    for r in reports:
        if r.get("error"):
            md += ["", f"## {r['function']}()", "", f"- {r['error']}"]
            continue
        md += ["", cx.markdown(r)]
        if r["fail"]:
            md.append("**Fails the gate:** " + "; ".join(r["fail"]))
    (out / "explore.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return summary


def main(argv=None) -> int:
    from ..console import utf8_output
    utf8_output()
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 1:
        print("usage: python -m cerberus.verify.explore JOB.json", file=sys.stderr)
        return 2
    job = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    s = run_job(job)
    for r in s["functions"]:
        name = f"{r['file']}: {r['function']}()"
        if r.get("error"):
            print(f"FAIL {name}: {r['error']}")
        elif r["fail"]:
            for why in r["fail"]:
                print(f"FAIL {name}: {why}")
        else:
            print(f"ok   {name}: {r['cases_run']} cases, {len(r['distinct_outputs'])} distinct results")
    for n in s["notes"]:
        print(f"note {n}")
    print(f"report: {Path(job['out']) / 'explore.md'}")
    return 1 if s["failed"] else 0
