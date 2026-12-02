"""Pieces every platform shares: the static-rules gate, changed-line coverage, and
helpers for turning a feature selection into test lists."""
from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .. import coverage as cov
from ..config import Config
from ..paths import repo_rel
from ..engine import FAILED, PASSED, Gate, Outcome, Step
from ..features import Feature, TestRef, tests_of


@dataclass
class Context:
    cfg: Config
    root: Path
    selection: list[Feature]
    all_features: list[Feature]
    changed: dict[str, set[int]] = field(default_factory=dict)   # path -> lines
    everything: bool = False                                      # --all
    run_dir: Path | None = None    # this run's own output; results are never read from older runs
    base: str = ""                 # git base the changed lines are against

    def out(self, name: str) -> Path:
        base = self.run_dir or self.cfg.output
        base.mkdir(parents=True, exist_ok=True)
        return base / name

    def tests(self, *kinds: str) -> list[TestRef]:
        return tests_of(self.selection, kinds)

    def regression_tests(self, *kinds: str) -> list[TestRef]:
        reg = [f for f in self.all_features if "regression" in f.groups]
        return tests_of(reg, kinds)

    def changed_files(self, exts: tuple[str, ...]) -> list[str]:
        return [p for p in self.changed if p.endswith(exts) and (self.root / p).exists()]


def nothing(kind: str) -> str:
    return f"nothing selected: no {kind} tests in this selection"


def _head1_available() -> bool:
    """True inside the original CERBERUS, whose Head 1 scanner covers C (MISRA, CERT)."""
    import importlib.util
    try:
        return importlib.util.find_spec("cerberus.scanner") is not None
    except (ImportError, ValueError):
        return False


def static_gate(ctx: Context, exts: tuple[str, ...], head1_exts: tuple[str, ...] = ()) -> Gate:
    """Gate 3: our own Opengrep/Semgrep rules (ERROR findings fail) and, for C in the
    original CERBERUS, the Head 1 scanner (block or request-changes fails)."""
    import sys
    st = ctx.cfg.section("static")
    rules = [r for r in st["rules"] if (ctx.root / r).exists()]
    engine = st["engine"] or ("opengrep" if shutil.which("opengrep") else "semgrep")
    gate = Gate(3, "Static rules", "No known bad pattern", key="3")
    scoped = bool(ctx.changed) and not ctx.everything
    targets = ctx.changed_files(exts) if scoped else []
    if scoped and not targets:
        gate.skip_reason = "nothing selected: no changed source files"
        return gate

    out_json = ctx.out("static.json")
    if rules:
        gate.requires = (engine,)
        argv = [engine, "scan", "--metrics=off", "--quiet", "--json", "-o", str(out_json)]
        for r in rules:
            argv += ["--config", str(ctx.root / r)]
        gate.steps.append(Step(argv + (targets or ["."]), cwd=ctx.root))

    if head1_exts and _head1_available():
        c_files = [t for t in targets if t.endswith(head1_exts)] if scoped else \
            sorted(p.relative_to(ctx.root).as_posix() for e in head1_exts for p in ctx.root.rglob(f"*{e}")
                   if ".git" not in p.parts and "build" not in p.parts and "cerberus-out" not in p.parts)
        if c_files:
            gate.steps.append(Step([sys.executable, "-m", "cerberus.cli", "scan", *c_files,
                                    "--output-dir", str(ctx.out("head1"))], cwd=ctx.root))

    if not gate.steps:
        gate.skip_reason = "no rule directories in [static] rules" + \
            (" and no C files for the Head 1 scanner" if head1_exts else "")
        return gate

    def check(g: Gate, o: Outcome) -> Outcome:
        errors, warnings = [], []
        if rules and out_json.exists():
            try:
                data = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
            except json.JSONDecodeError:
                data = {}
            for r in data.get("results", []):
                sev = r.get("extra", {}).get("severity", "")
                msg = f"{r['path']}:{r['start']['line']}: {r['check_id'].split('.')[-1]}"
                (errors if sev == "ERROR" else warnings).append(msg)
        o.findings = errors + [w + " (warning)" for w in warnings]
        if errors:
            o.status, o.detail = FAILED, f"{len(errors)} error finding(s), {len(warnings)} warning(s)"
        elif o.status == FAILED:
            o.detail = "Head 1 scanner returned block or request-changes; see the gate 3 log"
        else:
            o.detail = f"0 errors, {len(warnings)} warning(s) to review"
        return o
    gate.check = check
    return gate


def coverage_gate(ctx: Context, exts: tuple[str, ...], exclude: str,
                  load_hits: Callable[[], cov.Hits], requires: tuple[str, ...] = ()) -> Gate:
    """Every changed executable line must run in at least one passing test."""
    gate = Gate(4, "Changed-line coverage", "The tests run every line this change touched",
                requires=requires, key="cov")
    changed = {p: l for p, l in ctx.changed.items()
               if p.endswith(exts) and not re.search(exclude, p)}
    if not changed:
        gate.skip_reason = "nothing selected: no changed source lines"
        return gate

    def check(g: Gate, o: Outcome) -> Outcome:
        try:
            hits = load_hits()
        except (OSError, ValueError) as e:
            o.status, o.detail = FAILED, f"couldn't read coverage data: {e}"
            return o
        if not hits:
            o.status, o.detail = FAILED, "no coverage data produced"
            return o
        missing = cov.uncovered(changed, hits)
        total = sum(len(v) for v in changed.values())
        n_missing = sum(len(v) for v in missing.values())
        o.findings = [f"{p}:{ln}: changed line not run by any test" for p, lns in missing.items() for ln in lns]
        if missing:
            o.status, o.detail = FAILED, f"{n_missing} changed line(s) not covered"
        else:
            o.detail = f"all changed executable lines covered ({total} changed lines checked)"
        return o
    gate.check = check
    return gate


def collect_failures(pattern: str) -> Callable[[Gate, Outcome], Outcome]:
    """Post-run check that pulls failing test names out of the log."""
    rx = re.compile(pattern, re.M)

    def check(g: Gate, o: Outcome) -> Outcome:
        o.findings = sorted(set(m.group(1).strip() + ": test failed" for m in rx.finditer(o.log)))
        return o
    return check


def warning_check(ctx: Context, pattern: str, exts: tuple[str, ...]) -> Callable[[Gate, Outcome], Outcome]:
    """Fail on compiler warnings in changed files (all files with --all). `pattern`
    must capture path, line and message."""
    rx = re.compile(pattern, re.M)
    changed = set(ctx.changed_files(exts))

    def check(g: Gate, o: Outcome) -> Outcome:
        found = set()
        for m in rx.finditer(o.log):
            path, line, msg = [x for x in m.groups() if x is not None][:3]
            path = repo_rel(path, ctx.root)     # Windows, file:// and absolute spellings -> git's
            if ctx.everything or not changed or path in changed:
                found.add(f"{path}:{line}: {msg.strip()}")
        o.findings = sorted(found)
        scope = "" if ctx.everything or not changed else " in changed files"
        if found:
            o.status, o.detail = FAILED, f"{len(found)} warning(s){scope}"
        else:
            o.detail = f"no warnings{scope}"
        return o
    return check


def test_check(requested: list[str], outcomes: Callable[[Outcome], dict[str, str]]) -> Callable[[Gate, Outcome], Outcome]:
    """Post-run check for a test gate: every requested test must have run, and each
    failure is named. A requested test that never ran fails the gate, so a typo or a
    deleted test can't pass by silence."""
    from .. import results as res

    def check(g: Gate, o: Outcome) -> Outcome:
        try:
            got = outcomes(o)
        except (OSError, ValueError) as e:
            got = {}
            o.findings.append(f"cerberus: couldn't read test results: {e}")
        found, missing = res.match(requested, got)
        failed = [n for n, s in found.items() if s == res.FAILED]
        o.findings = [f"{n}: test failed" for n in failed] + [f"{n}: test not found (never ran)" for n in missing]
        if missing:
            o.status = FAILED
            o.detail = f"{len(missing)} requested test(s) never ran: {', '.join(missing)}"
        elif failed:
            o.status = FAILED
            o.detail = f"{len(failed)} test(s) failed: {', '.join(failed)}"
        elif o.status != FAILED:
            o.detail = f"{len(found)} test(s) passed"
        return o
    return check
