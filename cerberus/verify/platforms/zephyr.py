"""Zephyr projects: west for builds, Twister for every kind of test.

Test names in the feature list are Twister scenario names (`drivers.mspi.flash`) or
test directories (`tests/drivers/mspi/flash`). Groups can also map to Twister tags,
but CERBERUS resolves groups through the feature list so the report can name exactly
which feature failed.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

from .. import coverage as cov
from ..engine import chunks, remove, Gate, Step
from ..features import TestRef
from .. import results as res
from ..explore.gate import explore_gate
from .common import Context, collect_failures, coverage_gate, nothing, static_gate, test_check

TWISTER_FAIL = r"^(?:ERROR|INFO)\s+-\s+\S+\s+(\S+)\s+(?:FAILED|ERROR)"
# Twister's gcovr backend writes Cobertura XML to <outdir>/coverage/coverage.xml.
# (gcovr supports html, xml, csv, txt, coveralls and sonarqube; lcov output needs
# --coverage-tool lcov.)
COVERAGE_ARGS = ["--coverage", "--coverage-tool", "gcovr", "--coverage-formats", "xml"]


def _base(z: dict) -> Path:
    return Path(z["zephyr_base"] or os.environ.get("ZEPHYR_BASE", "zephyr"))


def _selectors(tests: list[TestRef]) -> list[str]:
    args: list[str] = []
    for t in tests:
        args += ["-T", t.name] if "/" in t.name else ["-s", t.name]
    return args


def _twister_cmd(z: dict) -> list[str]:
    """Twister is a Python script with no .exe; Windows can't run it by name, so it is
    run with this Python, the way `west twister` does."""
    return [sys.executable, str(_base(z) / "scripts" / "twister")]


def _twister(z: dict, root: Path, out: Path, platforms: list[str], tests: list[TestRef], extra=()) -> list[Step]:
    """One Twister run, or several when the selector list would make the command too
    long for Windows; each run gets its own -O folder under `out`. The result and
    coverage readers look in every folder under `out`."""
    head = _twister_cmd(z) + ["--inline-logs", "-v"]
    for p in platforms:
        head += ["-p", p]
    sel = [["-T", t.name] if "/" in t.name else ["-s", t.name] for t in tests]
    runs = chunks(head + ["-O", str(out / "run0")] + list(extra), sel) if sel else [[]]
    if len(runs) == 1:
        return [Step(head + ["-O", str(out)] + sum(runs[0], []) + list(extra), cwd=root)]
    return [remove(out)] + [Step(head + ["-O", str(out / f"run{i}")] + sum(r, []) + list(extra), cwd=root,
                                 ok_codes=(0, 1)) for i, r in enumerate(runs)]


def _check(tests: list[TestRef], outdir: Path):
    return test_check([t.name for t in tests], lambda o: res.twister(outdir))


def plan(ctx: Context) -> list[Gate]:
    z = ctx.cfg.section("zephyr")
    root = ctx.root
    out = ctx.out("twister")       # this run's own folder: results are never read from older runs
    exts = tuple(z["coverage_exts"])
    twister = str(_base(z) / "scripts" / "twister")     # requires= checks the script exists
    gates: list[Gate] = []

    # 1 Build every shipping board, warnings as errors
    g1 = Gate(1, "Build", "It compiles for every board", requires=("west",), stop_on_fail=True)
    if z["boards"]:
        g1.steps = [Step(["west", "build", "-p", "always", "-b", b, "-d", str(ctx.cfg.output / f"build-{b}"),
                          z["app"], "--", "-DCONFIG_COMPILER_WARNINGS_AS_ERRORS=y"], cwd=root)
                    for b in z["boards"]]
    else:
        g1.skip_reason = "set [zephyr] boards"
    gates.append(g1)

    # 2 Compiler checks are part of gate 1 (warnings as errors); report it plainly
    gates.append(Gate(2, "Compiler checks", "No warnings",
                      skip_reason="covered by gate 1 (CONFIG_COMPILER_WARNINGS_AS_ERRORS)", required=False))

    gates.append(static_gate(ctx, exts + (".h",), head1_exts=(".c", ".h")))

    unit, integ = ctx.tests("unit"), ctx.tests("integration")
    host = [z["unit_platform"]]
    g4 = Gate(4, "Unit tests", "Each function does what it claims", requires=(twister,),
              check=_check(unit, out / "unit"))
    if unit:
        g4.steps = _twister(z, root, out / "unit", host, unit, COVERAGE_ARGS)
    else:
        g4.skip_reason = nothing("unit")
    gates.append(g4)

    g5 = Gate(5, "Integration tests", "Drivers and subsystems work together", requires=(twister,),
              check=_check(integ, out / "integration"))
    if integ:
        g5.steps = _twister(z, root, out / "integration", host, integ, COVERAGE_ARGS)
    else:
        g5.skip_reason = nothing("integration")
    gates.append(g5)

    zbase = _base(z)

    def lcov_hits() -> cov.Hits:
        hits: cov.Hits = {}
        xmls = [x for d in (out / "unit", out / "integration") if d.exists()
                for x in d.rglob("coverage.xml") if x.parent.name == "coverage"]
        for xml in xmls:
            for k, v in cov.read_cobertura(xml, root, [root, zbase]).items():
                for ln, n in v.items():
                    hits.setdefault(k, {})[ln] = hits.get(k, {}).get(ln, 0) + n
        return hits
    gc = coverage_gate(ctx, exts, z["test_exclude"], lcov_hits)
    if not (unit or integ):
        gc.skip_reason = gc.skip_reason or "nothing selected: no unit or integration tests ran"
    gates.append(gc)

    # 6 Emulation (Renode) and hardware
    hw = ctx.tests("hw", "ui")
    g6 = Gate(6, "Hardware and feature tests", "It works on the part", requires=(twister,),
              check=collect_failures(TWISTER_FAIL))
    if hw and z["emulation_platforms"]:
        g6.steps += _twister(z, root, out / "emulation", z["emulation_platforms"], hw)
    if hw and z["hardware_map"]:
        g6.steps += _twister(z, root, out / "device", [], hw,
                             ["--device-testing", "--hardware-map", str(root / z["hardware_map"])])
    if not g6.steps:
        g6.skip_reason = nothing("hw") if not hw else "set [zephyr] emulation_platforms or hardware_map"
    gates.append(g6)

    # 7 Sanitizers on native_sim
    san = unit + [t for t in integ if t not in unit]
    g7 = Gate(7, "Runtime safety", "No memory errors or undefined behaviour", requires=(twister,),
              check=_check(unit + [t for t in integ if t not in unit], out / "sanitizers"))
    if san:
        g7.steps = _twister(z, root, out / "sanitizers", host, san, ["--enable-asan", "--enable-ubsan"])
    else:
        g7.skip_reason = nothing("unit or integration")
    gates.append(g7)

    perf = ctx.tests("perf")
    g8 = Gate(8, "Performance and power", "Timing and stack budgets hold", requires=(twister,),
              check=collect_failures(TWISTER_FAIL))
    if perf:
        g8.steps = _twister(z, root, out / "perf", z["emulation_platforms"] or host, perf)
    else:
        g8.skip_reason = nothing("perf")
    gates.append(g8)

    reg = ctx.regression_tests("unit", "integration")
    g9 = Gate(9, "Regression", "Past bugs stay fixed", requires=(twister,), check=_check(reg, out / "regression"))
    if reg:
        g9.steps = _twister(z, root, out / "regression", host, reg)
    else:
        g9.skip_reason = "no features in the 'regression' group"
    gates.append(g9)
    gates.append(Gate(10, "Mutation testing", "The tests fail when the code is wrong", key="mut",
                      required=False, skip_reason="Mull isn't wired into Twister builds yet"))
    gates.append(explore_gate(ctx, ctx.base))
    return gates


def outcomes(ctx: Context, root: Path, log: str, tests: list[TestRef]) -> dict[str, str]:
    return res.twister(root / "twister-fix-check")


def single_test_steps(ctx: Context, root: Path, tests: list[TestRef]) -> list[Step]:
    z = ctx.cfg.section("zephyr")
    return _twister(z, root, root / "twister-fix-check", [z["unit_platform"]], tests)
