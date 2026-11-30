"""Android apps (and plain Kotlin/Java JVM modules): Gradle for every gate.

Test names in the feature list are `module:fully.qualified.Class` or
`module:fully.qualified.Class.method`; the module part can be left off for the
default module. Unit and integration tests run through the module's unit-test task
(JUnit, Robolectric) with `--tests`; ui tests run through the instrumented task with
the runner's `class` argument.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .. import coverage as cov
from ..engine import FAILED, Gate, Outcome, Step, chunks, collect, copy_file, remove
from ..features import TestRef
from .. import results as res
from .common import Context, collect_failures, coverage_gate, nothing, static_gate, test_check, warning_check

GRADLE_FAIL = r"^(\S+ > .+?) FAILED$"
# Kotlin: `w: file:///C:/app/X.kt:12:5 msg` or `w: file:///home/app/X.kt:12:5 msg`;
# javac: `/home/app/X.java:12: warning: msg` or `C:\app\X.java:12: warning: msg`.
WARNING = r"^(?:w: (file://\S+?\.kt):(\d+):\d+ (.+?)|((?:[A-Za-z]:)?[\\/]\S+?\.java):(\d+): warning: (.+?))\r?$"


def _split(t: TestRef, default_module: str) -> tuple[str, str]:
    mod, sep, name = t.name.partition(":")
    return (mod, name) if sep else (default_module, t.name)


def _tasks(a: dict) -> dict:
    m, v = a["module"], a["variant"]
    p = f":{m}:" if m else ":"
    return {
        "build": a["build_tasks"] or [f"{p}assemble{v}", f"{p}assembleRelease"],
        "compile": a["compile_tasks"] or [f"{p}compile{v}Kotlin"],
        "unit": a["unit_task"] or f"{p}test{v}UnitTest",
        "instr": a["instrumented_task"] or f"{p}connected{v}AndroidTest",
    }


def _gradlew(a: dict, root: Path) -> str:
    """The wrapper to run. `./gradlew` is a shell script; on Windows it's gradlew.bat."""
    gw = a["gradlew"]
    if gw.startswith("./"):
        if os.name == "nt" and not gw.lower().endswith((".bat", ".cmd")) and (root / (gw + ".bat")).exists():
            gw += ".bat"
        return str(root / gw)
    return gw


def _gradle(a: dict, root: Path, args: list[str], ok_codes=(0,)) -> Step:
    return Step([_gradlew(a, root), "--console=plain", "--continue"] + args, cwd=root, ok_codes=ok_codes)


def _result_dirs(a: dict, root: Path, tests: list[TestRef]) -> list[Path]:
    mods = {(_split(t, a["module"])[0]) for t in tests} or {a["module"]}
    dirs = []
    for m in mods:
        base = root / m / "build" if m else root / "build"
        dirs += [base / "test-results", base / "outputs" / "androidTest-results"]
    return dirs


def _check(a: dict, store: Path, tests: list[TestRef]):
    """Results are read from `store`, where each run's JUnit XML was collected."""
    names = [_split(t, a["module"])[1] for t in tests]
    return test_check(names, lambda o: res.junit_dir([store]))


# Gradle exits 1 when a test fails. That is a result, not the end of the gate: the
# run's JUnit XML still has to be collected so the check can name the failing test
# (and verify-fix can see the test fail before the fix). A build that never ran the
# tests also exits 1; the check then reports them as never run.
TEST_OK = (0, 1)


def _unit_steps(a: dict, root: Path, tests: list[TestRef], with_cov: bool, store: Path,
                cov_store: Path | None = None) -> list[Step]:
    """One Gradle run per module, split further when the --tests list would make the
    command too long for Windows (cmd.exe stops at 8191 characters). Gradle clears a
    task's results before each run, so every run's XML is copied into `store`.
    With coverage, the report task runs in the same Gradle invocation as the tests (a
    separate one reruns the test task without the filter), and each run's report is
    copied into `cov_store`, so the coverage gate merges every run of this verify and
    never reads a report left over from an earlier one."""
    t = _tasks(a)
    by_module: dict[str, list[str]] = {}
    for ref in tests:
        mod, name = _split(ref, a["module"])
        by_module.setdefault(mod, []).append(name)
    dirs = _result_dirs(a, root, tests)
    cov_task = a["coverage_task"] if with_cov else ""
    cov_xml = root / a["coverage_xml"] if cov_task and a["coverage_xml"] else None
    # old JUnit XML and an old coverage report must not answer for this run
    steps = [remove(store, *dirs, *([cov_xml] if cov_xml else []))]
    runs = []
    for mod, names in by_module.items():
        task = t["unit"] if mod == a["module"] else f":{mod}:test{a['variant']}UnitTest"
        fixed = [_gradlew(a, root), "--console=plain", "--continue", task, "--rerun"]
        runs += [(task, sum(groups, [])) for groups in chunks(fixed, [["--tests", n] for n in names])]
    for i, (task, args) in enumerate(runs):
        steps += [_gradle(a, root, [task, "--rerun"] + args + ([cov_task] if cov_task else []), ok_codes=TEST_OK),
                  collect(store / f"run{i}", *dirs)]
        if cov_xml and cov_store is not None:
            steps += [copy_file(cov_xml, cov_store / f"{store.name}-run{i}.xml"), remove(cov_xml)]
    return steps


def _instr_steps(a: dict, root: Path, tests: list[TestRef], store: Path) -> list[Step]:
    names = [_split(t, a["module"])[1] for t in tests]
    dirs = _result_dirs(a, root, tests)
    prefix = "-Pandroid.testInstrumentationRunnerArguments.class="
    fixed = [_gradlew(a, root), "--console=plain", "--continue", _tasks(a)["instr"], prefix]
    runs = chunks(fixed, [[n + ","] for n in names])
    steps = [remove(store, *dirs)]
    for i, groups in enumerate(runs):
        cls = ",".join(g[0][:-1] for g in groups)
        steps += [_gradle(a, root, [_tasks(a)["instr"], prefix + cls], ok_codes=TEST_OK),
                  collect(store / f"run{i}", *dirs)]
    return steps


def plan(ctx: Context) -> list[Gate]:
    a = ctx.cfg.section("android")
    root = ctx.root
    exts = tuple(a["coverage_exts"])
    tool = _gradlew(a, root)
    t = _tasks(a)
    junit = ctx.out("junit")       # each gate's collected JUnit XML, this run only
    gates: list[Gate] = []

    gates.append(Gate(1, "Build", "It compiles for every variant that ships", [_gradle(a, root, t["build"])],
                      requires=(tool,), stop_on_fail=True))

    g2 = Gate(2, "Compiler checks", "No new warnings; Android Lint clean", requires=(tool,))
    g2.steps = [_gradle(a, root, t["compile"] + ["--rerun-tasks"])]
    if a["lint_task"]:
        g2.steps.append(_gradle(a, root, [a["lint_task"]]))
    g2.check = warning_check(ctx, WARNING, exts)
    gates.append(g2)

    g3 = static_gate(ctx, exts)
    if a["detekt_task"]:
        g3.steps.append(_gradle(a, root, [a["detekt_task"]]))
        if g3.skip_reason.startswith("no rule directories"):
            g3.skip_reason, g3.requires = "", (tool,)
    gates.append(g3)

    unit, integ = ctx.tests("unit"), ctx.tests("integration")
    g4 = Gate(4, "Unit tests", "Each function does what it claims", requires=(tool,),
              check=_check(a, junit / "unit", unit))
    cov_store = ctx.out("coverage")      # this run's Kover/JaCoCo reports, one per Gradle run
    g4.steps = _unit_steps(a, root, unit, with_cov=True, store=junit / "unit", cov_store=cov_store) if unit else []
    g4.skip_reason = "" if unit else nothing("unit")
    gates.append(g4)

    g5 = Gate(5, "Integration tests", "Storage, network and lifecycle work together", requires=(tool,),
              check=_check(a, junit / "integration", integ))
    g5.steps = _unit_steps(a, root, integ, with_cov=True, store=junit / "integration",
                           cov_store=cov_store) if integ else []
    g5.skip_reason = "" if integ else nothing("integration")
    gates.append(g5)

    def jacoco_hits() -> cov.Hits:
        if not a["coverage_xml"]:
            raise ValueError("set [android] coverage_xml (Kover or JaCoCo XML report)")
        mod = a["module"]
        roots = [f"{mod}/{r}" if mod else r for r in a["source_roots"]]
        reports = sorted(cov_store.glob("*.xml")) if cov_store.exists() else []
        if not reports:
            raise ValueError(f"no coverage report was produced in this run ({a['coverage_task']} -> {a['coverage_xml']})")
        hits: cov.Hits = {}
        for xml in reports:           # unit and integration runs, and every split run, together
            for path, lines in cov.read_jacoco(xml, root, roots).items():
                for ln, n in lines.items():
                    cov._merge(hits, path, ln, n)
        return hits
    gc = coverage_gate(ctx, exts, a["test_exclude"], jacoco_hits)
    if not (unit or integ):
        gc.skip_reason = gc.skip_reason or "nothing selected: no unit or integration tests ran"
    elif not a["coverage_task"] and not gc.skip_reason:
        gc.skip_reason = "set [android] coverage_task and coverage_xml (Kover or JaCoCo)"
    gates.append(gc)

    ui = ctx.tests("ui")
    g6 = Gate(6, "UI and feature tests", "A person can do the thing", requires=(tool, "adb"),
              check=_check(a, junit / "ui", ui))
    g6.steps = _instr_steps(a, root, ui, store=junit / "ui") if ui else []
    g6.skip_reason = "" if ui else nothing("ui")
    gates.append(g6)

    g7 = Gate(7, "Runtime safety", "No StrictMode violations or native memory errors", requires=(tool,))
    if a["sanitizer_task"]:
        g7.steps = [_gradle(a, root, [a["sanitizer_task"]])]
    else:
        g7.skip_reason = "set [android] sanitizer_task (instrumented run with StrictMode penaltyDeath or an HWASan build)"
    gates.append(g7)

    g8 = Gate(8, "Performance", "Startup and scrolling stay within baseline", requires=(tool,))
    perf = ctx.tests("perf")
    if a["benchmark_task"] and (perf or ctx.everything):
        g8.steps = [_gradle(a, root, [a["benchmark_task"]])]

        def bench_check(g: Gate, o: Outcome) -> Outcome:
            return compare_benchmarks(root / a["benchmark_json"], root / a["benchmark_baseline"],
                                      float(a["benchmark_tolerance"]), o)
        g8.check = bench_check
    else:
        g8.skip_reason = nothing("perf") if a["benchmark_task"] else "set [android] benchmark_task"
    gates.append(g8)

    reg_unit = ctx.regression_tests("unit", "integration")
    reg_ui = ctx.regression_tests("ui")
    # unit and UI regression tests are collected into separate folders; read both
    # (a UI-only regression group has nothing in the unit folder)
    reg_names = [_split(t, a["module"])[1] for t in reg_unit + reg_ui]
    g9 = Gate(9, "Regression and accessibility", "Past bugs stay fixed", requires=(tool,),
              check=test_check(reg_names, lambda o: res.junit_dir([junit / "regression", junit / "regression-ui"])))
    g9.steps = (_unit_steps(a, root, reg_unit, with_cov=False, store=junit / "regression") if reg_unit else []) + \
        (_instr_steps(a, root, reg_ui, store=junit / "regression-ui") if reg_ui else [])
    g9.skip_reason = "" if g9.steps else "no features in the 'regression' group"
    gates.append(g9)

    gm = Gate(10, "Mutation testing", "The tests fail when the code is wrong", key="mut", required=False)
    if a["pitest_task"]:
        gm.requires = (tool,)
        gm.steps = [_gradle(a, root, [a["pitest_task"]])]
    else:
        gm.skip_reason = "set [android] pitest_task (gradle-pitest-plugin)"
    gates.append(gm)
    return gates


def compare_benchmarks(current: Path, baseline: Path, tolerance: float, o: Outcome) -> Outcome:
    """Jetpack Macrobenchmark JSON: fail if any metric's median is more than
    `tolerance` worse than the baseline file."""
    def medians(p: Path) -> dict[str, float]:
        data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        out = {}
        for b in data.get("benchmarks", []):
            for metric, vals in b.get("metrics", {}).items():
                out[f"{b.get('className', '')}.{b.get('name', '')}.{metric}"] = float(vals["median"])
        return out
    try:
        cur = medians(current)
    except (OSError, ValueError, KeyError) as e:
        o.status, o.detail = FAILED, f"couldn't read benchmark results: {e}"
        return o
    if not baseline.exists():
        baseline.parent.mkdir(parents=True, exist_ok=True)
        baseline.write_text(current.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
        o.detail = f"no baseline yet; saved {baseline.name} from this run"
        return o
    base = medians(baseline)
    worse = [f"{k}: {base[k]:.1f} -> {v:.1f}" for k, v in cur.items()
             if k in base and base[k] > 0 and v > base[k] * (1 + tolerance)]
    o.findings = [w + " (slower than baseline)" for w in worse]
    if worse:
        o.status, o.detail = FAILED, f"{len(worse)} metric(s) more than {tolerance:.0%} worse than baseline"
    else:
        o.detail = f"{len(cur)} metric(s) within {tolerance:.0%} of baseline"
    return o


def _fix_store(root: Path) -> Path:
    return root / "build" / "cerberus-fix-check"     # inside the verify-fix worktree


def outcomes(ctx: Context, root: Path, log: str, tests: list[TestRef]) -> dict[str, str]:
    return res.junit_dir([_fix_store(root)])


def single_test_steps(ctx: Context, root: Path, tests: list[TestRef]) -> list[Step]:
    a = ctx.cfg.section("android")
    unit = [t for t in tests if t.kind != "ui"]
    ui = [t for t in tests if t.kind == "ui"]
    store = _fix_store(root)
    return (_unit_steps(a, root, unit, with_cov=False, store=store / "unit") if unit else []) + \
        (_instr_steps(a, root, ui, store=store / "ui") if ui else [])


def result_name(ctx: Context, t: TestRef) -> str:
    """The name a test has in JUnit results (the module prefix dropped)."""
    return _split(t, ctx.cfg.section("android")["module"])[1]
