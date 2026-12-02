"""C and C++ projects built with CMake and tested with CTest (plain host builds,
Unity, GoogleTest). Test names in the feature list are CTest test names."""
from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

from .. import coverage as cov
from ..engine import FAILED, Gate, Outcome, Step, chunks, delete_glob
from ..paths import repo_rel
from ..features import TestRef
from .. import results as res
from ..explore.gate import explore_gate
from .common import Context, collect_failures, coverage_gate, nothing, static_gate, test_check

# GCC/Clang `path:12:5: warning: msg` (path may be `C:\\x\\y.c`) and MSVC
# `path(12): warning C4101: msg` or `path(12,5): warning C4101: msg`.
WARNING = re.compile(r"^(?:(\S+?):(\d+):\d+: warning: (.+?)|(\S+?)\((\d+)(?:,\d+)?\) ?: warning (C\d+: .+?))\r?$", re.M)

CTEST_FAIL = r"^\s*\d+\s*-\s*(\S+)\s+\((?:Failed|SEGFAULT|Subprocess aborted|Timeout|Not Run|Exception)"


def _regex(tests: list[TestRef]) -> str:
    return "^(" + "|".join(re.escape(t.name) for t in tests) + ")$"


def _configure(src: Path, build: Path, flags: str, btype: str, extra: list[str]) -> list[Step]:
    args = ["cmake", "-S", str(src), "-B", str(build), f"-DCMAKE_BUILD_TYPE={btype}",
            "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"]
    if flags:
        args += [f"-DCMAKE_C_FLAGS={flags}", f"-DCMAKE_CXX_FLAGS={flags}",
                 f"-DCMAKE_EXE_LINKER_FLAGS={flags}"]
    # --config: multi-config generators (Visual Studio, Ninja Multi-Config) ignore CMAKE_BUILD_TYPE
    return [Step(args + extra), Step(["cmake", "--build", str(build), "--parallel", "--config", btype])]


def _generator(c: dict) -> list[str]:
    """The CMake generator. These gates use GCC/Clang flags (-Wall, --coverage,
    -fsanitize), which MSVC rejects, and CMake picks Visual Studio by default on
    Windows. So on Windows, unless [c] generator, a -G in cmake_args or CMAKE_GENERATOR
    says otherwise, use MinGW GCC (or Ninja with whatever cc/gcc is on PATH)."""
    if c["generator"]:
        return ["-G", c["generator"]]
    if os.name != "nt" or "-G" in c["cmake_args"] or os.environ.get("CMAKE_GENERATOR"):
        return []
    if shutil.which("gcc") and shutil.which("mingw32-make"):
        return ["-G", "MinGW Makefiles"]
    if shutil.which("ninja") and (shutil.which("gcc") or shutil.which("clang")):
        return ["-G", "Ninja"]
    return []


def _ctest_check(tests: list[TestRef]):
    return test_check([t.name for t in tests], lambda o: res.ctest(o.log))


def _ctest(build: Path, tests: list[TestRef], env: dict | None = None, config: str = "Debug") -> list[Step]:
    """CTest runs, split when the -R regex would make the command too long for Windows.
    The result check reads every run's output from the gate log."""
    # -C: a multi-config build has no tests without it ("Test not available without configuration")
    fixed = ["ctest", "--test-dir", str(build), "-C", config, "--output-on-failure", "--no-tests=error", "-R", "^()$"]
    runs = chunks(fixed, [[re.escape(t.name) + "|"] for t in tests])
    ok = (0,) if len(runs) == 1 else (0, 8)      # 8: some tests failed; the check names them
    return [Step(fixed[:-1] + ["^(" + "|".join(g[0][:-1] for g in r) + ")$"], env=env or {}, ok_codes=ok)
            for r in runs]


def plan(ctx: Context) -> list[Gate]:
    c = ctx.cfg.section("c")
    root = ctx.root
    src = (root / c["source_dir"]).resolve()
    out = (root / c["build_dir"]).resolve()
    extra = _generator(c) + list(c["cmake_args"])
    exts = tuple(c["coverage_exts"])
    gates: list[Gate] = []

    # 1 Build
    gates.append(Gate(1, "Build", "It compiles", _configure(src, out / "release", "", "Release", extra),
                      requires=("cmake",), stop_on_fail=True))

    # 2 Compiler checks: warnings in changed files fail the gate
    warn_dir = out / "warnings"
    g2 = Gate(2, "Compiler checks", "No new warnings",
              [Step(["cmake", "-E", "rm", "-rf", str(warn_dir)])] +
              _configure(src, warn_dir, c["warning_flags"], "Debug", extra), requires=("cmake",))
    changed_src = set(ctx.changed_files(exts + (".h", ".hpp")))

    def warn_check(g: Gate, o: Outcome) -> Outcome:
        found = []
        for m in WARNING.finditer(o.log):
            path, line, msg = [x for x in m.groups() if x is not None][:3]
            rel = repo_rel(path, root)
            if not changed_src or ctx.everything or rel in changed_src:
                found.append(f"{rel}:{line}: {msg.strip()}")
        o.findings = sorted(set(found))
        if o.findings:
            o.status, o.detail = FAILED, f"{len(o.findings)} warning(s) in {'changed ' if changed_src and not ctx.everything else ''}files"
        else:
            o.detail = "no warnings" + (" in changed files" if changed_src and not ctx.everything else "")
        return o
    g2.check = warn_check
    gates.append(g2)

    # 3 Static rules
    gates.append(static_gate(ctx, exts + (".h", ".hpp"), head1_exts=(".c", ".h")))

    # 4 Unit and 5 Integration, built with coverage
    cov_dir = out / "coverage"
    cov_flags = "--coverage -O0 -g"
    built = _configure(src, cov_dir, cov_flags, "Debug", extra)
    clean_gcda = delete_glob(cov_dir, "*.gcda")
    unit = ctx.tests("unit")
    g4 = Gate(4, "Unit tests", "Each function does what it claims", requires=("cmake", "ctest"),
              check=_ctest_check(unit))
    if unit:
        g4.steps = built + [clean_gcda] + _ctest(cov_dir, unit)
    else:
        g4.skip_reason = nothing("unit")
    gates.append(g4)

    integ = ctx.tests("integration")
    g5 = Gate(5, "Integration tests", "Pieces work together", requires=("cmake", "ctest"),
              check=_ctest_check(integ))
    if integ:
        # coverage data from earlier runs is cleared by whichever test gate runs first
        g5.steps = ([] if unit else built + [clean_gcda]) + _ctest(cov_dir, integ)
    else:
        g5.skip_reason = nothing("integration")
    gates.append(g5)

    def gcov_hits() -> cov.Hits:
        import subprocess
        gcdas = list(cov_dir.rglob("*.gcda"))
        if not gcdas:
            return {}
        json_dir = cov_dir / "gcov-json"
        json_dir.mkdir(exist_ok=True)
        for gcda in gcdas:
            subprocess.run(["gcov", "--json-format", "--object-directory", str(gcda.parent), str(gcda)],
                           cwd=json_dir, capture_output=True, check=False)
        return cov.read_gcov_json(list(json_dir.glob("*.gcov.json.gz")), root)
    gcov_gate = coverage_gate(ctx, exts, c["test_exclude"], gcov_hits, requires=("gcov",))
    if not (unit or integ):
        gcov_gate.skip_reason = gcov_gate.skip_reason or "nothing selected: no unit or integration tests ran"
    gates.append(gcov_gate)

    # 6 Hardware / feature runs
    hw = ctx.tests("hw", "ui")
    g6 = Gate(6, "Hardware and feature tests", "It works end to end")
    if hw and c["hw_command"]:
        g6.steps = [Step(list(c["hw_command"]) + [t.name for t in hw], cwd=root)]
    else:
        g6.skip_reason = nothing("hw/ui") if not hw else "hw tests selected but [c] hw_command is not set"
    gates.append(g6)

    # 7 Runtime safety: same tests under sanitizers
    san_tests = unit + [t for t in integ if t not in unit]
    g7 = Gate(7, "Runtime safety", "No memory errors or undefined behaviour", requires=("cmake", "ctest"),
              check=_ctest_check(unit + [t for t in integ if t not in unit]))
    if san_tests and os.name == "nt" and not c["windows_sanitizers"]:
        g7.skip_reason = ("MinGW GCC has no AddressSanitizer or UBSan; on Windows set [c] windows_sanitizers = true "
                          "with a Clang toolchain that has them")
    elif san_tests:
        san_dir = out / "sanitizers"
        flags = f"-fsanitize={c['sanitizers']} -fno-omit-frame-pointer -fno-sanitize-recover=all -g -O1"
        env = {"ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
               "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1"}
        g7.steps = _configure(src, san_dir, flags, "Debug", extra) + _ctest(san_dir, san_tests, env)
        if c["tsan"]:
            tsan_dir = out / "tsan"
            g7.steps += _configure(src, tsan_dir, "-fsanitize=thread -g -O1", "Debug", extra) + \
                _ctest(tsan_dir, san_tests, {"TSAN_OPTIONS": "halt_on_error=1"})
    else:
        g7.skip_reason = nothing("unit or integration")
    gates.append(g7)

    # 8 Performance: perf tests in the release build (they assert their own budgets)
    perf = ctx.tests("perf")
    g8 = Gate(8, "Performance", "It stays within its budgets", requires=("ctest",),
              check=_ctest_check(perf))
    if perf:
        g8.steps = _ctest(out / "release", perf, config="Release")
    else:
        g8.skip_reason = nothing("perf")
    gates.append(g8)

    # 9 Regression: every proven-bug test, whatever the selection
    reg = ctx.regression_tests("unit", "integration")
    g9 = Gate(9, "Regression", "Past bugs stay fixed", requires=("ctest",), check=_ctest_check(reg))
    if reg:
        g9.steps = _ctest(out / "release", reg, config="Release")
    else:
        g9.skip_reason = "no features in the 'regression' group"
    gates.append(g9)

    # Mutation testing
    gm = Gate(10, "Mutation testing", "The tests fail when the code is wrong", key="mut", required=False)
    if c["mull_test_binary"]:
        gm.requires = ("mull-runner",)
        gm.steps = [Step(["mull-runner", "--ide-reporter-show-killed", str(root / c["mull_test_binary"])])]
    else:
        gm.skip_reason = "set [c] mull_test_binary to a Mull-instrumented test binary"
    gates.append(gm)
    gates.append(explore_gate(ctx, ctx.base))
    return gates


def outcomes(ctx: Context, root: Path, log: str, tests: list[TestRef]) -> dict[str, str]:
    return res.ctest(log)


def single_test_steps(ctx: Context, root: Path, tests: list[TestRef]) -> list[Step]:
    c = ctx.cfg.section("c")
    build = root / c["build_dir"] / "fix-check"
    return _configure(root / c["source_dir"], build, "", "Debug", _generator(c) + list(c["cmake_args"])) + _ctest(build, tests)
