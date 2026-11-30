"""iOS apps: xcodebuild for every gate.

Test names in the feature list are `-only-testing` identifiers: `Target`,
`Target/Class` or `Target/Class/method`. They work for XCTest, XCUITest and Swift
Testing suites alike, so a feature or group maps to an exact set of tests.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

from .. import coverage as cov
from ..engine import Gate, Step, remove
from ..features import TestRef
from .. import results as res
from .common import Context, collect_failures, coverage_gate, nothing, static_gate, test_check, warning_check

XC_FAIL = r"(?:Test Case '-\[(\S+ \S+)\]' failed|✘ Test (\S+?\(\)) .*?failed|Test case '(\S+)' failed)"
WARNING = r"^((?:[A-Za-z]:)?[\\/]\S+?\.(?:swift|m|mm|h|c|cpp)):(\d+):\d+: warning: (.+?)\r?$"


def _tests_check(tests: list[TestRef]):
    return test_check([t.name for t in tests], lambda o: res.xcode(o.log))


def _fail_check():
    import re
    rx = re.compile(XC_FAIL, re.M)

    def check(g, o):
        names = set()
        for m in rx.finditer(o.log):
            names.add(next(x for x in m.groups() if x) + ": test failed")
        o.findings = sorted(names)
        return o
    return check


def _base(i: dict, root: Path) -> list[str]:
    argv = ["xcodebuild"]
    if i["workspace"]:
        argv += ["-workspace", str(root / i["workspace"])]
    elif i["project"]:
        argv += ["-project", str(root / i["project"])]
    argv += ["-scheme", i["scheme"], "-derivedDataPath", str(root / i["derived_data"])]
    return argv


def _test(i: dict, root: Path, bundle: Path, tests: list[TestRef], extra=(), destination=None) -> list[Step]:
    argv = _base(i, root) + ["test", "-destination", destination or i["destination"],
                              "-resultBundlePath", str(bundle)]
    if i["test_plan"]:
        argv += ["-testPlan", i["test_plan"]]
    argv += [f"-only-testing:{t.name}" for t in tests] + list(extra)
    return [remove(bundle), Step(argv, cwd=root)]


def plan(ctx: Context) -> list[Gate]:
    i = ctx.cfg.section("ios")
    root = ctx.root
    out = ctx.out("xcresults")     # this run's own bundles; never mixed with an earlier run
    exts = tuple(i["coverage_exts"])
    gates: list[Gate] = []
    if not i["scheme"]:
        return [Gate(1, "Build", "It compiles", skip_reason="set [ios] scheme in cerberus.toml", stop_on_fail=True)]

    g1 = Gate(1, "Build", "It compiles for every shipping configuration", requires=("xcodebuild",), stop_on_fail=True)
    build_dest = i["build_destination"] or i["destination"]
    g1.steps = [Step(_base(i, root) + ["build", "-configuration", conf, "-destination", build_dest]
                     + list(i["build_settings"]), cwd=root)
                for conf in i["configurations"]]
    gates.append(g1)

    flags = ["SWIFT_STRICT_CONCURRENCY=complete"] if i["strict_concurrency"] else []
    g2 = Gate(2, "Compiler checks", "Types and concurrency hold; no new warnings", requires=("xcodebuild",))
    g2.steps = [Step(_base(i, root) + ["clean", "build", "-configuration", "Debug",
                                        "-destination", build_dest] + flags + list(i["build_settings"]), cwd=root)]
    g2.check = warning_check(ctx, WARNING, exts)
    gates.append(g2)

    gates.append(static_gate(ctx, exts))

    unit, integ = ctx.tests("unit"), ctx.tests("integration")
    g4 = Gate(4, "Unit tests", "Each function does what it claims", requires=("xcodebuild",), check=_tests_check(unit))
    g4.steps = _test(i, root, out / "unit.xcresult", unit, ["-enableCodeCoverage", "YES"]) if unit else []
    g4.skip_reason = "" if unit else nothing("unit")
    gates.append(g4)

    g5 = Gate(5, "Integration tests", "Storage, sync and network work together", requires=("xcodebuild",),
              check=_tests_check(integ))
    g5.steps = _test(i, root, out / "integration.xcresult", integ, ["-enableCodeCoverage", "YES"]) if integ else []
    g5.skip_reason = "" if integ else nothing("integration")
    gates.append(g5)

    def xccov_hits() -> cov.Hits:
        hits: cov.Hits = {}
        for b in ("unit.xcresult", "integration.xcresult"):
            bundle = out / b
            if not bundle.exists():
                continue
            js = out / (b + ".coverage.json")
            with open(js, "w", encoding="utf-8") as fh:
                subprocess.run(["xcrun", "xccov", "view", "--archive", "--json", str(bundle)],
                               stdout=fh, check=True)
            for k, v in cov.read_xccov(js, root).items():
                for ln, n in v.items():
                    hits.setdefault(k, {})[ln] = hits.get(k, {}).get(ln, 0) + n
        return hits
    gc = coverage_gate(ctx, exts, i["test_exclude"], xccov_hits, requires=("xcrun",))
    if not (unit or integ):
        gc.skip_reason = gc.skip_reason or "nothing selected: no unit or integration tests ran"
    gates.append(gc)

    ui = ctx.tests("ui")
    g6 = Gate(6, "UI and feature tests", "A person can do the thing", requires=("xcodebuild",), check=_tests_check(ui))
    dests = i.get("ui_destinations") or [i["destination"]]
    if ui:
        for n, d in enumerate(dests):
            g6.steps += _test(i, root, out / f"ui-{n}.xcresult", ui, destination=d)
    else:
        g6.skip_reason = nothing("ui")
    gates.append(g6)

    san = unit + [t for t in integ if t not in unit]
    g7 = Gate(7, "Runtime safety", "No races, memory errors or undefined behaviour", requires=("xcodebuild",),
              check=_tests_check(unit + [t for t in integ if t not in unit]))
    if san:
        g7.steps = _test(i, root, out / "tsan.xcresult", san, ["-enableThreadSanitizer", "YES"]) + \
            _test(i, root, out / "asan.xcresult", san,
                  ["-enableAddressSanitizer", "YES", "-enableUndefinedBehaviorSanitizer", "YES"])
    else:
        g7.skip_reason = nothing("unit or integration")
    gates.append(g7)

    perf = ctx.tests("perf")
    g8 = Gate(8, "Performance", "It stays fast at real sizes (Xcode baselines)", requires=("xcodebuild",),
              check=_tests_check(perf))
    g8.steps = _test(i, root, out / "perf.xcresult", perf, ["-configuration", "Release"]) if perf else []
    g8.skip_reason = "" if perf else nothing("perf")
    gates.append(g8)

    reg = ctx.regression_tests("unit", "integration", "ui")
    g9 = Gate(9, "Regression and accessibility", "Past bugs stay fixed", requires=("xcodebuild",),
              check=_tests_check(reg))
    g9.steps = _test(i, root, out / "regression.xcresult", reg) if reg else []
    g9.skip_reason = "" if reg else "no features in the 'regression' group"
    gates.append(g9)

    gm = Gate(10, "Mutation testing", "The tests fail when the code is wrong", key="mut", required=False)
    if i["muter"]:
        gm.requires = ("muter",)
        gm.steps = [Step(["muter", "run"], cwd=root)]
    else:
        gm.skip_reason = "set [ios] muter = true (needs Muter and muter.conf.yml)"
    gates.append(gm)
    return gates


def outcomes(ctx: Context, root: Path, log: str, tests: list[TestRef]) -> dict[str, str]:
    return res.xcode(log)


def single_test_steps(ctx: Context, root: Path, tests: list[TestRef]) -> list[Step]:
    i = ctx.cfg.section("ios")
    return _test(i, root, root / "build" / "fix-check.xcresult", tests)
