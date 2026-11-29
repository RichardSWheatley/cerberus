"""cerberus verify / verify-fix.

    cerberus verify --feature scan-shelf
    cerberus verify --group sync --group regression
    cerberus verify --all [--strict]
    cerberus verify --changed            # the groups whose code changed since [project] base
    cerberus verify --all --dry-run      # print every command without running it
    cerberus verify-fix <fix-sha> --feature icloud-remove-mid-sync

Exit status is 1 if any gate failed, 2 for a usage or config error.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from . import config as config_mod
from . import coverage as cov
from . import engine, features as feat, report
from .platforms import android, c_cmake, common, ios, zephyr

# Files the fix may change to register its new tests, carried into the pre-fix code
TEST_SUPPORT = {
    "c": r"(^|/)(CMakeLists\.txt|[^/]+\.cmake)$",
    "zephyr": r"(^|/)tests?/.*(testcase\.yaml|CMakeLists\.txt|prj\.conf)$",
    "ios": r"\.pbxproj$|\.xctestplan$",
    "android": r"(^|/)build\.gradle(\.kts)?$",
}
PLATFORMS = {"c": c_cmake, "zephyr": zephyr, "ios": ios, "android": android}


def _repo_root(start: Path) -> Path:
    out = subprocess.run(["git", "-C", str(start), "rev-parse", "--show-toplevel"],
                         capture_output=True, text=True)
    return Path(out.stdout.strip()) if out.returncode == 0 else start


def _platform(cfg):
    name = cfg.platform
    if name not in PLATFORMS:
        raise SystemExit(f"cerberus: set [project] platform to one of {', '.join(PLATFORMS)} in cerberus.toml")
    return name, PLATFORMS[name]


def _changed(cfg, root: Path, base: str, section: dict) -> dict[str, set[int]]:
    ok = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "--quiet", base],
                        capture_output=True).returncode == 0
    if not ok:
        return {}
    exts = tuple(section.get("coverage_exts", [])) + (".h", ".hpp", ".kt", ".java", ".swift")
    return cov.changed_lines(root, base, exts)


def _features_touching(all_features, changed: dict[str, set[int]]) -> list:
    """Features whose test names or ids appear in a changed path, plus regression.
    Without a source map this is a heuristic, so it errs toward running more."""
    chosen = []
    paths = " ".join(changed).lower()
    for f in all_features:
        words = {f.id.lower()} | {g.lower() for g in f.groups} | \
            {re.split(r"[/:.]", t.name)[-1].lower() for t in f.tests}
        if any(w and w in paths for w in words) or "regression" in f.groups:
            chosen.append(f)
    return chosen or list(all_features)


def _feature_gate(selection) -> engine.Gate:
    """Gate 0: every selected feature has at least one test. A feature nothing tests
    is unproven, and an unproven feature fails the run rather than passing quietly."""
    g = engine.Gate(0, "Feature list", "Every selected feature has a test", key="0", always_run=True)
    missing = feat.unproven(selection)

    def check(gate, o):
        if missing:
            o.status = engine.FAILED
            o.detail = f"{len(missing)} feature(s) have no test: " + ", ".join(f.id for f in missing)
            o.findings = [f"{f.id}: no test proves '{f.proves}'" for f in missing]
        else:
            o.detail = f"{len(selection)} feature(s), all with tests"
        return o
    g.check = check
    return g


def cmd_verify(args) -> int:
    root = _repo_root(Path(args.root).resolve())
    cfg = config_mod.load(root)
    name, plat = _platform(cfg)
    try:
        all_features = feat.load(cfg.features_path)
    except (OSError, feat.FeatureError) as e:
        print(f"cerberus: feature list: {e}", file=sys.stderr)
        return 2
    section = cfg.section(name)
    changed = _changed(cfg, root, args.base or cfg.base, section)

    if args.changed:
        selection, label = _features_touching(all_features, changed), "groups touched by this change"
    else:
        if not (args.feature or args.group or args.all):
            print("cerberus: pick --feature, --group, --all or --changed", file=sys.stderr)
            return 2
        try:
            selection = feat.select(all_features, args.feature or [], args.group or [], args.all)
        except feat.FeatureError as e:
            print(f"cerberus: {e}", file=sys.stderr)
            return 2
        label = "all features" if args.all else ", ".join(
            [f"feature {i}" for i in args.feature or []] + [f"group {g}" for g in args.group or []])

    cfg.output.mkdir(parents=True, exist_ok=True)
    ctx = common.Context(cfg=cfg, root=root, selection=selection, all_features=all_features,
                         changed=changed, everything=args.all)
    gates = [_feature_gate(selection)] + plat.plan(ctx)
    wanted = set(args.gates.split(",")) if args.gates else None
    skip = cfg.skip | set(args.skip.split(",") if args.skip else [])
    for g in gates:
        if (wanted and g.key not in wanted and str(g.num) not in wanted) or g.key in skip:
            g.skip_reason = "not requested" if wanted else "skipped in cerberus.toml or --skip"
            g.required = False

    results = engine.run(gates, strict=args.strict, dry_run=args.dry_run,
                         progress=lambda s: print(f"cerberus: {s}", file=sys.stderr))
    md = report.markdown(results, selection, label, feat.unproven(selection), [])
    path = report.write(cfg.output, md, results)
    for line in report.ide_lines(results):
        print(line)
    if args.dry_run:
        for r in results:
            if r.outcome.log:
                print(f"# gate {r.gate.key}: {r.gate.name}\n{r.outcome.log}")
            elif r.outcome.detail != "dry run":
                print(f"# gate {r.gate.key}: {r.gate.name}: skipped ({r.outcome.detail})")
    print(f"cerberus: report {path}", file=sys.stderr)
    for r in results:
        print(f"  {r.gate.key:>3}. {r.gate.name:<28} {r.outcome.status:<7} {r.outcome.detail}", file=sys.stderr)
    return 1 if engine.failed(results) else 0


def cmd_verify_fix(args) -> int:
    """Bug-first rule: the fix's tests must fail on the commit before the fix and
    pass on the fix."""
    root = _repo_root(Path(args.root).resolve())
    cfg = config_mod.load(root)
    name, plat = _platform(cfg)
    all_features = feat.load(cfg.features_path)
    try:
        chosen = feat.select(all_features, args.feature or [], args.group or [])
    except feat.FeatureError as e:
        print(f"cerberus: {e}", file=sys.stderr)
        return 2
    tests = feat.tests_of(chosen)
    if not tests:
        print("cerberus: the selected features have no tests", file=sys.stderr)
        return 2
    section = cfg.section(name)
    test_rx = re.compile(section.get("test_exclude") or r"(^|/)tests?/")
    support_rx = re.compile(TEST_SUPPORT.get(name, r"$^"))
    fix = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", args.fix + "^{commit}"],
                         capture_output=True, text=True, check=True).stdout.strip()
    changed = subprocess.run(["git", "-C", str(root), "diff", "--name-only", f"{fix}^", fix],
                             capture_output=True, text=True, check=True).stdout.split()
    test_files = [p for p in changed if test_rx.search(p) or support_rx.search(p)]
    ctx = common.Context(cfg=cfg, root=root, selection=chosen, all_features=all_features)
    cfg.output.mkdir(parents=True, exist_ok=True)

    results: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="cerberus-fix-") as tmp:
        for label, rev in (("before", f"{fix}^"), ("after", fix)):
            wt = Path(tmp) / label
            subprocess.run(["git", "-C", str(root), "worktree", "add", "--detach", str(wt), rev],
                           capture_output=True, check=True)
            try:
                if label == "before" and test_files:
                    present = [p for p in test_files if subprocess.run(
                        ["git", "-C", str(root), "cat-file", "-e", f"{fix}:{p}"]).returncode == 0]
                    if present:
                        subprocess.run(["git", "-C", str(wt), "checkout", fix, "--"] + present,
                                       capture_output=True, check=True)
                steps = plat.single_test_steps(ctx, wt, tests)
                log: list[str] = []
                results[label] = "passed"
                for n, s in enumerate(steps):
                    s.cwd = s.cwd if s.cwd else wt
                    code = engine.run_step(s, log)
                    if code not in s.ok_codes:
                        results[label] = "tests failed" if n == len(steps) - 1 else "build failed"
                        break
                (cfg.output / f"verify-fix-{label}.log").write_text("\n".join(log))
            finally:
                subprocess.run(["git", "-C", str(root), "worktree", "remove", "--force", str(wt)],
                               capture_output=True)
    print(f"fix commit:   {fix[:10]}")
    print(f"taken from the fix into the pre-fix code: {', '.join(test_files) or 'nothing'}")
    print(f"before fix:   {results['before']}")
    print(f"after fix:    {results['after']}")
    ok = results["before"] == "tests failed" and results["after"] == "passed"
    if results["before"] == "passed":
        print("bug-first rule: NOT met - the tests pass on the buggy code, so they don't catch the bug")
    elif results["before"] == "build failed":
        print("bug-first rule: NOT proven - the pre-fix code doesn't build with the fix's tests "
              f"(see {cfg.output / 'verify-fix-before.log'})")
    elif results["after"] != "passed":
        print("bug-first rule: NOT met - the tests fail on the fix")
    else:
        print("bug-first rule: met - the tests fail before the fix and pass after it")
    return 0 if ok else 1


def add_parsers(sub) -> None:
    v = sub.add_parser("verify", help="Prove the code works: build, tests, sanitizers, coverage, regression")
    v.add_argument("--feature", action="append", help="feature id (repeatable)")
    v.add_argument("--group", action="append", help="feature group (repeatable)")
    v.add_argument("--all", action="store_true", help="every feature")
    v.add_argument("--changed", action="store_true", help="features touched by changes since the base")
    v.add_argument("--gates", help="only these gates, e.g. 1,4,cov")
    v.add_argument("--skip", help="skip these gates, e.g. 6,8")
    v.add_argument("--base", help="git base for changed lines (default: [project] base)")
    v.add_argument("--strict", action="store_true", help="a required gate that can't run is a failure")
    v.add_argument("--dry-run", action="store_true", help="print commands without running them")
    v.add_argument("--root", default=".", help="project root (default: current directory)")
    v.set_defaults(func=cmd_verify)

    f = sub.add_parser("verify-fix", help="Check that a fix's tests fail before the fix and pass after it")
    f.add_argument("fix", help="the fix commit")
    f.add_argument("--feature", action="append")
    f.add_argument("--group", action="append")
    f.add_argument("--root", default=".")
    f.set_defaults(func=cmd_verify_fix)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="cerberus", description="CERBERUS verify")
    sub = p.add_subparsers(dest="command", required=True)
    add_parsers(sub)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
