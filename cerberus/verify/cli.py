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
from datetime import datetime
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
                         capture_output=True, text=True, encoding="utf-8", errors="replace")
    return Path(out.stdout.strip()) if out.returncode == 0 else start


def _platform(cfg):
    name = cfg.platform
    if name not in PLATFORMS:
        raise SystemExit(f"cerberus: set [project] platform to one of {', '.join(PLATFORMS)} in cerberus.toml")
    return name, PLATFORMS[name]


def _load(args, root: Path):
    try:
        cfg = config_mod.load(root, getattr(args, "config", None))
    except (OSError, ValueError) as e:
        print(f"cerberus: config: {e}", file=sys.stderr)
        raise SystemExit(2)
    if getattr(args, "destination", None):
        cfg.data.setdefault(cfg.platform, {})["destination"] = args.destination
    return cfg


def _resolve(root: Path, rev: str) -> bool:
    return subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "--quiet", rev + "^{commit}"],
                          capture_output=True).returncode == 0


def _changed(root: Path, base: str, section: dict) -> dict[str, set[int]]:
    exts = tuple(section.get("coverage_exts", [])) + (".h", ".hpp", ".kt", ".java", ".swift")
    return cov.changed_lines(root, base, exts)


def _features_touching(all_features, changed: dict[str, set[int]]) -> tuple[list, list[str]]:
    """Features whose id, groups or test names appear in a changed path. A changed
    file that maps to no feature means the map can't say what it affects, so every
    feature is selected. Returns (features, unmapped files)."""
    def words(f):
        return {w for w in ({f.id.lower()} | {g.lower() for g in f.groups} |
                            {re.split(r"[/:.]", t.name)[-1].lower() for t in f.tests}) if len(w) > 2}
    chosen, unmapped = [], []
    for path in changed:
        p = path.lower()
        hits = [f for f in all_features if any(w in p for w in words(f))]
        if not hits:
            unmapped.append(path)
        for f in hits:
            if f not in chosen:
                chosen.append(f)
    if unmapped or not changed:
        return list(all_features), unmapped
    chosen += [f for f in all_features if "regression" in f.groups and f not in chosen]
    return chosen, unmapped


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
    cfg = _load(args, root)
    name, plat = _platform(cfg)
    try:
        all_features = feat.load(cfg.features_path)
    except (OSError, feat.FeatureError) as e:
        print(f"cerberus: feature list: {e}", file=sys.stderr)
        return 2
    section = cfg.section(name)

    # Validate inputs before anything runs.
    base = args.base or cfg.base
    if not _resolve(root, base):
        print(f"cerberus: base revision {base!r} doesn't exist in {root}. "
              f"Pass --base <commit> or set [project] base.", file=sys.stderr)
        return 2
    changed = _changed(root, base, section)

    notes: list[str] = []
    if args.changed:
        selection, unmapped = _features_touching(all_features, changed)
        label = "features touched by this change"
        if unmapped:
            label = "all features (some changed files map to no feature)"
            notes.append("Changed files no feature claims, so every feature was selected: " +
                         ", ".join(unmapped[:10]) + (" ..." if len(unmapped) > 10 else ""))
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
    run_dir = cfg.output / "runs" / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    ctx = common.Context(cfg=cfg, root=root, selection=selection, all_features=all_features,
                         changed=changed, everything=args.all, run_dir=run_dir, base=base)
    gates = [_feature_gate(selection)] + plat.plan(ctx)

    known = {g.key for g in gates} | {str(g.num) for g in gates}
    wanted = {x.strip() for x in args.gates.split(",") if x.strip()} if args.gates else None
    skip = {str(x) for x in cfg.skip} | ({x.strip() for x in args.skip.split(",") if x.strip()} if args.skip else set())
    unknown = sorted((wanted or set()) - known) + sorted(skip - known)
    if unknown:
        print(f"cerberus: unknown gate(s): {', '.join(unknown)}. Known: {', '.join(sorted(known, key=str))}",
              file=sys.stderr)
        return 2
    for g in gates:
        if (wanted and g.key not in wanted and str(g.num) not in wanted) or g.key in skip or str(g.num) in skip:
            g.skip_reason = "not requested" if wanted else "skipped in cerberus.toml or --skip"
            g.required = False

    for n in notes:
        print(f"cerberus: note: {n}", file=sys.stderr)
    results = engine.run(gates, strict=args.strict, dry_run=args.dry_run,
                         progress=lambda s: print(f"cerberus: {s}", file=sys.stderr))
    md = report.markdown(results, selection, label, feat.unproven(selection), [],
                         dry_run=args.dry_run, notes=notes)
    path = report.write(cfg.output, md, results)
    report.write(run_dir, md, results)
    for line in report.ide_lines(results):
        print(line)
    if args.dry_run:
        for r in results:
            if r.outcome.log:
                print(f"# gate {r.gate.key}: {r.gate.name}\n{r.outcome.log}")
            elif r.outcome.detail != "dry run":
                print(f"# gate {r.gate.key}: {r.gate.name}: skipped ({r.outcome.detail})")
    verdict = report.verdict(results, args.dry_run)
    print(f"cerberus: {verdict}. Report: {path}", file=sys.stderr)
    for r in results:
        print(f"  {r.gate.key:>3}. {r.gate.name:<28} {r.outcome.status:<7} {r.outcome.detail}", file=sys.stderr)
    if engine.failed(results):
        return 1
    if verdict == "NOTHING RAN" and args.strict:
        return 1
    return 0


def _run_tests_in(plat, ctx, wt: Path, tests, log_path: Path) -> tuple[str, dict[str, str], list[str], int]:
    """Build and run the tests in a worktree. Returns (state, {test: outcome}, missing,
    worst exit code), where state is 'built' or 'build failed'. The exit code counts
    too: a run whose log shows the tests passing but whose test command failed
    (a crash after the tests, a failure the log parser didn't see) is not a pass."""
    steps = plat.single_test_steps(ctx, wt, tests)
    log: list[str] = []
    state = "built"
    worst = 0
    for n, s in enumerate(steps):
        s.cwd = s.cwd if s.cwd else wt
        code = engine.run_step(s, log)
        if code != 0 and worst == 0:
            worst = code
        if code not in s.ok_codes and n < len(steps) - 1:
            state = "build failed"
            break
    log_path.write_text("\n".join(log), encoding="utf-8")
    if state != "built":
        return state, {}, [], worst
    from . import results as res
    name_of = getattr(plat, "result_name", lambda c, t: t.name)
    names = [name_of(ctx, t) for t in tests]
    found, missing = res.match(names, plat.outcomes(ctx, wt, "\n".join(log), tests))
    return state, found, missing, worst


def cmd_verify_fix(args) -> int:
    """Bug-first rule: every named test must exist; at least one must fail its
    assertions on the commit before the fix, and all must pass on the fix."""
    root = _repo_root(Path(args.root).resolve())
    cfg = _load(args, root)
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
    if not _resolve(root, args.fix):
        print(f"cerberus: commit {args.fix!r} doesn't exist", file=sys.stderr)
        return 2
    section = cfg.section(name)
    test_rx = re.compile(section.get("test_exclude") or r"(^|/)tests?/")
    support_rx = re.compile(TEST_SUPPORT.get(name, r"$^"))
    fix = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", args.fix + "^{commit}"],
                         capture_output=True, text=True, check=True, encoding="utf-8", errors="replace").stdout.strip()
    changed = subprocess.run(["git", "-C", str(root), "diff", "--name-only", f"{fix}^", fix],
                             capture_output=True, text=True, check=True, encoding="utf-8", errors="replace").stdout.split()
    test_files = [p for p in changed if test_rx.search(p) or support_rx.search(p)]
    ctx = common.Context(cfg=cfg, root=root, selection=chosen, all_features=all_features)
    cfg.output.mkdir(parents=True, exist_ok=True)

    runs: dict[str, tuple[str, dict[str, str], list[str], int]] = {}
    with tempfile.TemporaryDirectory(prefix="cerberus-fix-") as tmp:
        for label, rev in (("after", fix), ("before", f"{fix}^")):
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
                runs[label] = _run_tests_in(plat, ctx, wt, tests, cfg.output / f"verify-fix-{label}.log")
            finally:
                subprocess.run(["git", "-C", str(root), "worktree", "remove", "--force", str(wt)],
                               capture_output=True)

    def show(label):
        state, found, missing, _ = runs[label]
        if state != "built":
            return state
        parts = [f"{t} {s}" for t, s in found.items()] + [f"{t} NOT FOUND" for t in missing]
        return "; ".join(parts)
    print(f"fix commit:   {fix[:10]}")
    print(f"taken from the fix into the pre-fix code: {', '.join(test_files) or 'nothing'}")
    print(f"before fix:   {show('before')}")
    print(f"after fix:    {show('after')}")

    a_state, a_found, a_missing, a_exit = runs["after"]
    b_state, b_found, b_missing, _ = runs["before"]
    if a_state != "built" or a_missing:
        print("bug-first rule: NOT proven - on the fix, " +
              ("the code doesn't build" if a_state != "built" else f"these tests don't exist: {', '.join(a_missing)}"))
        return 1
    if any(s != "passed" for s in a_found.values()):
        print("bug-first rule: NOT met - the tests fail on the fix")
        return 1
    if a_exit != 0:
        print(f"bug-first rule: NOT met - on the fix the test run exited {a_exit} although its log shows "
              f"the tests passing (see {cfg.output / 'verify-fix-after.log'})")
        return 1
    if b_state != "built":
        print("bug-first rule: NOT proven - the pre-fix code doesn't build with the fix's tests "
              f"(see {cfg.output / 'verify-fix-before.log'})")
        return 1
    if b_missing:
        print(f"bug-first rule: NOT proven - these tests didn't run before the fix: {', '.join(b_missing)}")
        return 1
    failed_before = [t for t, s in b_found.items() if s == "failed"]
    if not failed_before:
        print("bug-first rule: NOT met - the tests pass on the buggy code, so they don't catch the bug")
        return 1
    print(f"bug-first rule: met - {', '.join(failed_before)} failed before the fix and passed after it")
    return 0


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
    v.add_argument("--config", help="cerberus.toml kept outside the project (default: <root>/cerberus.toml)")
    v.add_argument("--destination", help="xcodebuild test destination, e.g. 'platform=iOS Simulator,id=<UDID>'")
    v.set_defaults(func=cmd_verify)

    f = sub.add_parser("verify-fix", help="Check that a fix's tests fail before the fix and pass after it")
    f.add_argument("fix", help="the fix commit")
    f.add_argument("--feature", action="append")
    f.add_argument("--group", action="append")
    f.add_argument("--root", default=".")
    f.add_argument("--config", help="cerberus.toml kept outside the project")
    f.add_argument("--destination", help="xcodebuild test destination")
    f.set_defaults(func=cmd_verify_fix)

    e = sub.add_parser("explore", help="Run C functions over their whole input space and report every result")
    e.add_argument("file", help="the .c file")
    e.add_argument("function", nargs="*", help="functions to explore (default: every function in the file)")
    e.add_argument("--returns", help="allowed results, e.g. --returns='-22, 0..100' (write it with =)")
    e.add_argument("--base", help="also run the file as it was at this revision and list every changed result")
    e.add_argument("--budget", type=int, help="cases per function (default 100000)")
    e.add_argument("--cflag", action="append", help="compiler flag, e.g. --cflag=-Iinclude (repeatable)")
    e.add_argument("--null-ok", action="store_true", help="a crash only on a NULL input doesn't fail")
    e.add_argument("--pure", action="store_true", help="a different result on a second call fails")
    e.add_argument("--out", help="report folder (default: <output>/explore)")
    e.add_argument("--root", default=".")
    e.add_argument("--config", help="cerberus.toml kept outside the project")
    e.set_defaults(func=cmd_explore)


def cmd_explore(args) -> int:
    """cerberus explore FILE [FUNCTION ...]: run C functions over their input space."""
    import json
    from .explore.job import main as job_main
    from .explore.gate import settings
    root = _repo_root(Path(args.root).resolve())
    cfg = _load(args, root)
    s = settings(cfg)
    f = Path(args.file).resolve()
    try:
        rel = f.relative_to(root).as_posix()
    except ValueError:
        root, rel = f.parent, f.name
    funcs = [{"file": rel, "name": n, **({"returns": args.returns} if args.returns else {})} for n in args.function]
    known = {(x["file"], x["name"]): x for x in s["function"]}
    funcs = [{**known.get((x["file"], x["name"]), {}), **x} for x in funcs]
    if args.base and not _resolve(root, args.base):
        print(f"cerberus: base revision {args.base!r} doesn't exist in {root}", file=sys.stderr)
        return 2
    for k, v in (("budget", args.budget), ("null_ok", args.null_ok or None), ("pure", args.pure or None)):
        if v is not None:
            s[k] = v
    s["cflags"] = list(s["cflags"]) + (args.cflag or [])
    out = Path(args.out).resolve() if args.out else cfg.output / "explore"
    out.mkdir(parents=True, exist_ok=True)
    job = {"root": str(root), "out": str(out), "base": args.base or "",
           "files": [] if args.function else [rel], "functions": funcs,
           "settings": {k: v for k, v in s.items() if k not in ("function", "exclude", "auto")}}
    jp = out / "explore-job.json"
    jp.write_text(json.dumps(job, indent=1), encoding="utf-8")
    return job_main([str(jp)])


def main(argv=None) -> int:
    from .console import utf8_output
    utf8_output()
    p = argparse.ArgumentParser(prog="cerberus", description="CERBERUS verify")
    sub = p.add_subparsers(dest="command", required=True)
    add_parsers(sub)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
