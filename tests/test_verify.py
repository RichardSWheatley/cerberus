"""Tests for `cerberus verify`.

The C tests build and run a real CMake project (tests/fixtures/c_demo) and plant one
bug per gate to show that gate catches it. The Gradle tests run a real Gradle project
(tests/fixtures/jvm_demo) when Gradle and Java are installed. iOS tests check the
exact xcodebuild commands, since Xcode only runs on macOS.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))

from cerberus.verify import coverage as cov  # noqa: E402
from cerberus.verify import features as feat  # noqa: E402
from cerberus.verify.platforms.android import compare_benchmarks  # noqa: E402
from cerberus.verify.engine import Outcome  # noqa: E402

needs_cmake = pytest.mark.skipif(not (shutil.which("cmake") and shutil.which("gcc")), reason="needs cmake and gcc")
needs_gradle = pytest.mark.skipif(not (shutil.which("gradle") and shutil.which("java")), reason="needs gradle and java")


def git(cwd, *args):
    return subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, check=True, encoding="utf-8", errors="replace").stdout


def make_repo(tmp_path: Path, fixture: str) -> Path:
    dst = tmp_path / fixture
    shutil.copytree(HERE / "fixtures" / fixture, dst)
    git(dst, "init", "-q")
    git(dst, "add", "-A")
    git(dst, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init")
    return dst


def verify(repo: Path, *args) -> tuple[int, str]:
    env = dict(os.environ, PYTHONPATH=str(REPO))
    p = subprocess.run([sys.executable, "-m", "cerberus.verify", *args, "--root", str(repo)],
                       capture_output=True, text=True, env=env, cwd=repo, timeout=1800, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr


def status(out: str, key: str) -> str:
    m = re.search(rf"^\s*{re.escape(key)}\. .+?\s(passed|failed|skipped)\b", out, re.M)
    return m.group(1) if m else "missing"


def edit(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    assert old in text, f"{old!r} not in {path}"
    path.write_text(text.replace(old, new), encoding="utf-8")


# ---------------------------------------------------------------- feature list

TABLE = """
| Feature id | Groups | What it proves | Tests |
|---|---|---|---|
| `scan-shelf` | scan, core | A shelf photo gives the right titles | ui:LexiUITests/ScanShelfUITests, LexiTests/ShelfParserTests |
| `sync-remove` | sync, regression | Deleting mid-sync doesn't crash | integration:LexiTests/SyncTests |
| `export` | export | CSV export | |
"""


def test_parse_and_select():
    fs = feat.parse(TABLE)
    assert [f.id for f in fs] == ["scan-shelf", "sync-remove", "export"]
    assert fs[0].tests[0] == feat.TestRef("ui", "LexiUITests/ScanShelfUITests")
    assert fs[0].tests[1].kind == "unit"
    assert [f.id for f in feat.select(fs, groups=["core"])] == ["scan-shelf"]
    assert [f.id for f in feat.select(fs, ids=["export"], groups=["sync"])] == ["export", "sync-remove"]
    assert [f.id for f in feat.unproven(fs)] == ["export"]


def test_unknown_group_is_an_error_not_an_empty_pass():
    with pytest.raises(feat.FeatureError):
        feat.select(feat.parse(TABLE), groups=["scna"])


def test_repeated_header_row_is_not_a_feature():
    fs = feat.parse(TABLE + "| Feature id | Groups | What it proves | Tests |\n|---|---|---|---|\n"
                    "| `more` | g | x | LexiTests/More |\n")
    assert [f.id for f in fs] == ["scan-shelf", "sync-remove", "export", "more"]


def test_duplicate_ids_rejected():
    with pytest.raises(feat.FeatureError):
        feat.parse(TABLE + "| `export` | x | dup | a |\n")


# ---------------------------------------------------------------- coverage readers

def test_lcov_and_uncovered(tmp_path):
    info = tmp_path / "c.info"
    info.write_text("SF:src/a.c\nDA:3,1\nDA:4,0\nDA:5,2\nend_of_record\n", encoding="utf-8")
    hits = cov.read_lcov(info, tmp_path)
    assert cov.uncovered({"src/a.c": {3, 4, 9}}, hits) == {"src/a.c": [4]}   # 9 isn't executable
    assert cov.uncovered({"src/b.c": {1}}, hits) == {"src/b.c": [1]}        # never touched by tests


def test_jacoco(tmp_path):
    (tmp_path / "app/src/main/java/demo").mkdir(parents=True)
    (tmp_path / "app/src/main/java/demo/Shelf.java").write_text("x", encoding="utf-8")
    xml = tmp_path / "r.xml"
    xml.write_text('<report name="r"><package name="demo"><sourcefile name="Shelf.java">'
                   '<line nr="10" mi="0" ci="3"/><line nr="11" mi="2" ci="0"/></sourcefile></package></report>', encoding="utf-8")
    hits = cov.read_jacoco(xml, tmp_path, ["app/src/main/java"])
    assert hits == {"app/src/main/java/demo/Shelf.java": {10: 3, 11: 0}}


def test_xccov(tmp_path):
    js = tmp_path / "c.json"
    js.write_text(json.dumps({str(tmp_path / "Lexi/Shelf.swift"): [
        {"line": 1, "isExecutable": False}, {"line": 2, "isExecutable": True, "executionCount": 0},
        {"line": 3, "isExecutable": True, "executionCount": 4}]}), encoding="utf-8")
    assert cov.read_xccov(js, tmp_path) == {"Lexi/Shelf.swift": {2: 0, 3: 4}}


def test_benchmark_baseline(tmp_path):
    def bench(ms):
        return json.dumps({"benchmarks": [{"className": "S", "name": "startup",
                                           "metrics": {"timeToInitialDisplayMs": {"median": ms}}}]})
    cur, base = tmp_path / "cur.json", tmp_path / "base.json"
    cur.write_text(bench(100), encoding="utf-8")
    o = compare_benchmarks(cur, base, 0.10, Outcome("passed"))
    assert o.status == "passed" and base.exists()          # first run saves the baseline
    cur.write_text(bench(108), encoding="utf-8")
    assert compare_benchmarks(cur, base, 0.10, Outcome("passed")).status == "passed"
    cur.write_text(bench(125), encoding="utf-8")
    assert compare_benchmarks(cur, base, 0.10, Outcome("passed")).status == "failed"


# ---------------------------------------------------------------- C: real builds and tests

@needs_cmake
def test_c_feature_and_group_runs(tmp_path):
    repo = make_repo(tmp_path, "c_demo")
    # gate 3 is covered by test_c_head1_runs_in_gate_3 (Head 1 exists only in the original CERBERUS)
    code, out = verify(repo, "verify", "--feature", "sort-shelf", "--skip", "3")
    assert code == 0, out
    for key in ("0", "1", "2", "4", "9") + (() if os.name == "nt" else ("7",)):
        assert status(out, key) == "passed", (key, out)
    if os.name == "nt":     # MinGW GCC has no ASan/UBSan: skipped with the reason, never passed
        assert status(out, "7") == "skipped" and "windows_sanitizers" in out
    log = (repo / "cerberus-out/logs/gate-4.log").read_text(encoding="utf-8", errors="replace")
    assert "shelf.sort" in log and "shelf.count" not in log      # only the selected feature ran

    code, out = verify(repo, "verify", "--group", "shelf", "--skip", "3")
    assert code == 0, out
    log = (repo / "cerberus-out/logs/gate-4.log").read_text(encoding="utf-8", errors="replace")
    assert all(t in log for t in ("shelf.count", "shelf.sort", "shelf.null_title"))


@needs_cmake
def test_c_unproven_feature_fails_gate_0(tmp_path):
    repo = make_repo(tmp_path, "c_demo")
    code, out = verify(repo, "verify", "--all", "--gates", "0")
    assert code == 1 and "export-csv" in out


@needs_cmake
def test_c_logic_bug_fails_unit_gate(tmp_path):
    repo = make_repo(tmp_path, "c_demo")
    edit(repo / "src/shelf.c", "strcmp(s->titles[j - 1], key) > 0", "strcmp(s->titles[j - 1], key) < 0")
    code, out = verify(repo, "verify", "--feature", "sort-shelf", "--gates", "1,4")
    assert code == 1 and status(out, "4") == "failed"
    assert "shelf.sort: error: [gate 4]" in out


@needs_cmake
def test_c_warning_in_changed_file_fails_gate_2(tmp_path):
    repo = make_repo(tmp_path, "c_demo")
    edit(repo / "src/shelf.c", "    s->count = 0;", "    int unused = 3;\n    s->count = 0;")
    code, out = verify(repo, "verify", "--feature", "add-books", "--gates", "1,2")
    assert code == 1 and status(out, "2") == "failed" and "unused" in out


@needs_cmake
@pytest.mark.skipif(os.name == "nt", reason="MinGW GCC has no AddressSanitizer")
def test_c_heap_overflow_only_sanitizer_catches(tmp_path):
    repo = make_repo(tmp_path, "c_demo")
    with open(repo / "src/shelf.c", "a", encoding="utf-8") as fh:
        fh.write("\n#include <stdlib.h>\nchar *shelf_copy_first(const shelf_t *s)\n{\n"
                 "    size_t n = strlen(s->titles[0]);\n    char *out = malloc(n);\n"
                 "    memcpy(out, s->titles[0], n + 1);\n    return out;\n}\n")
    edit(repo / "src/shelf.h", "void shelf_sort(shelf_t *s);",
         "void shelf_sort(shelf_t *s);\nchar *shelf_copy_first(const shelf_t *s);")
    edit(repo / "tests/test_sort.c", '    CHECK(strcmp(s.titles[2], "Ulysses") == 0);',
         '    CHECK(strcmp(s.titles[2], "Ulysses") == 0);\n    char *c = shelf_copy_first(&s);\n'
         "    CHECK(c[0] == 'B');\n    free(c);")
    code, out = verify(repo, "verify", "--feature", "sort-shelf", "--gates", "1,4,cov,7")
    assert status(out, "4") == "passed"            # the ordinary test run misses it
    assert status(out, "cov") == "passed"
    assert status(out, "7") == "failed"            # the sanitizer run catches it
    assert "heap-buffer-overflow" in (repo / "cerberus-out/logs/gate-7.log").read_text(encoding="utf-8", errors="replace")


@needs_cmake
def test_c_untested_change_fails_coverage(tmp_path):
    repo = make_repo(tmp_path, "c_demo")
    edit(repo / "src/shelf.c", "size_t shelf_count(const shelf_t *s)\n{\n    return s->count;",
         "size_t shelf_count(const shelf_t *s)\n{\n    if (s == NULL) {\n        return 0;\n    }\n    return s->count;")
    code, out = verify(repo, "verify", "--feature", "add-books", "--gates", "1,4,cov")
    assert status(out, "cov") == "failed"
    assert re.search(r"src/shelf\.c:\d+: error: \[gate cov\]", out)


@needs_cmake
def test_c_perf_runs_with_all(tmp_path):
    repo = make_repo(tmp_path, "c_demo")
    code, out = verify(repo, "verify", "--group", "perf", "--gates", "1,8")
    assert status(out, "8") == "passed", out


@needs_cmake
def test_c_bug_first_rule(tmp_path):
    repo = make_repo(tmp_path, "c_demo")
    # The bug: empty titles accepted, and the regression test removed.
    edit(repo / "src/shelf.c", "if (title == NULL || title[0] == '\\0') {", "if (title == NULL) {")
    (repo / "tests/test_null_title.c").unlink()
    edit(repo / "CMakeLists.txt", "add_test(NAME shelf.null_title COMMAND test_null_title)\n", "")
    edit(repo / "CMakeLists.txt", "foreach(t count sort null_title big_shelf)", "foreach(t count sort big_shelf)")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "bug")
    # The fix, with its regression test.
    git(repo, "checkout", "HEAD~1", "--", "src/shelf.c", "tests/test_null_title.c", "CMakeLists.txt")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "fix")

    code, out = verify(repo, "verify-fix", "HEAD", "--feature", "reject-bad-title")
    assert code == 0 and "before fix:   shelf.null_title failed" in out and "bug-first rule: met" in out, out
    code, out = verify(repo, "verify-fix", "HEAD", "--feature", "sort-shelf")
    assert code == 1 and "don't catch the bug" in out


def _has_head1() -> bool:
    import importlib.util
    try:
        return importlib.util.find_spec("cerberus.scanner") is not None
    except (ImportError, ValueError):
        return False


@needs_cmake
@pytest.mark.skipif(not _has_head1(), reason="Head 1 scanner is only in the original CERBERUS")
def test_c_head1_runs_in_gate_3(tmp_path):
    repo = make_repo(tmp_path, "c_demo")
    code, out = verify(repo, "verify", "--feature", "sort-shelf", "--all", "--gates", "3")
    log = (repo / "cerberus-out/logs/gate-3.log").read_text(encoding="utf-8", errors="replace")
    assert "cerberus.cli scan" in log and "HEAD 1" in log
    assert status(out, "3") == "failed"      # Head 1 flags strcmp (S201) in shelf_sort


# ---------------------------------------------------------------- Gradle: real builds and tests

def _gradle_fixture_ready() -> bool:
    libs = HERE / "fixtures/jvm_demo/libs"
    return all((libs / j).exists() for j in ("junit-4.13.2.jar", "hamcrest-core-1.3.jar",
                                              "jacocoagent.jar", "jacococli.jar"))


needs_gradle_libs = pytest.mark.skipif(not _gradle_fixture_ready(), reason="run tests/fixtures/jvm_demo/fetch-libs.sh")


@needs_gradle
@needs_gradle_libs
def test_gradle_group_logic_and_coverage(tmp_path):
    repo = make_repo(tmp_path, "jvm_demo")
    code, out = verify(repo, "verify", "--group", "core", "--gates", "0,1,2,4,9")
    assert code == 0, out
    log = (repo / "cerberus-out/logs/gate-4.log").read_text(encoding="utf-8", errors="replace")
    assert "--tests demo.ShelfTest.countsBooks --tests demo.ShelfTest.sortsTitles" in log

    src = repo / "lib/src/main/java/demo/Shelf.java"
    edit(src, "Collections.sort(copy);", "Collections.sort(copy, Collections.reverseOrder());")
    code, out = verify(repo, "verify", "--feature", "sort-shelf", "--gates", "1,4")
    assert code == 1 and "demo.ShelfTest.sortsTitles: error: [gate 4]" in out
    git(repo, "checkout", "-q", ".")

    edit(src, "    public int count() {\n        return titles.size();",
         "    public int count() {\n        if (titles.isEmpty()) {\n            return 0;\n        }\n        return titles.size();")
    code, out = verify(repo, "verify", "--feature", "sort-shelf", "--gates", "1,4,cov")
    assert status(out, "cov") == "failed"
    code, out = verify(repo, "verify", "--feature", "add-books", "--feature", "reject-bad-title", "--gates", "1,4,cov")
    assert status(out, "cov") == "passed", out


# ---------------------------------------------------------------- iOS: exact commands

def test_ios_commands(tmp_path):
    repo = tmp_path / "app"
    (repo / "docs").mkdir(parents=True)
    git(repo.parent, "init", "-q", str(repo))
    (repo / "docs/features-lexi.md").write_text(TABLE, encoding="utf-8")
    (repo / "cerberus.toml").write_text(
        '[project]\nplatform = "ios"\nfeatures = "docs/features-lexi.md"\n\n'
        '[ios]\nproject = "Lexi.xcodeproj"\nscheme = "Lexi"\n'
        'destination = "platform=iOS Simulator,name=iPhone 17"\n', encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init")
    code, out = verify(repo, "verify", "--group", "scan", "--dry-run", "--base", "HEAD")
    assert "-only-testing:LexiTests/ShelfParserTests -enableCodeCoverage YES" in out
    assert re.search(r"xcodebuild .* test .*-only-testing:LexiUITests/ScanShelfUITests", out)
    assert "-enableThreadSanitizer YES" in out
    assert "-enableAddressSanitizer YES -enableUndefinedBehaviorSanitizer YES" in out
    assert "SWIFT_STRICT_CONCURRENCY=complete" in out
    # the regression gate runs every regression feature, whatever the selection
    assert re.search(r"regression\.xcresult -only-testing:LexiTests/SyncTests", out)


# ---------------------------------------------------------------- review findings: each one proven fixed

@needs_cmake
def test_invalid_base_is_an_error(tmp_path):
    repo = make_repo(tmp_path, "c_demo")
    code, out = verify(repo, "verify", "--changed", "--base", "no-such-rev")
    assert code == 2 and "doesn't exist" in out


@needs_cmake
def test_unknown_gate_is_an_error(tmp_path):
    repo = make_repo(tmp_path, "c_demo")
    for flag in ("--gates", "--skip"):
        code, out = verify(repo, "verify", "--all", flag, "1,44")
        assert code == 2 and "unknown gate" in out, (flag, out)


@needs_cmake
def test_dry_run_is_planned_not_passed(tmp_path):
    repo = make_repo(tmp_path, "c_demo")
    code, out = verify(repo, "verify", "--feature", "sort-shelf", "--dry-run")
    assert "PLANNED" in out and "PASSED" not in out, out
    assert not (repo / "build").exists(), "a dry run builds and runs nothing"


@needs_cmake
def test_nothing_ran_fails_under_strict(tmp_path):
    repo = make_repo(tmp_path, "c_demo")
    code, out = verify(repo, "verify", "--feature", "export-csv", "--gates", "4", "--strict")
    assert "NOTHING RAN" in out and code == 1, out


@needs_cmake
def test_unmapped_change_selects_every_feature(tmp_path):
    repo = make_repo(tmp_path, "c_demo")
    (repo / "src/util.c").write_text("int util_noop(void) { return 0; }\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "util")
    code, out = verify(repo, "verify", "--changed", "--base", "HEAD~1", "--dry-run")
    assert "src/util.c" in out and "every feature was selected" in out, out
    assert "-R '^(shelf\\.count|shelf\\.sort|shelf\\.null_title)$'" in out, out


@needs_cmake
def test_misspelt_test_fails_the_gate(tmp_path):
    repo = make_repo(tmp_path, "c_demo")
    edit(repo / "docs/features-demo.md", "| shelf.sort |", "| shelf.sortt |")
    code, out = verify(repo, "verify", "--feature", "sort-shelf", "--gates", "1,4")
    assert code == 1 and status(out, "4") == "failed"
    assert "shelf.sortt: error: [gate 4] test not found (never ran)" in out


@needs_cmake
def test_verify_fix_with_missing_test_is_not_proven(tmp_path):
    repo = make_repo(tmp_path, "c_demo")
    edit(repo / "src/shelf.c", "strcmp(s->titles[j - 1], key) > 0", "strcmp(s->titles[j - 1], key) >= 0")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "harmless")
    edit(repo / "docs/features-demo.md", "| shelf.null_title |", "| shelf.no_such_test |")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "map")
    code, out = verify(repo, "verify-fix", "HEAD~1", "--feature", "reject-bad-title")
    assert code == 1 and "NOT proven" in out, out


def test_early_compiler_warning_survives_a_long_log():
    from cerberus.verify.engine import _bounded, LOG_HEAD, LOG_TAIL
    text = "src/a.c:3:5: warning: unused variable 'x'\n" + "x" * (LOG_HEAD + LOG_TAIL + 10)
    kept = _bounded(text)
    assert kept.startswith("src/a.c:3:5: warning") and "characters omitted" in kept


def _commit_table(repo: Path, platform_toml: str) -> None:
    (repo / "docs").mkdir(parents=True)
    git(repo.parent, "init", "-q", str(repo))
    (repo / "docs/features-app.md").write_text(TABLE, encoding="utf-8")
    (repo / "cerberus.toml").write_text(platform_toml, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init")


def test_ios_bundles_are_per_run(tmp_path):
    repo = tmp_path / "app"
    _commit_table(repo, '[project]\nplatform = "ios"\nfeatures = "docs/features-app.md"\n\n'
                  '[ios]\nproject = "Lexi.xcodeproj"\nscheme = "Lexi"\n'
                  'destination = "platform=iOS Simulator,name=iPhone 17"\n')
    runs = set()
    for _ in range(2):
        code, out = verify(repo, "verify", "--group", "scan", "--dry-run", "--base", "HEAD")
        m = re.search(r"-resultBundlePath (\S+)[\\/]unit\.xcresult", out)
        assert m and "/runs/" in m.group(1).replace("\\", "/"), out
        runs.add(m.group(1))
        import time; time.sleep(1.1)
    assert len(runs) == 2, "each run writes its own bundles"


def test_zephyr_coverage_uses_valid_gcovr_format(tmp_path):
    repo = tmp_path / "fw"
    _commit_table(repo, '[project]\nplatform = "zephyr"\nfeatures = "docs/features-app.md"\n\n'
                  '[zephyr]\nzephyr_base = "/opt/zephyr"\nboards = ["apollo510_evb"]\napp = "app"\n')
    code, out = verify(repo, "verify", "--all", "--dry-run", "--base", "HEAD")
    assert "--coverage-tool gcovr --coverage-formats xml" in out, out
    assert "--coverage-formats lcov" not in out and "gcovr --coverage-formats html,lcov" not in out


def test_cobertura_reader(tmp_path):
    xml = tmp_path / "coverage.xml"
    xml.write_text('<?xml version="1.0"?><coverage><packages><package><classes>'
                   '<class filename="src/a.c"><lines><line number="3" hits="1"/><line number="4" hits="0"/>'
                   '</lines></class></classes></package></packages></coverage>', encoding="utf-8")
    hits = cov.read_cobertura(xml, tmp_path, [tmp_path])
    assert hits["src/a.c"][3] > 0 and hits["src/a.c"][4] == 0


# ---------------------------------------------------------------- config kept outside the project (from cerberus-ios)

def test_ios_config_outside_the_project(tmp_path):
    """--config: the toml and feature list live outside the app's repo, output and
    DerivedData go under ~, builds use a device destination and tests the given sim."""
    repo = tmp_path / "app"
    repo.mkdir()
    git(tmp_path, "init", "-q", str(repo))
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "init")
    cfgdir = tmp_path / "cerberus-ios" / "targets" / "lexi"
    cfgdir.mkdir(parents=True)
    (cfgdir / "features-lexi.md").write_text(TABLE, encoding="utf-8")
    (cfgdir / "cerberus.toml").write_text(
        '[project]\nplatform = "ios"\nfeatures = "features-lexi.md"\n'
        'output = "~/Caches/Lexi/cerberus-verify/report"\n\n'
        '[ios]\nproject = "Lexi.xcodeproj"\nscheme = "Lexi"\n'
        'derived_data = "~/Caches/Lexi/cerberus-verify/DerivedData"\n'
        'build_destination = "generic/platform=iOS"\nbuild_settings = ["CODE_SIGNING_ALLOWED=NO"]\n', encoding="utf-8")
    home = tmp_path / "home"
    env = dict(os.environ, PYTHONPATH=str(REPO), HOME=str(home), USERPROFILE=str(home))   # ~ on Windows
    p = subprocess.run([sys.executable, "-m", "cerberus.verify", "verify", "--group", "scan", "--dry-run",
                        "--base", "HEAD", "--root", str(repo), "--config", str(cfgdir / "cerberus.toml"),
                        "--destination", "platform=iOS Simulator,id=ABC-123"],
                       capture_output=True, text=True, env=env, cwd=repo, timeout=600, encoding="utf-8", errors="replace")
    out = p.stdout + p.stderr
    dd = str(home / "Caches/Lexi/cerberus-verify/DerivedData")
    assert re.search(rf"-derivedDataPath {re.escape(dd)} build -configuration Release -destination generic/platform=iOS", out), out
    assert "clean build -configuration Debug -destination generic/platform=iOS SWIFT_STRICT_CONCURRENCY=complete CODE_SIGNING_ALLOWED=NO" in out
    assert "-configuration Release -destination generic/platform=iOS CODE_SIGNING_ALLOWED=NO" in out
    assert re.search(r"test -destination 'platform=iOS Simulator,id=ABC-123' .*ShelfParserTests", out)
    assert (home / "Caches/Lexi/cerberus-verify/report").is_dir()
    assert not any(n not in (".git",) for n in os.listdir(repo)), os.listdir(repo)   # nothing written in the repo


def test_missing_config_is_a_usage_error(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    git(tmp_path, "init", "-q", str(repo))
    code, out = verify(repo, "verify", "--all", "--config", str(tmp_path / "nope.toml"))
    assert code == 2 and "no config at" in out


def test_checks_see_the_whole_output_not_its_tail():
    """A warning printed before 100 kB of build output still reaches gate 2's check."""
    from cerberus.verify import engine
    from cerberus.verify.platforms.ios import WARNING
    code = "print('/src/App.swift:12:5: warning: capture of non-Sendable'); print('x' * 100000)"
    log = []
    assert engine.run_step(engine.Step([sys.executable, "-c", code]), log) == 0
    assert re.search(WARNING, "\n".join(log), re.M)


# ---------------------------------------------------------------- Windows (checked on any OS)
#
# Windows tools print `C:\app\src\a.c`, `src\a.c` or `file:///C:/app/src/a.c`; git prints
# `src/a.c`. These feed Windows-style output through the readers and checks.

from cerberus.verify import engine as eng           # noqa: E402
from cerberus.verify.paths import repo_rel          # noqa: E402

WIN = r"C:\work\app"


@pytest.mark.parametrize("raw,want", [
    (r"C:\work\app\src\shelf.c", "src/shelf.c"),
    (r"c:\Work\App\src\shelf.c", "src/shelf.c"),            # drive and folder case differ
    ("file:///C:/work/app/src/Shelf.kt", "src/Shelf.kt"),
    (r"src\shelf.c", "src/shelf.c"),
    (r".\src\shelf.c", "src/shelf.c"),
    (r"C:\work\app\build\..\src\shelf.c", "src/shelf.c"),    # gcov's cwd/../file
    (r"D:\elsewhere\shelf.c", "D:/elsewhere/shelf.c"),       # outside the repo: never matches
])
def test_windows_paths_become_git_paths(raw, want):
    assert repo_rel(raw, WIN) == want


def test_kotlin_warning_path_from_the_lexi_run():
    """C3 as the Android thread found it: Kotlin prints file:///E:/..., the root is E:\\..."""
    root = r"E:\LexiBookTracker\Lunara-Android"
    kt = "file:///E:/LexiBookTracker/Lunara-Android/app/src/main/java/com/lexi/Details.kt"
    assert repo_rel(kt, root) == "app/src/main/java/com/lexi/Details.kt"


def test_coverage_readers_on_windows_paths(tmp_path):
    lcov = tmp_path / "c.info"
    lcov.write_text("SF:C:\\work\\app\\src\\shelf.c\nDA:3,1\nDA:4,0\nend_of_record\n", encoding="utf-8")
    xml = tmp_path / "coverage.xml"
    xml.write_text('<coverage><packages><package><classes><class filename="src\\shelf.c"><lines>'
                   '<line number="3" hits="1"/><line number="4" hits="0"/></lines></class>'
                   '</classes></package></packages></coverage>', encoding="utf-8")
    xccov = tmp_path / "x.json"
    xccov.write_text(json.dumps({"C:\\work\\app\\src\\shelf.c": [
        {"line": 3, "isExecutable": True, "executionCount": 1},
        {"line": 4, "isExecutable": True, "executionCount": 0}]}), encoding="utf-8")
    gcov = tmp_path / "a.gcov.json"
    gcov.write_text(json.dumps({"current_working_directory": "C:\\work\\app\\build", "files": [
        {"file": "..\\src\\shelf.c", "lines": [{"line_number": 3, "count": 1}, {"line_number": 4, "count": 0}]}]}), encoding="utf-8")
    changed = {"src/shelf.c": {3, 4}}
    for hits in (cov.read_lcov(lcov, Path(WIN)), cov.read_cobertura(xml, Path(WIN)),
                 cov.read_xccov(xccov, Path(WIN)), cov.read_gcov_json([gcov], Path(WIN))):
        assert list(hits) == ["src/shelf.c"], hits
        assert cov.uncovered(changed, hits) == {"src/shelf.c": [4]}     # only the line no test ran


def test_c_warnings_on_windows_paths():
    from cerberus.verify.platforms.c_cmake import WARNING
    log = ("C:\\work\\app\\src\\shelf.c:12:9: warning: unused variable 'x' [-Wunused-variable]\r\n"
           "C:\\work\\app\\src\\shelf.c(20): warning C4101: 'y': unreferenced local variable\r\n"
           "C:\\work\\app\\src\\other.c(5,3): warning C4189: 'z': initialized but not used\r\n")
    got = [(repo_rel([g for g in m.groups() if g][0], WIN), [g for g in m.groups() if g][1])
           for m in WARNING.finditer(log)]
    assert got == [("src/shelf.c", "12"), ("src/shelf.c", "20"), ("src/other.c", "5")]


def test_android_warnings_on_windows_paths():
    import re as _re
    from cerberus.verify.platforms.android import WARNING
    log = ("w: file:///C:/work/app/app/src/main/java/demo/Shelf.kt:7:13 Variable 'x' is never used\r\n"
           "C:\\work\\app\\app\\src\\main\\java\\demo\\Old.java:9: warning: [deprecation] old() is deprecated\r\n")
    got = [repo_rel([g for g in m.groups() if g][0], WIN) for m in _re.finditer(WARNING, log, _re.M)]
    assert got == ["app/src/main/java/demo/Shelf.kt", "app/src/main/java/demo/Old.java"]


def test_windows_paths_are_shown_unquoted():
    s = eng.Step(["ctest", "--test-dir", r"C:\work\app\build", "-R", "^(a|b)$", "platform=iOS Simulator"])
    assert s.show() == r"ctest --test-dir C:\work\app\build -R '^(a|b)$' 'platform=iOS Simulator'"


def test_file_steps_need_no_shell(tmp_path):
    d = tmp_path / "res" / "deep"
    d.mkdir(parents=True)
    (d / "a.gcda").write_text("x", encoding="utf-8")
    (d / "keep.txt").write_text("x", encoding="utf-8")
    log = []
    assert eng.run_step(eng.delete_glob(tmp_path, "*.gcda"), log) == 0
    assert not (d / "a.gcda").exists() and (d / "keep.txt").exists()
    assert eng.run_step(eng.collect(tmp_path / "store" / "run0", tmp_path / "res", tmp_path / "missing"), log) == 0
    assert (tmp_path / "store" / "run0" / "0" / "deep" / "keep.txt").exists()
    assert eng.run_step(eng.remove(tmp_path / "res", tmp_path / "missing", tmp_path / "store"), log) == 0
    assert not (tmp_path / "res").exists() and not (tmp_path / "store").exists()


def test_chunks_keep_each_command_under_budget():
    fixed = ["gradlew.bat", "--console=plain", ":app:testDebugUnitTest"]
    groups = [["--tests", f"com.example.feature{i:04d}.SomethingLongerTest.method{i}"] for i in range(500)]
    runs = eng.chunks(fixed, groups)
    assert len(runs) > 1 and sum(len(r) for r in runs) == 500
    for r in runs:
        assert len(" ".join(fixed + sum(r, []))) <= eng.CMD_BUDGET


def _many(n: int, kind="", prefix="f") -> str:
    return "\n".join(f"| `{prefix}{i}` | g | thing {i} | {kind}com.example.feature{i:04d}.SomethingLongerTest |"
                     for i in range(n))


HEAD = "| Feature id | Groups | What it proves | Tests |\n|---|---|---|---|\n"


@pytest.mark.parametrize("platform,toml", [
    ("c", '[c]\n'),
    ("android", '[android]\nmodule = "app"\n'),
    ("zephyr", '[zephyr]\nzephyr_base = "/opt/zephyr"\nboards = ["b"]\n'),
    ("ios", '[ios]\nproject = "A.xcodeproj"\nscheme = "A"\n'),
])
def test_no_shell_commands_and_no_overlong_commands(tmp_path, platform, toml):
    """Every planned command runs without a POSIX shell, and none is longer than
    cmd.exe accepts, even with 400 tests selected (C1, C4)."""
    repo = tmp_path / "app"
    _commit_table(repo, f'[project]\nplatform = "{platform}"\nfeatures = "docs/features-app.md"\n\n' + toml)
    (repo / "docs/features-app.md").write_text(HEAD + _many(400) + "\n" + _many(30, "ui:", "u") + "\n", encoding="utf-8")
    code, out = verify(repo, "verify", "--all", "--dry-run", "--base", "HEAD")
    cmds = [l[2:] for l in out.splitlines() if l.startswith("$ ")]
    assert cmds, out
    for c in cmds:
        assert c.split()[0] not in ("rm", "find", "sh", "bash", "cp", "mkdir", "xargs"), c
        # cmd.exe stops at 8191 characters; xcodebuild only runs on macOS (1 MB of arguments)
        limit = 1_000_000 if platform == "ios" else 8191
        if not c.startswith(("remove ", "delete ", "collect ")):
            assert len(c) < limit, (platform, len(c), c[:120])
        assert " -only-testing:Tests " not in c and "---" not in c
    if platform in ("c", "android", "zephyr"):    # the 400 unit tests were split, not dropped
        joined = " ".join(cmds)
        assert all(f"feature{i:04d}" in joined for i in range(400))


def test_twister_is_run_with_python(tmp_path):
    repo = tmp_path / "fw"
    _commit_table(repo, '[project]\nplatform = "zephyr"\nfeatures = "docs/features-app.md"\n\n'
                  '[zephyr]\nzephyr_base = "/opt/zephyr"\nboards = ["b"]\n')
    code, out = verify(repo, "verify", "--all", "--dry-run", "--base", "HEAD")
    assert re.search(r"^\$ \S*python\S* [\\/]opt[\\/]zephyr[\\/]scripts[\\/]twister ", out, re.M), out


def test_gradlew_bat_on_windows(tmp_path, monkeypatch):
    from cerberus.verify.platforms import android
    (tmp_path / "gradlew.bat").write_text("@echo off\n", encoding="utf-8")
    monkeypatch.setattr(android.os, "name", "nt")
    assert android._gradlew({"gradlew": "./gradlew"}, tmp_path).endswith("gradlew.bat")
    monkeypatch.setattr(android.os, "name", "posix")
    assert android._gradlew({"gradlew": "./gradlew"}, tmp_path).endswith("gradlew")


# ---------------------------------------------------------------- non-UTF-8 default encoding
#
# Windows reads and writes text in its ANSI code page (cp1252) unless told otherwise.
# The C locale with coercion off gives Python an ASCII default here, which is stricter
# than cp1252, so a run that survives it survives Windows.

def _ansi_env() -> dict:
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONIOENCODING", "PYTHONUTF8", "LC_ALL", "LANG")}
    env.update(PYTHONPATH=str(REPO), LC_ALL="C", LANG="C", PYTHONCOERCECLOCALE="0", PYTHONUTF8="0")
    return env


def test_ansi_default_encoding_is_in_effect():
    p = subprocess.run([sys.executable, "-c", "import locale; print(locale.getpreferredencoding(False))"],
                       capture_output=True, text=True, env=_ansi_env(), encoding="utf-8")
    assert "utf" not in p.stdout.lower(), p.stdout


@needs_cmake
def test_non_ascii_text_with_a_non_utf8_default_encoding(tmp_path):
    """Non-ASCII in the feature list, a compiler warning and a commit message must
    not crash verify, its log files or its report when the default encoding isn't UTF-8."""
    repo = make_repo(tmp_path, "c_demo")
    edit(repo / "docs/features-demo.md", "| Shelf exports to CSV |", "| Shelf exports to CSV: café, Ærø ✔ |")
    edit(repo / "src/shelf.c", "    s->count = 0;", "    int unused = 3; /* café ✔ → */\n    s->count = 0;")
    git(repo, "-c", "user.name=Zoë", "-c", "user.email=t@t", "commit", "-qam", "naïve café ✔")
    p = subprocess.run([sys.executable, "-m", "cerberus.verify", "verify", "--feature", "sort-shelf",
                        "--gates", "0,1,2,4", "--all", "--root", str(repo)],
                       capture_output=True, env=_ansi_env(), cwd=repo, timeout=900)
    out = (p.stdout + p.stderr).decode("utf-8", errors="replace")
    assert "Traceback" not in out and "UnicodeEncodeError" not in out and "UnicodeDecodeError" not in out, out
    assert p.returncode == 1 and status(out, "2") == "failed", out       # the warning was found, not lost
    report = (repo / "cerberus-out" / "verify-report.md").read_text(encoding="utf-8")
    assert "café, Ærø ✔" in report and "café, Ærø" in out     # printed too, not crashed on
    assert "café ✔ →" in (repo / "cerberus-out/logs/gate-2.log").read_text(encoding="utf-8")


def test_tool_output_in_the_windows_code_page_is_kept():
    assert eng.decode("café ✔".encode("utf-8")) == "café ✔"
    assert "caf" in eng.decode("café".encode("cp1252"))     # not UTF-8: falls back, never raises


def test_c_generator_on_windows(monkeypatch):
    """CMake picks Visual Studio on Windows, and MSVC rejects the GCC flags these
    gates use, so a GCC-style generator is chosen unless one is configured."""
    from cerberus.verify.platforms import c_cmake
    base = {"generator": "", "cmake_args": []}
    have = {"gcc", "mingw32-make"}
    monkeypatch.setattr(c_cmake.shutil, "which", lambda t: t if t in have else None)
    monkeypatch.delenv("CMAKE_GENERATOR", raising=False)
    monkeypatch.setattr(c_cmake.os, "name", "nt")
    assert c_cmake._generator(base) == ["-G", "MinGW Makefiles"]
    have = {"gcc", "ninja"}
    assert c_cmake._generator(base) == ["-G", "Ninja"]
    assert c_cmake._generator(dict(base, cmake_args=["-G", "Visual Studio 17 2022"])) == []
    assert c_cmake._generator(dict(base, generator="Ninja Multi-Config")) == ["-G", "Ninja Multi-Config"]
    monkeypatch.setenv("CMAKE_GENERATOR", "Ninja")
    assert c_cmake._generator(base) == []
    monkeypatch.delenv("CMAKE_GENERATOR")
    monkeypatch.setattr(c_cmake.os, "name", "posix")
    assert c_cmake._generator(base) == []


@needs_cmake
def test_c_builds_and_tests_name_their_configuration(tmp_path):
    """Multi-config builds (Visual Studio, Ninja Multi-Config) need --config and -C."""
    repo = make_repo(tmp_path, "c_demo")
    code, out = verify(repo, "verify", "--all", "--dry-run")
    builds = [l for l in out.splitlines() if l.startswith("$ cmake --build")]
    tests = [l for l in out.splitlines() if l.startswith("$ ctest")]
    assert builds and all(" --config " in l for l in builds), builds
    assert tests and all(" -C " in l for l in tests), tests
    assert any(" -C Release " in l for l in tests) and any(" -C Debug " in l for l in tests)


# ---------------------------------------------------------------- Android, end to end with a stand-in Gradle
#
# FAKE_GRADLEW behaves like Gradle where it matters here: one JUnit XML file per
# requested class (failing the classes in fail.txt, then exiting 1), JaCoCo XML when
# the coverage task is named in the same invocation (covering the lines in
# cover-<Class>.txt), and connectedAndroidTest results for -P...class=.

FAKE_GRADLEW = r'''#!/usr/bin/env python3
import os, sys, pathlib
root = pathlib.Path(__file__).resolve().parent
args = sys.argv[1:]
fail = set((root / "fail.txt").read_text().split()) if (root / "fail.txt").exists() else set()
classes = [args[i + 1] for i, a in enumerate(args) if a == "--tests"]
instr = [a.split("=", 1)[1].split(",") for a in args if a.startswith("-Pandroid.testInstrumentationRunnerArguments.class=")]
out = root / "app/build/test-results/testDebugUnitTest"
if instr:
    classes = instr[0]
    out = root / "app/build/outputs/androidTest-results/connected"
out.mkdir(parents=True, exist_ok=True)
bad = False
lines = set()
for c in classes:
    f = c in fail
    bad |= f
    body = '<failure message="expected 1"/>' if f else ""
    (out / f"TEST-{c}.xml").write_text(f'<testsuite name="{c}"><testcase classname="{c}" name="works">{body}</testcase></testsuite>')
    cov = root / f"cover-{c.split('.')[-1]}.txt"
    if cov.exists():
        lines |= set(cov.read_text().split())
if "koverXmlReportDebug" in args and not bad:
    x = root / "app/build/reports/kover/report.xml"
    x.parent.mkdir(parents=True, exist_ok=True)
    ls = "".join(f'<line nr="{n}" mi="0" ci="1"/>' for n in sorted(lines))
    x.write_text(f'<report><package name="demo"><sourcefile name="Shelf.kt">{ls}</sourcefile></package></report>')
print("BUILD FAILED" if bad else "BUILD SUCCESSFUL")
sys.exit(1 if bad else 0)
'''

ANDROID_TOML = ('[project]\nplatform = "android"\nfeatures = "docs/features-app.md"\n\n'
                '[android]\nmodule = "app"\ncoverage_task = "koverXmlReportDebug"\n'
                'coverage_xml = "app/build/reports/kover/report.xml"\n')


def _android_repo(tmp_path: Path, table: str) -> Path:
    repo = tmp_path / "app"
    (repo / "docs").mkdir(parents=True)
    git(tmp_path, "init", "-q", str(repo))
    (repo / "docs/features-app.md").write_text(HEAD + table + "\n", encoding="utf-8")
    (repo / "cerberus.toml").write_text(ANDROID_TOML, encoding="utf-8")
    gw = repo / "gradlew"
    gw.write_text(FAKE_GRADLEW, encoding="utf-8")
    gw.chmod(0o755)
    src = repo / "app/src/main/java/demo"
    src.mkdir(parents=True)
    (src / "Shelf.kt").write_text("package demo\nclass Shelf {\n  fun a() = 1\n  fun b() = 2\n}\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init")
    return repo


posix_only = pytest.mark.skipif(os.name == "nt", reason="the stand-in gradlew is a POSIX script")


@posix_only
def test_android_failing_test_is_named_not_build_failed(tmp_path):
    repo = _android_repo(tmp_path, "| `sort` | g | sorts | unit:demo.ShelfTest |")
    (repo / "fail.txt").write_text("demo.ShelfTest", encoding="utf-8")
    code, out = verify(repo, "verify", "--feature", "sort", "--gates", "4", "--base", "HEAD")
    assert code == 1 and status(out, "4") == "failed", out
    assert "demo.ShelfTest: error: [gate 4] test failed" in out, out
    assert "never ran" not in out and "exited 1" not in out, out


@posix_only
def test_android_ui_only_regression_group_reads_ui_results(tmp_path):
    repo = _android_repo(tmp_path, "| `old-bug` | regression | stays fixed | ui:demo.ScanFlowTest |")
    code, out = verify(repo, "verify", "--all", "--gates", "9", "--base", "HEAD")
    assert code == 0 and status(out, "9") == "passed", out


@posix_only
def test_android_coverage_merges_runs_and_ignores_old_reports(tmp_path):
    repo = _android_repo(tmp_path, "| `a` | g | a | unit:demo.ATest |\n| `b` | g | b | integration:demo.BTest |")
    (repo / "cover-ATest.txt").write_text("3", encoding="utf-8")
    (repo / "cover-BTest.txt").write_text("4", encoding="utf-8")
    edit(repo / "app/src/main/java/demo/Shelf.kt", "fun a() = 1", "fun a() = 10")
    edit(repo / "app/src/main/java/demo/Shelf.kt", "fun b() = 2", "fun b() = 20")
    code, out = verify(repo, "verify", "--all", "--gates", "4,5,cov", "--base", "HEAD")
    assert status(out, "cov") == "passed", out          # line 3 from the unit run, 4 from the integration run
    # a report left from an earlier run must not answer for a run that made none
    (repo / "fail.txt").write_text("demo.ATest demo.BTest", encoding="utf-8")   # failing tests: Gradle skips the report
    old = repo / "app/build/reports/kover/report.xml"
    old.parent.mkdir(parents=True, exist_ok=True)
    old.write_text('<report><package name="demo"><sourcefile name="Shelf.kt"><line nr="3" mi="0" ci="1"/>'
                   '<line nr="4" mi="0" ci="1"/></sourcefile></package></report>', encoding="utf-8")
    code, out = verify(repo, "verify", "--all", "--gates", "4,5,cov", "--base", "HEAD")
    assert status(out, "cov") == "failed" and "no coverage report was produced in this run" in out, out


@posix_only
def test_android_verify_fix_sees_the_test_fail_before_the_fix(tmp_path):
    """The pre-fix run fails its test (Gradle exits 1); that result must be collected."""
    repo = _android_repo(tmp_path, "| `sort` | g | sorts | unit:demo.ShelfTest |")
    (repo / "fail.txt").write_text("demo.ShelfTest", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "bug")
    (repo / "fail.txt").unlink()
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "fix")
    code, out = verify(repo, "verify-fix", "HEAD", "--feature", "sort")
    assert code == 0 and "bug-first rule: met" in out, out


def test_verify_fix_counts_the_test_command_exit_code(tmp_path, monkeypatch):
    """Passing lines in the log aren't a pass when the test command itself failed."""
    from cerberus.verify import cli as vcli
    repo = make_repo(tmp_path, "c_demo")
    edit(repo / "src/shelf.c", "strcmp(s->titles[j - 1], key) > 0", "strcmp(s->titles[j - 1], key) >= 0")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "fix")
    fake = {"after": ("built", {"shelf.sort": "passed"}, [], 65), "before": ("built", {"shelf.sort": "failed"}, [], 8)}
    monkeypatch.setattr(vcli, "_run_tests_in", lambda plat, ctx, wt, tests, log: fake[log.name.split("-")[-1][:-4]])
    monkeypatch.chdir(repo)
    rc = vcli.main(["verify-fix", "HEAD", "--feature", "sort-shelf", "--root", str(repo)])
    assert rc == 1


def test_run_tests_in_reports_the_worst_exit_code(tmp_path):
    from cerberus.verify import cli as vcli
    from cerberus.verify.features import TestRef

    class Plat:
        def single_test_steps(self, ctx, wt, tests):
            return [eng.Step([sys.executable, "-c", "pass"]), eng.Step([sys.executable, "-c", "raise SystemExit(65)"])]

        def outcomes(self, ctx, wt, log, tests):
            return {"T/C": "passed"}
    state, found, missing, worst = vcli._run_tests_in(Plat(), None, tmp_path, [TestRef("unit", "T/C")], tmp_path / "l.log")
    assert state == "built" and found == {"T/C": "passed"} and worst == 65


def test_parallel_xctest_output_is_read():
    from cerberus.verify import results as res
    log = ("Test case 'ShelfTests.testSort()' passed on 'Clone 1 of iPhone 17 - Lexi (54015)' (0.002 seconds)\n"
           "Test case 'ShelfTests.testNull()' failed on 'Clone 2 of iPhone 17 - Lexi (54016)' (0.003 seconds)\n"
           "Test case '-[LexiTests.ParserTests testTitle]' passed on 'My Mac - xctest (1)' (0.001 seconds)\n")
    found, missing = res.match(["LexiTests/ShelfTests/testSort", "LexiTests/ShelfTests/testNull",
                                "LexiTests/ShelfTests", "LexiTests/ParserTests", "LexiTests/Nope"], res.xcode(log))
    assert found == {"LexiTests/ShelfTests/testSort": "passed", "LexiTests/ShelfTests/testNull": "failed",
                     "LexiTests/ShelfTests": "failed", "LexiTests/ParserTests": "passed"}
    assert missing == ["LexiTests/Nope"]
