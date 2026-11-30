"""Core CERBERUS: the analyze verdict, the scan path and the CLI's exit codes.

The verdict tests compile and run real Unity tests with GCC. Only the model is
replaced (a fixed "approve" answer and a fixed generated test file), so each case
shows what the verdict does with real Head 3 evidence: a passing test, a failed
assertion, a compile error and a test file with zero tests.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from argparse import Namespace
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from cerberus import cli  # noqa: E402
from cerberus.scanner import scan_source  # noqa: E402
from cerberus.test_runner import compile_and_run  # noqa: E402

needs_gcc = pytest.mark.skipif(not shutil.which("gcc"), reason="needs gcc")

SOURCE = """\
#include <stddef.h>
int clamp_add(int a, int b)
{
    long s = (long)a + (long)b;
    if (s > 1000) {
        return 1000;
    }
    return (int)s;
}
"""

PASSING = """\
#include "unity.h"
int clamp_add(int a, int b);
void setUp(void) {}
void tearDown(void) {}
void test_adds(void) { TEST_ASSERT_EQUAL_INT(5, clamp_add(2, 3)); }
void test_clamps(void) { TEST_ASSERT_EQUAL_INT(1000, clamp_add(900, 900)); }
int main(void) { UNITY_BEGIN(); RUN_TEST(test_adds); RUN_TEST(test_clamps); return UNITY_END(); }
"""
FAILING = PASSING.replace("TEST_ASSERT_EQUAL_INT(1000, clamp_add(900, 900))",
                          "TEST_ASSERT_EQUAL_INT(1800, clamp_add(900, 900))")
NOT_COMPILING = PASSING.replace("void test_adds(void) {", "void test_adds(void) { undefined_symbol_xyz();")
ALL_IGNORED = PASSING.replace("void test_adds(void) {", "void test_adds(void) { TEST_IGNORE();").replace(
    "void test_clamps(void) {", "void test_clamps(void) { TEST_IGNORE();")
ZERO_TESTS = """\
#include "unity.h"
void setUp(void) {}
void tearDown(void) {}
int main(void) { UNITY_BEGIN(); return UNITY_END(); }
"""


@pytest.fixture(scope="session")
def unity_dir(tmp_path_factory):
    d = tmp_path_factory.mktemp("unity")
    r = subprocess.run(["git", "clone", "-q", "--depth", "1", "https://github.com/ThrowTheSwitch/Unity.git",
                        str(d / "u")], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode != 0:
        pytest.skip("couldn't clone Unity: " + r.stderr[-200:])
    return d / "u" / "src"


def run_analyze(tmp_path: Path, unity_dir, test_code: str, monkeypatch, ai_verdict="approve", no_tests=False):
    src = tmp_path / "clamp.c"
    src.write_text(SOURCE, encoding="utf-8")
    monkeypatch.setattr(cli, "run_ai_analysis", lambda *a, **k: {
        "findings": [], "verdict": ai_verdict, "verdict_reason": "model says fine", "metrics": {"risk_score": 1}})

    def fake_gen(source, filepath, findings, test_file):
        Path(test_file).write_text(test_code, encoding="utf-8")
        return test_code
    monkeypatch.setattr(cli, "generate_unity_tests", fake_gen)
    args = Namespace(files=[str(src)], no_tests=no_tests, unity_dir=str(unity_dir) if unity_dir else None,
                     test_dir=str(tmp_path / "t"), output_dir=str(tmp_path / "out"), kb_dir=None, cflags=None,
                     scan_only=False)
    result = cli.run_analyze(str(src), args)
    summary = json.loads((tmp_path / "out" / "clamp_summary.json").read_text(encoding="utf-8", errors="replace"))
    comment = (tmp_path / "out" / "clamp_pr_comment.md").read_text(encoding="utf-8", errors="replace")
    return result, summary, comment


@needs_gcc
@pytest.mark.parametrize("name,code,expected", [
    ("passing test", PASSING, "approve"),
    ("failed assertion", FAILING, "block"),
    ("compile error", NOT_COMPILING, "request_changes"),
    ("zero tests", ZERO_TESTS, "request_changes"),
    ("every test ignored", ALL_IGNORED, "request_changes"),
])
def test_verdict_follows_test_evidence(tmp_path, unity_dir, monkeypatch, name, code, expected):
    result, summary, comment = run_analyze(tmp_path, unity_dir, code, monkeypatch)
    # CLI result, JSON summary and PR comment must all agree
    assert result["verdict"] == expected, name
    assert summary["verdict"] == expected, name
    badge = {"approve": "Approved", "request_changes": "Changes", "block": "Block"}[expected]
    assert badge.lower() in comment.lower(), (name, comment[:300])


@needs_gcc
def test_model_block_is_never_lowered(tmp_path, unity_dir, monkeypatch):
    result, summary, _ = run_analyze(tmp_path, unity_dir, PASSING, monkeypatch, ai_verdict="block")
    assert result["verdict"] == "block" and summary["verdict"] == "block"


@needs_gcc
def test_exit_codes_match_verdicts(tmp_path, unity_dir, monkeypatch):
    for code, expected_exit in ((PASSING, 0), (FAILING, 2), (NOT_COMPILING, 1)):
        src = tmp_path / "clamp.c"
        src.write_text(SOURCE, encoding="utf-8")
        monkeypatch.setattr(cli, "run_ai_analysis", lambda *a, **k: {"findings": [], "verdict": "approve",
                                                                    "verdict_reason": "", "metrics": {}})
        monkeypatch.setattr(cli, "generate_unity_tests",
                            lambda s, f, fi, t, code=code: Path(t).write_text(code, encoding="utf-8") and code)
        args = Namespace(files=[str(src)], no_tests=False, unity_dir=str(unity_dir), test_dir=str(tmp_path / "t"),
                         output_dir=str(tmp_path / "out"), kb_dir=None, cflags=None, scan_only=False)
        with pytest.raises(SystemExit) as e:
            cli.cmd_analyze(args)
        assert e.value.code == expected_exit


@needs_gcc
def test_coloured_unity_output_is_parsed(tmp_path, unity_dir):
    src = tmp_path / "clamp.c"
    src.write_text(SOURCE, encoding="utf-8")
    test = tmp_path / "test_clamp.c"
    test.write_text(FAILING, encoding="utf-8")
    summary = compile_and_run(str(test), [str(src)], str(unity_dir), str(tmp_path / "bin"),
                              extra_cflags=["-DUNITY_OUTPUT_COLOR"])
    assert summary.total == 2 and summary.failed == 1
    assert [r.test_name for r in summary.results] == ["test_adds", "test_clamps"]


def cerberus(*args, cwd=None):
    env = dict(os.environ, PYTHONPATH=str(REPO))
    return subprocess.run([sys.executable, "-m", "cerberus", *args], capture_output=True, text=True,
                          cwd=cwd, env=env, encoding="utf-8", errors="replace")


def test_missing_file_fails(tmp_path):
    p = cerberus("scan", str(tmp_path / "nope.c"), "--output-dir", str(tmp_path / "o"))
    assert p.returncode == 2 and "File not found" in p.stderr


def test_scan_writes_its_reports_and_runs_every_stage(tmp_path):
    src = tmp_path / "m.c"
    src.write_text("#define SQUARE(x) ((x) * (x))\nint area(int w) { return SQUARE(w); }\n", encoding="utf-8")
    out = tmp_path / "o"
    cerberus("scan", str(src), "--output-dir", str(out))
    summary = json.loads((out / "m_summary.json").read_text(encoding="utf-8", errors="replace"))
    for f in ("m_summary.json", "m_pr_comment.md", "m.sarif"):
        assert (out / f).exists(), f
    text = json.dumps(summary)
    assert "D.4.9" in text, "the MISRA function-like-macro rule ran on the normal scan path"


@pytest.mark.parametrize("code,flag", [
    ("void f(char **t,int j,const char*key){ if (strcmp(t[j-1], key) > 0) {} }", False),
    ("int f(const char*a,const char*lookup_key){ return strcmp(a, lookup_key); }", False),
    ("int f(const char*password,const char*in){ return strcmp(password, in); }", True),
    ("int f(const unsigned char*api_key,const unsigned char*b){ return memcmp(api_key, b, 16); }", True),
    ("int f(const char*tok,const char*session_token){ return strcmp(tok, session_token); }", True),
])
def test_timing_rule_flags_secrets_not_sort_keys(code, flag):
    hits = [f for f in scan_source(code) if "timing" in f.title]
    assert bool(hits) == flag, code


def test_cli_starts_on_python_39():
    py39 = shutil.which("python3.9") or next(iter(Path.home().glob(".local/share/uv/python/cpython-3.9*/bin/python3.9")), None)
    if not py39:
        pytest.skip("Python 3.9 not installed")
    env = dict(os.environ, PYTHONPATH=str(REPO))
    for args in (["--help"], ["verify", "--help"], ["scan", "--help"]):
        p = subprocess.run([str(py39), "-m", "cerberus", *args], capture_output=True, text=True, env=env, encoding="utf-8", errors="replace")
        assert p.returncode == 0, (args, p.stderr[-300:])


def test_scan_with_a_non_utf8_default_encoding(tmp_path):
    """Non-ASCII source and report text with an ASCII default encoding (as on Windows,
    whose default is cp1252): no crash, and the reports are UTF-8."""
    src = tmp_path / "m.c"
    src.write_text("/* café ✔ → Ærø */\n#define SQUARE(x) ((x) * (x))\nint area(int w) { return SQUARE(w); }\n",
                   encoding="utf-8")
    out = tmp_path / "o"
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONIOENCODING", "PYTHONUTF8", "LC_ALL", "LANG")}
    env.update(PYTHONPATH=str(REPO), LC_ALL="C", LANG="C", PYTHONCOERCECLOCALE="0", PYTHONUTF8="0")
    p = subprocess.run([sys.executable, "-m", "cerberus", "scan", str(src), "--output-dir", str(out)],
                       capture_output=True, env=env, timeout=300)
    text = (p.stdout + p.stderr).decode("utf-8", errors="replace")
    assert "Traceback" not in text and "Unicode" not in text, text
    for f in ("m_summary.json", "m_pr_comment.md", "m.sarif"):
        (out / f).read_text(encoding="utf-8")


def test_unity_lines_with_a_windows_drive():
    from cerberus.test_runner import UNITY_OUTPUT_RE
    for line in ("C:\\work\\test_clamp.c:5:test_adds:PASS\r", "C:/work/test_clamp.c:6:test_clamps:FAIL:Expected 1800 Was 1000",
                 "/work/test_clamp.c:5:test_adds:PASS"):
        m = UNITY_OUTPUT_RE.match(line)
        assert m and m.group("test") in ("test_adds", "test_clamps"), line


def test_missing_unity_is_not_an_approval(tmp_path, monkeypatch):
    """No Unity means Head 3 proved nothing: the model's approve must not stand."""
    monkeypatch.setattr(cli, "find_unity_dir", lambda: None)
    result, summary, _ = run_analyze(tmp_path, None, PASSING, monkeypatch)
    assert result["verdict"] == "request_changes" and summary["verdict"] == "request_changes"


def test_no_tests_flag_still_allows_approve(tmp_path, monkeypatch):
    """--no-tests is the explicit way to skip Head 3; then the model decides."""
    monkeypatch.setattr(cli, "find_unity_dir", lambda: None)
    result, summary, _ = run_analyze(tmp_path, None, PASSING, monkeypatch, no_tests=True)
    assert result["verdict"] == "approve"
