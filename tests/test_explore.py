"""Input-space exploration. Each check is shown to fire on a planted bug and to stay
quiet once the bug is fixed."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from cerberus.verify.explore import c_explore as cx
from cerberus.verify.explore import job as jobmod

HAS_CC = bool(shutil.which("clang") or shutil.which("gcc"))
pytestmark = pytest.mark.skipif(not HAS_CC, reason="needs clang or gcc")


def src(tmp_path: Path, code: str, name: str = "unit.c") -> Path:
    p = tmp_path / name
    p.write_text("#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n#include <stdbool.h>\n"
                 + textwrap.dedent(code), encoding="utf-8")
    return p


def explore(tmp_path, code, func, **kw):
    return cx.explore(src(tmp_path, code), func, work=tmp_path / f"w-{func}", **kw)


def kinds(rep):
    return {f["kind"] for f in rep["failures"]}


def need_sanitizers(rep):
    if not rep["build"]["sanitizers"]:
        pytest.skip("no sanitizer runtime with this compiler")


def need_flow(rep):
    if not rep["build"]["branch_tracking"]:
        pytest.skip("branch tracking needs clang on Linux or macOS")


# ---------------------------------------------------------------- domains

def test_small_types_are_exhaustive_and_enums_get_out_of_range_values(tmp_path):
    p = src(tmp_path, """
        typedef enum { A, B, C } mode_t2;
        int f(int8_t x, bool b, mode_t2 m) { return x + b + m; }
    """)
    sig = cx.parse(p, "f")
    assert [q.kind for q in sig.params] == ["int", "bool", "enum"]
    assert sig.params[2].enum == ["A", "B", "C"]
    d = cx.domain(sig)
    assert len(d[0]) == 256 and len(d[1]) == 2
    assert [v.label for v in d[2]][-2:] == ["out of range (max+1)", "out of range (-1)"]
    explicit, n, how = cx.cases(d)
    assert explicit is None and n == 256 * 2 * 5


def test_wide_ints_get_boundaries_and_the_constants_the_code_compares_with(tmp_path):
    p = src(tmp_path, "int f(int32_t x) { return x > 1000 ? 1 : 0; }")
    labels = [v.label for v in cx.domain(cx.parse(p, "f"))[0]]
    for want in ("MIN", "MAX", "0", "-1", "1000 (in the code)", "999 (near 1000 in the code)",
                 "1001 (near 1000 in the code)"):
        assert want in labels


def test_a_product_over_the_budget_runs_every_value_once_and_every_edge_pair(tmp_path):
    p = src(tmp_path, "int f(uint8_t a, uint8_t b, uint8_t c) { return a + b + c; }")
    d = cx.domain(cx.parse(p, "f"))
    explicit, n, how = cx.cases(d, budget=5000)
    assert explicit is not None and n == 5000 and "pair" in how
    for i in range(3):                       # every value of every parameter appears
        assert {t[i] for t in explicit} == set(range(256))


def test_a_buffer_and_its_length_are_paired(tmp_path):
    p = src(tmp_path, "int f(const uint8_t *buf, size_t len) { return len ? buf[len - 1] : 0; }")
    sig = cx.parse(p, "f")
    assert sig.params[0].kind == "ptr_in" and sig.params[1].is_len_for == 0
    assert [v.label for v in cx.domain(sig)[1]] == ["0", "1", "63", "64"]


def test_nonnull_parameters_never_get_null(tmp_path):
    p = src(tmp_path, "__attribute__((nonnull)) int f(const char *s) { return (int)strlen(s); }")
    assert "NULL" not in [v.label for v in cx.domain(cx.parse(p, "f"))[0]]


# ---------------------------------------------------------------- failures

def test_a_crash_on_one_input_is_found_and_the_run_carries_on(tmp_path):
    bug = """
        static int table[4] = {1, 2, 3, 4};
        int f(uint8_t i) { int *p = (i == 200) ? NULL : &table[i & 3]; return *p; }
    """
    rep = explore(tmp_path, bug, "f")
    crash = [f for f in rep["failures"] if f["kind"] == "crash"]
    assert crash and crash[0]["cases"] == 1 and crash[0]["examples"][0] == {"i": "200"}
    assert rep["cases_run"] == 256                      # everything after the crash still ran
    assert cx.failed(rep)
    fixed = explore(tmp_path, bug.replace("(i == 200) ? NULL : ", ""), "f")
    assert not fixed["failures"] and not cx.failed(fixed)


def test_a_buffer_overflow_is_pinned_to_the_line_and_the_input(tmp_path):
    bug = """
        int f(char *dst, uint32_t len, const char *src) {
            if (!dst || !src || !len) return -1;
            strncpy(dst, src, len);
            return (int)strlen(dst);
        }
    """
    rep = explore(tmp_path, bug, "f")
    need_sanitizers(rep)
    crash = [f for f in rep["failures"] if f["kind"] == "crash"]
    assert crash and "overflow" in crash[0]["what"] and "unit.c:9" in crash[0]["what"]
    assert crash[0]["examples"][0]["len"] == "64" and crash[0]["examples"][0]["src"] == "256 x 'A'"
    fixed = explore(tmp_path, bug.replace("strncpy(dst, src, len);", "strncpy(dst, src, len - 1); dst[len - 1] = 0;"), "f")
    assert not fixed["failures"]


def test_undefined_behaviour_and_silent_truncation_are_failures(tmp_path):
    rep = explore(tmp_path, "int f(int a, int b) { return a + b; }", "f")
    need_sanitizers(rep)
    assert "undefined behaviour" in kinds(rep) and "overflow" in " ".join(f["what"] for f in rep["failures"])
    fixed = explore(tmp_path, "int64_t f(int a, int b) { return (int64_t)a + b; }", "f")
    assert not fixed["failures"]
    if shutil.which("clang"):
        tr = explore(tmp_path, "int8_t g(int8_t a, int8_t b) { int8_t s = a + b; return s; }", "g")
        assert "value silently truncated" in kinds(tr)
        ok = explore(tmp_path, "int16_t g(int8_t a, int8_t b) { int16_t s = a + b; return s; }", "g")
        assert not ok["failures"]


def test_a_hang_on_one_input_is_cut_off_and_reported(tmp_path):
    bug = "int f(uint8_t n) { volatile int x = 0; while (n == 7) x++; return n; }"
    rep = explore(tmp_path, bug, "f", case_timeout=1.0)
    hang = [f for f in rep["failures"] if f["kind"] == "hang"]
    assert hang and hang[0]["examples"][0] == {"n": "7"}
    assert rep["cases_run"] == 256
    fixed = explore(tmp_path, bug.replace("n == 7", "n == 7 && x < 10"), "f", case_timeout=1.0)
    assert not fixed["failures"]


def test_null_only_crashes_fail_unless_null_is_allowed(tmp_path):
    rep = explore(tmp_path, "int f(const char *s) { return (int)strlen(s); }", "f")
    assert rep["failures"][0]["null_input"]
    assert cx.failed(rep) and not cx.failed(rep, null_ok=True)


def test_the_return_contract(tmp_path):
    bug = "int pct(uint16_t used, uint16_t cap) { if (!cap) return -22; return used * 100 / cap; }"
    rep = explore(tmp_path, bug, "pct", contract="-22, 0..100")
    assert rep["contract_breaches"] and any("contract" in w for w in cx.failed(rep))
    fixed = explore(tmp_path, bug.replace("if (!cap) return -22;", "if (!cap || used > cap) return -22;"),
                    "pct", contract="-22, 0..100")
    assert not fixed["contract_breaches"] and not cx.failed(fixed)


def test_hidden_state_shows_up_as_a_different_second_result(tmp_path):
    rep = explore(tmp_path, "static int n; int f(bool b) { return b ? ++n : 0; }", "f")
    assert rep["hidden_state_cases"] == 1
    assert not cx.failed(rep) and cx.failed(rep, pure=True)
    pure = explore(tmp_path, "int f(bool b) { return b ? 1 : 0; }", "f")
    assert pure["hidden_state_cases"] == 0


# ---------------------------------------------------------------- flow

def test_branches_no_input_reaches(tmp_path):
    bug = """
        int f(int x) {
            if (x > 10 && x < 5) {
                return 7;
            }
            return x > 0;
        }
    """
    rep = explore(tmp_path, bug, "f")
    need_flow(rep)
    assert [b.split(":")[0] for b in rep["unreached_lines"]] == ["8"]      # return 7;
    assert cx.failed(rep, fail_on_dead=True) and not cx.failed(rep)
    fixed = explore(tmp_path, bug.replace("x > 10 && x < 5", "x > 10 && x < 50"), "f")
    assert not fixed["unreached_lines"]
    assert fixed["paths"]["distinct"] >= 3


def test_a_stubbed_call_return_is_explored_so_the_error_path_runs(tmp_path):
    code = """
        int storage_write(int id, const void *p, int n);
        int save(int id) {
            if (storage_write(id, "x", 1) != 0) {
                return -5;
            }
            return 0;
        }
    """
    rep = explore(tmp_path, code, "save")
    names = [p["name"] for p in rep["params"]]
    assert "storage_write() returns" in names
    assert {d["ret"] for d in rep["distinct_outputs"]} == {"0", "-5"}


def test_a_state_machine_trap_and_unreachable_state(tmp_path):
    bug = """
        typedef enum { IDLE, SCAN, SAVED, ORPHAN } st_t;
        typedef enum { GO, DONE, BACK } ev_t;
        st_t next(st_t s, ev_t e) {
            switch (s) {
            case IDLE: return e == GO ? SCAN : IDLE;
            case SCAN: return e == DONE ? SAVED : e == BACK ? IDLE : SCAN;
            case SAVED: return SAVED;
            case ORPHAN: return IDLE;
            }
            return (st_t)42;
        }
    """
    rep = explore(tmp_path, bug, "next")
    sm = rep["state_machine"]
    assert sm["dead_ends"] == ["SAVED"] and sm["unreachable"] == ["ORPHAN"]
    assert "SCAN --> SAVED: DONE" in sm["mermaid"]
    assert cx.failed(rep)
    fixed_code = bug.replace("case SAVED: return SAVED;", "case SAVED: return e == BACK ? IDLE : SAVED;") \
                    .replace("case IDLE: return e == GO ? SCAN : IDLE;",
                             "case IDLE: return e == GO ? SCAN : e == BACK ? ORPHAN : IDLE;")
    fixed = explore(tmp_path, fixed_code, "next")
    assert not fixed["state_machine"]["dead_ends"] and not fixed["state_machine"]["unreachable"]
    assert not cx.failed(fixed)


def test_forbidden_transitions(tmp_path):
    code = """
        typedef enum { OFF, ON } st_t;
        typedef enum { TOGGLE } ev_t;
        st_t next(st_t s, ev_t e) { return s == OFF ? ON : OFF; }
    """
    rep = explore(tmp_path, code, "next", state_machine={"forbidden": ["ON->OFF"]})
    assert rep["state_machine"]["forbidden_taken"] == [{"from": "ON", "event": "TOGGLE", "to": "OFF"}]


# ---------------------------------------------------------------- behaviour change

def test_every_input_whose_result_changed_against_the_base(tmp_path):
    old = src(tmp_path, "int f(uint8_t x) { return x > 100 ? 1 : 0; }", "old.c")
    new_dir = tmp_path / "new"
    new_dir.mkdir()
    new = src(new_dir, "int f(uint8_t x) { return x >= 100 ? 1 : 0; }")
    rep = cx.explore(new, "f", base_source=old, work=tmp_path / "w")
    bc = rep["behaviour_change"]
    assert bc["changed"] == 1 and bc["examples"][0]["input"] == {"x": "100"}
    assert bc["examples"][0]["before"] == "ret=0" and bc["examples"][0]["after"] == "ret=1"


# ---------------------------------------------------------------- job, gate, CLI

def _repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "src").mkdir(parents=True)
    (r / "src" / "m.h").write_text("static inline int in_header(int x) { return x; }\n", encoding="utf-8")
    (r / "src" / "m.c").write_text('#include "m.h"\nint half(int x) { return x / 2; }\n', encoding="utf-8")
    (r / "cerberus.toml").write_text('[project]\nplatform = "c"\nfeatures = "f.md"\nbase = "HEAD"\n', encoding="utf-8")
    (r / "f.md").write_text("| ID | Feature | Group | Tests |\n|---|---|---|---|\n| F1 | x | core | t |\n", encoding="utf-8")
    g = ["git", "-C", str(r), "-c", "user.email=a@b", "-c", "user.name=a"]
    subprocess.run(["git", "init", "-q", str(r)], check=True)
    subprocess.run(g + ["add", "."], check=True)
    subprocess.run(g + ["commit", "-qm", "base"], check=True)
    return r


def test_functions_in_a_file_leave_out_its_headers(tmp_path):
    r = _repo(tmp_path)
    assert jobmod.functions_in(r / "src" / "m.c", []) == ["half"]


def test_compile_commands_give_include_paths(tmp_path):
    r = _repo(tmp_path)
    (r / "build").mkdir()
    (r / "build" / "compile_commands.json").write_text(json.dumps([{
        "directory": str(r / "build"), "file": str(r / "src" / "m.c"),
        "command": "arm-none-eabi-gcc -mcpu=cortex-m4 -I../inc -DCONFIG_X=1 -isystem /z/include -c ../src/m.c"}]),
        encoding="utf-8")
    flags = jobmod.compile_flags(r, r / "src" / "m.c", "")
    assert str(Path(r / "build" / "../inc")) in " ".join(flags) and "-DCONFIG_X=1" in flags
    assert "-isystem" in flags and not any(f.startswith("-mcpu") for f in flags)


def test_the_gate_explores_changed_c_files_and_fails_on_a_crash(tmp_path):
    from cerberus.verify import config
    from cerberus.verify.engine import FAILED, PASSED, Outcome
    from cerberus.verify.explore.gate import explore_gate
    from cerberus.verify.platforms.common import Context
    r = _repo(tmp_path)
    (r / "src" / "m.c").write_text('#include "m.h"\nint half(int x) { return x / 2; }\n'
                                   "int ratio(int a, int b) { return a / b; }\n", encoding="utf-8")
    cfg = config.load(r)
    ctx = Context(cfg, r, [], [], changed={"src/m.c": {3}}, run_dir=tmp_path / "run", base="HEAD")
    g = explore_gate(ctx, "HEAD")
    assert g.key == "exp" and g.steps
    p = subprocess.run(g.steps[0].argv, cwd=r, capture_output=True, text=True, encoding="utf-8", errors="replace",
                       env=dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1])))
    assert p.returncode == 1, p.stdout + p.stderr
    o = g.check(g, Outcome(PASSED))
    assert o.status == FAILED and any("ratio()" in f and "crash" in f for f in o.findings)
    assert not any("half()" in f for f in o.findings)
    nothing = explore_gate(Context(cfg, r, [], [], changed={"README": {1}}, run_dir=tmp_path / "r2"), "HEAD")
    assert nothing.skip_reason


def test_c_and_zephyr_plans_have_the_gate(tmp_path):
    from cerberus.verify import config
    from cerberus.verify.platforms import c_cmake, zephyr
    from cerberus.verify.platforms.common import Context
    r = _repo(tmp_path)
    ctx = Context(config.load(r), r, [], [], run_dir=tmp_path / "run")
    assert "exp" in [g.key for g in c_cmake.plan(ctx)]
    (r / "cerberus.toml").write_text('[project]\nplatform = "zephyr"\nfeatures = "f.md"\n', encoding="utf-8")
    ctx = Context(config.load(r), r, [], [], run_dir=tmp_path / "run2")
    assert "exp" in [g.key for g in zephyr.plan(ctx)]


def test_cerberus_explore_command(tmp_path):
    r = _repo(tmp_path)
    out = tmp_path / "out"
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1]))
    p = subprocess.run([sys.executable, "-m", "cerberus.cli", "explore", str(r / "src" / "m.c"), "half",
                        "--returns=-1073741824..1073741823", "--root", str(r), "--out", str(out)],
                       capture_output=True, text=True, env=env, encoding="utf-8")
    assert p.returncode == 0, p.stdout + p.stderr
    assert "ok   src/m.c: half()" in p.stdout
    assert (out / "explore.md").read_text(encoding="utf-8").startswith("# Input-space exploration")


def test_a_harness_that_stops_without_running_its_cases_is_an_error(tmp_path):
    """A run that ends before its end marker must never read as 'no failures'."""
    p = src(tmp_path, "int f(uint8_t x) { return x; }")
    sig = cx.parse(p, "f")
    d = cx.domain(sig)
    b = cx.build(tmp_path / "w", p, sig, d, None, [], [])
    fake = tmp_path / ("quits.cmd" if os.name == "nt" else "quits.sh")
    fake.write_text("@exit /b 3\n" if os.name == "nt" else "#!/bin/sh\nexit 3\n", encoding="utf-8")
    fake.chmod(0o755)
    assert cx._smoke(b.exe)[0] and not cx._smoke(fake)[0]
    with pytest.raises(RuntimeError, match="stopped between cases"):
        cx.run(fake, 256)
