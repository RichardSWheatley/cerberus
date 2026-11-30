"""Gate runner.

A platform turns a selection of features into a list of Gates. Each Gate holds the
commands that prove one thing (it builds, unit tests pass, no sanitizer reports...).
The engine runs them in order, records passed / failed / skipped with a reason, and
stops early once a cheap gate fails, since later gates would only repeat the failure.

A gate is skipped, never silently passed, when its tool isn't installed or nothing
in the selection applies to it. `strict=True` turns required skips into failures,
which is what a release check uses.
"""
from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

PASSED, FAILED, SKIPPED = "passed", "failed", "skipped"


@dataclass
class Step:
    argv: list[str]
    cwd: Optional[Path] = None
    env: dict[str, str] = field(default_factory=dict)
    timeout: int = 3600
    ok_codes: tuple[int, ...] = (0,)
    label: str = ""                         # shown instead of argv (helper steps run through Python)

    def show(self) -> str:
        if self.label:
            return self.label
        env = " ".join(f"{k}={quote(v)}" for k, v in self.env.items())
        return (env + " " if env else "") + " ".join(quote(a) for a in self.argv)


_SAFE = re.compile(r"[\w@%+=:,./\\-]+")


def quote(arg: str) -> str:
    """Quote for display only when needed. Backslashes and drive colons are left alone,
    so a Windows path prints the same way a POSIX one does."""
    return arg if _SAFE.fullmatch(arg) else shlex.quote(arg)


# File operations as Python steps, so they run the same in PowerShell, cmd and bash
# (rm and find don't exist on Windows outside Git Bash).
_REMOVE = ("import shutil, sys, pathlib\n"
           "for a in sys.argv[1:]:\n"
           "    p = pathlib.Path(a)\n"
           "    shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink(missing_ok=True)\n")
_DELETE_GLOB = ("import sys, pathlib\n"
                "root = pathlib.Path(sys.argv[1])\n"
                "for p in (root.rglob(sys.argv[2]) if root.exists() else []):\n"
                "    p.unlink(missing_ok=True)\n")
_COLLECT = ("import shutil, sys, pathlib\n"
            "dst = pathlib.Path(sys.argv[1])\n"
            "for i, a in enumerate(sys.argv[2:]):\n"
            "    src = pathlib.Path(a)\n"
            "    if src.is_dir():\n"
            "        shutil.copytree(src, dst / str(i), dirs_exist_ok=True)\n")


def remove(*paths) -> Step:
    """Delete files or folders; a missing one is fine."""
    ps = [str(p) for p in paths]
    return Step([sys.executable, "-c", _REMOVE, *ps], label="remove " + " ".join(quote(p) for p in ps))


def delete_glob(root, pattern: str) -> Step:
    """Delete every file under root matching pattern (e.g. *.gcda)."""
    return Step([sys.executable, "-c", _DELETE_GLOB, str(root), pattern],
                label=f"delete {quote(pattern)} under {quote(str(root))}")


_COPY_FILE = ("import shutil, sys, pathlib\n"
              "src, dst = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])\n"
              "if src.is_file():\n"
              "    dst.parent.mkdir(parents=True, exist_ok=True)\n"
              "    shutil.copyfile(src, dst)\n")


def copy_file(src, dst) -> Step:
    """Copy one file if it exists (a missing one is left for the gate's check to report)."""
    return Step([sys.executable, "-c", _COPY_FILE, str(src), str(dst)],
                label=f"copy {quote(str(src))} to {quote(str(dst))}")


def collect(dst, *srcs) -> Step:
    """Copy result folders into dst/<n>/ so a later run of the same task can't erase them."""
    ss = [str(s) for s in srcs]
    return Step([sys.executable, "-c", _COLLECT, str(dst), *ss],
                label=f"collect {' '.join(quote(s) for s in ss)} into {quote(str(dst))}")


# Windows runs .bat/.cmd wrappers such as gradlew.bat through cmd.exe, whose command
# line stops at 8191 characters (CreateProcess allows 32767). Commands that list tests
# are split so each stays under this.
CMD_BUDGET = 7000


def chunks(fixed: list[str], items: list[list[str]], budget: int = CMD_BUDGET) -> list[list[str]]:
    """Split per-item argument groups into runs whose full command (fixed + groups)
    stays within budget characters. Every run gets at least one item."""
    base = sum(len(a) + 1 for a in fixed)
    runs, cur, size = [], [], base
    for group in items:
        n = sum(len(a) + 1 for a in group)
        if cur and size + n > budget:
            runs.append(cur)
            cur, size = [], base
        cur.append(group)
        size += n
    if cur:
        runs.append(cur)
    return runs


@dataclass
class Outcome:
    status: str
    detail: str = ""
    findings: list[str] = field(default_factory=list)   # file:line: message
    log: str = ""
    seconds: float = 0.0


@dataclass
class Gate:
    num: int
    name: str
    proves: str
    steps: list[Step] = field(default_factory=list)
    requires: tuple[str, ...] = ()          # executables that must exist
    skip_reason: str = ""                   # set by the platform when nothing applies
    required: bool = True                   # counts in strict mode
    check: Optional[Callable[["Gate", Outcome], Outcome]] = None   # post-run analysis
    stop_on_fail: bool = False              # later gates can't mean anything if this fails
    key: str = ""
    always_run: bool = False                # cheap local check; runs even in a dry run

    def __post_init__(self):
        if not self.key:
            self.key = f"{self.num}"


@dataclass
class RunResult:
    gate: Gate
    outcome: Outcome


def _missing_tools(gate: Gate) -> list[str]:
    return [t for t in gate.requires if shutil.which(t) is None and not Path(t).exists()]


def run_step(step: Step, log_lines: list[str]) -> int:
    env = os.environ.copy()
    env.update(step.env)
    log_lines.append(f"$ {step.show()}")
    try:
        proc = subprocess.run(step.argv, cwd=step.cwd, env=env, capture_output=True, timeout=step.timeout)
    except FileNotFoundError as e:
        log_lines.append(str(e))
        return 127
    except subprocess.TimeoutExpired:
        log_lines.append(f"timed out after {step.timeout}s")
        return 124
    log_lines.append(_bounded(decode(proc.stdout)))
    if proc.stderr:
        log_lines.append(_bounded(decode(proc.stderr)))
    return proc.returncode


def decode(raw: bytes) -> str:
    """Tool output as text. Most tools write UTF-8; on Windows Gradle, MSVC and others
    may write the ANSI code page instead, so that is the fallback. Never raises."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        import locale
        return raw.decode(locale.getpreferredencoding(False) or "latin-1", errors="replace")


LOG_HEAD, LOG_TAIL = 2_000_000, 6_000_000


def _bounded(text: str) -> str:
    """The whole output, unless it is enormous; then the first 2 MB and the last 6 MB.
    Compiler warnings near the start of a long build must not be cut off."""
    if len(text) <= LOG_HEAD + LOG_TAIL:
        return text
    return text[:LOG_HEAD] + f"\n... [{len(text) - LOG_HEAD - LOG_TAIL} characters omitted] ...\n" + text[-LOG_TAIL:]


def run_gate(gate: Gate, dry_run: bool = False) -> Outcome:
    if gate.skip_reason:
        return Outcome(SKIPPED, gate.skip_reason)
    missing = _missing_tools(gate)
    if dry_run and gate.always_run and not gate.steps and gate.check:
        return gate.check(gate, Outcome(PASSED))
    if dry_run:
        note = f"  # needs {', '.join(missing)}, not installed here\n" if missing else ""
        return Outcome(SKIPPED, "dry run", log=note + "\n".join(f"$ {s.show()}" for s in gate.steps))
    if missing:
        return Outcome(SKIPPED, "not installed: " + ", ".join(missing))
    started = time.monotonic()
    log: list[str] = []
    status, detail = PASSED, ""
    for step in gate.steps:
        code = run_step(step, log)
        if code not in step.ok_codes:
            status, detail = FAILED, f"`{step.label or ' '.join(quote(a) for a in step.argv[:4])}…` exited {code}"
            break
    outcome = Outcome(status, detail, log="\n".join(log), seconds=time.monotonic() - started)
    if gate.check and status == PASSED:
        outcome = gate.check(gate, outcome)
    elif gate.check and status == FAILED:
        # still collect findings (e.g. failing test names, sanitizer reports)
        checked = gate.check(gate, outcome)
        outcome.findings = checked.findings
    return outcome


def run(gates: list[Gate], strict: bool = False, dry_run: bool = False,
        progress: Callable[[str], None] = lambda s: None) -> list[RunResult]:
    results: list[RunResult] = []
    stopped_by: Optional[Gate] = None
    for gate in gates:
        if stopped_by is not None:
            out = Outcome(SKIPPED, f"gate {stopped_by.key} ({stopped_by.name}) failed")
        else:
            progress(f"gate {gate.key}: {gate.name}")
            out = run_gate(gate, dry_run=dry_run)
            if strict and out.status == SKIPPED and gate.required and out.detail != "dry run" \
                    and not out.detail.startswith("nothing selected"):
                out = Outcome(FAILED, "required in strict mode, but " + out.detail, log=out.log)
            if out.status == FAILED and gate.stop_on_fail:
                stopped_by = gate
        results.append(RunResult(gate, out))
    return results


def failed(results: list[RunResult]) -> bool:
    return any(r.outcome.status == FAILED for r in results)
