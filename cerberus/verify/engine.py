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
import shlex
import shutil
import subprocess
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

    def show(self) -> str:
        env = " ".join(f"{k}={shlex.quote(v)}" for k, v in self.env.items())
        return (env + " " if env else "") + shlex.join(self.argv)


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
        proc = subprocess.run(step.argv, cwd=step.cwd, env=env, capture_output=True,
                              text=True, timeout=step.timeout)
    except FileNotFoundError as e:
        log_lines.append(str(e))
        return 127
    except subprocess.TimeoutExpired:
        log_lines.append(f"timed out after {step.timeout}s")
        return 124
    log_lines.append(_bounded(proc.stdout))
    if proc.stderr:
        log_lines.append(_bounded(proc.stderr))
    return proc.returncode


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
            status, detail = FAILED, f"`{shlex.join(step.argv[:4])}…` exited {code}"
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
