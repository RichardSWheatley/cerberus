"""Markdown report plus `file:line: error:` lines for Xcode and Android Studio."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from .engine import FAILED, PASSED, SKIPPED, RunResult
from .features import Feature

ICON = {PASSED: "PASS", FAILED: "FAIL", SKIPPED: "SKIP"}


def verdict(results: list[RunResult], dry_run: bool = False) -> str:
    """PASSED only when something ran, nothing failed and it wasn't a dry run."""
    if dry_run:
        return "PLANNED"
    if any(r.outcome.status == FAILED for r in results):
        return "FAILED"
    if not any(r.outcome.status == PASSED for r in results):
        return "NOTHING RAN"
    return "PASSED"


def markdown(results: list[RunResult], selection: list[Feature], label: str,
             unproven: list[Feature], untagged: list[str], dry_run: bool = False,
             notes: list[str] | None = None) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    verdict_text = verdict(results, dry_run)
    lines = [f"# CERBERUS verify: {verdict_text}", ""]
    if dry_run:
        lines += ["Dry run: these are the commands each gate would run. Nothing was executed, "
                  "so nothing has been verified.", ""]
    for n in notes or []:
        lines += [f"> {n}", ""]
    lines += [
             f"- Selection: {label}", f"- Features: {', '.join(f.id for f in selection) or 'none'}",
             f"- Run: {now}", "",
             "| Gate | Result | Time | Detail |", "|---|---|---|---|"]
    for r in results:
        o = r.outcome
        secs = f"{o.seconds:.0f}s" if o.seconds else ""
        detail = (o.detail or "").replace("|", "\\|")
        lines.append(f"| {r.gate.key}. {r.gate.name} | {ICON[o.status]} | {secs} | {detail} |")

    findings = [(r.gate, f) for r in results for f in r.outcome.findings]
    if findings:
        lines += ["", "## Findings", ""]
        for gate, f in findings:
            lines.append(f"- gate {gate.key}: `{f}`")
    if unproven:
        lines += ["", "## Unproven features", "",
                  "These have no test, so nothing shows they work:", ""]
        lines += [f"- `{f.id}`: {f.proves}" for f in unproven]
    if untagged:
        lines += ["", "## Tests not in any feature", "",
                  "No selection runs these:", ""]
        lines += [f"- `{t}`" for t in untagged]
    lines += ["", "## Commands", ""]
    for r in results:
        if r.gate.steps and r.outcome.status != SKIPPED or r.outcome.detail == "dry run":
            lines.append(f"**{r.gate.key}. {r.gate.name}**")
            lines.append("```")
            lines += [s.show() for s in r.gate.steps]
            lines.append("```")
    return "\n".join(lines) + "\n"


def ide_lines(results: list[RunResult]) -> list[str]:
    out = []
    for r in results:
        if r.outcome.status != FAILED:
            continue
        if not r.outcome.findings:
            out.append(f"cerberus: error: gate {r.gate.key} ({r.gate.name}) failed: {r.outcome.detail}")
        for f in r.outcome.findings:
            loc, _, msg = f.partition(": ")
            out.append(f"{loc}: error: [gate {r.gate.key}] {msg or r.gate.name}")
    return out


def write(out_dir: Path, md: str, results: list[RunResult]) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "verify-report.md"
    path.write_text(md, encoding="utf-8")
    logs = out_dir / "logs"
    logs.mkdir(exist_ok=True)
    for r in results:
        if r.outcome.log:
            (logs / f"gate-{r.gate.key}.log").write_text(r.outcome.log, encoding="utf-8")
    return path
