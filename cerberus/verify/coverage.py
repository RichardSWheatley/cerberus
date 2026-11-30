"""Changed-line coverage.

Reads which lines a change touched (git diff) and which lines the tests executed
(lcov .info, JaCoCo XML, xccov JSON, gcov JSON), and reports changed executable lines
that no test ran. Lines a coverage tool doesn't list (comments, declarations) are not
executable and are ignored.
"""
from __future__ import annotations

import gzip
import json
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

from .paths import repo_rel

# path (relative to repo root) -> {line: hits}
Hits = dict[str, dict[int, int]]


def changed_lines(repo: Path, base: str, exts: tuple[str, ...], exclude: re.Pattern | None = None) -> dict[str, set[int]]:
    """Added or modified lines since `base`, including uncommitted work."""
    out = subprocess.run(["git", "-C", str(repo), "diff", "-U0", "--no-color", base, "--"],
                         capture_output=True, text=True, check=False, encoding="utf-8", errors="replace").stdout
    result: dict[str, set[int]] = {}
    current = None
    for line in out.splitlines():
        if line.startswith("+++ "):
            path = line[4:].strip()
            current = path[2:] if path.startswith("b/") else None
            if current and (not current.endswith(exts) or (exclude and exclude.search(current))):
                current = None
        elif line.startswith("@@") and current:
            m = re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", line)
            if m:
                start, n = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
                if n:
                    result.setdefault(current, set()).update(range(start, start + n))
    return result


def _norm(path: str, repo: Path) -> str:
    """Repo-relative with forward slashes on every OS, so it matches git's paths."""
    return repo_rel(path, repo)


def _merge(hits: Hits, path: str, line: int, count: int) -> None:
    d = hits.setdefault(path, {})
    d[line] = d.get(line, 0) + count


def read_lcov(path: Path, repo: Path) -> Hits:
    hits: Hits = {}
    current = None
    for line in path.read_text(errors="replace", encoding="utf-8").splitlines():
        if line.startswith("SF:"):
            current = _norm(line[3:], repo)
        elif line.startswith("DA:") and current:
            num, count = line[3:].split(",")[:2]
            _merge(hits, current, int(num), int(float(count)))
    return hits


def read_jacoco(path: Path, repo: Path, source_roots: list[str]) -> Hits:
    """JaCoCo XML (also produced by Kover). Package/sourcefile names are mapped to
    repo paths by searching the given source roots."""
    hits: Hits = {}
    root = ET.parse(path).getroot()
    for pkg in root.iter("package"):
        for sf in pkg.iter("sourcefile"):
            rel = f"{pkg.get('name')}/{sf.get('name')}"
            target = rel
            for r in source_roots:
                if (repo / r / rel).exists():
                    target = f"{r}/{rel}"
                    break
            for ln in sf.iter("line"):
                covered = int(ln.get("ci", "0"))
                missed = int(ln.get("mi", "0"))
                if covered or missed:
                    _merge(hits, target, int(ln.get("nr")), covered)
    return hits


def read_xccov(path: Path, repo: Path) -> Hits:
    """Output of `xcrun xccov view --archive --json <xcresult>`: {file: [{line, isExecutable, executionCount}]}."""
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    hits: Hits = {}
    for file, lines in data.items():
        rel = _norm(file, repo)
        for entry in lines:
            if entry.get("isExecutable"):
                _merge(hits, rel, int(entry["line"]), int(entry.get("executionCount") or 0))
    return hits


def read_gcov_json(paths: list[Path], repo: Path) -> Hits:
    """gcov --json-format output (.gcov.json.gz), GCC 9+."""
    hits: Hits = {}
    for p in paths:
        raw = gzip.open(p, "rt", encoding="utf-8", errors="replace").read() if p.suffix == ".gz" else p.read_text(encoding="utf-8", errors="replace")
        data = json.loads(raw)
        cwd = data.get("current_working_directory", "")
        for f in data.get("files", []):
            name = f["file"]
            full = name if Path(name).is_absolute() or re.match(r"^[A-Za-z]:[\\/]", name) \
                else cwd.rstrip("/\\") + "/" + name
            rel = _norm(full, repo)
            for ln in f.get("lines", []):
                _merge(hits, rel, int(ln["line_number"]), int(ln.get("count", 0)))
    return hits


def uncovered(changed: dict[str, set[int]], hits: Hits) -> dict[str, list[int]]:
    """Changed executable lines that ran zero times. A changed file the coverage data
    doesn't mention at all is reported whole, since no test touched it."""
    missing: dict[str, list[int]] = {}
    for path, lines in changed.items():
        file_hits = hits.get(path)
        if file_hits is None:
            # match by suffix (tools differ in path roots)
            cands = [k for k in hits if k.endswith("/" + path) or path.endswith("/" + k)]
            file_hits = hits[cands[0]] if len(cands) == 1 else None
        if file_hits is None:
            missing[path] = sorted(lines)
            continue
        bad = sorted(ln for ln in lines if ln in file_hits and file_hits[ln] == 0)
        if bad:
            missing[path] = bad
    return missing


def read_cobertura(path: Path, repo: Path, roots: list[Path] | None = None) -> Hits:
    """Cobertura XML (gcovr --xml, Twister --coverage-formats xml). File names are
    relative to the report's <source> roots; each is resolved against them so paths
    line up with the repo's own."""
    hits: Hits = {}
    root = ET.parse(path).getroot()
    sources = [Path(s.text.strip()) for s in root.iter("source") if s.text and s.text.strip()]
    sources += list(roots or [])
    for cls in root.iter("class"):
        fname = cls.get("filename", "").replace("\\", "/")
        full = Path(fname)
        if not full.is_absolute():
            for s in sources:
                if (s / fname).exists():
                    full = s / fname
                    break
        rel = _norm(str(full), repo)
        for ln in cls.iter("line"):
            _merge(hits, rel, int(ln.get("number")), int(ln.get("hits", "0")))
    return hits
