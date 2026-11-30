"""Repo-relative paths in one spelling: forward slashes, no drive, no ./ prefix.

git reports changed files as `src/shelf.c` on every OS, so every path a tool prints
(compiler warnings, coverage reports, file:// URIs) is put in that form before it is
compared. On Windows a tool may print `C:\\work\\app\\src\\shelf.c`, `src\\shelf.c`
or `file:///C:/work/app/src/shelf.c`; all three become `src/shelf.c`.

This works on the strings, so Windows spellings are handled (and testable) on any OS.
"""
from __future__ import annotations

import os
import posixpath
import re
from pathlib import Path
from urllib.parse import unquote

_DRIVE = re.compile(r"^[A-Za-z]:/")


def _slashes(p: str) -> str:
    return p.replace("\\", "/")


def _from_uri(p: str) -> str:
    if p.startswith("file://"):
        p = unquote(p[7:])
        if re.match(r"^/[A-Za-z]:[/\\]", p):     # file:///C:/x -> C:/x
            p = p[1:]
    return p


def _roots(root) -> list[str]:
    """The root as given and as resolved (macOS /private/tmp, Windows 8.3 names)."""
    out = []
    for r in (str(root), _try_resolve(str(root))):
        if r:
            r = _slashes(r).rstrip("/")
            if r and r not in out:
                out.append(r)
    return out


def _try_resolve(p: str) -> str:
    try:
        return str(Path(p).resolve())
    except (OSError, RuntimeError):
        return ""


def repo_rel(path: str, root) -> str:
    """`path` relative to the repo root, with forward slashes. A path outside the
    root comes back absolute (with forward slashes), so it never matches a repo file."""
    p = _slashes(_from_uri(path.strip()))
    if "/../" in p or "/./" in p:
        p = posixpath.normpath(p)        # gcov: build/../src/a.c
    candidates = [p]
    if os.path.isabs(p) or _DRIVE.match(p):
        r = _try_resolve(p)
        if r:
            candidates.append(_slashes(r))
    for cand in candidates:
        win = bool(_DRIVE.match(cand))
        for r in _roots(root):
            a, b = (cand.lower(), r.lower()) if win or _DRIVE.match(r) else (cand, r)
            if a.startswith(b + "/"):
                return cand[len(r) + 1:]
    while p.startswith("./"):
        p = p[2:]
    return p
