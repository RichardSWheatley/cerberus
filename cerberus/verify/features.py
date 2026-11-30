"""Feature list: docs/features-<app>.md.

One Markdown table. Required columns: Feature id, Groups, Tests. Optional: What it
proves. Groups are comma-separated. Tests are comma-separated, each optionally
prefixed with its kind:

    unit:      (default) fast tests of one function or type
    integration:  pieces working together
    ui:        end-to-end feature tests (XCUITest, Espresso, Compose)
    hw:        hardware or emulator runs (Twister on Renode or a board)
    perf:      performance tests

Example row:
    | scan-shelf | scan, core | A known shelf photo returns the right titles | ui:LexiUITests/ScanShelfUITests, LexiTests/ShelfParserTests |
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

KINDS = ("unit", "integration", "ui", "hw", "perf")


@dataclass(frozen=True)
class TestRef:
    kind: str
    name: str

    def __str__(self) -> str:
        return f"{self.kind}:{self.name}"


@dataclass
class Feature:
    id: str
    groups: tuple[str, ...]
    proves: str
    tests: tuple[TestRef, ...] = field(default_factory=tuple)


class FeatureError(ValueError):
    pass


def _cells(line: str) -> list[str]:
    return [c.strip().strip("`").strip() for c in line.strip().strip("|").split("|")]


def _split(value: str) -> list[str]:
    return [v.strip().strip("`").strip() for v in re.split(r"[,\n]", value) if v.strip().strip("`").strip()]


def parse_test(raw: str) -> TestRef:
    kind, sep, name = raw.partition(":")
    if sep and kind in KINDS:
        return TestRef(kind, name.strip())
    return TestRef("unit", raw.strip())


def parse(text: str) -> list[Feature]:
    lines = text.splitlines()
    header_idx = None
    for i, line in enumerate(lines):
        if line.lstrip().startswith("|"):
            cols = [c.lower() for c in _cells(line)]
            if "feature id" in cols and "tests" in cols and "groups" in cols:
                header_idx = i
                break
    if header_idx is None:
        raise FeatureError("no table with 'Feature id', 'Groups' and 'Tests' columns")
    cols = [c.lower() for c in _cells(lines[header_idx])]
    i_id, i_groups, i_tests = cols.index("feature id"), cols.index("groups"), cols.index("tests")
    i_proves = cols.index("what it proves") if "what it proves" in cols else None

    features: list[Feature] = []
    seen: set[str] = set()
    for line in lines[header_idx + 2:]:
        if not line.lstrip().startswith("|"):
            break
        cells = _cells(line)
        if len(cells) < len(cols):
            cells += [""] * (len(cols) - len(cells))
        fid = cells[i_id]
        if not fid or fid.lower() == "feature id" or re.fullmatch(r":?-+:?", fid):
            continue        # a repeated header or separator row, not a feature
        if fid in seen:
            raise FeatureError(f"duplicate feature id {fid!r}")
        seen.add(fid)
        features.append(Feature(
            id=fid,
            groups=tuple(_split(cells[i_groups])),
            proves=cells[i_proves] if i_proves is not None else "",
            tests=tuple(parse_test(t) for t in _split(cells[i_tests])),
        ))
    return features


def load(path: Path) -> list[Feature]:
    return parse(path.read_text(encoding="utf-8"))


def select(features: list[Feature], ids=(), groups=(), all_=False) -> list[Feature]:
    """Features matching any requested id or group. Unknown names are an error, so a
    typo never turns into an empty, passing run."""
    if all_:
        return list(features)
    by_id = {f.id: f for f in features}
    known_groups = {g for f in features for g in f.groups}
    bad = [i for i in ids if i not in by_id] + [g for g in groups if g not in known_groups]
    if bad:
        raise FeatureError("unknown feature or group: " + ", ".join(bad))
    chosen = [by_id[i] for i in ids]
    chosen += [f for f in features if set(f.groups) & set(groups) and f not in chosen]
    return chosen


def tests_of(features: list[Feature], kinds=KINDS) -> list[TestRef]:
    out: list[TestRef] = []
    for f in features:
        for t in f.tests:
            if t.kind in kinds and t not in out:
                out.append(t)
    return out


def unproven(features: list[Feature]) -> list[Feature]:
    return [f for f in features if not f.tests]
