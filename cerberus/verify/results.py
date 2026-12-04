"""Per-test outcomes, read from each runner's own output.

Every function returns {test name as the runner reports it: "passed" | "failed"}.
`match` then maps the names a feature list asked for onto those outcomes, so a gate
can tell a test that failed from one that never ran (a typo, a deleted test, a test
filtered out). Neither of those may count as a pass, or as proof of a bug.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

PASSED, FAILED = "passed", "failed"

# CTest: "1/3 Test #2: shelf.sort .......   Passed    0.01 sec"
#        "2/3 Test #3: shelf.null_title ***Failed    0.00 sec"
_CTEST = re.compile(r"Test\s+#\d+:\s+(\S+)\s+\.*\s*(?:\*+)?\s*(Passed|Failed|Not Run|Timeout|Exception"
                    r"|SEGFAULT|Subprocess aborted|Child aborted|Bus error|Illegal|Exit code)", re.M)


def ctest(log: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _CTEST.finditer(log):
        out[m.group(1)] = PASSED if m.group(2) == "Passed" else FAILED
    return out


def junit_dir(paths: list[Path]) -> dict[str, str]:
    """JUnit XML (Gradle, Robolectric): keys 'pkg.Class' and 'pkg.Class.method'."""
    out: dict[str, str] = {}
    for d in paths:
        for xml in Path(d).rglob("TEST-*.xml") if Path(d).exists() else []:
            try:
                root = ET.parse(xml).getroot()
            except ET.ParseError:
                continue
            for tc in root.iter("testcase"):
                cls, name = tc.get("classname", ""), tc.get("name", "").split("(")[0].strip()
                if tc.find("skipped") is not None:
                    continue
                bad = tc.find("failure") is not None or tc.find("error") is not None
                status = FAILED if bad else PASSED
                method = f"{cls}.{name}"
                if out.get(method) != FAILED:
                    out[method] = status
                if out.get(cls) != FAILED:
                    out[cls] = status
    return out


# XCTest:        Test Case '-[LexiTests.ShelfParserTests testParsesTitles]' passed (0.002 seconds).
# Swift Testing: ✔ Test parsesTitles() passed after 0.001 seconds.  /  ✘ Test x() failed after ...
# Serial: Test Case '-[LexiTests.ShelfTests testSort]' passed (0.001 seconds).
# Parallel on a Mac: Test case '-[LexiTests.ShelfTests testSort]' passed on 'My Mac - xctest (1)' (...)
_XCTEST = re.compile(r"Test [Cc]ase '-\[(\w+)\.(\w+) (\w+)\]' (passed|failed)")
# Parallel on simulator clones prints no target:
# Test case 'ShelfTests.testSort()' passed on 'Clone 1 of iPhone 17 - Lexi (54015)' (0.002 seconds)
_XCTEST_PARALLEL = re.compile(r"Test case '(\w+)\.(\w+)\(\)' (passed|failed) on ")
_SWIFT_TESTING = re.compile(r"[✔✘] Test (?:\"[^\"]*\" \()?(\w+)\(\)\)? (passed|failed)")
_SWIFT_SUITE = re.compile(r"[✔✘] Suite (\w+) (passed|failed)")


def xcode(log: str) -> dict[str, str]:
    """Keys 'Target/Class', 'Target/Class/method' (XCTest) and 'Class' (Swift Testing suites)."""
    out: dict[str, str] = {}

    def put(key: str, status: str) -> None:
        if out.get(key) != FAILED:
            out[key] = status
    for target, cls, method, status in _XCTEST.findall(log):
        put(f"{target}/{cls}/{method}", status)
        put(f"{target}/{cls}", status)
        put(target, status)
    for cls, method, status in _XCTEST_PARALLEL.findall(log):
        put(f"{cls}/{method}", status)     # no target in this form; match() drops the target
        put(cls, status)
    for suite, status in _SWIFT_SUITE.findall(log):
        put(suite, status)
    for fn, status in _SWIFT_TESTING.findall(log):
        put(fn, status)
    return out


def twister(outdir: Path) -> dict[str, str]:
    """twister.json: keys are suite names, plus their path and scenario parts."""
    out: dict[str, str] = {}
    for js in Path(outdir).rglob("twister.json") if Path(outdir).exists() else []:
        try:
            data = json.loads(js.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            continue
        for suite in data.get("testsuites", []):
            status = suite.get("status", "")
            if status in ("skipped", "filtered", "not run", "notrun"):
                continue
            result = PASSED if status == "passed" else FAILED
            name = suite.get("name", "").replace("\\", "/")
            for key in {name, name.rsplit("/", 1)[-1], name.rsplit("/", 1)[0]}:
                if key and out.get(key) != FAILED:
                    out[key] = result
    return out


def match(requested: list[str], outcomes: dict[str, str]) -> tuple[dict[str, str], list[str]]:
    """Map requested names to outcomes. Returns ({requested: status}, [never ran])."""
    found: dict[str, str] = {}
    missing: list[str] = []
    for name in requested:
        if name in outcomes:
            found[name] = outcomes[name]
            continue
        tail = name.split("/")[-1]
        untargeted = name.split("/", 1)[1] if name.count("/") >= 2 else ""   # Target/Class/method -> Class/method
        cands = [k for k, v in outcomes.items() if k.endswith("/" + name) or k.endswith("." + name)
                 or (tail and k == tail) or (untargeted and k == untargeted)]
        if cands:
            found[name] = FAILED if any(outcomes[c] == FAILED for c in cands) else PASSED
        else:
            missing.append(name)
    return found, missing
