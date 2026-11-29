# CERBERUS verification

What CERBERUS runs to show that a change works, not just that it avoids known bad
patterns. Static checks are one gate of nine. A change passes only when every gate
that applies to it passes.

Head 3 today proves that each *finding* is reachable by generating and running a
Unity test for it. This spec adds the other half: proving that the *code* does what
it claims, using the project's own tests, coverage, sanitizers and hardware runs.

**Status:** implemented as `python -m cerberus verify` (platforms `zephyr` and `c`).
Usage, configuration and the exact command each gate runs are in `docs/verify.md`.
Gate 3 runs the Head 1 scanner alongside any Opengrep rules.

Testing can't prove that code has no bugs. What CERBERUS can prove is narrower and
checkable: the code builds, every behaviour it claims is exercised by a test that
passed, the tests would have failed if the code were wrong, and none of our past
bugs have come back.

## The gates

| # | Gate | Proves | C / Zephyr | Pass when |
|---|---|---|---|---|
| 1 | Build | It compiles for every board and configuration that ships | `west build` per board in the matrix; `-Werror` on new code | Zero errors; no new warnings |
| 2 | Compiler checks | Types and conversions hold | Zephyr: warnings as errors in gate 1. CMake: `-Wall -Wextra -Wconversion` build | No warnings in changed files |
| 3 | Static rules | No known bad pattern | Head 1 scanner (patterns, MISRA, CERT) and Opengrep rules; `analyze` still adds Heads 2 and 3 | Zero new ERROR findings |
| 4 | Unit tests | Each function does what it claims | ztest on `native_sim`; Head 3 Unity tests for findings | All pass; changed lines covered |
| 5 | Integration tests | Drivers, subsystems and PM work together | Twister scenarios on `native_sim` and emulated buses (I2C/SPI emulators) | All pass |
| 6 | Hardware and feature tests | It works on the real part | Twister on Renode (Apollo330P, Apollo510 models), then on EVBs with `--device-testing` | Every feature in the feature list has a passing run |
| 7 | Runtime safety | No memory errors, undefined behaviour or races | Gates 4 and 5 rerun on `native_sim` with ASan and UBSan (`CONFIG_ASAN`, `CONFIG_UBSAN`); stack and heap canaries on target | Zero reports |
| 8 | Performance and power | It stays within timing, stack and power budgets | `perf:` Twister scenarios that assert their own budgets (timing, `CONFIG_THREAD_ANALYZER` stack use, PM current) | All pass |
| 9 | Regression | Past bugs stay fixed | Every proven bug has a ztest named after it | All pass |

## Proving the tests themselves

- **Coverage on changed lines.** Twister `--coverage` (gcov) on `native_sim`; every
  added or modified line must run in a passing test.
- **Mutation testing.** Mull mutates the C code and reruns the tests; a mutant no test
  catches is a missing test. Changed files only on push, full run nightly.
- **Bug-first rule.** A fix for a proven bug must include a test that fails on the
  commit before the fix and passes on the fix; `python -m cerberus verify-fix <sha>
  --feature <id>` checks it.

## The feature list

Gate 6 needs `docs/features-<project>.md`: one line per feature, each mapped to the
tests that prove it. A feature with no test is reported as unproven, not as passing.

## Running one feature or a group

Every feature can be verified on its own or with others. Each feature has an id and
one or more groups:

| Feature id | Groups | What it proves | Tests |
|---|---|---|---|
| `mspi-xip-read` | `mspi`, `flash` | XIP reads return the programmed data at every supported frequency | `tests/drivers/mspi/flash` |
| `pm-domain-off-resume` | `pm`, `regression` | Children resume correctly after their power domain turns off unexpectedly | `tests/subsys/pm/power_domain` |

```
python -m cerberus verify --feature mspi-xip-read
python -m cerberus verify --group pm
python -m cerberus verify --group mspi --group regression
python -m cerberus verify --all
```

CERBERUS resolves a group to the Twister scenarios listed for its features and runs
them with `twister -s <scenario>` (or `-T <dir>`). A feature or group run goes through
every gate that applies, for those tests and the code they cover; build and compiler
checks still run for the whole target. Plain CMake projects use CTest names the same
way.

## When each gate runs

| Moment | Gates |
|---|---|
| On demand | Any feature or group |
| Every commit (local hook) | 1, 2, 3, unit tests for changed files |
| Every push | 1 to 5, 9, coverage, mutation on changed files; the groups whose code changed |
| Nightly | 6 on Renode, 7, 8, full mutation run |
| Before a release or upstream submission | Everything, plus EVB runs |

## Report

One Markdown report per run, plus the existing SARIF and JSON outputs: a line per
gate (passed, failed, skipped with reason), every failure with `file:line`,
unproven features, uncovered changed lines, and surviving mutants.

## Open question

Should Renode runs (gate 6) happen on every push or nightly? Default: nightly, plus on
push for the groups whose drivers changed.
