# cerberus verify

Runs everything that shows a change works: build, compiler checks, static rules, unit,
integration, UI or hardware tests, sanitizers, performance, regression tests,
changed-line coverage and mutation testing. You pick what to verify by feature, by
group, or all at once. The spec behind it is `docs/verification.md`.

## Quick start

1. Add `cerberus.toml` at the root of the app or firmware repo (examples below).
2. Write `docs/features-<app>.md` (format below).
3. Run:

```
python -m cerberus verify --feature scan-shelf
python -m cerberus verify --group sync
python -m cerberus verify --group core --group regression
python -m cerberus verify --all --strict          # before a release
python -m cerberus verify --changed               # features touched since [project] base
python -m cerberus verify --all --dry-run         # print every command, run nothing
python -m cerberus verify --all --config ~/targets/lexi/cerberus.toml \
    --destination 'platform=iOS Simulator,id=<UDID>'   # toml kept outside the project
python -m cerberus verify-fix <fix-sha> --feature icloud-remove-mid-sync
```

`python -m cerberus.verify` works too, from the cerberus-ios and cerberus-android repos.

Exit status: 0 passed, 1 a gate failed, 2 a usage or config error (including a feature
or group name that doesn't exist, so a typo never becomes an empty passing run).

The report is written to `cerberus-out/verify-report.md`, with one log per gate in
`cerberus-out/logs/`. Failures also print as `file:line: error: [gate N] ...`, so
Xcode, Android Studio and VS Code show them inline.

## The feature list

One Markdown table in `docs/features-<app>.md`:

```
| Feature id | Groups | What it proves | Tests |
|---|---|---|---|
| `scan-shelf` | scan, core | A known shelf photo returns the right titles | ui:LexiUITests/ScanShelfUITests, LexiTests/ShelfParserTests |
| `icloud-remove-mid-sync` | sync, regression | A book deleted in iCloud mid-sync doesn't crash Lexi | integration:LexiTests/SyncRegressionTests |
| `export-csv` | export | The shelf exports to CSV | |
```

- **Groups** are comma-separated. A feature can be in several groups.
- **Tests** are comma-separated, each with an optional kind prefix: `unit:` (the
  default), `integration:`, `ui:`, `hw:` or `perf:`. The kind decides which gate runs
  the test.
- The `regression` group is special: gate 9 runs every regression test on every
  run, whatever you selected, so a past bug can't come back unnoticed.
- A feature with no tests is **unproven**. Selecting it fails gate 0.

What a test name means on each platform:

| Platform | Test name | Example |
|---|---|---|
| iOS | An `-only-testing` id: `Target`, `Target/Class` or `Target/Class/method`; works for XCTest, XCUITest and Swift Testing | `LexiTests/ShelfParserTests` |
| Android | `module:fully.qualified.Class` or `...Class.method`; module optional | `app:com.wheatbit.lexi.ShelfParserTest` |
| C (CMake) | A CTest test name | `shelf.sort` |
| Zephyr | A Twister scenario name or a test directory | `drivers.mspi.flash` or `tests/drivers/mspi/flash` |

CERBERUS resolves groups to exact test ids through this table, rather than through
tags in the test code, so the report can name exactly which feature failed.

## The gates

| Key | Gate | iOS | Android | C (CMake) | Zephyr |
|---|---|---|---|---|---|
| 0 | Feature list | every selected feature has a test | same | same | same |
| 1 | Build | `xcodebuild build`, each configuration | `assemble<Variant>`, `assembleRelease` | CMake Release build | `west build` per board, warnings as errors |
| 2 | Compiler checks | clean build with `SWIFT_STRICT_CONCURRENCY=complete`; warnings in changed files fail | recompile with `--rerun-tasks`, Kotlin and javac warnings in changed files fail; Android Lint if set | `-Wall -Wextra -Wconversion` build; warnings in changed files fail | part of gate 1 |
| 3 | Static rules | Opengrep or Semgrep with `[static] rules` | same, plus detekt if set | same, plus the Head 1 scanner in the original CERBERUS | same |
| 4 | Unit tests | `xcodebuild test -only-testing … -enableCodeCoverage YES` | unit-test task with `--tests` | CTest in a `--coverage` build | Twister on `native_sim` with coverage |
| 5 | Integration tests | same, integration tests | same | same | same |
| cov | Changed-line coverage | `xccov` from the result bundles | Kover or JaCoCo XML | `gcov --json-format` | Twister lcov |
| 6 | UI, feature or hardware tests | XCUITest on each `ui_destinations` entry | instrumented task with the runner `class` argument | `[c] hw_command` | Twister on `emulation_platforms` (Renode) and `--device-testing` |
| 7 | Runtime safety | tests rerun with Thread Sanitizer, then Address and Undefined Behavior Sanitizers | `[android] sanitizer_task` | tests rerun with ASan and UBSan (and TSan if set) | Twister `--enable-asan --enable-ubsan` |
| 8 | Performance | `perf:` tests in Release; Xcode enforces the baselines | `benchmark_task`, medians compared with a saved baseline | `perf:` tests in the Release build | `perf:` scenarios |
| 9 | Regression | every regression-group test | same | same | same |
| mut | Mutation testing | Muter if `[ios] muter = true` | `pitest_task` | Mull if `mull_test_binary` is set | not yet |
| exp | Input-space exploration ([explore.md](explore.md)) | not yet | not yet | every function in changed `.c` files | every function in changed `.c` files (host build) |

Gate 1 failing stops the run, since nothing after it can mean anything.

A gate whose tool isn't installed, or that has nothing selected, is **skipped with
the reason**, never passed. With `--strict`, a required gate that can't run counts as
failed. Use that before App Store or Play submission.

Use `--gates 1,4,cov` to run only some gates, and `--skip 6,8` to leave some out.

## Changed lines

`[project] base` (default `origin/main`) sets what "changed" means: every line added
or modified since that commit, uncommitted work included. Changed lines decide three
things:

- **Coverage:** every changed executable line must run in a passing test.
- **Compiler warnings:** only warnings in changed files fail gate 2 (all files with `--all`).
- **Static rules:** only changed files are scanned (all files with `--all`, or when
  nothing changed).

## Bug-first check

```
python -m cerberus verify-fix <fix-sha> --feature <id>
```

This checks out the commit before the fix and adds the fix's test files, plus the
build files that register them (`CMakeLists.txt`, `build.gradle`, `project.pbxproj`,
`testcase.yaml`). It runs the feature's tests there, where they must fail, and then
on the fix, where they must pass. It reports one of:

- **met:** the tests fail before the fix and pass after it.
- **NOT met:** the tests pass on the buggy code, so they don't catch the bug.
- **NOT proven:** the pre-fix code doesn't build with the fix's tests; see the log.

## cerberus.toml

A toml passed with `--config` can live outside the project, so nothing of CERBERUS goes into the app's repo. A relative `[project] features` is then read from beside that toml, and `~/` paths in `output`, `derived_data` and `build_dir` expand to the home folder.

### iOS

```toml
[project]
platform = "ios"
features = "docs/features-lexi.md"
base = "origin/main"

[ios]
project = "Lexi.xcodeproj"            # or workspace = "Lexi.xcworkspace"
scheme = "Lexi"
destination = "platform=iOS Simulator,name=iPhone 17"
ui_destinations = ["platform=iOS Simulator,name=iPhone 17", "platform=iOS Simulator,name=iPad Pro 13-inch (M5)"]
configurations = ["Debug", "Release"]
strict_concurrency = true
muter = false
build_destination = "generic/platform=iOS"   # gates 1 and 2 only; default is destination
build_settings = ["CODE_SIGNING_ALLOWED=NO"] # extra NAME=value for gates 1 and 2

[static]
rules = ["cerberus-rules/swift"]
```

### Android

```toml
[project]
platform = "android"
features = "docs/features-lexi.md"

[android]
module = "app"
variant = "Debug"
lint_task = ":app:lintDebug"
detekt_task = ":app:detekt"
coverage_task = ":app:koverXmlReportDebug"
coverage_xml = "app/build/reports/kover/reportDebug.xml"
source_roots = ["src/main/java", "src/main/kotlin"]
sanitizer_task = ":app:connectedDebugAndroidTest"    # with StrictMode penaltyDeath in debug
benchmark_task = ":benchmark:connectedBenchmarkAndroidTest"
benchmark_json = "benchmark/build/outputs/connected_android_test_additional_output/benchmark-data.json"
benchmark_baseline = "docs/benchmark-baseline.json"
pitest_task = ":app:pitestDebug"

[static]
rules = ["cerberus-rules/kotlin"]
```

Defaults: build `:app:assembleDebug` and `:app:assembleRelease`, compile
`:app:compileDebugKotlin`, unit tests `:app:testDebugUnitTest`, UI tests
`:app:connectedDebugAndroidTest`. Override with `build_tasks`, `compile_tasks`,
`unit_task` and `instrumented_task`.

### C with CMake

```toml
[project]
platform = "c"
features = "docs/features-firmware.md"

[c]
source_dir = "."
cmake_args = ["-DBUILD_TESTING=ON"]
sanitizers = "address,undefined"
tsan = false
```

### Zephyr

```toml
[project]
platform = "zephyr"
features = "docs/features-apollo.md"

[zephyr]
zephyr_base = "../zephyr"              # or set ZEPHYR_BASE
app = "app"
boards = ["apollo510_evb", "apollo330p_evb"]
emulation_platforms = ["apollo510_renode"]
hardware_map = "hardware-map.yml"
```

## Tools each platform needs

| Platform | Needs |
|---|---|
| iOS | Xcode (xcodebuild, xcrun); Semgrep or Opengrep for gate 3; Muter for mutation |
| Android | The Gradle wrapper and Android SDK; adb and a device or emulator for UI tests; Kover or JaCoCo for coverage |
| C | CMake, CTest, GCC or Clang, gcov |
| Zephyr | west, Twister, the Zephyr SDK; Renode for emulation; boards for device runs |

Python 3.9 or later runs CERBERUS itself. On 3.9 and 3.10, `cerberus verify` also needs `pip install tomli` to read `cerberus.toml` (3.11 has it built in).

### Windows

`cerberus verify` runs from PowerShell, cmd or Git Bash. It needs no POSIX shell: files are removed and collected by Python, `./gradlew` becomes `gradlew.bat`, and Twister is run with Python. A test list too long for one command (cmd.exe stops at 8191 characters) is split into several runs, and every run's results are checked. Paths from compilers and coverage tools (`C:\app\src\a.c`, `src\a.c`, `file:///C:/app/src/a.c`) are compared in git's form (`src/a.c`), so warnings and changed-line coverage match on Windows the same as elsewhere.

## How it's tested

`tests/test_verify.py` builds and runs two real projects:

- **C demo** (`tests/fixtures/c_demo`): plants one bug per gate (a logic bug, a
  warning, a heap overflow that only the sanitizers see, and an untested branch) and
  checks that the right gate fails. It also checks the bug-first rule both ways.
- **Gradle demo** (`tests/fixtures/jvm_demo`): checks selection by group, a failing
  test named in the output, and changed-line coverage through JaCoCo. Run
  `tests/fixtures/jvm_demo/fetch-libs.sh` once first to download its four jars.

The iOS tests check the exact xcodebuild commands, because Xcode only runs on macOS.

```
python -m pip install -r requirements-test.txt
python -m pytest tests
```


### Property and mutation tests

Hypothesis generates repeatable cases for report parsing and gate execution in
`tests/test_verify_properties.py`. The regular self-test job runs these cases.
The Linux mutation job uses those tests against changes to `results.py` and
`engine.py` and records surviving mutants in the job summary. Survivors are
tracked as test gaps without enforcing a minimum score.

```sh
python -m pip install -r requirements-test.txt mutmut==3.10.0
python -m pytest tests/test_verify_properties.py
mutmut run --max-children 2
mutmut results
```
