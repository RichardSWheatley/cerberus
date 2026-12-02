# Input-space exploration (`exp` gate, `cerberus explore`)

Unit tests check the inputs someone thought of. Exploration runs a C function over its
whole input space, records every result, and reports every input that crashes, hangs,
hits undefined behaviour, breaks the function's contract, or sends a state machine
somewhere it can't come back from. It works on plain C and on Zephyr logic that builds
for the host.

```sh
cerberus explore src/shelf.c                       # every function in the file
cerberus explore src/shelf.c shelf_fill_pct --returns='-22, 0..100'
cerberus explore src/shelf.c --base origin/main    # also: every input whose result changed
cerberus verify --changed --gates exp              # the gate: every function in the changed .c files
```

Write `--returns=` with `=`: a contract that starts with `-` would otherwise be read as an option.

## What each input gets

| Parameter type | Values |
|---|---|
| `bool` | false, true |
| enum | every enumerator, max+1, -1 |
| 8-bit integer | all 256 |
| 16-bit integer | all 65,536 when the whole product fits the budget |
| wider integer | MIN, MIN+1, -1, 0, 1, 2, MAX-1, MAX, 255/256/65535/65536 where they fit, every constant in the function body and its neighbours (c-1, c, c+1, -c), 8 seeded random values |
| `float`/`double` | 0, -0, ±1, 0.5, ±MAX, smallest normal, ±inf, NaN, the body's constants |
| `const char *` | NULL, `""`, `"a"`, `"hello world"`, 256 × `A`, `"%s%s%n"` |
| `const T *` | NULL, 64 elements of 0x00, of 0xFF, ascending bytes |
| `T *` (writable) | NULL, 64 zeroed elements; their contents afterwards are part of the result |
| buffer + `len`/`size`/`n`/`count` | the length gets 0, 1, 63, 64 (the buffer holds 64) |
| struct by value | every byte 0x00, 0xFF, 0x7F |
| function pointer | NULL, a stub that records the call |
| a function nothing links in | stubbed; what it returns (0, -1, 1; for a pointer a buffer or NULL) is explored like a parameter, so error paths run |

`__attribute__((nonnull))` removes NULL from the pointers' values.

When every combination fits the budget (default 100,000), every combination runs.
Otherwise every value of every parameter runs once, every pair of edge values runs, and
seeded random combinations fill the rest. Each case runs twice; a different second result
means the function keeps hidden state.

## What it reports

- **Crash** (with the line in your file, even when the fault is inside `strlen`), **hang**
  (per-case time limit, default 5 s), **undefined behaviour** (UBSan) and **silent
  truncation** (`int8_t s = a + b` that wraps; needs clang). Each with the inputs that cause it.
- **Contract**: results outside `returns`.
- **Outputs**: every distinct result and an input that produces it.
- **Hidden state**: inputs whose second call differs.
- **Flow**: the number of distinct paths through the function and branches (line:column)
  that no input reaches. A `?:` between two constants compiles to a branch-free select,
  so both arms count as one path; the outputs table still shows both results.
- **State machine**, for any `S f(S state, E event)` over enums: the transition graph
  (Mermaid), states unreachable from the start, states with no way back home, states that
  every event leaves unchanged, results that aren't states, and forbidden transitions.
- **Behaviour change** with `--base` (or in the gate with `--changed`): the same inputs run
  against the file as it was, and every input whose result changed is listed.

## What fails the gate

Crash, hang, undefined behaviour, truncation, a result outside the contract, an unreachable
or trapping state, a result that isn't a state, a forbidden transition, or a function that
was listed in `[[explore.function]]` and couldn't be built. A crash that only happens on a
NULL input fails too unless `null_ok = true`. Hidden state fails with `pure = true`;
unreached branches fail with `fail_on_dead_code = true`. Behaviour changes are reported,
never failed: a fix is meant to change behaviour.

## Settings

```toml
[explore]
budget = 100000
case_timeout = 5
null_ok = false
pure = false
fail_on_dead_code = false
cflags = ["-Iinclude"]
sources = []                # .c files to link instead of stubbing their functions
compile_commands = ""       # default: the first build*/**/compile_commands.json
exclude = "(^|/)(tests?|unity|ext|vendor|build[^/]*)/"
auto = true                 # false: only the functions listed below

[[explore.function]]
file = "src/shelf.c"
name = "shelf_fill_pct"
returns = "-22, 0..100"

[[explore.function]]
file = "src/screens.c"
name = "next_screen"
state_machine = { initial = "ST_IDLE", home = "ST_IDLE", forbidden = ["ST_SAVED->ST_IDLE"] }
```

For Zephyr code, the `-I`, `-D`, `-isystem` and `-include` flags come from the build's
`compile_commands.json` for that file; target-only flags (`-mcpu`, `--specs`) are left out
because the harness runs on the host. Kernel and driver calls the function makes are
stubbed and their return values explored.

## How it runs

The target file is `#include`d into a generated harness, so `static` functions can be
explored. Two builds are made: one with ASan + UBSan (results and failures come from it)
and one with clang's PC-table coverage and no sanitizers (paths and branches come from it,
so sanitizer handler blocks never read as dead code). Each case's start is written before
it runs, so a crash or hang is pinned to its input and the run resumes at the next case
(at most 300 restarts; any cases left are reported as not run). Clang without its own
sanitizer runtime links against GCC's. On Windows, sanitizers depend on the toolchain and
branch tracking is off.

Reports: `<output>/explore/explore.md` and `explore.json`.

Kotlin/Java and Swift explorers are next.
