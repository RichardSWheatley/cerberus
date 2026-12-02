"""Explore a C function over its whole input space.

For each parameter the input domain comes from its type and from the function itself:

  bool            false, true
  enum            every enumerator, plus max+1 and -1 (out of range)
  8-bit ints      every value
  wider ints      min, min+1, -1, 0, 1, 2, max-1, max, every constant in the function
                  body and its neighbours (c-1, c, c+1), and seeded random values
  float/double    0, -0, +-1, 0.5, the body's constants, +-max, smallest normal, +-inf, NaN
  const char *    NULL, "", "a", "hello world", 256 x 'A', "%s%s%n"
  T * (const)     NULL, a 64-element buffer filled with 0x00, 0xFF and ascending bytes
  T * (writable)  NULL, a zeroed 64-element buffer (its contents after the call are output)
  ptr + length    a pointer followed by len/size/n/count gets lengths 0, 1, 63, 64
  struct by value all bytes 0x00, 0xFF, 0x7F
  function ptr    NULL, a stub that records it was called

When the product of the domains fits the case budget every combination runs;
otherwise every value of every parameter runs once (others at a typical value),
every pair of edge values runs (pairwise), and seeded random combinations fill the
rest. Each case runs twice in a fresh harness state; a different second result
means the function depends on hidden state.

The harness is built with clang (ASan + UBSan, and -fsanitize-coverage with a PC
table so every branch can be mapped to a source line). The target file is
#included, so static functions can be explored too. Calls to functions that aren't
linked in are replaced by stubs that return 0 and are recorded as part of the
output ("calls=..."). Every case's start is printed before it runs, so a crash, an
abort or a hang is pinned to its input and the run restarts after it.

Report: every crash, hang, sanitizer report and contract breach with the input that
caused it; the full input -> output table; distinct outputs; inputs whose output
differs on a second call; branches no input reaches (source lines); the number of
distinct paths; for a state machine (enum, enum) -> enum, the transition graph with
unreachable states, dead ends and out-of-range results; and, given the code before a
change, every input whose output changed.
"""
from __future__ import annotations

import hashlib
import itertools
import json
import os
import queue
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

BUF = 64                    # elements in every buffer handed to the function
CASE_BUDGET = 100_000       # default cap on cases per function
LEN_NAMES = re.compile(r"(?i)^(len|length|size|sz|n|num|count|cnt|cap|capacity|bufsize|buf_size|buflen|buf_len|.*_len|.*_size|.*_count)$")


# ---------------------------------------------------------------- types

@dataclass
class Param:
    name: str
    ctype: str                  # as written (cast target), qualifiers kept for pointers
    kind: str                   # bool int float enum cstr ptr_in ptr_out funcptr value
    bits: int = 0
    signed: bool = True
    enum: list[str] = field(default_factory=list)
    elem: str = ""              # pointee type for pointers
    paired_len: int = -1        # index of the length parameter for a buffer
    nonnull: bool = False       # declared nonnull: NULL isn't a legal input
    is_len_for: int = -1        # index of the buffer this length belongs to


@dataclass
class Signature:
    name: str
    ret: str
    ret_kind: str
    ret_enum: list[str]
    params: list[Param]
    literals: list[float]       # numeric constants used in the body
    line: int = 0
    externs: dict = field(default_factory=dict)     # declared, not defined here: name -> "int"|"ptr"|"void"|"float"


_INTS = {
    "_Bool": (1, False), "bool": (1, False),
    "char": (8, True), "signed char": (8, True), "unsigned char": (8, False),
    "short": (16, True), "unsigned short": (16, False),
    "int": (32, True), "unsigned int": (32, False),
    "long": (32 if os.name == "nt" else 64, True), "unsigned long": (32 if os.name == "nt" else 64, False),
    "long long": (64, True), "unsigned long long": (64, False),
    "__int128": (0, True), "unsigned __int128": (0, False),
}
_FLOATS = {"float", "double", "long double"}


def _strip(t: str) -> str:
    return re.sub(r"\b(const|volatile|restrict|__restrict)\b", "", t).replace("  ", " ").strip()


def clang_ast(path: Path, cflags: list[str], compiler: str = "clang") -> dict:
    p = subprocess.run([compiler, "-Xclang", "-ast-dump=json", "-fsyntax-only", "-w", *cflags, str(path)],
                       capture_output=True)
    if p.returncode != 0 and not p.stdout:
        raise RuntimeError(f"clang couldn't parse {path}: {p.stderr.decode('utf-8', 'replace')[-800:]}")
    return json.loads(p.stdout.decode("utf-8", "replace"))


def _walk(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            if isinstance(v, (dict, list)):
                yield from _walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v)


def parse(path: Path, func: str, cflags: list[str] | None = None) -> Signature:
    """The function's signature, enum constants and body literals, from clang's AST."""
    ast = clang_ast(path, cflags or [])
    by_id: dict[str, dict] = {}
    for n in _walk(ast):            # references ({id, kind, name}) mustn't replace the declaration
        if "id" in n and "kind" in n:
            old = by_id.get(n["id"])
            if old is None or (len(n) > len(old)):
                by_id[n["id"]] = n
    enums_by_name: dict[str, list[str]] = {}
    for n in by_id.values():
        if n["kind"] == "EnumDecl":
            consts = [c["name"] for c in n.get("inner", []) if c.get("kind") == "EnumConstantDecl"]
            if n.get("name"):
                enums_by_name["enum " + n["name"]] = consts
            n["_consts"] = consts
    for n in by_id.values():            # typedef enum {...} name_t;
        if n["kind"] == "TypedefDecl":
            for sub in _walk(n.get("inner", [])):
                ref = sub.get("decl") or sub.get("ownedTagDecl")
                if isinstance(ref, dict) and ref.get("kind") == "EnumDecl" and ref.get("id") in by_id:
                    enums_by_name[n["name"]] = by_id[ref["id"]]["_consts"]
                    break
    typedefs = {n["name"]: n.get("type", {}).get("qualType", "") for n in by_id.values() if n["kind"] == "TypedefDecl" and n.get("name")}

    defs = [n for n in ast.get("inner", []) if n.get("kind") == "FunctionDecl" and n.get("name") == func]
    if not defs:
        raise LookupError(f"no function {func}() in {path}")
    fn = next((d for d in defs if any(i.get("kind") == "CompoundStmt" for i in d.get("inner", []))), defs[0])
    nonnull = any(a.get("kind") == "NonNullAttr" for d in defs for a in d.get("inner", []))
    ret = fn["type"]["qualType"].split("(", 1)[0].strip()

    def resolve(t: str, depth=0) -> str:
        t = _strip(t)
        if t in typedefs and depth < 10 and t not in enums_by_name:
            return resolve(typedefs[t], depth + 1)
        return t

    def classify(name: str, qual: str, desugared: str) -> Param:
        q = _strip(qual)
        base = resolve(desugared or qual)
        if "(*)" in qual or "(*)" in base:
            return Param(name, qual, "funcptr")
        for cand in (q, base, resolve(q)):
            if cand in enums_by_name:
                return Param(name, qual, "enum", enum=enums_by_name[cand])
        if base.endswith("*"):
            pointee = base[:-1].strip()
            is_const = bool(re.search(r"\bconst\b", qual.split("*")[0])) or bool(re.search(r"\bconst\b", (desugared or "").split("*")[0]))
            pointee_plain = resolve(pointee)
            if pointee_plain in ("char", "signed char", "unsigned char") and is_const and pointee_plain == "char":
                return Param(name, qual, "cstr", elem="char")
            elem = "unsigned char" if pointee_plain == "void" else _strip(qual.rsplit("*", 1)[0]) or pointee
            if pointee_plain == "void":
                elem = "unsigned char"
            return Param(name, qual, "ptr_in" if is_const else "ptr_out", elem=elem)
        if base in _INTS:
            bits, signed = _INTS[base]
            if bits == 1:
                return Param(name, qual, "bool", bits=1, signed=False)
            return Param(name, qual, "int", bits=bits, signed=signed)
        if base in _FLOATS:
            return Param(name, qual, "float")
        return Param(name, qual, "value")

    params = []
    for p in fn.get("inner", []):
        if p.get("kind") == "ParmVarDecl":
            t = p["type"]
            params.append(classify(p.get("name") or f"arg{len(params)}", t.get("qualType", ""),
                                   t.get("desugaredQualType", "")))
    for i, p in enumerate(params):        # buffer + length pairs
        if p.kind == "int" and LEN_NAMES.match(p.name) and i > 0 and params[i - 1].kind in ("ptr_in", "ptr_out", "cstr"):
            p.is_len_for = i - 1
            params[i - 1].paired_len = i
    lits = []
    body = [i for i in fn.get("inner", []) if i.get("kind") == "CompoundStmt"]
    for n in _walk(body):
        if n.get("kind") == "IntegerLiteral":
            try:
                lits.append(int(n["value"]))
            except (KeyError, ValueError):
                pass
        elif n.get("kind") == "FloatingLiteral":
            try:
                lits.append(float(n["value"]))
            except (KeyError, ValueError):
                pass
    rk = classify("<ret>", ret, fn["type"].get("desugaredQualType", "").split("(", 1)[0].strip())
    ret_kind = "void" if _strip(ret) == "void" else rk.kind
    externs = {}
    for n in ast.get("inner", []):
        if n.get("kind") == "FunctionDecl" and n.get("name") and not any(
                i.get("kind") == "CompoundStmt" for i in n.get("inner", [])):
            rt = n.get("type", {}).get("qualType", "").split("(", 1)[0].strip()
            r = resolve(_strip(rt))
            externs[n["name"]] = "void" if r == "void" else "ptr" if r.endswith("*") else \
                "float" if r in _FLOATS else "int"
    if nonnull:                 # __attribute__((nonnull)): callers may not pass NULL, so don't
        for p in params:
            if p.kind in ("cstr", "ptr_in", "ptr_out"):
                p.nonnull = True
    return Signature(func, ret, ret_kind, rk.enum, params, sorted(set(lits)), fn.get("loc", {}).get("line", 0),
                     externs)


# ---------------------------------------------------------------- domains

@dataclass
class Value:
    expr: str           # C expression, or a variant tag for pointers/values
    label: str
    edge: bool = True   # boundary/special value (used for pairwise)


def _ilit(v: int) -> str:
    if v == -2 ** 63:
        return "(-9223372036854775807LL-1)"
    return f"({v}LL)" if v < 0 else f"{v}ULL"


def _int_domain(p: Param, lits: list[float], rng: random.Random, n_random: int, full_small: bool) -> list[Value]:
    b, s = p.bits or 64, p.signed
    lo, hi = (-(2 ** (b - 1)), 2 ** (b - 1) - 1) if s else (0, 2 ** b - 1)
    cast = _strip(p.ctype)
    if p.is_len_for >= 0:                        # length of a real 64-element buffer
        return [Value(f"(({cast}){n})", f"{n}") for n in (0, 1, BUF - 1, BUF)]
    if b <= 8 or (full_small and b <= 16):
        return [Value(f"(({cast}){_ilit(v)})", str(v), v in (lo, lo + 1, -1, 0, 1, hi - 1, hi)) for v in range(lo, hi + 1)]
    named = {lo: "MIN", hi: "MAX"}
    vals: dict[int, str] = {}
    for v in (lo, lo + 1, -1, 0, 1, 2, hi - 1, hi, 255, 256, 65535, 65536, 2 ** 31 - 1, 2 ** 31, 2 ** 32 - 1):
        if lo <= v <= hi:
            vals.setdefault(v, named.get(v, str(v)))
    for c in lits:
        if isinstance(c, int) or float(c).is_integer():
            c = int(c)
            for v in (c - 1, c, c + 1, -c):
                if lo <= v <= hi:
                    vals.setdefault(v, f"{v} (near {c} in the code)" if v != c else f"{v} (in the code)")
    out = [Value(f"(({cast}){_ilit(v)})", lab) for v, lab in sorted(vals.items())]
    for _ in range(n_random):
        v = rng.randint(lo, hi)
        if v not in vals:
            vals[v] = str(v)
            out.append(Value(f"(({cast}){_ilit(v)})", f"{v} (random)", edge=False))
    return out


def _float_domain(p: Param, lits: list[float]) -> list[Value]:
    t = _strip(p.ctype)
    big, tiny = ("FLT_MAX", "FLT_MIN") if t == "float" else ("DBL_MAX", "DBL_MIN")
    vals = [("0.0", "0"), ("-0.0", "-0"), ("1.0", "1"), ("-1.0", "-1"), ("0.5", "0.5"),
            (big, "MAX"), (f"-{big}", "-MAX"), (tiny, "smallest normal"),
            ("INFINITY", "+inf"), ("-INFINITY", "-inf"), ("NAN", "NaN")]
    for c in lits:
        vals.append((repr(float(c)), f"{c} (in the code)"))
    seen, out = set(), []
    for e, lab in vals:
        if e not in seen:
            seen.add(e)
            out.append(Value(f"(({t})({e}))", lab))
    return out


def domain(sig: Signature, budget: int = CASE_BUDGET, seed: int = 1) -> list[list[Value]]:
    rng = random.Random(seed)
    doms: list[list[Value]] = []
    for p in sig.params:
        if p.kind == "bool":
            d = [Value("0", "false"), Value("1", "true")]
        elif p.kind == "enum":
            mx = p.enum[0] if p.enum else "0"
            for c in p.enum[1:]:
                mx = f"(({c}) > ({mx}) ? ({c}) : ({mx}))"
            d = [Value(f"(({_strip(p.ctype)}){c})", c) for c in p.enum]
            d += [Value(f"(({_strip(p.ctype)})({mx} + 1))", "out of range (max+1)"),
                  Value(f"(({_strip(p.ctype)})-1)", "out of range (-1)")]
        elif p.kind == "int":
            d = _int_domain(p, sig.literals, rng, n_random=8, full_small=False)
        elif p.kind == "float":
            d = _float_domain(p, sig.literals)
        elif p.kind == "cstr":
            d = [Value("NULL", "NULL"), Value('""', '""'), Value('"a"', '"a"'), Value('"hello world"', '"hello world"'),
                 Value("CERB_LONG_STR", "256 x 'A'"), Value('"%s%s%n"', '"%s%s%n"')]
        elif p.kind == "ptr_in":
            d = [Value("NULL", "NULL"), Value("ZERO", f"{BUF} zero bytes"), Value("FF", f"{BUF} x 0xFF"),
                 Value("ASC", "ascending bytes")]
        elif p.kind == "ptr_out":
            d = [Value("NULL", "NULL"), Value("ZERO", f"writable buffer of {BUF}")]
        elif p.kind == "funcptr":
            d = [Value("NULL", "NULL"), Value("STUB", "stub callback")]
        elif p.kind == "stub_int":
            d = [Value("0", "0"), Value("-1", "-1"), Value("1", "1")]
        elif p.kind == "stub_float":
            d = [Value("0.0", "0"), Value("-1.0", "-1"), Value("NAN", "NaN")]
        elif p.kind == "stub_ptr":
            d = [Value("1", "a zeroed buffer"), Value("0", "NULL")]
        else:
            d = [Value("ZERO", "all 0x00"), Value("FF", "all 0xFF"), Value("7F", "all 0x7F")]
        if p.nonnull:
            d = [v for v in d if v.expr != "NULL"]
        doms.append(d)
    # 16-bit ints go exhaustive when the whole product still fits
    total = 1
    for d in doms:
        total *= len(d)
    for i, p in enumerate(sig.params):
        if p.kind == "int" and p.bits == 16 and p.is_len_for < 0:
            full = _int_domain(p, sig.literals, rng, 0, full_small=True)
            if total // len(doms[i]) * len(full) <= budget:
                total = total // len(doms[i]) * len(full)
                doms[i] = full
    return doms


def cases(doms: list[list[Value]], budget: int = CASE_BUDGET, seed: int = 2) -> tuple[list[tuple[int, ...]] | None, int, str]:
    """(explicit case list or None for the full product, count, how it was chosen)."""
    total = 1
    for d in doms:
        total *= max(1, len(d))
    if total <= budget:
        return None, total, f"every combination ({total})"
    rng = random.Random(seed)
    typical = [next((k for k, v in enumerate(d) if v.label not in ("NULL",) and not v.label.startswith("out of")), 0)
               for d in doms]
    chosen: dict[tuple[int, ...], None] = {}
    for i, d in enumerate(doms):                          # every value of every parameter
        for k in range(len(d)):
            t = list(typical)
            t[i] = k
            chosen[tuple(t)] = None
    edges = [[k for k, v in enumerate(d) if v.edge][:24] or [0] for d in doms]
    for i, j in itertools.combinations(range(len(doms)), 2):    # every pair of edge values
        for a in edges[i]:
            for b in edges[j]:
                t = list(typical)
                t[i], t[j] = a, b
                chosen[tuple(t)] = None
                if len(chosen) >= budget:
                    break
    while len(chosen) < budget and len(chosen) < total:
        chosen[tuple(rng.randrange(len(d)) for d in doms)] = None
    lst = list(chosen)[:budget]
    return lst, len(lst), f"{len(lst)} of {total} combinations: every value of each input, every pair of edge values, random fill"


def labels(doms: list[list[Value]], explicit, i: int) -> list[str]:
    if explicit is not None:
        idx = explicit[i]
    else:
        idx, r = [], i
        for d in reversed(doms):
            idx.append(r % len(d))
            r //= len(d)
        idx = list(reversed(idx))
    return [doms[p][k].label for p, k in enumerate(idx)]


# ---------------------------------------------------------------- harness

_RT = r'''
#define _GNU_SOURCE 1
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef CERB_DLADDR
#include <dlfcn.h>
#endif
static uint32_t cerb_n_guards;
static unsigned char *cerb_hit;
static const uintptr_t *cerb_pcs_beg, *cerb_pcs_end;
void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {
    if (start == stop || *start) return;
    for (uint32_t *x = start; x < stop; x++) *x = ++cerb_n_guards;
    cerb_hit = calloc(cerb_n_guards / 8 + 2, 1);
}
void __sanitizer_cov_trace_pc_guard(uint32_t *g) { if (*g && cerb_hit) cerb_hit[*g >> 3] |= (unsigned char)(1u << (*g & 7)); }
void __sanitizer_cov_pcs_init(const uintptr_t *beg, const uintptr_t *end) { cerb_pcs_beg = beg; cerb_pcs_end = end; }
static char cerb_out[8192]; static size_t cerb_len;
void cerb_put(const char *fmt, ...);
#include <stdarg.h>
void cerb_put(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(cerb_out + cerb_len, sizeof cerb_out - cerb_len, fmt, ap);
    va_end(ap);
    if (n > 0) cerb_len += (size_t)n < sizeof cerb_out - cerb_len ? (size_t)n : sizeof cerb_out - cerb_len - 1;
}
void cerb_hex(const char *name, const void *p, size_t n) {
    const unsigned char *b = p;
    cerb_put(";%s=", name);
    if (!p) { cerb_put("NULL"); return; }
    for (size_t i = 0; i < n; i++) cerb_put("%02x", b[i]);
}
void cerb_str(const char *name, const char *s) {
    cerb_put(";%s=", name);
    if (!s) { cerb_put("NULL"); return; }
    cerb_put("\"");
    for (int i = 0; s[i] && i < 64; i++) cerb_put((s[i] >= 32 && s[i] < 127 && s[i] != '"' && s[i] != '\\') ? "%c" : "\\x%02x", (unsigned char)s[i]);
    cerb_put("\"");
}
static char cerb_calls[1024]; static size_t cerb_calls_len;
void cerb_stub_hit(const char *name) {
    if (cerb_calls_len + strlen(name) + 2 < sizeof cerb_calls) {
        if (cerb_calls_len) cerb_calls[cerb_calls_len++] = ',';
        strcpy(cerb_calls + cerb_calls_len, name); cerb_calls_len += strlen(name);
    }
}
long cerb_ncases(void);
void cerb_run_case(long i);
int main(int argc, char **argv) {
    long start = argc > 1 ? atol(argv[1]) : 0, n = cerb_ncases();
    setvbuf(stderr, NULL, _IONBF, 0);
    if (start == 0 && cerb_pcs_beg) {
        fprintf(stderr, "@G %u\n", cerb_n_guards);
        for (const uintptr_t *p = cerb_pcs_beg; p < cerb_pcs_end; p += 2) {
            uintptr_t pc = p[0], base = 0;
#ifdef CERB_DLADDR
            Dl_info info; if (dladdr((void *)pc, &info)) base = (uintptr_t)info.dli_fbase;
#endif
            fprintf(stderr, "@PC %lx\n", (unsigned long)(pc - base));
        }
    }
    static char first[8192]; static unsigned char hit0[1 << 16];
    for (long i = start; i < n; i++) {
        fprintf(stderr, "@S %ld\n", i);
        size_t hb = cerb_n_guards / 8 + 2;
        if (cerb_hit) memset(cerb_hit, 0, hb);
        cerb_len = 0; cerb_out[0] = 0; cerb_calls_len = 0; cerb_calls[0] = 0;
        cerb_run_case(i);
        if (cerb_calls_len) cerb_put(";calls=%s", cerb_calls);
        memcpy(first, cerb_out, cerb_len + 1);
        if (cerb_hit && hb <= sizeof hit0) memcpy(hit0, cerb_hit, hb);
        cerb_len = 0; cerb_out[0] = 0; cerb_calls_len = 0; cerb_calls[0] = 0;
        cerb_run_case(i);
        if (cerb_calls_len) cerb_put(";calls=%s", cerb_calls);
        fprintf(stderr, "@R %ld %s\n", i, first);
        if (cerb_hit && hb <= sizeof hit0) {
            fprintf(stderr, "@H %ld ", i);
            for (size_t k = 0; k < hb; k++) fprintf(stderr, "%02x", hit0[k]);
            fprintf(stderr, "\n");
        }
        if (strcmp(first, cerb_out) != 0) fprintf(stderr, "@D %ld %s\n", i, cerb_out);
    }
    fprintf(stderr, "@END\n");
    return 0;
}
'''


def _print_value(kind: str, ctype: str, enum: list[str], expr: str, name: str) -> list[str]:
    t = _strip(ctype)
    if kind in ("int", "bool"):
        return [f'cerb_put(";{name}=%lld", (long long)({expr}));']
    if kind == "enum":
        lines = [f"switch ((long long)({expr})) {{"]
        for c in enum:
            lines.append(f'case {c}: cerb_put(";{name}={c}"); break;')
        lines.append(f'default: cerb_put(";{name}=%lld (not an enumerator)", (long long)({expr})); break; }}')
        return lines
    if kind == "float":
        return [f'cerb_put(";{name}=%.17g", (double)({expr}));']
    if kind == "cstr" or (kind in ("ptr_in", "ptr_out") and t.replace("const", "").strip().startswith("char")):
        return [f"cerb_str(\"{name}\", (const char *)({expr}));"]
    if kind in ("ptr_in", "ptr_out", "funcptr"):
        return [f'cerb_put(";{name}=%s", ({expr}) ? "ptr" : "NULL");']
    return [f'cerb_hex("{name}", &({expr}), sizeof({expr}));']


def _stub_var(prm: Param) -> str:
    return "cerb_sr_" + prm.elem


def _stub_source(stubs: list[str], kinds: dict) -> str:
    """Stubs for functions nothing links in. Those the function under test may call
    return a value the exploration chooses per case (cerb_sr_<name>); the rest return 0."""
    out = ["void cerb_stub_hit(const char *);"]
    for s in stubs:
        k = kinds.get(s, "")
        if k == "ptr":
            out.append(f"extern void *cerb_sr_{s}; void *{s}() {{ cerb_stub_hit(\"{s}\"); return cerb_sr_{s}; }}")
        elif k == "float":
            out.append(f"extern double cerb_sr_{s}; double {s}() {{ cerb_stub_hit(\"{s}\"); return cerb_sr_{s}; }}")
        elif k == "int":
            out.append(f"extern long cerb_sr_{s}; long {s}() {{ cerb_stub_hit(\"{s}\"); return cerb_sr_{s}; }}")
        else:
            out.append(f"long {s}() {{ cerb_stub_hit(\"{s}\"); return 0; }}")
    return "\n".join(out) + "\n"


def harness_source(target: Path, sig: Signature, doms: list[list[Value]], explicit) -> str:
    L = ["#include <stdint.h>", "#include <stdio.h>", "#include <stdlib.h>", "#include <string.h>",
         "#include <math.h>", "#include <float.h>", "#include <stdbool.h>",
         "void cerb_put(const char *fmt, ...); void cerb_hex(const char *, const void *, size_t);",
         "void cerb_str(const char *, const char *); void cerb_stub_hit(const char *);",
         f'#include "{target.as_posix()}"',
         "#define CERB_LONG_STR \"" + "A" * 256 + "\"",
         "static long cerb_stub_cb() { cerb_stub_hit(\"<callback>\"); return 0; }"]
    for prm in sig.params:
        if prm.kind.startswith("stub_"):
            ct = {"stub_ptr": "void *", "stub_float": "double"}.get(prm.kind, "long")
            L.append(f"{ct} {_stub_var(prm)};")
    for p, (prm, d) in enumerate(zip(sig.params, doms)):
        t = _strip(prm.ctype)
        if prm.kind in ("bool", "int", "enum", "float"):
            vt = t if prm.kind != "bool" else "int"
            L.append(f"static const {vt} cerb_v{p}[] = {{ {', '.join(v.expr for v in d)} }};")
    if explicit is not None:
        n = len(sig.params) or 1
        flat = ",".join(str(k) for tup in explicit for k in (tup or (0,)))
        L.append(f"static const unsigned short cerb_cases[] = {{ {flat} }};")
        L.append(f"long cerb_ncases(void) {{ return {len(explicit)}; }}")
    else:
        total = 1
        for d in doms:
            total *= len(d)
        L.append(f"long cerb_ncases(void) {{ return {total}; }}")
    L.append("void cerb_run_case(long i) {")
    L.append(f"    long idx[{max(1, len(doms))}];")
    if explicit is not None:
        n = len(sig.params) or 1
        L.append(f"    for (int k = 0; k < {n}; k++) idx[k] = cerb_cases[i * {n} + k];")
    else:
        L.append("    long r = i;")
        for p in reversed(range(len(doms))):
            L.append(f"    idx[{p}] = r % {len(doms[p])}; r /= {len(doms[p])};")
    args, after, frees = [], [], []
    for p, prm in enumerate(sig.params):
        t = _strip(prm.ctype)
        a = f"a{p}"
        if prm.kind.startswith("stub_"):
            vals = ", ".join(v.expr for v in doms[p])
            sym = _stub_var(prm)
            if prm.kind == "stub_ptr":
                L.append(f"    static long {a}_v[] = {{ {vals} }}; static unsigned char {a}_buf[{BUF} * 8];")
                L.append(f"    memset({a}_buf, 0, sizeof {a}_buf); {sym} = {a}_v[idx[{p}]] ? (void *){a}_buf : NULL;")
            else:
                ct = "double" if prm.kind == "stub_float" else "long"
                L.append(f"    static const {ct} {a}_v[] = {{ {vals} }}; {sym} = {a}_v[idx[{p}]];")
            continue
        if prm.kind in ("bool", "int", "enum", "float"):
            L.append(f"    {prm.ctype.replace('const ', '')} {a} = ({t})cerb_v{p}[idx[{p}]];")
        elif prm.kind == "cstr":
            L.append(f"    const char *{a}_v[] = {{ {', '.join(v.expr for v in doms[p])} }};")
            L.append(f"    char *{a} = NULL; if ({a}_v[idx[{p}]]) {{ size_t n = strlen({a}_v[idx[{p}]]) + 1; {a} = malloc(n); memcpy({a}, {a}_v[idx[{p}]], n); }}")
            frees.append(f"free({a});")
        elif prm.kind in ("ptr_in", "ptr_out"):
            elem = prm.elem or "unsigned char"
            L.append(f"    {elem} *{a} = NULL;")
            L.append(f"    if (idx[{p}] != 0) {{ {a} = malloc(sizeof({elem}) * {BUF});")
            L.append(f"        unsigned char *b = (unsigned char *){a}; size_t nb = sizeof({elem}) * {BUF};")
            if prm.kind == "ptr_in":
                L.append(f"        for (size_t k = 0; k < nb; k++) b[k] = idx[{p}] == 1 ? 0 : idx[{p}] == 2 ? 0xFF : (unsigned char)k; }}")
            else:
                L.append("        memset(b, 0, nb); }")
                after.append(f"    cerb_hex(\"*{prm.name}\", {a}, {a} ? sizeof({elem}) * {BUF} : 0);")
            frees.append(f"free((void *){a});")
        elif prm.kind == "funcptr":
            L.append(f"    {prm.ctype} {a} = idx[{p}] ? ({prm.ctype})cerb_stub_cb : NULL;")
        else:
            L.append(f"    {t} {a}; memset(&{a}, idx[{p}] == 0 ? 0x00 : idx[{p}] == 1 ? 0xFF : 0x7F, sizeof {a});")
        cast = ""
        if prm.kind in ("ptr_in", "ptr_out", "cstr"):
            cast = f"({prm.ctype})"
        args.append(f"{cast}{a}")
    call = f"{sig.name}({', '.join(args)})"
    if sig.ret_kind == "void":
        L.append(f"    {call}; cerb_put(\";ret=-\");")
    else:
        L.append(f"    {_strip(sig.ret)} cerb_r = {call};")
        L += ["    " + x for x in _print_value(sig.ret_kind, sig.ret, sig.ret_enum, "cerb_r", "ret")]
    L += after
    L += ["    " + f for f in frees]
    L.append("}")
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- build

@dataclass
class Build:
    exe: Path                   # checked build: sanitizers when available; outputs and failures come from it
    compiler: str
    sanitizers: bool
    flow: bool
    stubs: list[str]
    notes: list[str]
    flow_exe: Path | None = None    # coverage build without sanitizers (their handler blocks would read as dead code)


def _cc() -> str:
    return shutil.which("clang") or shutil.which("gcc") or shutil.which("cc") or "cc"


_COV = ["-fsanitize-coverage=trace-pc-guard,pc-table"]
_SAN = ["-fsanitize=address,undefined"]


def _link_one(work: Path, cc: str, base: list[str], target_flags: list[str], san: list[str],
              extra_sources: list[Path], stubs: list[str], kinds: dict | None = None) -> tuple[Path | None, str, list[str]]:
    """Compile and link one harness; stub functions the target calls but nothing defines."""
    work.mkdir(parents=True, exist_ok=True)
    exe = work / ("explore.exe" if os.name == "nt" else "explore")
    is_clang = "clang" in Path(cc).name
    last_err = ""
    for _ in range(3):                              # link, stub what's missing, link again
        stub_src = work / "stubs.c"
        stub_src.write_text(_stub_source(stubs, kinds or {}), encoding="utf-8")
        # the target is #included in harness.c; a main() in it mustn't clash with the harness's
        p1 = subprocess.run([cc, *base, "-Dmain=cerberus_target_main", *san, *target_flags, "-c",
                             str(work.parent / "harness.c"), "-o", str(work / "harness.o")], capture_output=True)
        if p1.returncode:
            return None, p1.stderr.decode("utf-8", "replace"), stubs
        objs = [work / "harness.o"]
        for k, src in enumerate([work.parent / "rt.c", stub_src, *extra_sources]):
            o = work / f"o{k}.o"
            rt = ["-DCERB_DLADDR"] if k == 0 and os.name != "nt" else []
            p = subprocess.run([cc, *base, *san, *rt, "-c", str(src), "-o", str(o)], capture_output=True)
            if p.returncode:
                return None, p.stderr.decode("utf-8", "replace"), stubs
            objs.append(o)
        libs = ["-ldl", "-lm"] if sys.platform.startswith("linux") else [] if os.name == "nt" else ["-lm"]
        linkers = [cc]
        if san and is_clang and shutil.which("gcc"):
            linkers.append(shutil.which("gcc"))     # clang without compiler-rt: gcc's runtime works
        for ld in linkers:
            p2 = subprocess.run([ld, *san, *[str(o) for o in objs], "-o", str(exe), *libs],
                                capture_output=True)
            if p2.returncode == 0 or "libclang_rt" not in p2.stderr.decode("utf-8", "replace"):
                break
        if p2.returncode == 0:
            ok, why = _smoke(exe)
            if ok:
                return exe, "", stubs
            return None, why, stubs
        # MSVC's link.exe reports unresolved symbols on stdout
        last_err = (p2.stdout + b"\n" + p2.stderr).decode("utf-8", "replace")
        missing = set(re.findall(r"undefined reference to [`']([A-Za-z_]\w*)'", last_err)) | \
            set(re.findall(r"undefined symbol: _?([A-Za-z_]\w*)", last_err)) | \
            set(re.findall(r'"_([A-Za-z_]\w*)", referenced from', last_err)) | \
            set(re.findall(r"unresolved external symbol _?([A-Za-z_]\w*)", last_err))
        missing -= {"main"}
        if not missing or missing <= set(stubs):
            break
        stubs = sorted(set(stubs) | missing)
    return None, last_err, stubs


def _smoke(exe: Path) -> tuple[bool, str]:
    """A harness that links can still fail to start (a sanitizer runtime DLL that isn't on
    PATH, say). Run it with no cases: it must reach its end marker."""
    try:
        p = subprocess.run([str(exe), str(2 ** 31 - 1)], capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f"the harness doesn't start: {e}"
    err = p.stderr.decode("utf-8", "replace")
    if "@END" in err:
        return True, ""
    code = p.returncode
    shown = f"signal {-code}" if code < 0 else f"0x{code:X}" if code > 255 else str(code)
    return False, f"the harness doesn't start (exit {shown}): {err[-500:]}"


def build(work: Path, target: Path, sig: Signature, doms, explicit, cflags: list[str],
          extra_sources: list[Path], stubs: list[str] | None = None) -> Build:
    work.mkdir(parents=True, exist_ok=True)
    cc = _cc()
    is_clang = "clang" in Path(cc).name
    (work / "harness.c").write_text(harness_source(target, sig, doms, explicit), encoding="utf-8")
    (work / "rt.c").write_text(_RT, encoding="utf-8")
    base = ["-g", "-O0", "-fno-omit-frame-pointer", "-std=gnu17", "-w", f"-I{target.parent}", *cflags]
    notes: list[str] = []
    stubs = list(stubs or [])
    kinds = {p.elem: p.kind[5:] for p in sig.params if p.kind.startswith("stub_")}
    checked = [(cc, _SAN, ["-fsanitize=implicit-integer-truncation"] if is_clang else [])]
    if is_clang and shutil.which("gcc"):
        checked.append((shutil.which("gcc"), _SAN, []))
    checked.append((cc, [], []))
    exe, err, used, has_san = None, "", cc, False
    for comp, san, tflags in checked:
        exe, err, stubs = _link_one(work / "checked", comp, base, tflags, san, extra_sources, stubs, kinds)
        if exe:
            used, has_san = comp, bool(san)
            break
    if exe is None:
        raise RuntimeError(f"couldn't build the exploration harness:\n{err[-2000:]}")
    flow_exe = None
    if is_clang and os.name != "nt":     # PCs map to lines through dladdr, which Windows lacks
        flow_exe, ferr, stubs = _link_one(work / "flow", cc, base, _COV, [], extra_sources, stubs, kinds)
    if not has_san:
        notes.append("sanitizers unavailable with this compiler: memory errors and UB aren't checked")
    if flow_exe is None:
        notes.append("branch tracking needs clang on Linux or macOS: unreachable branches and paths aren't reported")
    return Build(exe, used, has_san, flow_exe is not None, stubs, notes, flow_exe)


# ---------------------------------------------------------------- run

@dataclass
class Result:
    out: dict[int, str] = field(default_factory=dict)
    second: dict[int, str] = field(default_factory=dict)       # second call differed
    crash: dict[int, str] = field(default_factory=dict)
    hang: set[int] = field(default_factory=set)
    ub: dict[int, list[str]] = field(default_factory=dict)
    hits: dict[int, bytes] = field(default_factory=dict)
    pcs: list[int] = field(default_factory=list)
    n_guards: int = 0
    seconds: float = 0.0
    not_run: int = 0                                            # skipped after too many crashes


def _ub_where(line: str) -> str:
    """'/a/b/x.c:16:14: runtime error: msg' -> 'x.c:16:14: msg'."""
    m = re.match(r"(.*?):(\d+):(\d+): runtime error: (.*)", line)
    if not m:
        return re.sub(r"^.*?runtime error: ", "", line)
    return f"{Path(m.group(1)).name}:{m.group(2)}:{m.group(3)}: {m.group(4)}"


def run(exe: Path, n_cases: int, case_timeout: float = 5.0, total_timeout: float = 900.0,
        focus: str = "", max_restarts: int = 300) -> Result:
    """Run every case; a crash or hang is pinned to its case and the run resumes after it.
    focus: the target's file name, so a crash inside a library call is reported at the
    target's line that made the call."""
    res = Result()
    t0 = time.monotonic()
    start = 0
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=0:symbolize=1",
               UBSAN_OPTIONS="print_stacktrace=0:report_error_type=1")
    restarts = 0
    while start < n_cases and time.monotonic() - t0 < total_timeout and restarts <= max_restarts:
        restarts += 1
        proc = subprocess.Popen([str(exe), str(start)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
        q: queue.Queue = queue.Queue()

        def reader():
            for raw in proc.stderr:
                q.put(raw.decode("utf-8", "replace").rstrip("\r\n"))
            q.put(None)
        threading.Thread(target=reader, daemon=True).start()
        current, extra, last = None, [], time.monotonic()
        finished = False
        while True:
            try:
                line = q.get(timeout=0.25)
            except queue.Empty:
                if current is not None and time.monotonic() - last > case_timeout:
                    proc.kill()
                    res.hang.add(current)
                    start = current + 1
                    break
                continue
            if line is None:
                proc.wait()
                if current is not None:
                    reason = next((x for x in extra if x.startswith("SUMMARY:")), "") or \
                        next((x for x in extra if "ERROR: AddressSanitizer" in x), "") or \
                        next((x for x in extra if "runtime error" in x), "")
                    reason = re.sub(r"^SUMMARY: \w+Sanitizer: ", "", reason)
                    reason = re.sub(r"==\d+==\s*", "", reason)
                    reason = re.sub(r"(?:[A-Za-z]:)?[^\s:]*[/\\]([^/\\\s:]+:\d+)", r"\1", reason)
                    if focus:
                        fr = next((m for m in (re.search(r"#\d+ 0x[0-9a-f]+ in (\w+) (\S+?):(\d+)", x) for x in extra)
                                   if m and Path(m.group(2)).name == focus), None)
                        if fr and f"{focus}:{fr.group(3)}" not in reason:
                            reason = re.sub(r" \S+:\d+ in \w+$", "", reason)
                            reason += f" at {focus}:{fr.group(3)} in {fr.group(1)}()"
                    code = proc.returncode
                    sig = f"signal {-code}" if code is not None and code < 0 else f"exit {code}"
                    res.crash[current] = (reason.strip() or sig)[:300] + ("" if reason else "")
                    if reason and sig not in reason:
                        res.crash[current] += f" ({sig})"
                    start = current + 1
                elif not finished:
                    code = proc.returncode
                    raise RuntimeError(f"the harness stopped between cases (exit {code}): "
                                       + " | ".join(extra[-5:])[-500:])
                break
            if line.startswith("@G "):
                res.n_guards = int(line.split()[1])
            elif line.startswith("@PC "):
                res.pcs.append(int(line.split()[1], 16))
            elif line.startswith("@S "):
                current, extra, last = int(line.split()[1]), [], time.monotonic()
            elif line.startswith("@R "):
                _, i, *rest = line.split(" ", 2)
                res.out[int(i)] = (rest[0] if rest else "").lstrip(";")
                ubs = [x for x in extra if "runtime error" in x]
                if ubs:
                    res.ub[int(i)] = sorted(set(_ub_where(u) for u in ubs))
                current = None          # its result is in: nothing after this belongs to the case
            elif line.startswith("@H "):
                _, i, hx = line.split(" ", 2)
                res.hits[int(i)] = bytes.fromhex(hx)
            elif line.startswith("@D "):
                _, i, *rest = line.split(" ", 2)
                res.second[int(i)] = (rest[0] if rest else "").lstrip(";")
            elif line == "@END":
                current = None
                finished = True
            else:
                extra.append(line)
        if finished:
            break
    res.seconds = time.monotonic() - t0
    res.not_run = max(0, n_cases - start) if start < n_cases else 0
    return res


# ---------------------------------------------------------------- analysis

def _ret(out: str) -> str:
    m = re.search(r"(?:^|;)ret=([^;]*)", out or "")
    return m.group(1) if m else ""


def parse_contract(spec: str):
    """'-22, 0..100' -> predicate on the printed return value."""
    parts = [p.strip() for p in spec.split(",") if p.strip()]

    def ok(v: str) -> bool:
        try:
            x = float(v.split()[0])
        except (ValueError, IndexError):
            return v in parts
        for p in parts:
            if ".." in p:
                lo, hi = p.split("..")
                if float(lo) <= x <= float(hi):
                    return True
            else:
                try:
                    if float(p) == x:
                        return True
                except ValueError:
                    if p == v:
                        return True
        return False
    return ok


def symbolize(exe: Path, pcs: list[int]) -> list[tuple[str, str, int]]:
    """(function, file, line) for each PC offset."""
    sym = shutil.which("llvm-symbolizer") or next((str(p) for p in Path("/usr/bin").glob("llvm-symbolizer*")), None)
    if not sym or not pcs:
        return []
    inp = "\n".join(hex(pc) for pc in pcs) + "\n"
    p = subprocess.run([sym, f"--obj={exe}", "--output-style=GNU", "--functions=short"], input=inp.encode(),
                       capture_output=True)
    lines = p.stdout.decode("utf-8", "replace").splitlines()
    out = []
    for k in range(0, len(lines) - 1, 2):
        fn = lines[k].strip()
        m = re.match(r"(.*?):(\d+)(?::(\d+))?$", lines[k + 1].strip())
        out.append((fn, m.group(1) if m else "", int(m.group(2)) if m else 0, int(m.group(3) or 0) if m else 0))
    return out


def analyze(sig: Signature, doms, explicit, b: Build, r: Result, target: Path, contract: str = "",
            state_machine: dict | None = None) -> dict:
    n = len(r.out) + len(r.crash) + len(r.hang)
    lab = lambda i: dict(zip([p.name for p in sig.params], labels(doms, explicit, i)))
    failures = []
    for kind, items in (("crash", r.crash.items()), ("hang", ((i, "no result within the time limit") for i in sorted(r.hang)))):
        groups: dict[str, list[int]] = {}
        for i, why in items:
            key = re.sub(r"0x[0-9a-f]+", "0x…", why)
            key = re.sub(r" \(pc 0x….*?\)| at pc 0x….*?sp 0x…", "", key)
            groups.setdefault(key, []).append(i)
        for why, idx in groups.items():
            null_only = all(any(v == "NULL" for v in lab(i).values()) for i in idx)
            failures.append({"kind": kind, "what": why, "cases": len(idx), "null_input": null_only,
                             "examples": [lab(i) for i in idx[:5]]})
    ub_groups: dict[str, list[int]] = {}
    for i, msgs in r.ub.items():
        for m in msgs:
            loc, _, msg = m.partition(": ")
            msg = re.sub(r"\b(value|to|of) -?\d+", r"\1 N", re.sub(r"0x[0-9a-f]+", "0x…", msg))
            ub_groups.setdefault(f"{loc}: {msg}"[:220] if loc.count(":") == 2 else msg[:220], []).append(i)
    for why, idx in ub_groups.items():
        kind = "value silently truncated" if "implicit conversion" in why else "undefined behaviour"
        failures.append({"kind": kind, "what": why, "cases": len(idx), "null_input": False,
                         "examples": [lab(i) for i in idx[:5]]})
    outputs: dict[str, list[int]] = {}
    for i, o in r.out.items():
        outputs.setdefault(_ret(o), []).append(i)
    distinct = [{"ret": k, "cases": len(v), "example": lab(v[0])} for k, v in sorted(outputs.items(), key=lambda kv: -len(kv[1]))]
    contract_breaches = []
    if contract:
        ok = parse_contract(contract)
        for k, v in outputs.items():
            if not ok(k):
                contract_breaches.append({"ret": k, "cases": len(v), "examples": [lab(i) for i in v[:5]]})
    nondet = [{"input": lab(i), "first": r.out.get(i, ""), "second": s} for i, s in list(r.second.items())[:10]]
    # flow: target-file branches never taken, and distinct paths
    dead, paths = [], None
    if b.flow and r.pcs:
        locs = symbolize(b.flow_exe, r.pcs)
        tname = target.name
        mine = [k for k, (fn, f, ln, col) in enumerate(locs) if Path(f).name == tname and fn == sig.name]
        union = bytearray(max((len(h) for h in r.hits.values()), default=0))
        for h in r.hits.values():
            for k, x in enumerate(h):
                union[k] |= x
        hit = lambda bits, g: g < len(bits) * 8 and bits[g >> 3] >> (g & 7) & 1
        # a branch is a coverage point; several can share a line (a && b, ?:), so keep the column
        dead = sorted({f"{locs[k][2]}:{locs[k][3]}" if locs[k][3] else str(locs[k][2])
                       for k in mine if not hit(union, k + 1)},
                      key=lambda x: tuple(map(int, x.split(":"))))
        keyset = {}
        for i, h in r.hits.items():
            key = tuple(k for k in mine if hit(h, k + 1))
            keyset.setdefault(key, i)
        paths = {"distinct": len(keyset), "examples": [lab(i) for i in list(keyset.values())[:8]]}
    report = {
        "function": sig.name, "file": str(target), "line": sig.line,
        "params": [{"name": p.name, "type": p.ctype, "kind": p.kind, "values": len(d)} for p, d in zip(sig.params, doms)],
        "cases_run": n, "cases_not_run": r.not_run, "seconds": round(r.seconds, 2),
        "build": {"compiler": b.compiler, "sanitizers": b.sanitizers, "branch_tracking": b.flow,
                  "stubbed_calls": b.stubs, "notes": b.notes},
        "failures": failures, "contract": contract, "contract_breaches": contract_breaches,
        "distinct_outputs": distinct, "hidden_state": nondet, "hidden_state_cases": len(r.second),
        "unreached_lines": dead, "paths": paths,
    }
    if state_machine is not None:
        report["state_machine"] = analyze_state_machine(sig, doms, explicit, r, state_machine)
    return report


def analyze_state_machine(sig: Signature, doms, explicit, r: Result, sm: dict) -> dict:
    """(state, event) -> state: unreachable states, dead ends, out-of-range results."""
    states = sig.params[0].enum
    events = sig.params[1].enum if len(sig.params) > 1 else []
    initial = sm.get("initial") or (states[0] if states else "")
    home = sm.get("home") or initial
    forbidden = {tuple(x.split("->")) for x in sm.get("forbidden", [])}
    edges: dict[str, set[str]] = {s: set() for s in states}
    bad, hit_forbidden, crashes = [], [], []
    for i, o in r.out.items():
        lab = labels(doms, explicit, i)
        s, e = lab[0], lab[1] if len(lab) > 1 else ""
        if s not in states or (events and e not in events):
            continue
        nxt = _ret(o)
        if nxt not in states:
            bad.append({"state": s, "event": e, "result": nxt})
            continue
        edges[s].add(nxt)
        if (s, nxt) in forbidden:
            hit_forbidden.append({"from": s, "event": e, "to": nxt})
    for i in list(r.crash) + list(r.hang):
        lab = labels(doms, explicit, i)
        if lab[0] in states and (not events or lab[1] in events):
            crashes.append({"state": lab[0], "event": lab[1] if len(lab) > 1 else ""})

    def reach(start):
        seen, todo = {start}, [start]
        while todo:
            for n in edges.get(todo.pop(), ()):
                if n not in seen:
                    seen.add(n)
                    todo.append(n)
        return seen
    reachable = reach(initial) if initial in edges else set()
    unreachable = [s for s in states if s not in reachable]
    dead_ends = [s for s in states if s in reachable and home not in reach(s)]
    stuck = [s for s in states if s in reachable and edges[s] <= {s}]
    mermaid = ["stateDiagram-v2", f"    [*] --> {initial}"]
    seen_lines = set()
    for i in sorted(r.out):
        lab = labels(doms, explicit, i)
        o = _ret(r.out[i])
        if lab[0] in states and len(lab) > 1 and lab[1] in events and o in states and o != lab[0]:
            line = f"    {lab[0]} --> {o}: {lab[1]}"
            if line not in seen_lines:
                seen_lines.add(line)
                mermaid.append(line)
    return {"initial": initial, "home": home, "states": states, "events": events,
            "unreachable": unreachable, "dead_ends": dead_ends, "stuck": stuck,
            "out_of_range": bad[:20], "forbidden_taken": hit_forbidden, "crashes": crashes,
            "mermaid": "\n".join(mermaid)}


def is_state_machine(sig: Signature) -> bool:
    return (len(sig.params) == 2 and sig.params[0].kind == "enum" and sig.params[1].kind == "enum"
            and sig.ret_kind == "enum" and sig.ret_enum == sig.params[0].enum)


# ---------------------------------------------------------------- top level

def explore(target: Path, func: str, *, cflags: list[str] | None = None, extra_sources: list[Path] | None = None,
            work: Path | None = None, budget: int = CASE_BUDGET, contract: str = "",
            state_machine: dict | None = None, base_source: Path | None = None,
            case_timeout: float = 5.0) -> dict:
    """Explore func in target. With base_source (the file before a change), the same
    inputs are run against both and every input whose output changed is listed."""
    cflags = list(cflags or [])
    extra = list(extra_sources or [])
    sig = parse(target, func, cflags)
    base_sig = None
    if base_source is not None:
        try:
            base_sig = parse(base_source, func, cflags + [f"-I{target.parent}"])
        except LookupError:
            base_sig = None
        if base_sig is not None:
            sig.literals = sorted(set(sig.literals) | set(base_sig.literals))
    doms = domain(sig, budget)
    explicit, n, how = cases(doms, budget)
    tmp = None
    if work is None:
        tmp = tempfile.TemporaryDirectory(prefix="cerberus-explore-")
        work = Path(tmp.name)
    try:
        b = build(work / "now", target, sig, doms, explicit, cflags, extra)
        called = _calls_in(target, func, cflags, set(b.stubs))
        if called:
            # what a stubbed call returns decides which way the function goes: explore it too
            for name in called:
                k = sig.externs.get(name, "int")
                if k != "void":
                    sig.params.append(Param(f"{name}() returns", "long", "stub_" + k, elem=name))
            doms = domain(sig, budget)
            explicit, n, how = cases(doms, budget)
            b = build(work / "now2", target, sig, doms, explicit, cflags, extra, stubs=b.stubs)
        sm = state_machine if state_machine is not None else ({} if is_state_machine(sig) else None)
        r = _run_both(b, n, case_timeout, target.name)
        report = analyze(sig, doms, explicit, b, r, target, contract, sm)
        report["chosen"] = how
        if base_source is not None:
            if base_sig is None:
                report["behaviour_change"] = {"note": f"{func}() is new: no earlier version to compare"}
            elif [(p.kind, p.ctype) for p in base_sig.params] != \
                    [(p.kind, p.ctype) for p in sig.params if not p.kind.startswith("stub_")]:
                report["behaviour_change"] = {"note": "the signature changed, so inputs can't be compared one to one"}
            else:
                bb = build(work / "base", base_source, sig, doms, explicit,
                           cflags + [f"-I{target.parent}"], extra, stubs=b.stubs)
                rb = run(bb.exe, n, case_timeout, focus=base_source.name)
                report["behaviour_change"] = diff(sig, doms, explicit, rb, r)
        return report
    finally:
        if tmp is not None:
            tmp.cleanup()


def _run_both(b: Build, n: int, case_timeout: float, focus: str) -> Result:
    r = run(b.exe, n, case_timeout, focus=focus)
    if b.flow_exe is not None:
        f = run(b.flow_exe, n, case_timeout)
        r.hits, r.pcs, r.n_guards = f.hits, f.pcs, f.n_guards
    return r


def _calls_in(path: Path, func: str, cflags: list[str], names: set[str]) -> list[str]:
    """The stubbed functions this function calls directly."""
    if not names:
        return []
    ast = clang_ast(path, cflags)
    fn = next((n for n in ast.get("inner", []) if n.get("kind") == "FunctionDecl" and n.get("name") == func
               and any(i.get("kind") == "CompoundStmt" for i in n.get("inner", []))), None)
    found = []
    for n in _walk(fn or {}):
        if n.get("kind") == "DeclRefExpr":
            ref = n.get("referencedDecl", {})
            if ref.get("kind") == "FunctionDecl" and ref.get("name") in names and ref["name"] not in found:
                found.append(ref["name"])
    return found


def diff(sig: Signature, doms, explicit, before: Result, after: Result) -> dict:
    def state(r: Result, i: int) -> str:
        if i in r.crash:
            return f"CRASH: {r.crash[i]}"
        if i in r.hang:
            return "HANG"
        return r.out.get(i, "")
    idx = sorted(set(before.out) | set(before.crash) | set(before.hang) | set(after.out) | set(after.crash) | set(after.hang))
    changed = [i for i in idx if state(before, i) != state(after, i)]
    names = [p.name for p in sig.params]
    return {"inputs_compared": len(idx), "changed": len(changed),
            "examples": [{"input": dict(zip(names, labels(doms, explicit, i))),
                          "before": state(before, i), "after": state(after, i)} for i in changed[:25]]}


def markdown(rep: dict) -> str:
    L = [f"## {rep['function']}() ({Path(rep['file']).name}:{rep['line']})", "",
         f"{rep['cases_run']} cases ({rep.get('chosen', '')}) in {rep['seconds']} s. "
         f"Inputs: " + ", ".join(f"{p['name']} ({p['kind']}, {p['values']} values)" for p in rep["params"]) + "."]
    if rep.get("cases_not_run"):
        L.append(f"- Note: {rep['cases_not_run']} case(s) not run: the crash or time limit was reached")
    for n in rep["build"]["notes"]:
        L.append(f"- Note: {n}")
    explored = [p["name"] for p in rep["params"] if p["kind"].startswith("stub_")]
    if explored:
        L.append(f"- Not linked in, so stubbed; each return value is explored and the call is recorded as calls=: "
                 f"{', '.join(explored)}")
    if rep["failures"]:
        L += ["", "### Failures", ""]
        for f in rep["failures"]:
            ex = "; ".join(", ".join(f"{k}={v}" for k, v in e.items()) for e in f["examples"][:3])
            tag = " (only with a NULL input)" if f["null_input"] else ""
            L.append(f"- **{f['kind']}**{tag} in {f['cases']} case(s): {f['what']}. For example: {ex}")
    if rep["contract_breaches"]:
        L += ["", f"### Results outside the contract ({rep['contract']})", ""]
        cb = sorted(rep["contract_breaches"], key=lambda c: -c["cases"])
        for c in cb[:10]:
            ex = ", ".join(f"{k}={v}" for k, v in c["examples"][0].items())
            L.append(f"- returns {c['ret']} in {c['cases']} case(s), e.g. {ex}")
        if len(cb) > 10:
            L.append(f"- … {len(cb) - 10} more out-of-contract results")
    L += ["", "### Outputs", ""]
    for d in rep["distinct_outputs"][:20]:
        ex = ", ".join(f"{k}={v}" for k, v in d["example"].items())
        L.append(f"- `{d['ret']}`: {d['cases']} case(s), e.g. {ex}")
    if len(rep["distinct_outputs"]) > 20:
        L.append(f"- … {len(rep['distinct_outputs']) - 20} more distinct results")
    if rep["hidden_state_cases"]:
        L += ["", f"### Same input, different result ({rep['hidden_state_cases']} case(s)): depends on hidden state", ""]
        for h in rep["hidden_state"][:5]:
            L.append(f"- {h['input']}: `{h['first']}` then `{h['second']}`")
    if rep["paths"] is not None:
        L += ["", f"### Flow: {rep['paths']['distinct']} distinct path(s) through {rep['function']}()"]
        if rep["unreached_lines"]:
            L.append(f"- Branches no input reaches (line:column): {', '.join(rep['unreached_lines'])}")
    if "state_machine" in rep:
        sm = rep["state_machine"]
        L += ["", f"### State machine (start {sm['initial']}, home {sm['home']})", ""]
        for k, t in (("unreachable", "unreachable from the start"), ("dead_ends", "no way back home"),
                     ("stuck", "every event leaves it where it is")):
            if sm[k]:
                L.append(f"- {t}: {', '.join(sm[k])}")
        for o in sm["out_of_range"][:5]:
            L.append(f"- {o['state']} + {o['event']} returns {o['result']}, which isn't a state")
        for o in sm["forbidden_taken"]:
            L.append(f"- forbidden transition taken: {o['from']} --{o['event']}--> {o['to']}")
        L += ["", "```mermaid", sm["mermaid"], "```"]
    if "behaviour_change" in rep:
        bc = rep["behaviour_change"]
        L += ["", "### Behaviour change against the code before this change", ""]
        if "note" in bc:
            L.append(f"- {bc['note']}")
        else:
            L.append(f"- {bc['changed']} of {bc['inputs_compared']} inputs give a different result")
            for e in bc["examples"][:10]:
                ex = ", ".join(f"{k}={v}" for k, v in e["input"].items())
                L.append(f"  - {ex}: `{e['before']}` → `{e['after']}`")
    return "\n".join(L) + "\n"


def failed(rep: dict, *, null_ok: bool = False, pure: bool = False, fail_on_dead: bool = False) -> list[str]:
    """Reasons this exploration fails a gate."""
    why = []
    for f in rep["failures"]:
        if f["null_input"] and null_ok:
            continue
        why.append(f"{f['kind']} in {f['cases']} case(s): {f['what']}")
    if rep["contract_breaches"]:
        cb = rep["contract_breaches"]
        n = sum(c["cases"] for c in cb)
        shown = ", ".join(c["ret"] for c in cb[:5]) + (", …" if len(cb) > 5 else "")
        why.append(f"{n} case(s) return values outside the contract {rep['contract']} ({shown})")
    if pure and rep["hidden_state_cases"]:
        why.append(f"{rep['hidden_state_cases']} input(s) give a different result on a second call")
    if fail_on_dead and rep["unreached_lines"]:
        why.append(f"branches no input reaches (line:column): {', '.join(rep['unreached_lines'])}")
    sm = rep.get("state_machine")
    if sm:
        for k, t in (("unreachable", "unreachable states"), ("dead_ends", "states with no way back"),
                     ("out_of_range", "results that aren't states"), ("forbidden_taken", "forbidden transitions"),
                     ("crashes", "transitions that crash or hang")):
            if sm[k]:
                why.append(f"{t}: {sm[k] if k not in ('out_of_range', 'forbidden_taken', 'crashes') else len(sm[k])}")
    return why
