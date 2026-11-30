"""Add an explicit UTF-8 encoding to every text-mode I/O call in the given .py files.

Windows decodes and writes text in its ANSI code page (cp1252) unless told otherwise,
so a UTF-8 character in a compiler log, git message or report crashes the run.
Covers: subprocess.run/check_output/Popen(text=True or universal_newlines=True),
Path.read_text/write_text, open() in text mode, gzip.open in text mode.
Reads also get errors="replace", so a stray byte can't crash a check.
usage: fix_encoding.py [--check] FILE...   (--check: list what would change, exit 1 if any)
"""
import ast
import sys

SUBPROC = {"run", "check_output", "Popen", "call", "check_call"}


def kw(call, name):
    return next((k for k in call.keywords if k.arg == name), None)


def is_true(node):
    return isinstance(node, ast.Constant) and node.value is True


def mode_of(call, pos):
    if len(call.args) > pos and isinstance(call.args[pos], ast.Constant):
        return call.args[pos].value
    k = kw(call, "mode")
    if k is not None and isinstance(k.value, ast.Constant):
        return k.value.value
    return "r" if pos == 1 else None


def needs(call):
    """Keyword text to add, or None."""
    if kw(call, "encoding") is not None or any(k.arg is None for k in call.keywords):
        return None
    f = call.func
    name = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else None
    if name in SUBPROC:
        t = kw(call, "text") or kw(call, "universal_newlines")
        if t is not None and is_true(t.value):
            return 'encoding="utf-8", errors="replace"'
        return None
    if isinstance(f, ast.Attribute) and name == "read_text":
        return 'encoding="utf-8"' + ("" if kw(call, "errors") else ', errors="replace"')
    if isinstance(f, ast.Attribute) and name == "write_text":
        return 'encoding="utf-8"'
    if isinstance(f, ast.Name) and name == "open" and call.args:
        m = mode_of(call, 1)
        if isinstance(m, str) and "b" not in m:
            return 'encoding="utf-8"' + (', errors="replace"' if "r" in m and not kw(call, "errors") else "")
    if isinstance(f, ast.Attribute) and name == "open" and isinstance(f.value, ast.Name) and f.value.id == "gzip":
        m = mode_of(call, 1)
        if isinstance(m, str) and "t" in m:
            return 'encoding="utf-8"' + (', errors="replace"' if "r" in m else "")
    return None


def fix(src: str):
    tree = ast.parse(src)
    lines = src.splitlines(keepends=True)
    offsets = [0]
    for ln in lines:
        offsets.append(offsets[-1] + len(ln))
    edits = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            add = needs(node)
            if add:
                end = offsets[node.end_lineno - 1] + len(lines[node.end_lineno - 1].encode()[:node.end_col_offset].decode()) - 1
                assert src[end] == ")", (node.lineno, src[end - 10:end + 1])
                j = end - 1
                while src[j] in " \t\r\n":
                    j -= 1
                sep = "" if src[j] in ",(" else ", "
                if src[j] == ",":
                    sep = " "
                edits.append((end, sep + add, node.lineno))
    out = src
    for pos, text, _ in sorted(edits, reverse=True):
        out = out[:pos] + text + out[pos:]
    return out, sorted(l for _, _, l in edits)


if __name__ == "__main__":
    check = sys.argv[1] == "--check"
    files = sys.argv[2:] if check else sys.argv[1:]
    changed = 0
    for path in files:
        src = open(path, encoding="utf-8").read()
        out, at = fix(src)
        if at:
            changed += 1
            print(f"{path}: lines {at}")
            if not check:
                compile(out, path, "exec")
                open(path, "w", encoding="utf-8", newline="").write(out)
    sys.exit(1 if check and changed else 0)
