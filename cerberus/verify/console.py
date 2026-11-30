"""Console output that can't crash on Windows.

When output goes to a pipe or a file (CI, an IDE, a log), Python on Windows writes
it in the ANSI code page (cp1252), which has no ✔, → or most non-Latin text, so one
such character ends the run with UnicodeEncodeError. Piped output is switched to
UTF-8; a real console keeps its encoding, and any character it can't show prints
as `?` instead of raising.
"""
import sys


def utf8_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        if not hasattr(stream, "reconfigure"):
            continue
        try:
            if stream.isatty():
                stream.reconfigure(errors="replace")
            else:
                stream.reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass
