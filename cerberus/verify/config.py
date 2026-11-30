"""cerberus.toml: per-project settings for `cerberus verify`.

Minimal file:

    [project]
    platform = "ios"            # c | zephyr | ios | android
    features = "docs/features-lexi.md"

Everything else has defaults; see docs/verify.md for every key.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

DEFAULTS = {
    "project": {"platform": "", "features": "", "base": "origin/main", "output": "cerberus-out"},
    "static": {"rules": [], "engine": ""},
    "gates": {"skip": []},
    "c": {
        "source_dir": ".", "build_dir": "build/cerberus", "cmake_args": [],
        "warning_flags": "-Wall -Wextra -Wconversion",
        "sanitizers": "address,undefined", "tsan": False,
        "coverage_exts": [".c", ".cc", ".cpp"], "test_exclude": r"(^|/)(tests?|unity)/",
        "hw_command": [], "mull_test_binary": "",
        "generator": "",                # CMake -G; on Windows "" means MinGW Makefiles or Ninja (GCC flags)
        "windows_sanitizers": False,    # MinGW GCC has no ASan/UBSan; true for a Clang toolchain that does
    },
    "zephyr": {
        "zephyr_base": "", "app": ".", "boards": [], "unit_platform": "native_sim",
        "emulation_platforms": [], "hardware_map": "", "coverage_exts": [".c"],
        "test_exclude": r"(^|/)tests?/",
    },
    "ios": {
        "workspace": "", "project": "", "scheme": "", "destination": "platform=iOS Simulator,name=iPhone 17",
        "configurations": ["Debug", "Release"], "test_plan": "", "derived_data": "build/cerberus/DerivedData",
        "coverage_exts": [".swift", ".m", ".mm", ".c", ".cpp"], "test_exclude": r"(Tests|UITests)/",
        "strict_concurrency": True, "muter": False,
        "build_settings": [],       # extra NAME=value for gates 1 and 2, e.g. CODE_SIGNING_ALLOWED=NO
        "build_destination": "",    # gates 1 and 2; "" = destination. "generic/platform=iOS" builds with no simulator
    },
    "android": {
        "gradlew": "./gradlew", "module": "app", "variant": "Debug",
        "unit_task": "", "instrumented_task": "", "lint_task": "", "detekt_task": "", "build_tasks": [], "compile_tasks": [], "sanitizer_task": "",
        "coverage_task": "", "coverage_xml": "", "source_roots": ["src/main/java", "src/main/kotlin"],
        "benchmark_task": "", "benchmark_json": "", "benchmark_baseline": "", "benchmark_tolerance": 0.10,
        "coverage_exts": [".kt", ".java"], "test_exclude": r"/(test|androidTest)/",
        "pitest_task": "",
    },
}


def _expand(v):
    """`~/...` paths (output, derived_data, build_dir) expand to the home folder."""
    return str(Path(v).expanduser()) if isinstance(v, str) and v.startswith("~") else v


@dataclass
class Config:
    root: Path
    data: dict = field(default_factory=dict)
    config_dir: Path | None = None     # set when the toml lives outside the project (--config)

    def section(self, name: str) -> dict:
        merged = dict(DEFAULTS.get(name, {}))
        merged.update(self.data.get(name, {}))
        return {k: _expand(v) for k, v in merged.items()}

    @property
    def platform(self) -> str:
        return self.section("project")["platform"]

    @property
    def features_path(self) -> Path:
        p = self.section("project")["features"]
        if p:
            return (self.config_dir or self.root) / p
        found = sorted((self.root / "docs").glob("features-*.md"))
        if len(found) == 1:
            return found[0]
        raise FileNotFoundError("set [project] features in cerberus.toml "
                                "(no single docs/features-*.md found)")

    @property
    def base(self) -> str:
        return self.section("project")["base"]

    @property
    def output(self) -> Path:
        return self.root / self.section("project")["output"]

    @property
    def skip(self) -> set[str]:
        return {str(s) for s in self.section("gates")["skip"]}


def _toml():
    """tomllib on Python 3.11+, the tomli package before that."""
    try:
        import tomllib
        return tomllib
    except ModuleNotFoundError:
        try:
            import tomli
            return tomli
        except ModuleNotFoundError:
            raise SystemExit("cerberus: reading cerberus.toml needs Python 3.11+, or `pip install tomli` "
                             "on Python 3.9 and 3.10")


def load(root: Path, path: Path | None = None) -> Config:
    """Read root/cerberus.toml, or `path` when given (`--config`): a config kept outside
    the project it tests, so nothing of CERBERUS goes into that project's repo. Then a
    relative [project] features is read from beside the toml."""
    if path is not None:
        path = Path(path).expanduser().resolve()
        if not path.exists():
            raise FileNotFoundError(f"no config at {path}")
        return Config(root=root, data=_toml().loads(path.read_text(encoding="utf-8", errors="replace")), config_dir=path.parent)
    path = root / "cerberus.toml"
    data = _toml().loads(path.read_text(encoding="utf-8", errors="replace")) if path.exists() else {}
    return Config(root=root, data=data)
