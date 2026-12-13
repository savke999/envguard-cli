"""Configuration loading.

envguard works without any configuration. When present, settings are read from
(in this order, first match wins):

1. the file passed with ``--config``
2. ``envguard.toml`` in the current directory
3. the ``[tool.envguard]`` table of ``pyproject.toml`` in the current directory

Python 3.11+ parses TOML with the standard library (:mod:`tomllib`). On Python
3.10 a small built-in parser handles the subset of TOML that envguard needs
(tables, strings, booleans, integers and arrays), keeping the tool free of
runtime dependencies.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

from envguard.scanner import RULE_IDS
from envguard.utils import FileReadError, read_text_safely

try:  # Python 3.11+
    import tomllib as _tomllib
except ModuleNotFoundError:  # pragma: no cover - exercised on Python 3.10 only
    _tomllib = None  # type: ignore[assignment]

CONFIG_FILENAME = "envguard.toml"

DEFAULT_CONFIG_TEMPLATE = """\
# envguard configuration. Every setting is optional; the values below are the defaults.
# Docs: see README.md, section "Configuration".

[check]
# The file with your real values (never commit it) and the committed template.
env_file = "{env_file}"
example_file = "{example_file}"
# Variables that are allowed to be empty, e.g. ["SENTRY_DSN"].
allow_empty = []
# Set to true to stop warning about variables that are not in the template.
allow_extra = false
# Treat warnings as errors (exit code 1).
strict = false

[scan]
# Paths scanned by 'envguard scan' when none are given on the command line.
paths = ["."]
# Extra files or folders to skip (glob patterns), added to the built-in list
# (.git, node_modules, .venv, dist, build, ...).
exclude = []
# Rule ids to turn off, e.g. ["jwt"]. Run 'envguard scan --list-rules' to see them.
ignore_rules = []
# Files larger than this are skipped.
max_file_size_kb = 1024
# Treat potential secrets as errors (exit code 1).
strict = false
"""


class ConfigError(Exception):
    """Invalid configuration. The message explains how to fix it."""


@dataclass
class CheckConfig:
    env_file: str = ".env"
    example_file: str = ".env.example"
    allow_empty: list[str] = field(default_factory=list)
    allow_extra: bool = False
    strict: bool = False


@dataclass
class ScanConfig:
    paths: list[str] = field(default_factory=lambda: ["."])
    exclude: list[str] = field(default_factory=list)
    use_default_excludes: bool = True
    ignore_rules: list[str] = field(default_factory=list)
    max_file_size_kb: int = 1024
    strict: bool = False


@dataclass
class Config:
    check: CheckConfig = field(default_factory=CheckConfig)
    scan: ScanConfig = field(default_factory=ScanConfig)
    source: Path | None = None
    base_dir: Path = field(default_factory=Path.cwd)


def load_config(cwd: Path, explicit: Path | None = None) -> Config:
    """Find and load the configuration, or return defaults when there is none."""
    if explicit is not None:
        path = explicit if explicit.is_absolute() else cwd / explicit
        if not path.is_file():
            raise ConfigError(f"Config file not found: {explicit}")
        data = _load_toml_file(path)
        if path.name == "pyproject.toml":
            data = data.get("tool", {}).get("envguard", {})
        return _build_config(data, path)

    candidate = cwd / CONFIG_FILENAME
    if candidate.is_file():
        return _build_config(_load_toml_file(candidate), candidate)

    pyproject = cwd / "pyproject.toml"
    if pyproject.is_file():
        section = load_pyproject_section(pyproject)
        if section is not None:
            return _build_config(section, pyproject)

    return Config(base_dir=cwd)


def load_pyproject_section(path: Path) -> dict[str, Any] | None:
    """Return ``[tool.envguard]`` from a pyproject.toml, or None if absent."""
    text = _read(path)
    if not re.search(r"(?m)^\s*\[\s*tool\.envguard\b", text):
        return None
    if _tomllib is not None:
        data = _parse(text, path)
    else:  # pragma: no cover - Python 3.10 only
        data = _parse(extract_tool_sections(text), path)
    section = data.get("tool", {}).get("envguard")
    return section if isinstance(section, dict) else None


def extract_tool_sections(text: str) -> str:
    """Keep only the ``[tool.envguard...]`` tables of a pyproject.toml.

    Used with the fallback parser so unrelated TOML features elsewhere in the
    file (inline tables, multi-line strings...) cannot cause errors.
    """
    kept: list[str] = []
    keeping = False
    for line in text.splitlines():
        header = re.match(r"\s*\[\s*([^\]]*?)\s*\]", line)
        if header and not line.lstrip().startswith("[["):
            keeping = header.group(1) == "tool.envguard" or header.group(1).startswith(
                "tool.envguard."
            )
        elif line.lstrip().startswith("[["):
            keeping = False
        if keeping:
            kept.append(line)
    return "\n".join(kept)


def _read(path: Path) -> str:
    try:
        text, _ = read_text_safely(path)
    except FileReadError as exc:
        raise ConfigError(str(exc)) from None
    return text


def _load_toml_file(path: Path) -> dict[str, Any]:
    return _parse(_read(path), path)


def _parse(text: str, path: Path) -> dict[str, Any]:
    try:
        if _tomllib is not None:
            return _tomllib.loads(text)
        return parse_mini_toml(text)  # pragma: no cover - Python 3.10 only
    except ConfigError as exc:
        raise ConfigError(f"{path.name}: {exc}") from None
    except Exception as exc:  # tomllib.TOMLDecodeError
        raise ConfigError(f"{path.name} is not valid TOML: {exc}") from None


def _build_config(data: dict[str, Any], source: Path) -> Config:
    label = source.name
    _reject_unknown(data, {"check", "scan"}, label, "top level")
    config = Config(source=source, base_dir=source.parent)
    config.check = _build_section(CheckConfig, data.get("check", {}), label, "check")
    config.scan = _build_section(ScanConfig, data.get("scan", {}), label, "scan")

    unknown_rules = [rule for rule in config.scan.ignore_rules if rule not in RULE_IDS]
    if unknown_rules:
        raise ConfigError(
            f"{label}: unknown rule id(s) in [scan] ignore_rules: {', '.join(unknown_rules)}. "
            "Run 'envguard scan --list-rules' to see valid ids."
        )
    if config.scan.max_file_size_kb <= 0:
        raise ConfigError(f"{label}: [scan] max_file_size_kb must be a positive number")
    return config


def _reject_unknown(data: Any, allowed: set[str], label: str, where: str) -> None:
    if not isinstance(data, dict):
        raise ConfigError(f"{label}: [{where}] must be a table")
    for key in data:
        if key not in allowed:
            hint = difflib.get_close_matches(key, sorted(allowed), n=1)
            suggestion = f" Did you mean '{hint[0]}'?" if hint else ""
            raise ConfigError(f"{label}: unknown setting '{key}' in [{where}].{suggestion}")


def _build_section(cls: type, data: Any, label: str, name: str) -> Any:
    allowed = {f.name: f for f in fields(cls)}
    _reject_unknown(data, set(allowed), label, name)
    instance = cls()
    for key, value in data.items():
        expected = getattr(instance, key)
        where = f"[{name}] {key}"
        if isinstance(expected, bool):
            if not isinstance(value, bool):
                raise ConfigError(f"{label}: {where} must be true or false")
        elif isinstance(expected, int):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ConfigError(f"{label}: {where} must be a whole number")
        elif isinstance(expected, str):
            if not isinstance(value, str) or not value.strip():
                raise ConfigError(f'{label}: {where} must be a non-empty string, like "value"')
        elif isinstance(expected, list):
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise ConfigError(f'{label}: {where} must be a list of strings, like ["a", "b"]')
        setattr(instance, key, value)
    return instance


# --------------------------------------------------------------------------
# Minimal TOML subset parser (fallback for Python 3.10)
# --------------------------------------------------------------------------

_BARE_KEY = re.compile(r"[A-Za-z0-9_\-]+")
_NUMBER = re.compile(r"[+-]?\d[\d_]*")
_BASIC_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "b": "\b", "f": "\f"}


def parse_mini_toml(text: str) -> dict[str, Any]:
    """Parse the TOML subset envguard uses. Raises :class:`ConfigError`."""
    return _MiniToml(text).parse()


class _MiniToml:
    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0
        self.root: dict[str, Any] = {}

    @property
    def line(self) -> int:
        return self.text.count("\n", 0, self.pos) + 1

    def error(self, message: str) -> ConfigError:
        return ConfigError(f"line {self.line}: {message}")

    def peek(self) -> str:
        return self.text[self.pos] if self.pos < len(self.text) else ""

    def skip_spaces(self) -> None:
        while self.peek() in (" ", "\t"):
            self.pos += 1

    def skip_comment(self) -> None:
        if self.peek() == "#":
            while self.peek() not in ("\n", ""):
                self.pos += 1

    def skip_blank(self) -> None:
        while True:
            self.skip_spaces()
            self.skip_comment()
            if self.peek() in ("\n", "\r"):
                self.pos += 1
                continue
            return

    def expect_line_end(self) -> None:
        self.skip_spaces()
        self.skip_comment()
        if self.peek() == "\r":
            self.pos += 1
        if self.peek() not in ("\n", ""):
            raise self.error("unexpected text after value")

    def parse(self) -> dict[str, Any]:
        current = self.root
        while True:
            self.skip_blank()
            if not self.peek():
                return self.root
            if self.peek() == "[":
                if self.text.startswith("[[", self.pos):
                    raise self.error("arrays of tables ([[...]]) are not supported")
                end = self.text.find("]", self.pos)
                newline = self.text.find("\n", self.pos)
                if end == -1 or (newline != -1 and end > newline):
                    raise self.error("table header is missing ']'")
                parts = [p.strip().strip('"') for p in self.text[self.pos + 1:end].split(".")]
                if not all(_BARE_KEY.fullmatch(p) for p in parts):
                    raise self.error("invalid table name")
                current = self.root
                for part in parts:
                    nxt = current.setdefault(part, {})
                    if not isinstance(nxt, dict):
                        raise self.error(f"'{part}' is already a value, not a table")
                    current = nxt
                self.pos = end + 1
                self.expect_line_end()
                continue
            key = self.parse_key()
            self.skip_spaces()
            if self.peek() != "=":
                raise self.error(f"expected '=' after '{key}'")
            self.pos += 1
            self.skip_spaces()
            value = self.parse_value()
            if key in current:
                raise self.error(f"'{key}' is defined twice")
            current[key] = value
            self.expect_line_end()

    def parse_key(self) -> str:
        if self.peek() == '"':
            return self.parse_basic_string()
        match = _BARE_KEY.match(self.text, self.pos)
        if not match:
            raise self.error("expected a setting name")
        self.pos = match.end()
        if self.peek() == ".":
            raise self.error("dotted keys are not supported; use a [table] header")
        return match.group(0)

    def parse_value(self) -> Any:
        char = self.peek()
        if char == '"':
            if self.text.startswith('"""', self.pos):
                raise self.error("multi-line strings are not supported")
            return self.parse_basic_string()
        if char == "'":
            if self.text.startswith("'''", self.pos):
                raise self.error("multi-line strings are not supported")
            end = self.text.find("'", self.pos + 1)
            newline = self.text.find("\n", self.pos + 1)
            if end == -1 or (newline != -1 and end > newline):
                raise self.error("string is missing its closing quote")
            value = self.text[self.pos + 1:end]
            self.pos = end + 1
            return value
        if char == "[":
            return self.parse_array()
        if self.text.startswith("true", self.pos):
            self.pos += 4
            return True
        if self.text.startswith("false", self.pos):
            self.pos += 5
            return False
        match = _NUMBER.match(self.text, self.pos)
        if match:
            self.pos = match.end()
            return int(match.group(0).replace("_", ""))
        raise self.error("unsupported or invalid value")

    def parse_basic_string(self) -> str:
        self.pos += 1
        out: list[str] = []
        while True:
            char = self.peek()
            if char in ("", "\n"):
                raise self.error("string is missing its closing quote")
            self.pos += 1
            if char == '"':
                return "".join(out)
            if char == "\\":
                esc = self.peek()
                if esc in _BASIC_ESCAPES:
                    out.append(_BASIC_ESCAPES[esc])
                    self.pos += 1
                elif esc == "u":
                    code = self.text[self.pos + 1:self.pos + 5]
                    if not re.fullmatch(r"[0-9A-Fa-f]{4}", code):
                        raise self.error("invalid \\u escape")
                    out.append(chr(int(code, 16)))
                    self.pos += 5
                else:
                    raise self.error(f"invalid escape sequence \\{esc}")
                continue
            out.append(char)

    def parse_array(self) -> list[Any]:
        self.pos += 1
        items: list[Any] = []
        while True:
            self.skip_blank()
            if self.peek() == "]":
                self.pos += 1
                return items
            if not self.peek():
                raise self.error("array is missing its closing ']'")
            items.append(self.parse_value())
            self.skip_blank()
            if self.peek() == ",":
                self.pos += 1
                continue
            if self.peek() == "]":
                self.pos += 1
                return items
            raise self.error("expected ',' or ']' in array")
