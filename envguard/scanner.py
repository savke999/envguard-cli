"""A small, local, line-based secret scanner.

Design notes:

* Rules are split into *confirmed* (a provider-specific format that is very
  unlikely to appear by accident) and *potential* (generic assignments such as
  ``password = "..."`` that need a human to review).
* Every pattern uses bounded quantifiers and no nested repetition, so matching
  time stays linear in the line length (no catastrophic backtracking).
* Matched values are masked immediately; the raw value never leaves this module.
* A line containing ``envguard:ignore`` is skipped, for known false positives.
"""

from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from envguard.models import CONFIRMED, POTENTIAL
from envguard.utils import (
    FileReadError,
    decode_text,
    is_binary,
    is_local_env_file,
    is_placeholder,
    mask_secret,
    read_bytes_safely,
)

IGNORE_MARKER = "envguard:ignore"
MAX_LINE_LENGTH = 20_000

DEFAULT_EXCLUDES: tuple[str, ...] = (
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    "*.egg-info",
    ".idea",
    "*.min.js",
    "*.map",
    "*.lock",
    "package-lock.json",
)

BINARY_EXTENSIONS = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".pdf",
        ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war",
        ".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".pyc", ".pyo",
        ".whl", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4",
        ".mov", ".avi", ".wav", ".sqlite", ".db",
    }
)

# Files where unquoted values (KEY=value, key: value) are normal.
_CONFIG_EXTENSIONS = frozenset(
    {".env", ".ini", ".cfg", ".conf", ".properties", ".yaml", ".yml", ".toml"}
)

_LOCAL_HOSTS = ("localhost", "127.0.0.1", "0.0.0.0", "::1", "host.docker.internal")


@dataclass(frozen=True)
class Rule:
    """One detection rule."""

    id: str
    name: str
    pattern: re.Pattern[str]
    confidence: str
    group: int = 1
    prefix_len: int = 0
    accept: Callable[[re.Match[str], str], str | None] | None = None
    """Optional filter: return None to drop a match, or a confidence level."""


@dataclass
class SecretMatch:
    """A detected secret. Only the masked form is kept."""

    rule_id: str
    rule_name: str
    confidence: str
    line: int
    column: int
    masked: str


@dataclass
class ScanSummary:
    files_scanned: int = 0
    skipped: list[tuple[str, str]] = field(default_factory=list)
    local_env_files: list[str] = field(default_factory=list)


_TEMPLATE_EXPR = re.compile(r"\{[^{}]{0,200}\}")


def _is_template_expression(value: str) -> bool:
    """f-strings, Jinja/Handlebars and ${VAR} references are code, not secrets."""
    return bool(_TEMPLATE_EXPR.search(value))


def _accept_generic(match: re.Match[str], filename: str) -> str | None:
    value = match.group("value")
    if _is_template_expression(value):
        return None
    quoted = bool(match.group("q"))
    if not quoted and not _is_config_file(filename):
        return None  # e.g. `password = get_password()` in source code
    if is_placeholder(value) or value.isdigit():
        return None
    lowered = value.lower()
    if lowered in ("true", "false", "required", "optional", "string", "str", "bool"):
        return None
    if any(ref in lowered for ref in ("process.env", "os.environ", "getenv", "env(", "secrets.")):
        return None
    return POTENTIAL


def _accept_database_url(match: re.Match[str], filename: str) -> str | None:
    password = match.group(3)
    if _is_template_expression(password) or is_placeholder(password):
        return None
    if password.lower() in ("password", "pass", "pwd"):
        return None
    host = match.group(4).lower()
    if host in _LOCAL_HOSTS or host.startswith("127."):
        return POTENTIAL  # local development credentials, still worth a look
    return CONFIRMED


def _accept_aws_key_id(match: re.Match[str], filename: str) -> str | None:
    # AWS documentation uses a public example key ID that ends in "EXAMPLE".
    return POTENTIAL if match.group(1).endswith("EXAMPLE") else CONFIRMED


def _rule(
    rule_id: str,
    name: str,
    regex: str,
    confidence: str = CONFIRMED,
    group: int = 1,
    prefix_len: int = 0,
    accept: Callable[[re.Match[str], str], str | None] | None = None,
    flags: int = 0,
) -> Rule:
    return Rule(rule_id, name, re.compile(regex, flags), confidence, group, prefix_len, accept)


RULES: tuple[Rule, ...] = (
    _rule(
        "private-key",
        "Private key",
        r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----)",
    ),
    _rule(
        "aws-access-key-id",
        "AWS access key ID",
        r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b",
        prefix_len=4,
        accept=_accept_aws_key_id,
    ),
    _rule(
        "aws-secret-access-key",
        "AWS secret access key",
        r"aws_?secret_?access_?key[\"']?\s{0,5}[:=]{1,2}\s{0,5}[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
        flags=re.IGNORECASE,
    ),
    _rule(
        "github-token",
        "GitHub token",
        r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b",
        prefix_len=4,
    ),
    _rule(
        "github-fine-grained-token",
        "GitHub fine-grained token",
        r"\b(github_pat_[A-Za-z0-9_]{60,255})\b",
        prefix_len=11,
    ),
    _rule("gitlab-token", "GitLab token", r"\b(glpat-[A-Za-z0-9_\-]{20,50})(?![A-Za-z0-9_\-])", prefix_len=6),
    _rule("slack-token", "Slack token", r"\b(xox[baprs]-[A-Za-z0-9\-]{10,200})", prefix_len=5),
    _rule(
        "slack-webhook",
        "Slack webhook URL",
        r"(https://hooks\.slack\.com/services/T[A-Za-z0-9_]{8,20}/B[A-Za-z0-9_]{8,20}/[A-Za-z0-9_]{20,40})",
        prefix_len=len("https://hooks.slack.com/services/"),
    ),
    _rule(
        "stripe-secret-key",
        "Stripe live secret key",
        r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,247})\b",
        prefix_len=8,
    ),
    _rule(
        "google-api-key",
        "Google API key",
        r"\b(AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])",
        prefix_len=4,
    ),
    _rule(
        "anthropic-api-key",
        "Anthropic API key",
        r"\b(sk-ant-[A-Za-z0-9_\-]{32,300})",
        prefix_len=7,
    ),
    _rule(
        "openai-api-key",
        "OpenAI API key",
        r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,300})",
        prefix_len=3,
    ),
    _rule(
        "openai-legacy-api-key",
        "OpenAI API key",
        r"\b(sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})\b",
        prefix_len=3,
    ),
    _rule(
        "sendgrid-api-key",
        "SendGrid API key",
        r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})(?![A-Za-z0-9_\-])",
        prefix_len=3,
    ),
    _rule("npm-token", "npm access token", r"\b(npm_[A-Za-z0-9]{36})\b", prefix_len=4),
    _rule(
        "pypi-token",
        "PyPI API token",
        r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,300})",
        prefix_len=5,
    ),
    _rule(
        "azure-storage-key",
        "Azure storage account key",
        r"AccountKey=([A-Za-z0-9+/]{86}==)",
    ),
    _rule(
        "database-url-credentials",
        "Database URL with password",
        r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver)://)"
        r"([^\s:/@\"']{1,128}):([^\s@/\"']{1,256})@([^\s/:\"'?#,;]{1,255})",
        group=3,
        accept=_accept_database_url,
    ),
    _rule(
        "jwt",
        "JSON Web Token",
        r"\b(eyJ[A-Za-z0-9_\-]{10,2000}\.eyJ[A-Za-z0-9_\-]{10,4000}\.[A-Za-z0-9_\-]{10,2000})",
        confidence=POTENTIAL,
        prefix_len=3,
    ),
    _rule(
        "generic-secret-assignment",
        "Hard-coded secret",
        # Anchored on the keyword itself (no leading wildcard) to keep matching linear.
        r"(?:password|passwd|pwd|secret|token|api[_\-]?key|access[_\-]?key|private[_\-]?key|credentials?)"
        r"[A-Za-z0-9_.\-]{0,40}[\"']?\s{0,5}(?::=|=>|:|=)\s{0,5}"
        r"(?P<q>[\"'`]?)(?P<value>[^\s\"'`,;]{8,300})",
        confidence=POTENTIAL,
        group=0,
        accept=_accept_generic,
        flags=re.IGNORECASE,
    ),
)

RULE_IDS = frozenset(rule.id for rule in RULES)


def _is_config_file(filename: str) -> bool:
    name = PurePosixPath(filename.replace("\\", "/")).name.lower()
    if name.startswith(".env") or name.endswith(".env"):
        return True
    return PurePosixPath(name).suffix in _CONFIG_EXTENSIONS


class Scanner:
    """Scans text and files for secrets using :data:`RULES`."""

    def __init__(
        self,
        ignore_rules: Iterable[str] = (),
        max_file_size: int = 1024 * 1024,
    ) -> None:
        ignored = set(ignore_rules)
        self.rules = tuple(rule for rule in RULES if rule.id not in ignored)
        self.max_file_size = max_file_size

    def scan_text(self, text: str, filename: str = "") -> list[SecretMatch]:
        matches: list[SecretMatch] = []
        for line_no, line in enumerate(text.splitlines(), start=1):
            if IGNORE_MARKER in line:
                continue
            if len(line) > MAX_LINE_LENGTH:
                line = line[:MAX_LINE_LENGTH]
            matches.extend(self._scan_line(line, line_no, filename))
        return matches

    def _scan_line(self, line: str, line_no: int, filename: str) -> list[SecretMatch]:
        found: list[tuple[int, int, SecretMatch]] = []
        for rule in self.rules:
            for match in rule.pattern.finditer(line):
                confidence = rule.confidence
                if rule.accept is not None:
                    accepted = rule.accept(match, filename)
                    if accepted is None:
                        continue
                    confidence = accepted
                if rule.group == 0:
                    start, end = match.span("value")
                    secret = match.group("value")
                else:
                    start, end = match.span(rule.group)
                    secret = match.group(rule.group)
                prefix = secret[: rule.prefix_len] if rule.prefix_len else ""
                if rule.id == "private-key":
                    masked = "[private key header]"
                else:
                    masked = mask_secret(secret, prefix)
                found.append(
                    (
                        start,
                        end,
                        SecretMatch(
                            rule_id=rule.id,
                            rule_name=rule.name,
                            confidence=confidence,
                            line=line_no,
                            column=start + 1,
                            masked=masked,
                        ),
                    )
                )
        return _drop_overlaps(found)

    def scan_bytes(self, data: bytes, filename: str) -> list[SecretMatch] | None:
        """Scan raw file content. Returns ``None`` for binary data."""
        if is_binary(data):
            return None
        text, _ = decode_text(data)
        return self.scan_text(text, filename)

    def scan_file(self, path: Path, filename: str | None = None) -> list[SecretMatch] | None:
        """Scan one file. Raises :class:`FileReadError`; returns ``None`` if binary."""
        data = read_bytes_safely(path, self.max_file_size)
        return self.scan_bytes(data, filename or path.name)


def _drop_overlaps(found: list[tuple[int, int, SecretMatch]]) -> list[SecretMatch]:
    """When rules overlap on the same text, keep the most specific (confirmed first)."""
    found.sort(key=lambda item: (item[2].confidence != CONFIRMED, item[0]))
    kept: list[tuple[int, int, SecretMatch]] = []
    for start, end, match in found:
        if any(start < k_end and k_start < end for k_start, k_end, _ in kept):
            continue
        kept.append((start, end, match))
    kept.sort(key=lambda item: item[0])
    return [match for _, _, match in kept]


def is_excluded(rel_path: str, patterns: Iterable[str]) -> bool:
    """Check a forward-slash relative path against exclude globs.

    A pattern matches the whole relative path, the file name, or any directory
    name in the path (so ``node_modules`` excludes it at any depth).
    """
    rel = rel_path.replace("\\", "/").strip("/")
    parts = rel.split("/") if rel else []
    for pattern in patterns:
        pat = pattern.replace("\\", "/").strip("/")
        if not pat:
            continue
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel, pat + "/*"):
            return True
        if any(fnmatch.fnmatch(part, pat) for part in parts):
            return True
    return False


def iter_files(
    paths: Iterable[Path],
    base: Path,
    excludes: Iterable[str],
    summary: ScanSummary,
) -> Iterator[tuple[Path, str]]:
    """Yield ``(path, display_name)`` for every file to scan.

    Files given explicitly are always scanned. Inside directories, excluded
    paths, symlinks, binary extensions and local secret files (``.env``) are skipped.
    """
    exclude_list = list(excludes)
    seen: set[str] = set()

    def rel(path: Path) -> str:
        try:
            return path.resolve().relative_to(base.resolve()).as_posix()
        except (ValueError, OSError):
            return path.as_posix()

    for root in paths:
        if root.is_file():
            key = os.path.normcase(str(root.resolve()))
            if key not in seen:
                seen.add(key)
                yield root, rel(root)
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            current = Path(dirpath)
            dirnames[:] = sorted(
                d for d in dirnames
                if not (current / d).is_symlink()
                and not is_excluded(rel(current / d), exclude_list)
            )
            for name in sorted(filenames):
                path = current / name
                shown = rel(path)
                if path.is_symlink():
                    continue
                if is_excluded(shown, exclude_list):
                    continue
                if is_local_env_file(name):
                    summary.local_env_files.append(shown)
                    continue
                if path.suffix.lower() in BINARY_EXTENSIONS:
                    continue
                key = os.path.normcase(str(path.resolve()))
                if key in seen:
                    continue
                seen.add(key)
                yield path, shown


__all__ = [
    "DEFAULT_EXCLUDES",
    "IGNORE_MARKER",
    "RULES",
    "RULE_IDS",
    "Rule",
    "ScanSummary",
    "Scanner",
    "SecretMatch",
    "FileReadError",
    "is_excluded",
    "iter_files",
]
