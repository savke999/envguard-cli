"""Small helpers shared across modules: safe file reading, masking and heuristics."""

from __future__ import annotations

import os
import sys
from pathlib import Path

BINARY_SNIFF_BYTES = 8192

# Words that mark a file as a template that is meant to be committed.
TEMPLATE_MARKERS = ("example", "sample", "template", "dist", "defaults", "tpl")

# Key-name fragments that suggest a value is sensitive.
SENSITIVE_KEY_PARTS = (
    "PASSWORD",
    "PASSWD",
    "PWD",
    "SECRET",
    "TOKEN",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AUTH",
    "DSN",
    "DATABASE_URL",
)

_PLACEHOLDER_EXACT = {
    "changeme",
    "change_me",
    "change-me",
    "changethis",
    "replaceme",
    "replace_me",
    "replace-me",
    "todo",
    "tbd",
    "fixme",
    "none",
    "null",
    "nil",
    "undefined",
    "placeholder",
    "example",
    "sample",
    "dummy",
    "fake",
    "test",
    "secret",
    "password",
    "pass",
    "token",
    "key",
    "value",
    "your-value",
    "...",
}

_PLACEHOLDER_PARTS = (
    "example",
    "placeholder",
    "changeme",
    "change_me",
    "change-me",
    "replace_me",
    "replace-me",
    "replaceme",
    "your_",
    "your-",
    "yourkey",
    "yoursecret",
    "dummy",
    "xxxx",
    "****",
    "${",
    "{{",
    "_here",
    "-here",
)


class FileReadError(Exception):
    """Raised when a file cannot be read. The message is safe to show users."""


def read_bytes_safely(path: Path, max_bytes: int | None = None) -> bytes:
    """Read a file's bytes, turning OS errors into friendly :class:`FileReadError`."""
    try:
        if max_bytes is not None:
            size = path.stat().st_size
            if size > max_bytes:
                raise FileReadError(
                    f"{path} is larger than the {max_bytes // 1024} KB limit and was skipped"
                )
        return path.read_bytes()
    except FileReadError:
        raise
    except FileNotFoundError:
        raise FileReadError(f"File not found: {path}") from None
    except IsADirectoryError:
        raise FileReadError(f"{path} is a directory, not a file") from None
    except PermissionError:
        raise FileReadError(
            f"Permission denied while reading {path}. Check the file permissions."
        ) from None
    except OSError as exc:
        reason = exc.strerror or exc.__class__.__name__
        raise FileReadError(f"Could not read {path}: {reason}") from None


def decode_text(data: bytes) -> tuple[str, bool]:
    """Decode bytes as UTF-8 (BOM tolerated). Returns ``(text, had_decode_errors)``."""
    try:
        return data.decode("utf-8-sig"), False
    except UnicodeDecodeError:
        return data.decode("utf-8-sig", errors="replace"), True


def read_text_safely(path: Path, max_bytes: int | None = None) -> tuple[str, bool]:
    """Read and decode a text file. See :func:`decode_text`."""
    return decode_text(read_bytes_safely(path, max_bytes))


def is_binary(data: bytes) -> bool:
    """Heuristic: a NUL byte near the start means the file is binary."""
    return b"\x00" in data[:BINARY_SNIFF_BYTES]


def mask_secret(value: str, visible_prefix: str = "") -> str:
    """Return a masked representation that never contains the secret itself.

    Only a known, non-secret format prefix (such as ``ghp_``) may be shown.
    The masked part always has a fixed width so its length leaks nothing.
    """
    return f"{visible_prefix}******** ({len(value)} chars)"


def is_placeholder(value: str) -> bool:
    """True if ``value`` looks like a template placeholder rather than a real value."""
    text = value.strip().lower()
    if not text:
        return True
    if text in _PLACEHOLDER_EXACT:
        return True
    if len(text) >= 3 and len(set(text)) == 1:  # "xxxxxxxx", "********"
        return True
    if text.startswith("$") or text.startswith("%"):
        return True  # references such as $OTHER_VAR or %APPDATA%
    if text.startswith("<") and text.endswith(">"):
        return True  # <your-api-key>
    return any(part in text for part in _PLACEHOLDER_PARTS)


def is_sensitive_key(key: str) -> bool:
    upper = key.upper()
    return any(part in upper for part in SENSITIVE_KEY_PARTS)


def is_template_env_name(name: str) -> bool:
    lowered = name.lower()
    return any(marker in lowered for marker in TEMPLATE_MARKERS)


def is_local_env_file(name: str) -> bool:
    """True for files that usually hold real local secrets (``.env``, ``.env.local``, ``prod.env``).

    Template files such as ``.env.example`` or ``.env.sample`` return False.
    """
    lowered = name.lower()
    looks_like_env = (
        lowered == ".env"
        or lowered.startswith(".env.")
        or (lowered.endswith(".env") and len(lowered) > 4)
    )
    return looks_like_env and not is_template_env_name(lowered)


def display_path(path: Path, base: Path) -> str:
    """Show ``path`` relative to ``base`` when possible, always with forward slashes."""
    try:
        rel = path.resolve().relative_to(base.resolve())
        return rel.as_posix() or "."
    except (ValueError, OSError):
        return path.as_posix()


def is_ci() -> bool:
    value = os.environ.get("CI", "").strip().lower()
    return value not in ("", "0", "false", "no")


def is_interactive() -> bool:
    """True when we may ask the user a question (a real terminal and not CI)."""
    if is_ci():
        return False
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False
