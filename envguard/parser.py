"""A strict, side-effect-free parser for ``.env`` files.

Supported syntax::

    # comment
    KEY=value
    KEY = value            # whitespace around '=' and inline comments
    KEY="double quoted"    # \\n, \\t, \\", \\\\ escapes; may span several lines
    KEY='single quoted'    # literal, may span several lines
    export KEY=value       # optional shell 'export' prefix

Values are never interpolated, expanded or executed: ``${OTHER}`` and
``$(command)`` are kept as plain text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from envguard.utils import read_text_safely

KEY_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_INLINE_COMMENT = re.compile(r"\s#")
_DOUBLE_QUOTE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "$": "$"}

SYNTAX_ERROR = "syntax-error"
INVALID_NAME = "invalid-name"
ENCODING_ERROR = "encoding-error"


@dataclass
class EnvEntry:
    """One ``KEY=value`` assignment."""

    key: str
    value: str
    line: int
    quote: str | None = None
    exported: bool = False
    doc: str | None = None


@dataclass
class ParseIssue:
    """A syntax problem found while parsing. Never contains the variable's value."""

    line: int
    code: str
    message: str
    suggestion: str | None = None
    key: str | None = None


@dataclass
class EnvFile:
    """The parsed content of one env file."""

    path: Path | None = None
    entries: list[EnvEntry] = field(default_factory=list)
    issues: list[ParseIssue] = field(default_factory=list)

    def keys(self) -> list[str]:
        """Unique keys in order of first appearance."""
        seen: dict[str, None] = {}
        for entry in self.entries:
            seen.setdefault(entry.key, None)
        return list(seen)

    def by_key(self) -> dict[str, list[EnvEntry]]:
        grouped: dict[str, list[EnvEntry]] = {}
        for entry in self.entries:
            grouped.setdefault(entry.key, []).append(entry)
        return grouped

    def last(self, key: str) -> EnvEntry | None:
        for entry in reversed(self.entries):
            if entry.key == key:
                return entry
        return None


def parse_env_file(path: Path) -> EnvFile:
    """Parse a file from disk. Raises :class:`envguard.utils.FileReadError`."""
    text, had_errors = read_text_safely(path)
    result = parse_env_text(text, path)
    if had_errors:
        result.issues.insert(
            0,
            ParseIssue(
                line=1,
                code=ENCODING_ERROR,
                message="File is not valid UTF-8; some characters could not be read",
                suggestion="Save the file with UTF-8 encoding",
            ),
        )
    return result


def parse_env_text(text: str, path: Path | None = None) -> EnvFile:
    """Parse env-file text. Never raises on bad input; problems become issues."""
    result = EnvFile(path=path)
    lines = text.splitlines()
    index = 0
    doc_lines: list[str] = []

    while index < len(lines):
        raw = lines[index]
        line_no = index + 1
        index += 1
        stripped = raw.strip()

        if not stripped:
            doc_lines = []
            continue
        if stripped.startswith("#"):
            doc_lines.append(stripped.lstrip("#").strip())
            continue

        doc = " ".join(part for part in doc_lines if part) or None
        doc_lines = []
        body = raw.lstrip()
        exported = False
        if body.startswith("export ") or body.startswith("export\t"):
            body = body[len("export"):].lstrip()
            exported = True

        if "=" not in body:
            result.issues.append(_missing_equals_issue(line_no, body.strip(), exported))
            continue

        key_part, _, rest = body.partition("=")
        key = key_part.strip()
        if not key:
            result.issues.append(
                ParseIssue(
                    line=line_no,
                    code=SYNTAX_ERROR,
                    message="Line starts with '=' but has no variable name",
                    suggestion="Write it as NAME=value",
                )
            )
            continue

        value, quote, index, problem = _parse_value(rest, lines, index, line_no)
        if problem is not None:
            problem.key = key if KEY_PATTERN.match(key) else None
            result.issues.append(problem)
            if problem.code == SYNTAX_ERROR and "never closed" in problem.message:
                continue

        if not KEY_PATTERN.match(key):
            result.issues.append(_invalid_name_issue(line_no, key))
            continue

        result.entries.append(
            EnvEntry(key=key, value=value, line=line_no, quote=quote, exported=exported, doc=doc)
        )

    return result


def _parse_value(
    rest: str, lines: list[str], index: int, line_no: int
) -> tuple[str, str | None, int, ParseIssue | None]:
    """Parse the text after '='. Returns ``(value, quote, next_index, issue)``."""
    text = rest.lstrip()
    if text[:1] in ('"', "'"):
        quote = text[0]
        value, trailing, new_index, closed = _read_quoted(text[1:], quote, lines, index)
        if not closed:
            issue = ParseIssue(
                line=line_no,
                code=SYNTAX_ERROR,
                message=f"Quote ({quote}) opened on line {line_no} is never closed",
                suggestion=f"Add the closing {quote} at the end of the value",
            )
            # Do not swallow the rest of the file: continue on the next line.
            return "", quote, index, issue
        trailing = trailing.strip()
        if trailing and not trailing.startswith("#"):
            issue = ParseIssue(
                line=line_no,
                code=SYNTAX_ERROR,
                message="Unexpected text after the closing quote",
                suggestion="Remove the extra text or put it inside the quotes",
            )
            return value, quote, new_index, issue
        return value, quote, new_index, None

    match = _INLINE_COMMENT.search(rest)
    value = rest[: match.start()] if match else rest
    return value.strip(), None, index, None


def _read_quoted(
    text: str, quote: str, lines: list[str], index: int
) -> tuple[str, str, int, bool]:
    """Read a quoted value that may continue on the following lines."""
    buffer: list[str] = []
    while True:
        pos = 0
        while pos < len(text):
            char = text[pos]
            if quote == '"' and char == "\\" and pos + 1 < len(text):
                nxt = text[pos + 1]
                buffer.append(_DOUBLE_QUOTE_ESCAPES.get(nxt, "\\" + nxt))
                pos += 2
                continue
            if char == quote:
                return "".join(buffer), text[pos + 1:], index, True
            buffer.append(char)
            pos += 1
        if index >= len(lines):
            return "".join(buffer), "", index, False
        buffer.append("\n")
        text = lines[index]
        index += 1


def _missing_equals_issue(line_no: int, body: str, exported: bool) -> ParseIssue:
    if KEY_PATTERN.match(body):
        if exported:
            message = f"'export {body}' has no value assigned"
        else:
            message = f"'{body}' has no '=' sign, so it does not define a value"
        return ParseIssue(
            line=line_no,
            code=SYNTAX_ERROR,
            message=message,
            suggestion=f"Write it as {body}=value (or {body}= for an empty value)",
            key=body,
        )
    return ParseIssue(
        line=line_no,
        code=SYNTAX_ERROR,
        message="Line is not a valid NAME=value assignment",
        suggestion="Use NAME=value, or start the line with # to make it a comment",
    )


def _invalid_name_issue(line_no: int, key: str) -> ParseIssue:
    shown = key if len(key) <= 40 else key[:37] + "..."
    fixed = re.sub(r"[^A-Za-z0-9_]", "_", key.strip())
    if fixed and fixed[0].isdigit():
        fixed = "_" + fixed
    suggestion = "Names may only contain letters, digits and _ and must not start with a digit"
    if fixed and KEY_PATTERN.match(fixed):
        suggestion += f" (for example {fixed})"
    return ParseIssue(
        line=line_no,
        code=INVALID_NAME,
        message=f"'{shown}' is not a valid variable name",
        suggestion=suggestion,
    )
