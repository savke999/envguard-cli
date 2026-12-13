"""Shared data structures used by every envguard command.

A :class:`Finding` never stores a raw secret value. Secret findings only carry
an already-masked preview, so nothing downstream (text or JSON output) can leak
the original value by accident.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

ERROR = "error"
WARNING = "warning"

CONFIRMED = "confirmed"
POTENTIAL = "potential"


@dataclass
class Finding:
    """A single problem reported to the user."""

    code: str
    severity: str
    message: str
    file: str | None = None
    line: int | None = None
    column: int | None = None
    key: str | None = None
    suggestion: str | None = None
    detail: str | None = None
    confidence: str | None = None
    rule: str | None = None
    masked: str | None = None

    def location(self) -> str | None:
        """Return ``file:line:column`` (as far as known) or ``None``."""
        if not self.file:
            return None
        text = self.file
        if self.line is not None:
            text += f":{self.line}"
            if self.column is not None:
                text += f":{self.column}"
        return text

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dict, omitting empty fields."""
        data = {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "key": self.key,
            "suggestion": self.suggestion,
            "detail": self.detail,
            "confidence": self.confidence,
            "rule": self.rule,
            "masked": self.masked,
        }
        return {name: value for name, value in data.items() if value is not None}


@dataclass
class Report:
    """The result of one command run."""

    command: str
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    stats: dict[str, int] = field(default_factory=dict)
    title: str | None = None
    strict: bool = False
    hook_mode: bool = False

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    @property
    def errors(self) -> int:
        return sum(1 for f in self.findings if f.severity == ERROR)

    @property
    def warnings(self) -> int:
        return sum(1 for f in self.findings if f.severity == WARNING)

    @property
    def failed(self) -> bool:
        """True when the run should fail (exit code 1)."""
        return self.errors > 0 or (self.strict and self.warnings > 0)

    @property
    def exit_code(self) -> int:
        return 1 if self.failed else 0
