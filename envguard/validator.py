"""Compare a parsed ``.env`` against its ``.env.example`` template.

Every message is written in plain language and none of them contain a
variable's value: only names, line numbers and file names.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from envguard.models import ERROR, WARNING, Finding
from envguard.parser import EnvFile
from envguard.utils import is_placeholder, is_sensitive_key


@dataclass
class ValidationOptions:
    allow_extra: bool = False
    allow_empty: frozenset[str] = field(default_factory=frozenset)


def validate(
    env: EnvFile | None,
    example: EnvFile | None,
    options: ValidationOptions | None = None,
    env_label: str = ".env",
    example_label: str = ".env.example",
) -> list[Finding]:
    """Return findings for syntax, duplicates, missing, empty, unexpected and placeholder values."""
    opts = options or ValidationOptions()
    findings: list[Finding] = []

    if env is not None:
        findings.extend(_syntax_findings(env, env_label))
        findings.extend(_duplicate_findings(env, env_label, is_template=False))
    if example is not None:
        findings.extend(_syntax_findings(example, example_label))
        findings.extend(_duplicate_findings(example, example_label, is_template=True))

    if env is None:
        return findings

    env_keys = env.keys()
    env_key_set = set(env_keys)

    if example is not None:
        for key in example.keys():
            if key not in env_key_set:
                findings.append(_missing_finding(key, example, env_label, example_label))

    example_entries = {key: example.last(key) for key in example.keys()} if example else {}

    for key in env_keys:
        entry = env.last(key)
        if entry is None:  # pragma: no cover - keys() only returns existing keys
            continue
        value = entry.value.strip()
        if not value:
            if key not in opts.allow_empty:
                findings.append(
                    Finding(
                        code="empty-value",
                        severity=WARNING,
                        message=f"{key} is empty",
                        file=env_label,
                        line=entry.line,
                        key=key,
                        suggestion=(
                            f"Give {key} a value in {env_label}, or add it to "
                            "allow_empty in envguard.toml if empty is intended"
                        ),
                    )
                )
            continue

        template = example_entries.get(key)
        if _looks_unconfigured(key, value, template.value if template else None):
            findings.append(
                Finding(
                    code="placeholder-value",
                    severity=WARNING,
                    message=f"{key} still has a placeholder value",
                    file=env_label,
                    line=entry.line,
                    key=key,
                    suggestion=f"Replace the placeholder with the real value for {key}",
                )
            )

        if example is not None and key not in example_entries and not opts.allow_extra:
            findings.append(
                Finding(
                    code="unexpected-variable",
                    severity=WARNING,
                    message=f"{key} is set in {env_label} but not listed in {example_label}",
                    file=env_label,
                    line=entry.line,
                    key=key,
                    suggestion=(
                        f"Add '{key}=' to {example_label} (without the real value) so "
                        "teammates know it exists, or remove it if it is no longer used"
                    ),
                )
            )

    return findings


def _syntax_findings(env: EnvFile, label: str) -> Iterable[Finding]:
    for issue in env.issues:
        yield Finding(
            code=issue.code,
            severity=ERROR,
            message=issue.message,
            file=label,
            line=issue.line,
            key=issue.key,
            suggestion=issue.suggestion,
        )


def _duplicate_findings(env: EnvFile, label: str, is_template: bool) -> Iterable[Finding]:
    for key, entries in env.by_key().items():
        if len(entries) < 2:
            continue
        lines = ", ".join(str(entry.line) for entry in entries)
        values_differ = len({entry.value for entry in entries}) > 1
        if values_differ and not is_template:
            yield Finding(
                code="duplicate-variable",
                severity=ERROR,
                message=(
                    f"{key} is defined {len(entries)} times with different values "
                    f"(lines {lines})"
                ),
                file=label,
                line=entries[1].line,
                key=key,
                suggestion=(
                    "Keep only one definition. Tools disagree on whether the first or the "
                    "last one wins, so the active value is unpredictable"
                ),
            )
        else:
            yield Finding(
                code="duplicate-variable",
                severity=WARNING,
                message=f"{key} is defined {len(entries)} times (lines {lines})",
                file=label,
                line=entries[1].line,
                key=key,
                suggestion="Remove the extra definitions",
            )


def _missing_finding(
    key: str, example: EnvFile, env_label: str, example_label: str
) -> Finding:
    template = example.last(key)
    detail = None
    line = None
    if template is not None:
        line = template.line
        if template.doc:
            detail = f"Described in {example_label}: {template.doc}"
    return Finding(
        code="missing-variable",
        severity=ERROR,
        message=f"{key} is missing from {env_label}",
        file=env_label,
        key=key,
        suggestion=f"Add a line like '{key}=<your value>' to {env_label}",
        detail=detail or (f"Listed on line {line} of {example_label}" if line else None),
    )


def _looks_unconfigured(key: str, value: str, template_value: str | None) -> bool:
    if value.isdigit():
        return False  # PORT=0000 or RETRIES=111 are legitimate values
    if is_placeholder(value):
        # Short generic words like "test" only count for sensitive keys,
        # otherwise APP_ENV=test would be reported.
        return is_sensitive_key(key) or not value.isalpha()
    if template_value and value == template_value.strip() and is_sensitive_key(key):
        return True
    return False
