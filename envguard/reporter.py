"""Turn a :class:`Report` into human-readable text or JSON.

Output uses plain ASCII so it renders in every terminal, including older
Windows consoles. Colors are added only when the terminal supports them and
the user has not opted out (``--no-color`` or the ``NO_COLOR`` variable).
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, TextIO

from envguard import __version__
from envguard.models import CONFIRMED, ERROR, POTENTIAL, WARNING, Finding, Report


class Style:
    """ANSI styling that degrades to plain text."""

    CODES = {
        "red": "31",
        "yellow": "33",
        "green": "32",
        "cyan": "36",
        "bold": "1",
        "dim": "2",
    }

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def apply(self, text: str, *names: str) -> str:
        if not self.enabled or not text:
            return text
        codes = ";".join(self.CODES[name] for name in names)
        return f"\033[{codes}m{text}\033[0m"

    def red(self, text: str) -> str:
        return self.apply(text, "red", "bold")

    def yellow(self, text: str) -> str:
        return self.apply(text, "yellow", "bold")

    def green(self, text: str) -> str:
        return self.apply(text, "green", "bold")

    def cyan(self, text: str) -> str:
        return self.apply(text, "cyan")

    def bold(self, text: str) -> str:
        return self.apply(text, "bold")

    def dim(self, text: str) -> str:
        return self.apply(text, "dim")


def _enable_windows_ansi(stream: TextIO) -> bool:
    """Turn on ANSI escape processing in the Windows console (Windows 10+)."""
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle_id = -12 if stream is sys.stderr else -11
        handle = kernel32.GetStdHandle(handle_id)
        mode = wintypes.DWORD()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        enable_vt = 0x0004
        if mode.value & enable_vt:
            return True
        return bool(kernel32.SetConsoleMode(handle, mode.value | enable_vt))
    except (AttributeError, OSError, ValueError):
        return False


def color_supported(stream: TextIO, no_color_flag: bool = False) -> bool:
    if no_color_flag or "NO_COLOR" in os.environ:
        return False
    if os.environ.get("FORCE_COLOR", "") not in ("", "0"):
        return True
    if os.environ.get("TERM") == "dumb":
        return False
    try:
        if not stream.isatty():
            return False
    except (AttributeError, ValueError):
        return False
    if os.name == "nt":
        return _enable_windows_ansi(stream)
    return True


# ---------------------------------------------------------------- text output


def render_text(report: Report, style: Style, verbose: bool = False, quiet: bool = False) -> str:
    """Render a report. In quiet mode only failing findings are printed."""
    lines: list[str] = []
    if quiet:
        if not report.failed:
            return ""
        for finding in report.findings:
            if finding.severity == ERROR or report.strict:
                lines.append(_one_line(finding, style))
        if report.hook_mode:
            lines.append(_hook_footer())
        return "\n".join(lines) + "\n"

    if report.title:
        lines.append(style.bold(report.title))
        lines.append("")

    if report.command == "scan":
        confirmed = [f for f in report.findings if f.confidence != POTENTIAL]
        potential = [f for f in report.findings if f.confidence == POTENTIAL]
        if confirmed:
            lines.append(style.bold("Confirmed problems"))
            lines.extend(_block(f, style, verbose) for f in confirmed)
            lines.append("")
        if potential:
            lines.append(style.bold("Potential secrets (please review)"))
            lines.extend(_block(f, style, verbose) for f in potential)
            lines.append("")
    else:
        errors = [f for f in report.findings if f.severity == ERROR]
        warnings = [f for f in report.findings if f.severity != ERROR]
        for finding in errors + warnings:
            lines.append(_block(finding, style, verbose))
        if report.findings:
            lines.append("")

    if verbose and report.notes:
        for note in report.notes:
            lines.append(style.dim(f"  note: {note}"))
        lines.append("")

    lines.append(_summary(report, style))
    if report.hook_mode and report.failed:
        lines.append(_hook_footer())
    return "\n".join(lines) + "\n"


def _label(finding: Finding, style: Style) -> str:
    if finding.severity == ERROR:
        return style.red("ERROR")
    if finding.severity == WARNING:
        return style.yellow("WARN ")
    return style.cyan("INFO ")


def _one_line(finding: Finding, style: Style) -> str:
    location = finding.location()
    prefix = f"{location}: " if location else ""
    masked = f" [{finding.masked}]" if finding.masked else ""
    return f"{_label(finding, style)} {prefix}{finding.message}{masked}"


def _block(finding: Finding, style: Style, verbose: bool) -> str:
    indent = " " * 8
    out = [f"  {_one_line(finding, style)}"]
    if finding.suggestion:
        out.append(f"{indent}{style.green('Fix:')} {finding.suggestion}")
    if finding.detail:
        out.append(f"{indent}{style.dim(finding.detail)}")
    if verbose:
        meta = [f"code={finding.code}"]
        if finding.rule:
            meta.append(f"rule={finding.rule}")
        if finding.confidence:
            meta.append(f"confidence={finding.confidence}")
        out.append(f"{indent}{style.dim(' '.join(meta))}")
    return "\n".join(out)


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _stat_text(name: str, value: int) -> str:
    """``files_scanned`` -> ``1 file scanned`` / ``3 files scanned``."""
    words = name.split("_")
    if value == 1 and words[0].endswith("s"):
        words[0] = words[0][:-1]
    return f"{value} {' '.join(words)}"


def _summary(report: Report, style: Style) -> str:
    stats = ", ".join(_stat_text(name, value) for name, value in report.stats.items())
    stats_text = f" ({stats})" if stats else ""
    if not report.findings:
        return style.green("OK") + f" No problems found{stats_text}."
    counts = f"{_plural(report.errors, 'error')}, {_plural(report.warnings, 'warning')}"
    if report.failed:
        reason = " (warnings count as errors in strict mode)" if (
            report.strict and report.errors == 0
        ) else ""
        return style.red("FAILED") + f" {counts}{stats_text}{reason}."
    return style.yellow("PASSED WITH WARNINGS") + f" {counts}{stats_text}."


def _hook_footer() -> str:
    return (
        "\nCommit blocked by envguard. Fix the problems above, then commit again.\n"
        "If a finding is a false positive, add the comment 'envguard:ignore' to that line.\n"
        "To skip the check once (not recommended): git commit --no-verify"
    )


# ---------------------------------------------------------------- JSON output


def report_to_dict(report: Report) -> dict[str, Any]:
    return {
        "tool": "envguard",
        "version": __version__,
        "command": report.command,
        "ok": not report.failed,
        "exit_code": report.exit_code,
        "summary": {
            "errors": report.errors,
            "warnings": report.warnings,
            "confirmed": sum(1 for f in report.findings if f.confidence == CONFIRMED),
            "potential": sum(1 for f in report.findings if f.confidence == POTENTIAL),
            **report.stats,
        },
        "findings": [finding.to_dict() for finding in report.findings],
        "notes": list(report.notes),
    }


def render_json(report: Report) -> str:
    return json.dumps(report_to_dict(report), indent=2, ensure_ascii=False) + "\n"


def render_error_json(command: str | None, message: str, exit_code: int) -> str:
    payload = {
        "tool": "envguard",
        "version": __version__,
        "command": command,
        "ok": False,
        "exit_code": exit_code,
        "error": message,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
