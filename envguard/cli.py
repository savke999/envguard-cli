"""Command-line interface: argument parsing and the five commands.

Exit codes (stable, safe to rely on in scripts and CI):

* 0: no problems (warnings alone do not fail unless ``--strict``)
* 1: problems found, or the action was refused (e.g. a foreign Git hook exists)
* 2: usage or setup error (bad arguments, invalid config, files not found)
* 130: interrupted with Ctrl+C
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from envguard import __version__
from envguard import git_integration as git
from envguard.config import (
    CONFIG_FILENAME,
    DEFAULT_CONFIG_TEMPLATE,
    Config,
    ConfigError,
    load_config,
    load_pyproject_section,
)
from envguard.models import CONFIRMED, ERROR, WARNING, Finding, Report
from envguard.parser import ENCODING_ERROR, EnvFile, ParseIssue, parse_env_text
from envguard.reporter import (
    Style,
    color_supported,
    render_error_json,
    render_json,
    render_text,
)
from envguard.scanner import (
    DEFAULT_EXCLUDES,
    RULES,
    Scanner,
    ScanSummary,
    SecretMatch,
    is_excluded,
    iter_files,
)
from envguard.utils import (
    FileReadError,
    display_path,
    is_binary,
    is_interactive,
    is_local_env_file,
    read_text_safely,
)
from envguard.validator import ValidationOptions, validate

EXIT_OK = 0
EXIT_PROBLEMS = 1
EXIT_USAGE = 2
EXIT_INTERRUPTED = 130


class UsageError(Exception):
    """A problem with how envguard was called or set up (exit code 2)."""


@dataclass
class ActionResult:
    """Outcome of init / install-hook / uninstall-hook."""

    command: str
    exit_code: int = EXIT_OK
    messages: list[tuple[str, str]] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)

    def say(self, level: str, text: str) -> None:
        self.messages.append((level, text))


# ------------------------------------------------------------------ parsing

EPILOG = """\
examples:
  envguard check                 compare .env with .env.example
  envguard scan                  look for exposed secrets in this folder
  envguard scan --staged         check only the files staged for commit
  envguard init                  create envguard.toml and suggest .gitignore rules
  envguard install-hook          block commits that contain secrets

exit codes: 0 = OK, 1 = problems found, 2 = usage or setup error
"""


def build_parser() -> argparse.ArgumentParser:
    output = argparse.ArgumentParser(add_help=False)
    group = output.add_argument_group("output options")
    group.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text). json is meant for CI tools",
    )
    group.add_argument(
        "--json",
        dest="format",
        action="store_const",
        const="json",
        help="shortcut for --format json",
    )
    noise = group.add_mutually_exclusive_group()
    noise.add_argument("-q", "--quiet", action="store_true", help="only print problems")
    noise.add_argument(
        "-v", "--verbose", action="store_true", help="show extra details (never secret values)"
    )
    group.add_argument("--no-color", action="store_true", help="disable colored output")
    group.add_argument(
        "--config", type=Path, metavar="FILE", help="use this config file instead of envguard.toml"
    )

    parser = argparse.ArgumentParser(
        prog="envguard",
        description=(
            "Validate .env files against .env.example and catch exposed secrets "
            "before they reach Git. Everything runs locally."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"envguard {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    check = sub.add_parser(
        "check",
        parents=[output],
        help="validate .env against .env.example (plus Git safety checks)",
        description=(
            "Validate .env against .env.example: missing, empty, unexpected, duplicate "
            "and invalid variables, syntax errors, placeholder values, secrets committed "
            "in .env.example, and whether .env is tracked or not ignored by Git."
        ),
    )
    check.add_argument("--env", type=Path, metavar="FILE", help="env file (default: .env)")
    check.add_argument(
        "--example", type=Path, metavar="FILE", help="template file (default: .env.example)"
    )
    check.add_argument("--strict", action="store_true", help="fail on warnings too")
    check.add_argument("--no-git", action="store_true", help="skip the Git checks")

    scan = sub.add_parser(
        "scan",
        parents=[output],
        help="scan files for exposed secrets",
        description=(
            "Scan files for credentials such as API keys, tokens, private keys and "
            "passwords. Secret values are always masked in the output."
        ),
    )
    scan.add_argument("paths", nargs="*", type=Path, help="files or folders (default: .)")
    scan.add_argument(
        "--staged", action="store_true", help="scan the files staged for the next Git commit"
    )
    scan.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="skip matching files or folders (repeatable)",
    )
    scan.add_argument(
        "--strict", action="store_true", help="fail on potential secrets too, not only confirmed"
    )
    scan.add_argument(
        "--list-rules", action="store_true", help="list the detection rules and exit"
    )
    scan.add_argument("--hook", action="store_true", help=argparse.SUPPRESS)

    init = sub.add_parser(
        "init",
        parents=[output],
        help="set up envguard in this project",
        description=(
            "Create envguard.toml, offer to create .env.example from .env (names only, "
            "no values) and offer .gitignore rules. Existing files are never overwritten."
        ),
    )
    init.add_argument(
        "-y", "--yes", action="store_true", help="accept all suggestions without asking"
    )

    install = sub.add_parser(
        "install-hook",
        parents=[output],
        help="install the Git pre-commit hook",
        description="Install a pre-commit hook that runs 'envguard scan --staged'.",
    )
    install.add_argument(
        "--force",
        action="store_true",
        help="replace an existing hook (it is backed up and restored on uninstall)",
    )

    sub.add_parser(
        "uninstall-hook",
        parents=[output],
        help="remove the Git pre-commit hook",
        description="Remove envguard's pre-commit hook and restore any backed-up hook.",
    )
    return parser


# ------------------------------------------------------------------ helpers


def _resolve(path: Path, base: Path) -> Path:
    return path if path.is_absolute() else base / path


def _load_env(path: Path) -> tuple[EnvFile, str]:
    text, had_errors = read_text_safely(path)
    parsed = parse_env_text(text, path)
    if had_errors:
        parsed.issues.insert(
            0,
            ParseIssue(1, ENCODING_ERROR, "File is not valid UTF-8", "Save it as UTF-8"),
        )
    return parsed, text


def _secret_finding(match: SecretMatch, file: str, code: str = "secret") -> Finding:
    if match.confidence == CONFIRMED:
        suggestion = (
            "Remove it from the file and load it from an environment variable instead. "
            "If it was ever committed or shared, revoke and rotate it"
        )
        severity = ERROR
        message = f"{match.rule_name} found"
    else:
        suggestion = (
            "Check whether this is a real credential. If it is not, add the comment "
            "'envguard:ignore' to the line"
        )
        severity = WARNING
        message = f"Possible {match.rule_name.lower()}"
    return Finding(
        code=code,
        severity=severity,
        message=message,
        file=file,
        line=match.line,
        column=match.column,
        suggestion=suggestion,
        confidence=match.confidence,
        rule=match.rule_id,
        masked=match.masked,
    )


# ------------------------------------------------------------------ check


def run_check(args: argparse.Namespace, config: Config, cwd: Path) -> Report:
    settings = config.check
    env_path = _resolve(args.env, cwd) if args.env else _resolve(Path(settings.env_file), config.base_dir)
    example_path = (
        _resolve(args.example, cwd)
        if args.example
        else _resolve(Path(settings.example_file), config.base_dir)
    )
    env_label = display_path(env_path, cwd)
    example_label = display_path(example_path, cwd)

    report = Report(
        command="check",
        title=f"envguard check: {env_label} vs {example_label}",
        strict=args.strict or settings.strict,
    )

    env_exists = env_path.is_file()
    example_exists = example_path.is_file()
    if not env_exists and not example_exists:
        raise UsageError(
            f"Neither {env_label} nor {example_label} was found in {cwd}. "
            "Run 'envguard init' to get started, or point to your files with "
            "--env and --example."
        )

    env: EnvFile | None = None
    example: EnvFile | None = None
    example_text = ""

    if env_exists:
        try:
            env, _ = _load_env(env_path)
        except FileReadError as exc:
            report.add(Finding("read-error", ERROR, str(exc), file=env_label))
    else:
        copy_cmd = "copy" if sys.platform == "win32" else "cp"
        report.add(
            Finding(
                code="env-file-missing",
                severity=ERROR,
                message=f"{env_label} was not found",
                file=env_label,
                suggestion=(
                    f"Create it from the template: {copy_cmd} {example_label} {env_label} "
                    "and fill in the values"
                ),
            )
        )

    if example_exists:
        try:
            example, example_text = _load_env(example_path)
        except FileReadError as exc:
            report.add(Finding("read-error", ERROR, str(exc), file=example_label))
    else:
        report.add(
            Finding(
                code="example-file-missing",
                severity=WARNING,
                message=f"{example_label} was not found, so missing variables cannot be detected",
                file=example_label,
                suggestion=(
                    "Run 'envguard init' to create it from your .env (names only, values are "
                    "left blank) and commit it"
                ),
            )
        )

    options = ValidationOptions(
        allow_extra=settings.allow_extra, allow_empty=frozenset(settings.allow_empty)
    )
    for finding in validate(env, example, options, env_label, example_label):
        report.add(finding)

    if example is not None:
        scanner = Scanner(ignore_rules=config.scan.ignore_rules)
        for match in scanner.scan_text(example_text, example_path.name):
            finding = _secret_finding(match, example_label, code="secret-in-template")
            finding.message = (
                f"{example_label} contains what looks like a real {match.rule_name.lower()}"
                if match.confidence == CONFIRMED
                else f"{example_label} may contain a real {match.rule_name.lower()}"
            )
            finding.suggestion = (
                f"{example_label} is meant to be committed, so use an empty value or a "
                "placeholder such as <your-api-key>. Rotate the credential if it was committed"
            )
            report.add(finding)

    if not args.no_git:
        _git_checks_for_env(report, env_path, env_label, env_exists)

    variables = len(example.keys()) if example else (len(env.keys()) if env else 0)
    report.stats["variables_checked"] = variables
    return report


def _git_checks_for_env(report: Report, env_path: Path, env_label: str, env_exists: bool) -> None:
    try:
        repo = git.find_repo_root(env_path.parent)
        if repo is None:
            report.notes.append("Not inside a Git repository: Git checks were skipped")
            return
        if env_exists and git.is_tracked(repo, env_path):
            report.add(
                Finding(
                    code="env-tracked",
                    severity=ERROR,
                    message=f"{env_label} is tracked by Git, so its secrets end up in the repository",
                    file=env_label,
                    suggestion=(
                        f"Stop tracking it with 'git rm --cached {env_label}', add it to "
                        ".gitignore, and rotate any secrets that were pushed"
                    ),
                )
            )
        elif env_exists and not git.is_ignored(repo, env_path):
            report.add(
                Finding(
                    code="env-not-ignored",
                    severity=WARNING,
                    message=f"{env_label} is not listed in .gitignore and could be committed by accident",
                    file=env_label,
                    suggestion=f"Add '{env_path.name}' to .gitignore (or run 'envguard init')",
                )
            )
    except git.GitNotFoundError:
        report.notes.append("Git is not installed: Git checks were skipped")
    except git.GitError as exc:
        report.notes.append(f"Git checks were skipped: {exc}")


# ------------------------------------------------------------------ scan


def run_scan(args: argparse.Namespace, config: Config, cwd: Path) -> Report:
    settings = config.scan
    scanner = Scanner(
        ignore_rules=settings.ignore_rules, max_file_size=settings.max_file_size_kb * 1024
    )
    excludes = list(DEFAULT_EXCLUDES if settings.use_default_excludes else ()) + list(
        settings.exclude
    ) + list(args.exclude)
    report = Report(
        command="scan",
        strict=args.strict or settings.strict,
        hook_mode=args.hook,
    )
    if args.staged:
        if args.paths:
            raise UsageError("--staged cannot be combined with paths")
        _scan_staged(report, scanner, excludes, cwd)
    else:
        raw_paths = args.paths or [Path(p) for p in settings.paths]
        base = cwd if args.paths else config.base_dir
        targets = [_resolve(p, base) for p in raw_paths]
        missing = [display_path(p, cwd) for p in targets if not p.exists()]
        if missing:
            raise UsageError(f"Path not found: {', '.join(missing)}")
        report.title = "envguard scan: " + ", ".join(display_path(p, cwd) for p in targets)
        summary = ScanSummary()
        for path, shown in iter_files(targets, cwd, excludes, summary):
            try:
                matches = scanner.scan_file(path, path.name)
            except FileReadError as exc:
                summary.skipped.append((shown, str(exc)))
                continue
            if matches is None:
                summary.skipped.append((shown, "binary file"))
                continue
            summary.files_scanned += 1
            for match in matches:
                report.add(_secret_finding(match, shown))
        report.stats["files_scanned"] = summary.files_scanned
        if summary.local_env_files:
            report.notes.append(
                "Skipped local env files (they are expected to hold secrets; "
                "'envguard check' verifies they are not committed): "
                + ", ".join(summary.local_env_files)
            )
        for shown, reason in summary.skipped:
            report.notes.append(f"Skipped {shown}: {reason}")
    return report


def _scan_staged(report: Report, scanner: Scanner, excludes: list[str], cwd: Path) -> None:
    report.title = "envguard: checking staged files"
    try:
        repo = git.find_repo_root(cwd)
        if repo is None:
            raise UsageError("--staged only works inside a Git repository")
        staged = git.staged_files(repo)
        tracked_env = git.tracked_env_files(repo)
    except git.GitError as exc:
        raise UsageError(str(exc)) from None

    flagged: set[str] = set()
    scanned = 0
    for rel in staged:
        name = rel.rsplit("/", 1)[-1]
        if is_local_env_file(name):
            flagged.add(rel)
            report.add(
                Finding(
                    code="env-file-staged",
                    severity=ERROR,
                    message=f"{rel} is a local env file and is about to be committed",
                    file=rel,
                    confidence=CONFIRMED,
                    suggestion=(
                        f"Unstage it with 'git rm --cached {rel}' and add it to .gitignore"
                    ),
                )
            )
            continue
        if is_excluded(rel, excludes):
            continue
        try:
            data = git.staged_content(repo, rel)
        except git.GitError as exc:
            report.notes.append(f"Skipped {rel}: {exc}")
            continue
        if len(data) > scanner.max_file_size:
            report.notes.append(f"Skipped {rel}: larger than the size limit")
            continue
        if is_binary(data):
            continue
        matches = scanner.scan_bytes(data, name) or []
        scanned += 1
        for match in matches:
            report.add(_secret_finding(match, rel))

    for rel in tracked_env:
        if rel in flagged:
            continue
        report.add(
            Finding(
                code="env-tracked",
                severity=ERROR,
                message=f"{rel} is tracked by Git, so its secrets are in the repository",
                file=rel,
                confidence=CONFIRMED,
                suggestion=(
                    f"Stop tracking it with 'git rm --cached {rel}', add it to .gitignore, "
                    "and rotate any secrets that were pushed"
                ),
            )
        )
    report.stats["files_scanned"] = scanned


def list_rules_text() -> str:
    lines = ["Detection rules (id, confidence, description):", ""]
    width = max(len(rule.id) for rule in RULES)
    for rule in RULES:
        lines.append(f"  {rule.id.ljust(width)}  {rule.confidence.ljust(9)}  {rule.name}")
    lines.append("")
    lines.append("Turn a rule off with ignore_rules in envguard.toml.")
    return "\n".join(lines) + "\n"


def list_rules_json() -> str:
    data = [{"id": r.id, "name": r.name, "confidence": r.confidence} for r in RULES]
    return json.dumps({"tool": "envguard", "rules": data}, indent=2) + "\n"


# ------------------------------------------------------------------ init

GITIGNORE_BLOCK = """\
# Local environment files hold secrets: keep them out of Git (added by envguard)
.env
.env.*
!.env.example
"""


def _confirm(question: str, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    if not is_interactive():
        return False
    try:
        answer = input(f"{question} [y/N] ").strip().lower()
    except EOFError:
        return False
    return answer in ("y", "yes")


def _env_is_ignored(cwd: Path) -> bool:
    try:
        repo = git.find_repo_root(cwd)
        if repo is not None:
            return git.is_ignored(repo, cwd / ".env")
    except git.GitError:
        pass
    gitignore = cwd / ".gitignore"
    if not gitignore.is_file():
        return False
    try:
        text, _ = read_text_safely(gitignore)
    except FileReadError:
        return False
    ignored = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negate = line.startswith("!")
        pattern = line[1:] if negate else line
        pattern = pattern.lstrip("/")
        if fnmatch.fnmatchcase(".env", pattern) or fnmatch.fnmatchcase(".env", pattern.rstrip("/")):
            ignored = not negate
    return ignored


def run_init(args: argparse.Namespace, cwd: Path) -> ActionResult:
    result = ActionResult(command="init")
    actions: list[dict[str, str]] = []
    result.data["actions"] = actions
    env_path = cwd / ".env"
    example_path = cwd / ".env.example"
    env_exists = env_path.is_file()
    example_exists = example_path.is_file()

    result.say("info", f"Setting up envguard in {cwd}")
    result.say("ok" if env_exists else "warn", f".env {'found' if env_exists else 'not found'}")
    result.say(
        "ok" if example_exists else "warn",
        f".env.example {'found' if example_exists else 'not found'}",
    )

    # 1. Configuration file
    config_path = cwd / CONFIG_FILENAME
    has_pyproject_config = False
    pyproject = cwd / "pyproject.toml"
    if pyproject.is_file():
        try:
            has_pyproject_config = load_pyproject_section(pyproject) is not None
        except ConfigError:
            has_pyproject_config = False
    if config_path.exists():
        result.say("ok", f"{CONFIG_FILENAME} already exists, left unchanged")
        actions.append({"action": "kept", "path": CONFIG_FILENAME})
    elif has_pyproject_config:
        result.say("ok", "Found [tool.envguard] in pyproject.toml, no envguard.toml needed")
        actions.append({"action": "kept", "path": "pyproject.toml"})
    else:
        content = DEFAULT_CONFIG_TEMPLATE.format(env_file=".env", example_file=".env.example")
        try:
            with config_path.open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(content)
        except FileExistsError:
            result.say("ok", f"{CONFIG_FILENAME} already exists, left unchanged")
        except OSError as exc:
            raise UsageError(f"Could not create {CONFIG_FILENAME}: {exc.strerror or exc}") from None
        else:
            result.say("done", f"Created {CONFIG_FILENAME} with default settings")
            actions.append({"action": "created", "path": CONFIG_FILENAME})

    # 2. .env.example from .env (names only)
    if env_exists and not example_exists:
        question = "Create .env.example from .env? Only variable names are copied, never values."
        if _confirm(question, args.yes):
            try:
                parsed, _ = _load_env(env_path)
                body = "".join(f"{key}=\n" for key in parsed.keys())
                header = (
                    "# Template for .env: list every variable the app needs, without real values.\n"
                    "# Copy it to .env and fill in the values. Commit this file, never .env.\n"
                )
                with example_path.open("x", encoding="utf-8", newline="\n") as handle:
                    handle.write(header + body)
            except (FileReadError, OSError) as exc:
                result.say("warn", f"Could not create .env.example: {exc}")
            else:
                result.say(
                    "done", f"Created .env.example with {len(parsed.keys())} variable names (no values)"
                )
                actions.append({"action": "created", "path": ".env.example"})
        else:
            result.say(
                "hint",
                "Suggestion: create .env.example listing your variable names without values "
                "(run 'envguard init --yes' to generate it)",
            )
            actions.append({"action": "suggested", "path": ".env.example"})
    elif example_exists and not env_exists:
        copy_cmd = "copy" if sys.platform == "win32" else "cp"
        result.say("hint", f"Create your local .env with: {copy_cmd} .env.example .env")
    elif not env_exists and not example_exists:
        result.say(
            "hint",
            "Create .env.example listing the variables your app needs (names only), "
            "then copy it to .env and fill in the values",
        )

    # 3. .gitignore
    if _env_is_ignored(cwd):
        result.say("ok", ".env is already ignored by Git")
    else:
        gitignore = cwd / ".gitignore"
        verb = "Append to" if gitignore.exists() else "Create"
        question = f"{verb} .gitignore so .env files are never committed?"
        if _confirm(question, args.yes):
            try:
                if gitignore.exists():
                    existing, _ = read_text_safely(gitignore)
                    prefix = "" if existing.endswith("\n") or not existing else "\n"
                    with gitignore.open("a", encoding="utf-8", newline="\n") as handle:
                        handle.write(prefix + "\n" + GITIGNORE_BLOCK)
                    result.say("done", "Added .env rules to .gitignore")
                    actions.append({"action": "updated", "path": ".gitignore"})
                else:
                    with gitignore.open("x", encoding="utf-8", newline="\n") as handle:
                        handle.write(GITIGNORE_BLOCK)
                    result.say("done", "Created .gitignore with .env rules")
                    actions.append({"action": "created", "path": ".gitignore"})
            except (FileReadError, OSError) as exc:
                result.say("warn", f"Could not update .gitignore: {exc}")
        else:
            result.say("hint", "Suggestion: add these lines to .gitignore:")
            for line in GITIGNORE_BLOCK.splitlines()[1:]:
                result.say("code", line)
            actions.append({"action": "suggested", "path": ".gitignore"})

    result.say("info", "Next steps:")
    result.say("code", "envguard check          validate your .env")
    result.say("code", "envguard scan           look for exposed secrets")
    result.say("code", "envguard install-hook   block commits that contain secrets")
    return result


# ------------------------------------------------------------------ hooks


def _repo_or_fail(cwd: Path) -> Path:
    try:
        repo = git.find_repo_root(cwd)
    except git.GitError as exc:
        raise UsageError(str(exc)) from None
    if repo is None:
        raise UsageError(
            "This folder is not inside a Git repository. Run 'git init' first, or run the "
            "command from your project folder."
        )
    return repo


def run_install_hook(args: argparse.Namespace, cwd: Path) -> ActionResult:
    repo = _repo_or_fail(cwd)
    result = ActionResult(command="install-hook")
    try:
        outcome = git.install_hook(repo, sys.executable, force=args.force)
    except git.GitError as exc:
        raise UsageError(str(exc)) from None
    except OSError as exc:
        raise UsageError(f"Could not write the hook: {exc.strerror or exc}") from None
    hook = display_path(outcome.path, cwd)
    result.data.update({"status": outcome.status, "hook": hook})
    if outcome.status in ("installed", "updated"):
        word = "Installed" if outcome.status == "installed" else "Updated"
        result.say("done", f"{word} the envguard pre-commit hook at {hook}")
        result.say("info", "Every commit now checks staged files for secrets and .env files.")
        result.say("info", "Remove it any time with 'envguard uninstall-hook'.")
    elif outcome.status == "replaced":
        backup = display_path(outcome.backup, cwd) if outcome.backup else "?"
        result.data["backup"] = backup
        result.say("done", f"Installed the envguard hook; your previous hook was saved as {backup}")
        result.say("info", "'envguard uninstall-hook' will put your previous hook back.")
    elif outcome.status == "exists-foreign":
        result.exit_code = EXIT_PROBLEMS
        result.say("error", f"A pre-commit hook already exists at {hook} and was not created by envguard.")
        result.say("hint", "It was left untouched. Options:")
        result.say("code", "envguard install-hook --force   back it up and install envguard's hook")
        result.say(
            "code",
            "or add 'envguard scan --staged --hook' to your existing hook (or hook manager)",
        )
    elif outcome.status == "backup-exists":
        result.exit_code = EXIT_PROBLEMS
        backup = display_path(outcome.backup, cwd) if outcome.backup else "?"
        result.say("error", f"A backup from an earlier install already exists at {backup}.")
        result.say("hint", "Move or delete that backup yourself, then run the command again.")
    return result


def run_uninstall_hook(args: argparse.Namespace, cwd: Path) -> ActionResult:
    repo = _repo_or_fail(cwd)
    result = ActionResult(command="uninstall-hook")
    try:
        outcome = git.uninstall_hook(repo)
    except git.GitError as exc:
        raise UsageError(str(exc)) from None
    except OSError as exc:
        raise UsageError(f"Could not remove the hook: {exc.strerror or exc}") from None
    hook = display_path(outcome.path, cwd)
    result.data.update({"status": outcome.status, "hook": hook})
    if outcome.status == "removed":
        result.say("done", f"Removed the envguard pre-commit hook ({hook})")
    elif outcome.status == "restored":
        result.say("done", "Removed the envguard hook and restored your previous pre-commit hook")
    elif outcome.status == "not-installed":
        result.say("ok", "No pre-commit hook is installed; nothing to do")
    elif outcome.status == "foreign":
        result.exit_code = EXIT_PROBLEMS
        result.say("error", f"The pre-commit hook at {hook} was not created by envguard.")
        result.say("hint", "It was left untouched. Remove it yourself if you no longer need it.")
    return result


# ------------------------------------------------------------------ output


def _render_action(result: ActionResult, style: Style, quiet: bool) -> str:
    markers = {
        "ok": style.green("[ok]  "),
        "done": style.green("[+]   "),
        "warn": style.yellow("[!]   "),
        "error": style.red("[x]   "),
        "hint": style.cyan("[>]   "),
        "info": "",
        "code": "        ",
    }
    lines = []
    for level, text in result.messages:
        if quiet and level not in ("error",):
            continue
        lines.append(f"{markers.get(level, '')}{text}")
    return "\n".join(lines) + ("\n" if lines else "")


def _action_json(result: ActionResult) -> str:
    payload = {
        "tool": "envguard",
        "version": __version__,
        "command": result.command,
        "ok": result.exit_code == EXIT_OK,
        "exit_code": result.exit_code,
        **result.data,
        "messages": [{"level": level, "text": text} for level, text in result.messages],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _configure_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(errors="replace")
            except (ValueError, OSError):
                pass


def main(argv: list[str] | None = None) -> int:
    _configure_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return EXIT_OK

    as_json = args.format == "json"
    style = Style(not as_json and color_supported(sys.stdout, args.no_color))
    err_style = Style(color_supported(sys.stderr, args.no_color))
    cwd = Path.cwd()

    try:
        if args.command == "scan" and args.list_rules:
            sys.stdout.write(list_rules_json() if as_json else list_rules_text())
            return EXIT_OK
        if args.command in ("check", "scan"):
            config = load_config(cwd, args.config)
            if args.command == "check":
                report = run_check(args, config, cwd)
            else:
                report = run_scan(args, config, cwd)
            if as_json:
                sys.stdout.write(render_json(report))
            else:
                sys.stdout.write(render_text(report, style, args.verbose, args.quiet))
            return report.exit_code

        if args.command == "init":
            result = run_init(args, cwd)
        elif args.command == "install-hook":
            result = run_install_hook(args, cwd)
        else:
            result = run_uninstall_hook(args, cwd)
        if as_json:
            sys.stdout.write(_action_json(result))
        else:
            sys.stdout.write(_render_action(result, style, args.quiet))
        return result.exit_code
    except (UsageError, ConfigError) as exc:
        if as_json:
            sys.stdout.write(render_error_json(args.command, str(exc), EXIT_USAGE))
        else:
            sys.stderr.write(f"{err_style.red('error:')} {exc}\n")
        return EXIT_USAGE
    except KeyboardInterrupt:
        sys.stderr.write("\nInterrupted.\n")
        return EXIT_INTERRUPTED


__all__ = ["main", "build_parser", "UsageError", "EXIT_OK", "EXIT_PROBLEMS", "EXIT_USAGE"]
