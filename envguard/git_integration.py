"""Git helpers: tracked/ignored checks, staged files, and the pre-commit hook.

Git is always called with an argument list (never through a shell), so file
names cannot be interpreted as commands. Nothing here commits, stages or
deletes user data; hook installation refuses to replace a hook it did not
write unless the user passes ``--force``, and then keeps a backup.
"""

from __future__ import annotations

import os
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

from envguard.utils import is_local_env_file

HOOK_NAME = "pre-commit"
BACKUP_SUFFIX = ".envguard-backup"
HOOK_MARKER = "# envguard-managed-hook"
GIT_TIMEOUT_SECONDS = 60


class GitError(Exception):
    """A Git command failed. The message is safe to show users."""


class GitNotFoundError(GitError):
    """The ``git`` executable is not installed or not on PATH."""


def run_git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            capture_output=True,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError:
        raise GitNotFoundError(
            "Git is not installed or not on PATH. Install it from https://git-scm.com/"
        ) from None
    except subprocess.TimeoutExpired:
        raise GitError(f"'git {args[0]}' did not finish within {GIT_TIMEOUT_SECONDS}s") from None
    except OSError as exc:
        raise GitError(f"Could not run git: {exc.strerror or exc}") from None


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _check(result: subprocess.CompletedProcess[bytes], what: str) -> bytes:
    if result.returncode != 0:
        message = _decode(result.stderr).strip().splitlines()
        reason = message[-1] if message else f"exit code {result.returncode}"
        raise GitError(f"{what} failed: {reason}")
    return result.stdout


def find_repo_root(path: Path) -> Path | None:
    """Return the top-level directory of the work tree containing ``path``."""
    start = path if path.is_dir() else path.parent
    if not start.exists():
        return None
    result = run_git(["rev-parse", "--show-toplevel"], start)
    if result.returncode != 0:
        return None
    output = _decode(result.stdout).strip()
    return Path(output) if output else None


def _relative(repo: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def is_tracked(repo: Path, path: Path) -> bool:
    """True if ``path`` is tracked (committed or staged) in ``repo``."""
    rel = _relative(repo, path)
    out = _check(run_git(["ls-files", "-z", "--", rel], repo), "git ls-files")
    return bool(out.strip(b"\x00"))


def is_ignored(repo: Path, path: Path) -> bool:
    """True if Git would ignore ``path`` (works for files that do not exist yet)."""
    rel = _relative(repo, path)
    result = run_git(["check-ignore", "-q", "--no-index", "--", rel], repo)
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    _check(result, "git check-ignore")
    return False


def _split_z(data: bytes) -> list[str]:
    return [_decode(item) for item in data.split(b"\x00") if item]


def tracked_env_files(repo: Path) -> list[str]:
    """Tracked files that look like local secret files (``.env``, ``.env.local``...)."""
    out = _check(run_git(["ls-files", "-z"], repo), "git ls-files")
    return [p for p in _split_z(out) if is_local_env_file(p.rsplit("/", 1)[-1])]


def staged_files(repo: Path) -> list[str]:
    """Paths (relative, forward slashes) added, copied, modified or renamed in the index."""
    out = _check(
        run_git(["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"], repo),
        "git diff --cached",
    )
    return _split_z(out)


def staged_content(repo: Path, rel_path: str) -> bytes:
    """The staged (index) version of a file, which is what will be committed."""
    return _check(run_git(["show", f":{rel_path}"], repo), f"Reading staged {rel_path}")


def hooks_dir(repo: Path) -> Path:
    """The hooks directory, honoring ``core.hooksPath``."""
    out = _decode(_check(run_git(["rev-parse", "--git-path", "hooks"], repo), "git rev-parse"))
    path = Path(out.strip())
    return path if path.is_absolute() else repo / path


@dataclass
class HookResult:
    status: str
    """installed | updated | replaced | exists-foreign | backup-exists | removed |
    restored | not-installed | foreign"""
    path: Path
    backup: Path | None = None


def is_envguard_hook(path: Path) -> bool:
    try:
        return HOOK_MARKER in path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def render_hook(python_executable: str) -> str:
    """The POSIX shell hook. Git for Windows runs hooks with its bundled sh."""
    python = python_executable.replace("\\", "/").replace("'", "'\"'\"'")
    return f"""#!/bin/sh
{HOOK_MARKER}
# Installed by 'envguard install-hook'. Remove it with 'envguard uninstall-hook'.
# Blocks commits that stage secrets or local .env files.
# To skip it once (not recommended): git commit --no-verify

ENVGUARD_PYTHON='{python}'

if [ -n "$ENVGUARD_PYTHON" ] && "$ENVGUARD_PYTHON" -c "import envguard" >/dev/null 2>&1; then
    exec "$ENVGUARD_PYTHON" -m envguard scan --staged --hook
fi
if command -v envguard >/dev/null 2>&1; then
    exec envguard scan --staged --hook
fi

echo "envguard: the pre-commit hook could not find envguard, so the commit was stopped." >&2
echo "  Fix: reinstall envguard for this Python, then run 'envguard install-hook' again." >&2
echo "  Or remove the hook: 'envguard uninstall-hook' or delete .git/hooks/pre-commit." >&2
echo "  Skip once (not recommended): git commit --no-verify" >&2
exit 1
"""


def _write_hook(path: Path, content: str, exclusive: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = "x" if exclusive else "w"
    # newline="\n": the shell in Git for Windows cannot run CRLF scripts.
    with path.open(mode, encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    if os.name != "nt":
        current = path.stat().st_mode
        path.chmod(current | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def install_hook(repo: Path, python_executable: str, force: bool = False) -> HookResult:
    """Install (or update) the envguard pre-commit hook.

    An existing hook that envguard did not create is never touched unless
    ``force`` is True, in which case it is moved to ``pre-commit.envguard-backup``.
    """
    directory = hooks_dir(repo)
    hook = directory / HOOK_NAME
    backup = directory / (HOOK_NAME + BACKUP_SUFFIX)
    content = render_hook(python_executable)

    if not hook.exists():
        _write_hook(hook, content, exclusive=True)
        return HookResult("installed", hook)
    if is_envguard_hook(hook):
        _write_hook(hook, content, exclusive=False)
        return HookResult("updated", hook)
    if not force:
        return HookResult("exists-foreign", hook)
    if backup.exists():
        return HookResult("backup-exists", hook, backup)
    os.replace(hook, backup)
    _write_hook(hook, content, exclusive=True)
    return HookResult("replaced", hook, backup)


def uninstall_hook(repo: Path) -> HookResult:
    """Remove the envguard hook, restoring a backed-up hook if there is one."""
    directory = hooks_dir(repo)
    hook = directory / HOOK_NAME
    backup = directory / (HOOK_NAME + BACKUP_SUFFIX)
    if not hook.exists():
        return HookResult("not-installed", hook)
    if not is_envguard_hook(hook):
        return HookResult("foreign", hook)
    hook.unlink()
    if backup.exists():
        os.replace(backup, hook)
        return HookResult("restored", hook, backup)
    return HookResult("removed", hook)
