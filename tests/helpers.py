"""Shared test utilities.

All credentials used in tests are generated at runtime from a seeded random
generator. They are not real, and the token prefixes are split in the source
so this repository never contains a literal token-shaped string.
"""

from __future__ import annotations

import contextlib
import io
import os
import random
import shutil
import stat
import string
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parent.parent
GIT_AVAILABLE = shutil.which("git") is not None

_rng = random.Random(20261213)
ALNUM = string.ascii_letters + string.digits
UPPER_DIGITS = string.ascii_uppercase + string.digits


def rand(length: int, alphabet: str = ALNUM) -> str:
    return "".join(_rng.choice(alphabet) for _ in range(length))


def fake_github_token() -> str:
    return "gh" + "p_" + rand(36)


def fake_aws_key_id() -> str:
    return "AK" + "IA" + "Q" + rand(15, UPPER_DIGITS)


def fake_aws_secret() -> str:
    return rand(40, ALNUM + "/+")


def fake_stripe_key() -> str:
    return "sk" + "_live_" + rand(24)


def fake_google_key() -> str:
    return "AI" + "za" + rand(35, ALNUM)


def fake_slack_token() -> str:
    return "xo" + "xb-" + rand(12, string.digits) + "-" + rand(24)


def fake_openai_key() -> str:
    return "sk-" + "proj-" + rand(48)


def fake_anthropic_key() -> str:
    return "sk-" + "ant-" + "api03-" + rand(90)


def fake_gitlab_token() -> str:
    return "gl" + "pat-" + rand(20)


def fake_npm_token() -> str:
    return "np" + "m_" + rand(36)


def fake_sendgrid_key() -> str:
    return "S" + "G." + rand(22) + "." + rand(43)


def fake_private_key_header() -> str:
    return "-----BEGIN RSA " + "PRIVATE KEY-----"


def fake_password() -> str:
    return "Pw9" + rand(13)


def _remove_readonly(func, path, _info):  # type: ignore[no-untyped-def]
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except FileNotFoundError:
        # Already gone, e.g. a lock file removed by a Git process that was finishing.
        pass


def rmtree(path: Path) -> None:
    """Remove a directory, including read-only Git object files on Windows."""
    if not path.exists():
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_remove_readonly)
    else:
        shutil.rmtree(path, onerror=_remove_readonly)


class TempDirTestCase(unittest.TestCase):
    """Gives each test an empty temporary directory as ``self.tmp``."""

    def setUp(self) -> None:
        super().setUp()
        self.tmp = Path(tempfile.mkdtemp(prefix="envguard-test-")).resolve()
        self.addCleanup(rmtree, self.tmp)

    def write(self, relative: str, content: str, base: Path | None = None) -> Path:
        path = (base or self.tmp) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8", newline="") as handle:
            handle.write(content)
        return path

    def chdir(self, path: Path) -> None:
        previous = Path.cwd()
        os.chdir(path)
        self.addCleanup(os.chdir, previous)


class GitTestCase(TempDirTestCase):
    """A temporary Git repository at ``self.repo``, isolated from the user's Git config."""

    def setUp(self) -> None:
        if not GIT_AVAILABLE:
            self.skipTest("git is not installed")
        super().setUp()
        empty_config = self.tmp / "empty-gitconfig"
        # No background gc/maintenance: a detached 'git maintenance' process can
        # still be writing to .git while the test directory is being removed.
        empty_config.write_text(
            "[gc]\n\tauto = 0\n\tautoDetach = false\n[maintenance]\n\tauto = false\n",
            encoding="utf-8",
        )
        env = {
            "GIT_CONFIG_GLOBAL": str(empty_config),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "envguard tests",
            "GIT_AUTHOR_EMAIL": "tests@example.invalid",
            "GIT_COMMITTER_NAME": "envguard tests",
            "GIT_COMMITTER_EMAIL": "tests@example.invalid",
            "GIT_TERMINAL_PROMPT": "0",
            # Lets the installed hook import envguard from this checkout.
            "PYTHONPATH": os.pathsep.join(
                p for p in (str(PROJECT_ROOT), os.environ.get("PYTHONPATH", "")) if p
            ),
        }
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.git("init", "-q")

    def git(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=self.repo,
            check=check,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )


def run_cli(argv: list[str]) -> tuple[int, str, str]:
    """Run envguard in-process and capture ``(exit_code, stdout, stderr)``."""
    from envguard.cli import main

    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(argv)
        except SystemExit as exc:  # argparse --help / --version / usage errors
            code = exc.code if isinstance(exc.code, int) else 0
    return code, out.getvalue(), err.getvalue()
