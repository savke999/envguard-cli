import os
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from envguard import git_integration as git
from tests import helpers
from tests.helpers import GitTestCase, TempDirTestCase


class RepoQueryTests(GitTestCase):
    def test_find_repo_root_from_subfolder(self) -> None:
        sub = self.repo / "a" / "b"
        sub.mkdir(parents=True)
        root = git.find_repo_root(sub)
        self.assertIsNotNone(root)
        assert root is not None
        self.assertEqual(os.path.normcase(str(root.resolve())), os.path.normcase(str(self.repo.resolve())))

    def test_find_repo_root_outside_repo(self) -> None:
        outside = self.tmp / "outside"
        outside.mkdir()
        self.assertIsNone(git.find_repo_root(outside))

    def test_tracked_env_file(self) -> None:
        env = self.write(".env", "A=1\n", base=self.repo)
        self.assertFalse(git.is_tracked(self.repo, env))
        self.git("add", ".env")
        self.assertTrue(git.is_tracked(self.repo, env))
        self.assertEqual(git.tracked_env_files(self.repo), [".env"])

    def test_tracked_env_files_ignores_templates(self) -> None:
        self.write(".env.example", "A=\n", base=self.repo)
        self.write("config/prod.env", "A=1\n", base=self.repo)
        self.git("add", ".")
        self.assertEqual(git.tracked_env_files(self.repo), ["config/prod.env"])

    def test_is_ignored(self) -> None:
        env = self.write(".env", "A=1\n", base=self.repo)
        self.assertFalse(git.is_ignored(self.repo, env))
        self.write(".gitignore", ".env\n", base=self.repo)
        self.assertTrue(git.is_ignored(self.repo, env))

    def test_staged_files_and_content(self) -> None:
        self.write("a.txt", "staged version\n", base=self.repo)
        self.write("folder with space/b.txt", "b\n", base=self.repo)
        self.git("add", ".")
        self.write("a.txt", "working tree version\n", base=self.repo)
        self.write("unstaged.txt", "x\n", base=self.repo)
        self.assertEqual(sorted(git.staged_files(self.repo)), ["a.txt", "folder with space/b.txt"])
        self.assertEqual(git.staged_content(self.repo, "a.txt").replace(b"\r\n", b"\n"), b"staged version\n")

    def test_deleted_files_are_not_staged_for_scan(self) -> None:
        self.write("gone.txt", "x\n", base=self.repo)
        self.git("add", ".")
        self.git("commit", "-q", "-m", "init")
        self.git("rm", "-q", "gone.txt")
        self.assertEqual(git.staged_files(self.repo), [])


class GitMissingTests(TempDirTestCase):
    def test_git_not_installed(self) -> None:
        with mock.patch("subprocess.run", side_effect=FileNotFoundError()):
            with self.assertRaises(git.GitNotFoundError):
                git.find_repo_root(self.tmp)

    def test_git_timeout(self) -> None:
        with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired("git", 1)):
            with self.assertRaises(git.GitError):
                git.find_repo_root(self.tmp)


class HookTests(GitTestCase):
    def hook_path(self) -> Path:
        return self.repo / ".git" / "hooks" / "pre-commit"

    def test_install_and_uninstall(self) -> None:
        result = git.install_hook(self.repo, "/usr/bin/python3")
        self.assertEqual(result.status, "installed")
        hook = self.hook_path()
        content = hook.read_bytes()
        self.assertIn(git.HOOK_MARKER.encode(), content)
        self.assertNotIn(b"\r\n", content, "hook must use LF line endings")
        self.assertTrue(content.startswith(b"#!/bin/sh\n"))
        if os.name != "nt":
            self.assertTrue(os.access(hook, os.X_OK))

        self.assertEqual(git.install_hook(self.repo, "/usr/bin/python3").status, "updated")
        self.assertEqual(git.uninstall_hook(self.repo).status, "removed")
        self.assertFalse(hook.exists())
        self.assertEqual(git.uninstall_hook(self.repo).status, "not-installed")

    def test_existing_hook_is_never_overwritten_without_force(self) -> None:
        hook = self.hook_path()
        hook.parent.mkdir(parents=True, exist_ok=True)
        hook.write_text("#!/bin/sh\necho my hook\n", encoding="utf-8")
        result = git.install_hook(self.repo, "python")
        self.assertEqual(result.status, "exists-foreign")
        self.assertEqual(hook.read_text(encoding="utf-8"), "#!/bin/sh\necho my hook\n")
        self.assertEqual(git.uninstall_hook(self.repo).status, "foreign")
        self.assertTrue(hook.exists())

    def test_force_backs_up_and_uninstall_restores(self) -> None:
        hook = self.hook_path()
        hook.parent.mkdir(parents=True, exist_ok=True)
        hook.write_text("#!/bin/sh\necho my hook\n", encoding="utf-8")
        result = git.install_hook(self.repo, "python", force=True)
        self.assertEqual(result.status, "replaced")
        self.assertTrue(git.is_envguard_hook(hook))
        backup = hook.with_name("pre-commit" + git.BACKUP_SUFFIX)
        self.assertEqual(backup.read_text(encoding="utf-8"), "#!/bin/sh\necho my hook\n")

        self.assertEqual(git.uninstall_hook(self.repo).status, "restored")
        self.assertEqual(hook.read_text(encoding="utf-8"), "#!/bin/sh\necho my hook\n")
        self.assertFalse(backup.exists())

    def test_force_refuses_to_overwrite_existing_backup(self) -> None:
        hook = self.hook_path()
        hook.parent.mkdir(parents=True, exist_ok=True)
        hook.write_text("mine\n", encoding="utf-8")
        backup = hook.with_name("pre-commit" + git.BACKUP_SUFFIX)
        backup.write_text("older backup\n", encoding="utf-8")
        self.assertEqual(git.install_hook(self.repo, "python", force=True).status, "backup-exists")
        self.assertEqual(hook.read_text(encoding="utf-8"), "mine\n")
        self.assertEqual(backup.read_text(encoding="utf-8"), "older backup\n")

    def test_core_hooks_path_is_respected(self) -> None:
        self.git("config", "core.hooksPath", "custom-hooks")
        result = git.install_hook(self.repo, "python")
        self.assertEqual(result.path, self.repo / "custom-hooks" / "pre-commit")
        self.assertTrue(result.path.exists())

    def test_windows_python_path_is_quoted_for_sh(self) -> None:
        content = git.render_hook("C:\\Program Files\\Python's\\python.exe")
        self.assertIn("ENVGUARD_PYTHON='C:/Program Files/Python'\"'\"'s/python.exe'", content)


@unittest.skipUnless(helpers.GIT_AVAILABLE, "git is not installed")
class HookEndToEndTests(GitTestCase):
    """Runs real commits through the installed hook."""

    def setUp(self) -> None:
        super().setUp()
        import sys

        git.install_hook(self.repo, sys.executable)

    def test_commit_with_secret_is_blocked(self) -> None:
        self.write("config.py", f'API_TOKEN = "{helpers.fake_github_token()}"\n', base=self.repo)
        self.git("add", "config.py")
        result = self.git("commit", "-m", "add config", check=False)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        output = result.stdout + result.stderr
        self.assertIn("Commit blocked", output)
        self.assertIn("GitHub token", output)

    def test_commit_with_env_file_is_blocked(self) -> None:
        self.write(".env", "A=1\n", base=self.repo)
        self.git("add", ".env")
        result = self.git("commit", "-m", "oops", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(".env", result.stdout + result.stderr)

    def test_clean_commit_passes(self) -> None:
        self.write("README.md", "# hello\n", base=self.repo)
        self.git("add", "README.md")
        result = self.git("commit", "-m", "docs", check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_secret_value_not_in_hook_output(self) -> None:
        token = helpers.fake_github_token()
        self.write("config.py", f'TOKEN = "{token}"\n', base=self.repo)
        self.git("add", "config.py")
        result = self.git("commit", "-m", "x", check=False)
        self.assertNotIn(token, result.stdout + result.stderr)
        self.assertNotIn(token[4:], result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
