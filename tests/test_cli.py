import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from envguard import __version__
from tests import helpers
from tests.helpers import PROJECT_ROOT, GitTestCase, TempDirTestCase, run_cli

GOOD_EXAMPLE = "# Postgres connection string\nDATABASE_URL=\nDEBUG=false\n"
GOOD_ENV = "DATABASE_URL=postgres://localhost/app\nDEBUG=true\n"


class CheckCommandTests(TempDirTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.chdir(self.tmp)

    def test_success_exit_0(self) -> None:
        self.write(".env.example", GOOD_EXAMPLE)
        self.write(".env", GOOD_ENV)
        code, out, _ = run_cli(["check", "--no-git"])
        self.assertEqual(code, 0, out)
        self.assertIn("No problems found", out)

    def test_missing_variable_exit_1(self) -> None:
        self.write(".env.example", GOOD_EXAMPLE + "API_KEY=\n")
        self.write(".env", GOOD_ENV)
        code, out, _ = run_cli(["check", "--no-git"])
        self.assertEqual(code, 1)
        self.assertIn("API_KEY is missing from .env", out)
        self.assertIn("API_KEY=<your value>", out)

    def test_warnings_pass_unless_strict(self) -> None:
        self.write(".env.example", "A=\n")
        self.write(".env", "A=\n")
        self.assertEqual(run_cli(["check", "--no-git"])[0], 0)
        self.assertEqual(run_cli(["check", "--no-git", "--strict"])[0], 1)

    def test_strict_from_config(self) -> None:
        self.write(".env.example", "A=\n")
        self.write(".env", "A=\n")
        self.write("envguard.toml", "[check]\nstrict = true\n")
        self.assertEqual(run_cli(["check", "--no-git"])[0], 1)

    def test_no_files_exit_2(self) -> None:
        code, _, err = run_cli(["check"])
        self.assertEqual(code, 2)
        self.assertIn("envguard init", err)

    def test_missing_env_file_is_error(self) -> None:
        self.write(".env.example", GOOD_EXAMPLE)
        code, out, _ = run_cli(["check", "--no-git"])
        self.assertEqual(code, 1)
        self.assertIn(".env was not found", out)

    def test_missing_example_is_warning(self) -> None:
        self.write(".env", GOOD_ENV)
        code, out, _ = run_cli(["check", "--no-git"])
        self.assertEqual(code, 0)
        self.assertIn("missing variables cannot be detected", out)

    def test_custom_paths_including_windows_separators(self) -> None:
        self.write("config/.env.production", GOOD_ENV)
        self.write("config/.env.template", GOOD_EXAMPLE)
        sep = "\\" if os.name == "nt" else "/"
        code, out, _ = run_cli([
            "check", "--no-git",
            "--env", f"config{sep}.env.production",
            "--example", str(self.tmp / "config" / ".env.template"),
        ])
        self.assertEqual(code, 0, out)
        self.assertIn("config/.env.production", out)

    def test_json_output(self) -> None:
        self.write(".env.example", GOOD_EXAMPLE + "API_KEY=\n")
        self.write(".env", GOOD_ENV + "EXTRA=1\n")
        code, out, _ = run_cli(["check", "--no-git", "--format", "json"])
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(data["exit_code"], 1)
        self.assertFalse(data["ok"])
        self.assertEqual(data["summary"]["errors"], 1)
        self.assertEqual(data["summary"]["warnings"], 1)
        self.assertEqual({f["code"] for f in data["findings"]}, {"missing-variable", "unexpected-variable"})
        self.assertEqual(data["version"], __version__)

    def test_json_shortcut_and_error_json(self) -> None:
        code, out, _ = run_cli(["check", "--json"])
        self.assertEqual(code, 2)
        data = json.loads(out)
        self.assertFalse(data["ok"])
        self.assertIn("error", data)

    def test_quiet_mode(self) -> None:
        self.write(".env.example", GOOD_EXAMPLE)
        self.write(".env", GOOD_ENV)
        code, out, _ = run_cli(["check", "--no-git", "-q"])
        self.assertEqual((code, out), (0, ""))
        self.write(".env", "DEBUG=1\n")
        code, out, _ = run_cli(["check", "--no-git", "-q"])
        self.assertEqual(code, 1)
        self.assertEqual(out.strip().count("\n"), 0)  # one line, no suggestions
        self.assertIn("DATABASE_URL", out)

    def test_verbose_mode_shows_codes(self) -> None:
        self.write(".env.example", GOOD_EXAMPLE)
        self.write(".env", "DEBUG=1\n")
        _, out, _ = run_cli(["check", "--no-git", "-v"])
        self.assertIn("code=missing-variable", out)

    def test_quiet_and_verbose_conflict(self) -> None:
        self.assertEqual(run_cli(["check", "-q", "-v"])[0], 2)

    def test_secret_in_template_is_reported_but_masked(self) -> None:
        token = helpers.fake_github_token()
        self.write(".env.example", f"GITHUB_TOKEN={token}\n")
        self.write(".env", f"GITHUB_TOKEN={token}\n")
        for argv in (["check", "--no-git"], ["check", "--no-git", "-v"], ["check", "--no-git", "--json"]):
            with self.subTest(argv=argv):
                code, out, err = run_cli(argv)
                self.assertEqual(code, 1)
                self.assertIn("secret-in-template" if "--json" in argv else "looks like a real", out)
                self.assertNotIn(token, out + err)
                self.assertNotIn(token[4:], out + err)

    def test_values_never_printed(self) -> None:
        password = helpers.fake_password()
        self.write(".env.example", "DB_PASSWORD=\nOTHER=\n")
        self.write(
            ".env",
            f"DB_PASSWORD={password}\nDB_PASSWORD={password}2\nEXTRA={password}\n"
            f"bad-key={password}\nX=\"{password}\n",
        )
        base = ["check", "--no-git"]
        for argv in (base, base + ["-v"], base + ["--json"], base + ["-q"]):
            with self.subTest(argv=argv):
                _, out, err = run_cli(argv)
                self.assertNotIn(password, out + err)

    def test_permission_error_is_reported(self) -> None:
        self.write(".env.example", GOOD_EXAMPLE)
        self.write(".env", GOOD_ENV)
        original = Path.read_bytes

        def fake_read(path: Path) -> bytes:
            if path.name == ".env":
                raise PermissionError(13, "denied")
            return original(path)

        with mock.patch.object(Path, "read_bytes", fake_read):
            code, out, _ = run_cli(["check", "--no-git"])
        self.assertEqual(code, 1)
        self.assertIn("Permission denied", out)

    def test_invalid_config_exit_2(self) -> None:
        self.write(".env", GOOD_ENV)
        self.write("envguard.toml", "[check]\nstrict = maybe\n")
        code, _, err = run_cli(["check"])
        self.assertEqual(code, 2)
        self.assertIn("envguard.toml", err)


class CheckGitTests(GitTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.chdir(self.repo)
        self.write(".env.example", GOOD_EXAMPLE, base=self.repo)
        self.write(".env", GOOD_ENV, base=self.repo)

    def test_env_not_ignored_warning(self) -> None:
        code, out, _ = run_cli(["check"])
        self.assertEqual(code, 0)
        self.assertIn("not listed in .gitignore", out)

    def test_env_ignored_is_clean(self) -> None:
        self.write(".gitignore", ".env\n", base=self.repo)
        code, out, _ = run_cli(["check"])
        self.assertEqual(code, 0)
        self.assertIn("No problems found", out)

    def test_tracked_env_is_error(self) -> None:
        self.git("add", ".env")
        code, out, _ = run_cli(["check"])
        self.assertEqual(code, 1)
        self.assertIn("tracked by Git", out)
        self.assertIn("git rm --cached .env", out)


class ScanCommandTests(TempDirTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.chdir(self.tmp)

    def test_clean_folder(self) -> None:
        self.write("app.py", "print('hello')\n")
        code, out, _ = run_cli(["scan"])
        self.assertEqual(code, 0)
        self.assertIn("1 file scanned", out)

    def test_confirmed_secret_exit_1_and_masked(self) -> None:
        token = helpers.fake_github_token()
        self.write("src/settings.py", f'TOKEN = "{token}"\n')
        for argv in (["scan"], ["scan", "-v"], ["scan", "--json"], ["scan", "-q"]):
            with self.subTest(argv=argv):
                code, out, err = run_cli(argv)
                self.assertEqual(code, 1)
                self.assertIn("src/settings.py", out)
                self.assertNotIn(token, out + err)
                self.assertNotIn(token[4:], out + err)

    def test_potential_only_passes_unless_strict(self) -> None:
        self.write("app.py", f'password = "{helpers.fake_password()}"\n')
        code, out, _ = run_cli(["scan"])
        self.assertEqual(code, 0)
        self.assertIn("Potential secrets", out)
        self.assertEqual(run_cli(["scan", "--strict"])[0], 1)

    def test_json_distinguishes_confirmed_and_potential(self) -> None:
        self.write("a.py", f'x = "{helpers.fake_stripe_key()}"\npassword = "{helpers.fake_password()}"\n')
        _, out, _ = run_cli(["scan", "--json"])
        data = json.loads(out)
        self.assertEqual(data["summary"]["confirmed"], 1)
        self.assertEqual(data["summary"]["potential"], 1)
        self.assertEqual({f["confidence"] for f in data["findings"]}, {"confirmed", "potential"})
        self.assertTrue(all("masked" in f for f in data["findings"]))

    def test_exclude_option_and_config(self) -> None:
        self.write("fixtures/a.py", f'x = "{helpers.fake_github_token()}"\n')
        self.write("other/b.py", f'x = "{helpers.fake_github_token()}"\n')
        self.assertEqual(run_cli(["scan", "--exclude", "fixtures", "--exclude", "other"])[0], 0)
        self.write("envguard.toml", '[scan]\nexclude = ["fixtures", "other/*"]\n')
        self.assertEqual(run_cli(["scan"])[0], 0)

    def test_scan_specific_file_and_missing_path(self) -> None:
        self.write("a.txt", "nothing\n")
        self.assertEqual(run_cli(["scan", "a.txt"])[0], 0)
        code, _, err = run_cli(["scan", "missing.txt"])
        self.assertEqual(code, 2)
        self.assertIn("Path not found", err)

    def test_list_rules(self) -> None:
        code, out, _ = run_cli(["scan", "--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("github-token", out)
        data = json.loads(run_cli(["scan", "--list-rules", "--json"])[1])
        self.assertTrue(any(rule["id"] == "private-key" for rule in data["rules"]))

    def test_staged_outside_repo_exit_2(self) -> None:
        if not helpers.GIT_AVAILABLE:
            self.skipTest("git is not installed")
        with mock.patch.dict(os.environ, {"GIT_CEILING_DIRECTORIES": str(self.tmp.parent)}):
            code, _, err = run_cli(["scan", "--staged"])
        self.assertEqual(code, 2)
        self.assertIn("Git repository", err)


class ScanStagedTests(GitTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.chdir(self.repo)

    def test_staged_secret(self) -> None:
        self.write("app.py", f'key = "{helpers.fake_aws_key_id()}"\n', base=self.repo)
        self.git("add", "app.py")
        code, out, _ = run_cli(["scan", "--staged"])
        self.assertEqual(code, 1)
        self.assertIn("AWS access key ID", out)

    def test_only_staged_content_counts(self) -> None:
        self.write("app.py", "clean = True\n", base=self.repo)
        self.git("add", "app.py")
        self.write("app.py", f'key = "{helpers.fake_aws_key_id()}"\n', base=self.repo)
        self.assertEqual(run_cli(["scan", "--staged"])[0], 0)

    def test_staged_env_file(self) -> None:
        self.write(".env.local", "A=1\n", base=self.repo)
        self.git("add", ".env.local")
        code, out, _ = run_cli(["scan", "--staged", "--json"])
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(data["findings"][0]["code"], "env-file-staged")

    def test_hook_mode_footer(self) -> None:
        self.write("a.py", f'k = "{helpers.fake_github_token()}"\n', base=self.repo)
        self.git("add", "a.py")
        _, out, _ = run_cli(["scan", "--staged", "--hook"])
        self.assertIn("Commit blocked by envguard", out)
        self.assertIn("--no-verify", out)

    def test_staged_with_paths_is_usage_error(self) -> None:
        self.assertEqual(run_cli(["scan", "--staged", "."])[0], 2)


class InitCommandTests(TempDirTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.chdir(self.tmp)
        patcher = mock.patch("envguard.cli.is_interactive", return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        git_patch = mock.patch("envguard.git_integration.find_repo_root", return_value=None)
        git_patch.start()
        self.addCleanup(git_patch.stop)

    def test_creates_config_and_only_suggests_without_yes(self) -> None:
        self.write(".env", "SECRET=abc\n")
        code, out, _ = run_cli(["init"])
        self.assertEqual(code, 0)
        self.assertTrue((self.tmp / "envguard.toml").is_file())
        self.assertFalse((self.tmp / ".env.example").exists())
        self.assertFalse((self.tmp / ".gitignore").exists())
        self.assertIn("Suggestion", out)
        self.assertIn("!.env.example", out)

    def test_generated_config_is_valid(self) -> None:
        run_cli(["init"])
        from envguard.config import load_config

        config = load_config(self.tmp)
        self.assertEqual(config.source, self.tmp / "envguard.toml")

    def test_yes_creates_example_with_names_only_and_gitignore(self) -> None:
        secret = helpers.fake_password()
        self.write(".env", f"DB_PASSWORD={secret}\nexport API_URL=https://api\n")
        code, _, _ = run_cli(["init", "--yes"])
        self.assertEqual(code, 0)
        example = (self.tmp / ".env.example").read_text(encoding="utf-8")
        self.assertIn("DB_PASSWORD=\n", example)
        self.assertIn("API_URL=\n", example)
        self.assertNotIn(secret, example)
        self.assertIn(".env\n", (self.tmp / ".gitignore").read_text(encoding="utf-8"))

    def test_never_overwrites_existing_files(self) -> None:
        self.write("envguard.toml", "# mine\n")
        self.write(".env", "A=1\n")
        self.write(".env.example", "# my template\nA=\n")
        self.write(".gitignore", "node_modules")
        run_cli(["init", "--yes"])
        self.assertEqual((self.tmp / "envguard.toml").read_text(encoding="utf-8"), "# mine\n")
        self.assertEqual((self.tmp / ".env.example").read_text(encoding="utf-8"), "# my template\nA=\n")
        gitignore = (self.tmp / ".gitignore").read_text(encoding="utf-8")
        self.assertTrue(gitignore.startswith("node_modules\n"))
        self.assertIn("\n.env\n", gitignore)

    def test_gitignore_already_covers_env(self) -> None:
        self.write(".gitignore", "*.pyc\n.env\n")
        _, out, _ = run_cli(["init", "--yes"])
        self.assertIn("already ignored", out)
        self.assertEqual((self.tmp / ".gitignore").read_text(encoding="utf-8"), "*.pyc\n.env\n")

    def test_json_output(self) -> None:
        code, out, _ = run_cli(["init", "--json"])
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertIn({"action": "created", "path": "envguard.toml"}, data["actions"])


class HookCommandTests(GitTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.chdir(self.repo)

    def test_install_uninstall_via_cli(self) -> None:
        code, out, _ = run_cli(["install-hook"])
        self.assertEqual(code, 0, out)
        self.assertIn("Installed", out)
        code, out, _ = run_cli(["uninstall-hook"])
        self.assertEqual(code, 0)
        self.assertIn("Removed", out)

    def test_foreign_hook_refused_with_exit_1(self) -> None:
        hook = self.repo / ".git" / "hooks" / "pre-commit"
        hook.parent.mkdir(parents=True, exist_ok=True)
        hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        code, out, _ = run_cli(["install-hook"])
        self.assertEqual(code, 1)
        self.assertIn("--force", out)
        code, out, _ = run_cli(["install-hook", "--force", "--json"])
        self.assertEqual(json.loads(out)["status"], "replaced")

    def test_outside_repo_exit_2(self) -> None:
        outside = self.tmp / "outside"
        outside.mkdir()
        self.chdir(outside)
        with mock.patch.dict(os.environ, {"GIT_CEILING_DIRECTORIES": str(self.tmp)}):
            code, _, err = run_cli(["install-hook"])
        self.assertEqual(code, 2)
        self.assertIn("not inside a Git repository", err)


class EntryPointTests(TempDirTestCase):
    def test_version(self) -> None:
        code, out, _ = run_cli(["--version"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), f"envguard {__version__}")

    def test_help(self) -> None:
        code, out, _ = run_cli(["--help"])
        self.assertEqual(code, 0)
        for command in ("check", "scan", "init", "install-hook", "uninstall-hook"):
            self.assertIn(command, out)

    def test_no_command_prints_help(self) -> None:
        code, out, _ = run_cli([])
        self.assertEqual(code, 0)
        self.assertIn("usage:", out)

    def test_unknown_command_exit_2(self) -> None:
        self.assertEqual(run_cli(["destroy"])[0], 2)

    def test_python_dash_m_in_subprocess(self) -> None:
        env = dict(os.environ, PYTHONPATH=str(PROJECT_ROOT), NO_COLOR="1")
        self.write(".env.example", "A=\n")
        self.write(".env", "A=1\n")
        result = subprocess.run(
            [sys.executable, "-m", "envguard", "check", "--no-git"],
            cwd=self.tmp, env=env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("No problems found", result.stdout)


if __name__ == "__main__":
    unittest.main()
