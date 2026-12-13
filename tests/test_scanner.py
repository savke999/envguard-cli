import time
import unittest
from pathlib import Path
from unittest import mock

from envguard.models import CONFIRMED, POTENTIAL
from envguard.scanner import (
    DEFAULT_EXCLUDES,
    RULE_IDS,
    Scanner,
    ScanSummary,
    is_excluded,
    iter_files,
)
from envguard.utils import FileReadError, mask_secret
from tests import helpers
from tests.helpers import TempDirTestCase


def scan(text: str, filename: str = "app.py"):  # type: ignore[no-untyped-def]
    return Scanner().scan_text(text, filename)


class ConfirmedRuleTests(unittest.TestCase):
    CASES = [
        ("github-token", lambda: f'token = "{helpers.fake_github_token()}"'),
        ("aws-access-key-id", lambda: f"key_id = '{helpers.fake_aws_key_id()}'"),
        ("aws-secret-access-key", lambda: f"aws_secret_access_key = {helpers.fake_aws_secret()}"),
        ("stripe-secret-key", lambda: f"stripe.api_key = '{helpers.fake_stripe_key()}'"),
        ("google-api-key", lambda: f"const key = '{helpers.fake_google_key()}';"),
        ("slack-token", lambda: f"SLACK={helpers.fake_slack_token()}"),
        ("openai-api-key", lambda: f"client = OpenAI(api_key='{helpers.fake_openai_key()}')"),
        ("anthropic-api-key", lambda: f'"{helpers.fake_anthropic_key()}"'),
        ("gitlab-token", lambda: f"x = '{helpers.fake_gitlab_token()}'"),
        ("npm-token", lambda: f"//registry.npmjs.org/:_authToken={helpers.fake_npm_token()}"),
        ("sendgrid-api-key", lambda: f"SG = '{helpers.fake_sendgrid_key()}'"),
        ("private-key", helpers.fake_private_key_header),
        (
            "database-url-credentials",
            lambda: f"url = 'postgresql://app:{helpers.fake_password()}@db.internal.example.org:5432/app'",
        ),
    ]

    def test_each_confirmed_rule(self) -> None:
        for rule_id, make_line in self.CASES:
            with self.subTest(rule=rule_id):
                matches = scan(make_line())
                self.assertEqual([m.rule_id for m in matches], [rule_id])
                self.assertEqual(matches[0].confidence, CONFIRMED)

    def test_all_rule_ids_are_unique(self) -> None:
        self.assertEqual(len(RULE_IDS), len(Scanner().rules))

    def test_position_is_reported(self) -> None:
        token = helpers.fake_github_token()
        matches = scan(f"first line\n    x = '{token}'\n")
        self.assertEqual((matches[0].line, matches[0].column), (2, 10))


class PotentialRuleTests(unittest.TestCase):
    def test_quoted_password_in_code(self) -> None:
        matches = scan(f'password = "{helpers.fake_password()}"')
        self.assertEqual([(m.rule_id, m.confidence) for m in matches],
                         [("generic-secret-assignment", POTENTIAL)])

    def test_unquoted_in_config_files(self) -> None:
        for name in (".env.example", "settings.ini", "config.yaml", "app.properties"):
            with self.subTest(name=name):
                matches = scan(f"db_password: {helpers.fake_password()}", name)
                self.assertEqual(len(matches), 1)

    def test_unquoted_in_source_code_is_ignored(self) -> None:
        self.assertEqual(scan("password = get_password_from_vault()"), [])
        self.assertEqual(scan("def check(password: str) -> bool:"), [])

    def test_placeholders_and_references_are_ignored(self) -> None:
        lines = [
            'password = "changeme"',
            'API_KEY = "your_api_key_here"',
            'secret = "<your-secret>"',
            'token = "${GITHUB_TOKEN}"',
            'password = os.environ["DB_PASSWORD_VALUE"]',
            "PASSWORD=xxxxxxxxxxxx",
            'max_tokens = "100000000"',
            'secret = "process.env.SECRET_VALUE"',
        ]
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(scan(line, ".env"), [])

    def test_template_expressions_are_ignored(self) -> None:
        self.assertEqual(scan('password = f"{get_secret()}"'), [])
        self.assertEqual(scan('token: "{{ vault_token_value }}"', "deploy.yml"), [])
        self.assertEqual(scan("url = f'postgres://app:{db_password}@db.example.org/app'"), [])

    def test_local_database_url_is_potential(self) -> None:
        matches = scan(f"postgres://user:{helpers.fake_password()}@localhost:5432/dev")
        self.assertEqual(matches[0].confidence, POTENTIAL)

    def test_database_url_placeholder_password_is_ignored(self) -> None:
        self.assertEqual(scan("postgres://user:password@db.example.org/app"), [])
        self.assertEqual(scan("postgres://user:${DB_PASS}@db.example.org/app"), [])

    def test_aws_documentation_example_is_potential(self) -> None:
        example_key = "AKIA" + "IOSFODNN7" + "EXAMPLE"
        self.assertEqual(scan(example_key)[0].confidence, POTENTIAL)

    def test_jwt_is_potential(self) -> None:
        jwt = "eyJ" + helpers.rand(20) + ".eyJ" + helpers.rand(30) + "." + helpers.rand(25)
        matches = scan(f"Authorization: Bearer {jwt}", "notes.txt")
        self.assertIn(("jwt", POTENTIAL), [(m.rule_id, m.confidence) for m in matches])


class BehaviourTests(TempDirTestCase):
    def test_ignore_marker(self) -> None:
        token = helpers.fake_github_token()
        self.assertEqual(scan(f"x = '{token}'  # envguard:ignore"), [])

    def test_ignore_rules(self) -> None:
        token = helpers.fake_github_token()
        self.assertEqual(Scanner(ignore_rules=["github-token"]).scan_text(f"x='{token}'", "a.py"), [])

    def test_confirmed_wins_over_generic_on_same_value(self) -> None:
        token = helpers.fake_github_token()
        matches = scan(f'GITHUB_TOKEN = "{token}"')
        self.assertEqual([m.rule_id for m in matches], ["github-token"])

    def test_masking_never_contains_secret(self) -> None:
        secrets = [
            helpers.fake_github_token(),
            helpers.fake_aws_key_id(),
            helpers.fake_stripe_key(),
            helpers.fake_password(),
            helpers.fake_anthropic_key(),
        ]
        text = "\n".join(f'secret_{i} = "{s}"' for i, s in enumerate(secrets))
        matches = scan(text)
        self.assertEqual(len(matches), len(secrets))
        for match in matches:
            for secret in secrets:
                self.assertNotIn(secret, match.masked)
                self.assertNotIn(secret[-8:], match.masked)

    def test_mask_format(self) -> None:
        self.assertEqual(mask_secret("ghp_abcdef", "ghp_"), "ghp_******** (10 chars)")
        self.assertNotIn("abc", mask_secret("abcdef"))

    def test_private_key_mask(self) -> None:
        self.assertEqual(scan(helpers.fake_private_key_header())[0].masked, "[private key header]")

    def test_no_catastrophic_backtracking(self) -> None:
        nasty = [
            "password" * 5000,
            "a" * 50000 + "=",
            ("token-" * 2000) + "=" + "x" * 5000,
            "postgres://" + "a" * 20000 + ":" + "b" * 20000,
            "eyJ" + "a" * 30000,
            "AKIA" * 10000,
        ]
        scanner = Scanner()
        for line in nasty:
            start = time.perf_counter()
            scanner.scan_text(line, ".env")
            self.assertLess(time.perf_counter() - start, 2.0, line[:20])

    def test_binary_content_is_skipped(self) -> None:
        self.assertIsNone(Scanner().scan_bytes(b"\x00\x01binary" + helpers.fake_github_token().encode(), "x"))

    def test_large_file_is_skipped(self) -> None:
        path = self.write("big.txt", "a" * 2048)
        with self.assertRaises(FileReadError):
            Scanner(max_file_size=1024).scan_file(path)

    def test_unreadable_file(self) -> None:
        path = self.write("locked.txt", "data")
        with mock.patch.object(Path, "read_bytes", side_effect=PermissionError(13, "denied")):
            with self.assertRaises(FileReadError) as ctx:
                Scanner().scan_file(path)
        self.assertIn("Permission denied", str(ctx.exception))


class FileWalkTests(TempDirTestCase):
    def test_excludes_and_local_env_files(self) -> None:
        self.write("src/app.py", "x = 1\n")
        self.write("node_modules/lib/index.js", "x\n")
        self.write("dist/bundle.js", "x\n")
        self.write("static/app.min.js", "x\n")
        self.write(".env", "A=1\n")
        self.write(".env.local", "A=1\n")
        self.write(".env.example", "A=\n")
        self.write("img/logo.png", "not really an image\n")
        self.write("docs/private/notes.md", "x\n")
        summary = ScanSummary()
        excludes = list(DEFAULT_EXCLUDES) + ["docs/private"]
        found = [shown for _, shown in iter_files([self.tmp], self.tmp, excludes, summary)]
        self.assertEqual(sorted(found), [".env.example", "src/app.py"])
        self.assertEqual(sorted(summary.local_env_files), [".env", ".env.local"])

    def test_explicit_file_is_always_scanned(self) -> None:
        env = self.write(".env", "A=1\n")
        summary = ScanSummary()
        found = [shown for _, shown in iter_files([env], self.tmp, DEFAULT_EXCLUDES, summary)]
        self.assertEqual(found, [".env"])

    def test_is_excluded_patterns(self) -> None:
        self.assertTrue(is_excluded("a/node_modules/b.js", ["node_modules"]))
        self.assertTrue(is_excluded("pkg.egg-info/PKG-INFO", ["*.egg-info"]))
        self.assertTrue(is_excluded("docs/private/x.md", ["docs/private"]))
        self.assertTrue(is_excluded("tests/fixtures/a.txt", ["tests/fixtures/*"]))
        self.assertFalse(is_excluded("src/app.py", ["node_modules", "*.min.js"]))

    def test_windows_style_patterns_and_paths(self) -> None:
        self.assertTrue(is_excluded("docs\\private\\x.md", ["docs/private"]))
        self.assertTrue(is_excluded("docs/private/x.md", ["docs\\private"]))


if __name__ == "__main__":
    unittest.main()
