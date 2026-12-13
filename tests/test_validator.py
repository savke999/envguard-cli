import unittest

from envguard.models import ERROR, WARNING
from envguard.parser import parse_env_text
from envguard.validator import ValidationOptions, validate
from tests.helpers import fake_password


def run(env: str | None, example: str | None, **options: object):  # type: ignore[no-untyped-def]
    return validate(
        parse_env_text(env) if env is not None else None,
        parse_env_text(example) if example is not None else None,
        ValidationOptions(**options),  # type: ignore[arg-type]
    )


def codes(findings) -> list[str]:  # type: ignore[no-untyped-def]
    return [f.code for f in findings]


class ValidatorTests(unittest.TestCase):
    def test_everything_ok(self) -> None:
        self.assertEqual(run("A=1\nB=two\n", "A=\nB=\n"), [])

    def test_missing_variable_is_error_with_suggestion(self) -> None:
        findings = run("A=1\n", "A=\n# Connection string for Postgres\nDATABASE_URL=\n")
        self.assertEqual(codes(findings), ["missing-variable"])
        missing = findings[0]
        self.assertEqual(missing.severity, ERROR)
        self.assertEqual(missing.key, "DATABASE_URL")
        self.assertIn("DATABASE_URL=<your value>", missing.suggestion or "")
        self.assertIn("Connection string for Postgres", missing.detail or "")

    def test_empty_value_is_warning(self) -> None:
        findings = run("A=\nB=''\nC=   \n", "A=\nB=\nC=\n")
        self.assertEqual(codes(findings), ["empty-value"] * 3)
        self.assertTrue(all(f.severity == WARNING for f in findings))

    def test_allow_empty(self) -> None:
        self.assertEqual(run("SENTRY_DSN=\n", "SENTRY_DSN=\n", allow_empty=frozenset({"SENTRY_DSN"})), [])

    def test_unexpected_variable(self) -> None:
        findings = run("A=1\nEXTRA=2\n", "A=\n")
        self.assertEqual(codes(findings), ["unexpected-variable"])
        self.assertEqual(findings[0].line, 2)

    def test_allow_extra(self) -> None:
        self.assertEqual(run("A=1\nEXTRA=2\n", "A=\n", allow_extra=True), [])

    def test_no_example_means_no_missing_or_unexpected(self) -> None:
        self.assertEqual(run("A=1\n", None), [])

    def test_duplicate_with_different_values_is_error(self) -> None:
        findings = run("A=1\nA=2\n", "A=\n")
        self.assertEqual(codes(findings), ["duplicate-variable"])
        self.assertEqual(findings[0].severity, ERROR)
        self.assertIn("lines 1, 2", findings[0].message)

    def test_duplicate_with_same_value_is_warning(self) -> None:
        findings = run("A=1\nA=1\n", "A=\n")
        self.assertEqual(findings[0].severity, WARNING)

    def test_duplicate_in_template_is_warning(self) -> None:
        findings = run("A=1\n", "A=\nA=x\n")
        self.assertEqual(codes(findings), ["duplicate-variable"])
        self.assertEqual(findings[0].severity, WARNING)
        self.assertEqual(findings[0].file, ".env.example")

    def test_syntax_errors_from_both_files(self) -> None:
        findings = run("NOEQUALS\nA=1\n", "A=\nbad-name=\n")
        self.assertEqual(sorted(codes(findings)), ["invalid-name", "syntax-error"])
        self.assertTrue(all(f.severity == ERROR for f in findings))
        self.assertEqual({f.file for f in findings}, {".env", ".env.example"})

    def test_placeholder_values(self) -> None:
        env = "API_KEY=your_api_key_here\nSECRET=changeme\nTOKEN=<token>\nPASSWORD=xxxxxxxx\n"
        findings = run(env, "API_KEY=\nSECRET=\nTOKEN=\nPASSWORD=\n")
        self.assertEqual(codes(findings), ["placeholder-value"] * 4)

    def test_value_copied_from_template_for_sensitive_key(self) -> None:
        findings = run("SECRET_KEY=dev-only-key-123\n", "SECRET_KEY=dev-only-key-123\n")
        self.assertEqual(codes(findings), ["placeholder-value"])

    def test_normal_values_are_not_placeholders(self) -> None:
        env = "APP_ENV=test\nPORT=8000\nDEBUG=false\nRETRIES=1\nLOG_LEVEL=none\nHOST=localhost\n"
        example = "APP_ENV=test\nPORT=8000\nDEBUG=false\nRETRIES=1\nLOG_LEVEL=none\nHOST=localhost\n"
        self.assertEqual(run(env, example), [])

    def test_values_never_appear_in_findings(self) -> None:
        secret = fake_password()
        env = f"A={secret}\nA={secret}x\nEXTRA={secret}\nSECRET_KEY={secret}\n"
        example = f"A=\nSECRET_KEY={secret}\nMISSING=\n"
        findings = run(env, example)
        self.assertTrue(findings)
        for finding in findings:
            for text in finding.to_dict().values():
                self.assertNotIn(secret, str(text))

    def test_env_none_reports_only_template_problems(self) -> None:
        findings = validate(None, parse_env_text("A=\nbroken\n"))
        self.assertEqual(codes(findings), ["syntax-error"])


if __name__ == "__main__":
    unittest.main()
