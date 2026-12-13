import unittest
from pathlib import Path
from unittest import mock

from envguard.parser import (
    ENCODING_ERROR,
    INVALID_NAME,
    SYNTAX_ERROR,
    parse_env_file,
    parse_env_text,
)
from envguard.utils import FileReadError
from tests.helpers import TempDirTestCase


def values(text: str) -> dict[str, str]:
    return {entry.key: entry.value for entry in parse_env_text(text).entries}


class BasicSyntaxTests(unittest.TestCase):
    def test_simple_assignments(self) -> None:
        self.assertEqual(values("A=1\nB=hello\n"), {"A": "1", "B": "hello"})

    def test_empty_value(self) -> None:
        result = parse_env_text("EMPTY=\n")
        self.assertEqual(result.entries[0].value, "")
        self.assertEqual(result.issues, [])

    def test_whitespace_around_assignment(self) -> None:
        self.assertEqual(values("  KEY   =   value   \n"), {"KEY": "value"})

    def test_comments_and_blank_lines_are_ignored(self) -> None:
        text = "# comment\n\n   # indented comment\nA=1\n\n"
        result = parse_env_text(text)
        self.assertEqual([e.key for e in result.entries], ["A"])
        self.assertEqual(result.issues, [])

    def test_inline_comment_after_unquoted_value(self) -> None:
        self.assertEqual(values("A=value # note\nB=x\t# tab note\n"), {"A": "value", "B": "x"})

    def test_hash_without_space_is_part_of_value(self) -> None:
        self.assertEqual(values("COLOR=#ff0000\nURL=http://x/#anchor\n"),
                         {"COLOR": "#ff0000", "URL": "http://x/#anchor"})

    def test_only_comment_after_equals_means_empty(self) -> None:
        self.assertEqual(values("A= # nothing here\n"), {"A": ""})

    def test_export_prefix(self) -> None:
        result = parse_env_text("export TOKEN=abc\nexport\tOTHER=1\n")
        self.assertEqual([(e.key, e.value, e.exported) for e in result.entries],
                         [("TOKEN", "abc", True), ("OTHER", "1", True)])

    def test_variable_named_export(self) -> None:
        self.assertEqual(values("export=1\n"), {"export": "1"})

    def test_value_containing_equals(self) -> None:
        self.assertEqual(values("URL=postgres://h/db?a=b&c=d\n"), {"URL": "postgres://h/db?a=b&c=d"})

    def test_unquoted_value_with_spaces(self) -> None:
        self.assertEqual(values("GREETING=hello world\n"), {"GREETING": "hello world"})

    def test_line_numbers(self) -> None:
        result = parse_env_text("# c\n\nA=1\nB=2\n")
        self.assertEqual([e.line for e in result.entries], [3, 4])

    def test_windows_line_endings(self) -> None:
        self.assertEqual(values("A=1\r\nB=two\r\n"), {"A": "1", "B": "two"})

    def test_doc_comment_attached_to_next_key(self) -> None:
        result = parse_env_text("# Database connection\n# used by the API\nDB=\n\n# unrelated\n\nX=1\n")
        self.assertEqual(result.entries[0].doc, "Database connection used by the API")
        self.assertIsNone(result.entries[1].doc)

    def test_no_interpolation_or_execution(self) -> None:
        text = "A=${HOME}\nB=$(whoami)\nC=`id`\n"
        self.assertEqual(values(text), {"A": "${HOME}", "B": "$(whoami)", "C": "`id`"})


class QuotedValueTests(unittest.TestCase):
    def test_double_quotes(self) -> None:
        self.assertEqual(values('A="hello world"\n'), {"A": "hello world"})

    def test_single_quotes(self) -> None:
        self.assertEqual(values("A='hello world'\n"), {"A": "hello world"})

    def test_double_quote_escapes(self) -> None:
        self.assertEqual(values(r'A="line1\nline2 \"q\" \\ end"' + "\n"),
                         {"A": 'line1\nline2 "q" \\ end'})

    def test_single_quotes_are_literal(self) -> None:
        self.assertEqual(values(r"A='no\nescape'" + "\n"), {"A": r"no\nescape"})

    def test_quoted_hash_is_not_a_comment(self) -> None:
        self.assertEqual(values('A="value # not comment"  # comment\n'), {"A": "value # not comment"})

    def test_quoted_empty(self) -> None:
        self.assertEqual(values('A=""\nB=\'\'\n'), {"A": "", "B": ""})

    def test_multiline_double_quoted(self) -> None:
        result = parse_env_text('KEY="first\nsecond"\nNEXT=1\n')
        self.assertEqual(values('KEY="first\nsecond"\nNEXT=1\n'), {"KEY": "first\nsecond", "NEXT": "1"})
        self.assertEqual(result.entries[1].line, 3)

    def test_quote_style_is_recorded(self) -> None:
        result = parse_env_text("A='x'\nB=\"y\"\nC=z\n")
        self.assertEqual([e.quote for e in result.entries], ["'", '"', None])


class MalformedInputTests(unittest.TestCase):
    def test_line_without_equals(self) -> None:
        result = parse_env_text("JUSTAKEY\nA=1\n")
        self.assertEqual(len(result.issues), 1)
        issue = result.issues[0]
        self.assertEqual((issue.code, issue.line, issue.key), (SYNTAX_ERROR, 1, "JUSTAKEY"))
        self.assertIn("JUSTAKEY=value", issue.suggestion or "")
        self.assertEqual(values("JUSTAKEY\nA=1\n"), {"A": "1"})

    def test_garbage_line(self) -> None:
        result = parse_env_text("this is not valid\n")
        self.assertEqual(result.issues[0].code, SYNTAX_ERROR)

    def test_export_without_value(self) -> None:
        result = parse_env_text("export PATH\n")
        self.assertIn("no value", result.issues[0].message)

    def test_missing_key(self) -> None:
        result = parse_env_text("=value\n")
        self.assertEqual(result.issues[0].code, SYNTAX_ERROR)
        self.assertEqual(result.entries, [])

    def test_unterminated_quote_does_not_swallow_file(self) -> None:
        result = parse_env_text('A="never closed\nB=2\nC=3\n')
        self.assertEqual(result.issues[0].code, SYNTAX_ERROR)
        self.assertIn("never closed", result.issues[0].message)
        self.assertEqual({e.key for e in result.entries}, {"B", "C"})

    def test_text_after_closing_quote(self) -> None:
        result = parse_env_text('A="value" trailing\n')
        self.assertEqual(result.issues[0].code, SYNTAX_ERROR)
        self.assertIn("after the closing quote", result.issues[0].message)

    def test_invalid_names(self) -> None:
        for name in ("my-key", "1ABC", "MY KEY", "key.name", "KÉY"):
            with self.subTest(name=name):
                result = parse_env_text(f"{name}=1\n")
                self.assertEqual(result.entries, [])
                self.assertEqual(result.issues[0].code, INVALID_NAME)

    def test_invalid_name_suggests_fix(self) -> None:
        result = parse_env_text("my-key=1\n")
        self.assertIn("my_key", result.issues[0].suggestion or "")

    def test_issue_messages_never_contain_values(self) -> None:
        secret = "SuperSecretValue123"  # envguard:ignore (fake test value)
        text = f'bad-key={secret}\nOK="{secret}" tail\nX="{secret}\n'
        for issue in parse_env_text(text).issues:
            self.assertNotIn(secret, issue.message)
            self.assertNotIn(secret, issue.suggestion or "")

    def test_duplicates_are_preserved_for_validation(self) -> None:
        result = parse_env_text("A=1\nA=2\n")
        self.assertEqual(len(result.by_key()["A"]), 2)
        self.assertEqual(result.last("A").value, "2")  # type: ignore[union-attr]
        self.assertEqual(result.keys(), ["A"])


class FileTests(TempDirTestCase):
    def test_utf8_bom_is_stripped(self) -> None:
        path = self.tmp / ".env"
        path.write_bytes("﻿KEY=1\n".encode("utf-8"))
        self.assertEqual(parse_env_file(path).entries[0].key, "KEY")

    def test_invalid_utf8_reports_issue(self) -> None:
        path = self.tmp / ".env"
        path.write_bytes(b"KEY=\xff\xfe\n")
        result = parse_env_file(path)
        self.assertEqual(result.issues[0].code, ENCODING_ERROR)
        self.assertEqual(result.entries[0].key, "KEY")

    def test_missing_file_raises_friendly_error(self) -> None:
        with self.assertRaises(FileReadError) as ctx:
            parse_env_file(self.tmp / "nope.env")
        self.assertIn("not found", str(ctx.exception))

    def test_permission_error_is_friendly(self) -> None:
        path = self.write(".env", "A=1\n")
        with mock.patch.object(Path, "read_bytes", side_effect=PermissionError(13, "denied")):
            with self.assertRaises(FileReadError) as ctx:
                parse_env_file(path)
        self.assertIn("Permission denied", str(ctx.exception))

    def test_directory_instead_of_file(self) -> None:
        folder = self.tmp / "folder.env"
        folder.mkdir()
        with self.assertRaises(FileReadError):
            parse_env_file(folder)

    def test_windows_style_path(self) -> None:
        nested = self.write("config\\sub\\.env".replace("\\", "/"), "A=1\n")
        windows_style = Path(str(nested).replace("/", "\\")) if "\\" in str(Path("a/b")) else nested
        self.assertEqual(parse_env_file(windows_style).entries[0].key, "A")


if __name__ == "__main__":
    unittest.main()
