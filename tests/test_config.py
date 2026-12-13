import unittest
from unittest import mock

from envguard.config import (
    ConfigError,
    extract_tool_sections,
    load_config,
    parse_mini_toml,
)
from tests.helpers import TempDirTestCase

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None  # type: ignore[assignment]

SAMPLE = """\
# comment
[check]
env_file = ".env.local"   # trailing comment
example_file = 'templates\\.env.example'
allow_empty = ["A", "B",]
allow_extra = true
strict = false

[scan]
paths = [
    "src",   # inline
    "config",
]
exclude = []
max_file_size_kb = 2_048
escaped = "tab\\tquote\\"unicode\\u00e9"
"""


class ConfigLoadingTests(TempDirTestCase):
    def test_defaults_without_config(self) -> None:
        config = load_config(self.tmp)
        self.assertIsNone(config.source)
        self.assertEqual(config.check.env_file, ".env")
        self.assertEqual(config.scan.paths, ["."])

    def test_envguard_toml(self) -> None:
        self.write("envguard.toml", '[check]\nallow_empty = ["X"]\n[scan]\nexclude = ["tests/fixtures"]\n')
        config = load_config(self.tmp)
        self.assertEqual(config.check.allow_empty, ["X"])
        self.assertEqual(config.scan.exclude, ["tests/fixtures"])
        self.assertEqual(config.base_dir, self.tmp)

    def test_pyproject_section(self) -> None:
        self.write(
            "pyproject.toml",
            '[project]\nname = "demo"\n[tool.other]\nx = {a = 1}\n'
            '[tool.envguard.check]\nstrict = true\n',
        )
        self.assertTrue(load_config(self.tmp).check.strict)

    def test_pyproject_without_section_uses_defaults(self) -> None:
        self.write("pyproject.toml", '[project]\nname = "demo"\n')
        self.assertIsNone(load_config(self.tmp).source)

    def test_envguard_toml_wins_over_pyproject(self) -> None:
        self.write("pyproject.toml", "[tool.envguard.check]\nstrict = true\n")
        self.write("envguard.toml", "[check]\nstrict = false\n")
        self.assertFalse(load_config(self.tmp).check.strict)

    def test_explicit_config(self) -> None:
        self.write("other/cfg.toml", '[check]\nenv_file = "prod.env"\n')
        config = load_config(self.tmp, self.tmp / "other" / "cfg.toml")
        self.assertEqual(config.check.env_file, "prod.env")
        self.assertEqual(config.base_dir, self.tmp / "other")

    def test_explicit_config_missing(self) -> None:
        with self.assertRaises(ConfigError):
            load_config(self.tmp, self.tmp / "missing.toml")

    def test_unknown_setting_suggests_fix(self) -> None:
        self.write("envguard.toml", "[scan]\nexclud = []\n")
        with self.assertRaises(ConfigError) as ctx:
            load_config(self.tmp)
        self.assertIn("Did you mean 'exclude'", str(ctx.exception))

    def test_wrong_types(self) -> None:
        cases = [
            "[check]\nstrict = \"yes\"\n",
            "[check]\nallow_empty = \"A\"\n",
            "[scan]\nmax_file_size_kb = \"big\"\n",
            "[scan]\nmax_file_size_kb = 0\n",
            "[check]\nenv_file = \"\"\n",
            "[scan]\nignore_rules = [\"not-a-rule\"]\n",
            "check = 1\n",
        ]
        for text in cases:
            with self.subTest(text=text):
                self.write("envguard.toml", text)
                with self.assertRaises(ConfigError):
                    load_config(self.tmp)

    def test_invalid_toml(self) -> None:
        self.write("envguard.toml", "[check\n")
        with self.assertRaises(ConfigError):
            load_config(self.tmp)


class FallbackParserTests(TempDirTestCase):
    """Simulate Python 3.10 (no tomllib) to exercise the built-in parser end to end."""

    def setUp(self) -> None:
        super().setUp()
        patcher = mock.patch("envguard.config._tomllib", None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_envguard_toml_with_fallback(self) -> None:
        self.write("envguard.toml", '[check]\nallow_empty = ["X"]\n[scan]\nstrict = true\n')
        config = load_config(self.tmp)
        self.assertEqual(config.check.allow_empty, ["X"])
        self.assertTrue(config.scan.strict)

    def test_pyproject_with_unsupported_toml_elsewhere(self) -> None:
        self.write(
            "pyproject.toml",
            '[project]\nname = "demo"\nauthors = [{name = "x"}]\ndescription = """multi\nline"""\n'
            '[tool.envguard.scan]\nexclude = ["fixtures"]\n[tool.black]\nline-length = 88\n',
        )
        self.assertEqual(load_config(self.tmp).scan.exclude, ["fixtures"])

    def test_generated_template_parses_with_fallback(self) -> None:
        from envguard.config import DEFAULT_CONFIG_TEMPLATE

        text = DEFAULT_CONFIG_TEMPLATE.format(env_file=".env", example_file=".env.example")
        self.write("envguard.toml", text)
        self.assertEqual(load_config(self.tmp).check.env_file, ".env")


class MiniTomlTests(unittest.TestCase):
    def test_parses_supported_subset(self) -> None:
        data = parse_mini_toml(SAMPLE)
        self.assertEqual(data["check"]["env_file"], ".env.local")
        self.assertEqual(data["check"]["example_file"], "templates\\.env.example")
        self.assertEqual(data["check"]["allow_empty"], ["A", "B"])
        self.assertIs(data["check"]["allow_extra"], True)
        self.assertEqual(data["scan"]["paths"], ["src", "config"])
        self.assertEqual(data["scan"]["max_file_size_kb"], 2048)
        self.assertEqual(data["scan"]["escaped"], 'tab\tquote"unicodeé')

    @unittest.skipIf(tomllib is None, "tomllib needs Python 3.11+")
    def test_matches_tomllib(self) -> None:
        self.assertEqual(parse_mini_toml(SAMPLE), tomllib.loads(SAMPLE))

    def test_dotted_table_headers(self) -> None:
        self.assertEqual(parse_mini_toml("[tool.envguard.scan]\nstrict = true\n"),
                         {"tool": {"envguard": {"scan": {"strict": True}}}})

    def test_errors_have_line_numbers(self) -> None:
        bad = ('a = "unterminated\n', "a = 1 2\n", "[[x]]\n", "a.b = 1\n", "a = {x = 1}\n", "a = 1\na = 2\n")
        for text in bad:
            with self.subTest(text=text):
                with self.assertRaises(ConfigError) as ctx:
                    parse_mini_toml(text)
                self.assertIn("line", str(ctx.exception))

    def test_extract_tool_sections(self) -> None:
        text = (
            '[project]\nname = "x"\n[tool.envguard]\n[tool.envguard.check]\nstrict = true\n'
            '[tool.black]\nline-length = 88\n[[tool.mypy.overrides]]\nmodule = "a"\n'
        )
        extracted = extract_tool_sections(text)
        self.assertEqual(parse_mini_toml(extracted), {"tool": {"envguard": {"check": {"strict": True}}}})


if __name__ == "__main__":
    unittest.main()
