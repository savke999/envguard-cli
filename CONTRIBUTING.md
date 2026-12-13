# Contributing to envguard-cli

Thanks for helping! This project aims to stay small, predictable and safe, so
please read these few rules before opening a pull request.

## Setup

```bash
git clone <your fork>
cd envguard-cli
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
pip install -e .
```

## Running the tests

```bash
python -m unittest discover -t . -s tests -v
```

The suite uses only `unittest`. Git tests create temporary repositories with an
isolated, empty Git configuration, so they never touch your own settings or hooks.

## Project layout

| Module | Responsibility |
| --- | --- |
| `envguard/parser.py` | Parse `.env` text into entries and syntax issues |
| `envguard/validator.py` | Compare `.env` with `.env.example` |
| `envguard/scanner.py` | Secret detection rules and file walking |
| `envguard/git_integration.py` | Git queries and the pre-commit hook |
| `envguard/config.py` | Load `envguard.toml` / `pyproject.toml` |
| `envguard/reporter.py` | Text and JSON output |
| `envguard/cli.py` | Argument parsing and command orchestration |
| `envguard/models.py`, `utils.py` | Shared data types and helpers |

## Rules for changes

- **No runtime dependencies.** Standard library only, Python 3.10+.
- **Never print, log or store secret values.** Findings carry masked previews only.
  Add a test asserting the raw value does not appear in output for any new finding.
- **Never use real credentials in tests.** Generate fake values at runtime
  (see `tests/helpers.py`) and split token prefixes so the source code contains
  no token-shaped strings.
- **No surprise side effects.** Read-only commands stay read-only; anything that
  writes must not overwrite user files without explicit permission.
- **Regex safety.** New detection rules must use bounded quantifiers, avoid nested
  repetition, and get a case in `test_no_catastrophic_backtracking`.
- Follow PEP 8 (lines up to 110 characters) and use type hints. Keep messages in plain language with a concrete fix.
- Update `README.md` and `CHANGELOG.md` when behaviour changes.

## Adding a detection rule

1. Add a `_rule(...)` entry to `RULES` in `envguard/scanner.py`. Use `CONFIRMED`
   only for provider-specific formats that are unlikely to match by accident.
2. Add a fake-credential generator to `tests/helpers.py` and a case to
   `ConfirmedRuleTests.CASES` (or a potential-rule test).
3. Run the tests and `envguard scan` on the repository itself; it must stay clean.

## Reporting security issues

Please do not open a public issue for a vulnerability. Contact the maintainers
privately (for example through GitHub's private vulnerability reporting) and
include steps to reproduce.
