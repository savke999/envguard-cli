# envguard-cli

**Validate your `.env` against `.env.example` and catch exposed secrets before they reach Git.**
One small command-line tool. Pure Python standard library, zero runtime dependencies, works on Windows, Linux and macOS, and never sends your data anywhere.

```text
$ envguard check
envguard check: .env vs .env.example

  ERROR .env: STRIPE_API_KEY is missing from .env
        Fix: Add a line like 'STRIPE_API_KEY=<your value>' to .env
  WARN  .env:2: SECRET_KEY still has a placeholder value
        Fix: Replace the placeholder with the real value for SECRET_KEY

FAILED 1 error, 1 warning (4 variables checked).
```

## The problem

Most projects keep configuration in a `.env` file and document it in a committed `.env.example`. Things go wrong in quiet ways:

- someone adds a variable to the template and your app crashes at startup because your `.env` does not have it;
- a typo, a duplicate line or a missing quote makes a value silently wrong;
- a real API key ends up in `.env.example`, in source code, or `.env` itself gets committed.

envguard finds these problems in one command, explains each one in plain language, and tells you how to fix it, without ever printing your secret values.

## Features

- **One-command check**: `envguard check` validates syntax, missing, empty, unexpected, duplicate and invalid variables, placeholder values, secrets accidentally committed in `.env.example`, and whether `.env` is tracked by Git or missing from `.gitignore`.
- **Secret scanner**: `envguard scan` detects private keys, AWS, GitHub, GitLab, Slack, Stripe, Google, OpenAI, Anthropic, SendGrid, npm, PyPI and Azure credentials, database URLs with passwords, JWTs and hard-coded passwords. Findings are split into **confirmed** (provider-specific formats) and **potential** (generic matches to review).
- **Secret-safe output**: values are always masked (`ghp_******** (40 chars)`), in text, verbose and JSON output alike.
- **Git pre-commit protection**: `envguard install-hook` blocks commits that stage secrets or `.env` files. It never overwrites an existing hook unless you pass `--force`, and then it keeps a backup that `uninstall-hook` restores.
- **CI-ready**: stable exit codes, `--json` output, no prompts in CI.
- **Private by design**: everything runs locally. No network access, no telemetry, and no file is changed without you asking.

## Installation

You need Python 3.10 or newer. The recommended way is [pipx](https://pipx.pypa.io), which installs the `envguard` command in its own isolated environment:

```bash
pipx install envguard-scanner
```

The package on PyPI is called `envguard-scanner` (the name `envguard-cli` is too close to an existing project there); the command it installs is `envguard`.

Or with pip:

```bash
pip install envguard-scanner
```

To install the development version from a copy of this repository instead, run `pip install .` in its folder.

Check that it works:

```bash
envguard --version
```

If the `envguard` command is not found (common on Windows when Python's Scripts folder is not on `PATH`), use `python -m envguard` instead; every command works the same way.

## Quick start

In your project folder:

```bash
envguard init           # creates envguard.toml, suggests .gitignore rules
envguard check          # validates .env against .env.example
envguard scan           # looks for exposed secrets in the project
envguard install-hook   # optional: check every commit automatically
```

That's it. No configuration is required.

## Usage examples

```bash
envguard check                                   # .env vs .env.example in the current folder
envguard check --env .env.production --example .env.example
envguard check --strict                          # warnings fail too (exit code 1)
envguard check --json                            # machine-readable output

envguard scan                                    # scan the current folder
envguard scan src config/settings.py             # scan specific folders or files
envguard scan --exclude "tests/fixtures"         # skip paths (repeatable)
envguard scan --staged                           # only what is staged for the next commit
envguard scan --list-rules                       # show all detection rules
```

### Example: secret scan

```text
$ envguard scan
envguard scan: .

Confirmed problems
  ERROR settings.py:1:17: GitHub token found [ghp_******** (40 chars)]
        Fix: Remove it from the file and load it from an environment variable instead. If it was ever committed or shared, revoke and rotate it

Potential secrets (please review)
  WARN  settings.py:2:19: Possible hard-coded secret [******** (14 chars)]
        Fix: Check whether this is a real credential. If it is not, add the comment 'envguard:ignore' to the line

FAILED 1 error, 1 warning (3 files scanned).
```

### Example: JSON output

```json
{
  "tool": "envguard",
  "version": "1.0.0",
  "command": "scan",
  "ok": false,
  "exit_code": 1,
  "summary": { "errors": 1, "warnings": 1, "confirmed": 1, "potential": 1, "files_scanned": 3 },
  "findings": [
    {
      "code": "secret",
      "severity": "error",
      "message": "GitHub token found",
      "file": "settings.py",
      "line": 1,
      "column": 17,
      "suggestion": "Remove it from the file and load it from an environment variable instead. ...",
      "confidence": "confirmed",
      "rule": "github-token",
      "masked": "ghp_******** (40 chars)"
    }
  ],
  "notes": []
}
```

## Command reference

| Command | What it does |
| --- | --- |
| `envguard check` | Validate `.env` against `.env.example`, check for secrets in the template, and check Git tracking/ignore status. |
| `envguard scan [PATH ...]` | Scan files and folders for secrets (default: the current folder). |
| `envguard scan --staged` | Scan the staged version of files about to be committed, and flag staged or tracked `.env` files. |
| `envguard init` | Create `envguard.toml`; offer to create `.env.example` (names only) and `.gitignore` rules. |
| `envguard install-hook` | Install the Git pre-commit hook. |
| `envguard uninstall-hook` | Remove the hook and restore any hook it replaced. |
| `envguard --version` / `--help` | Show the version or help. Every command also has `--help`. |

**Options for every command:** `--json` (or `--format json`), `-q/--quiet` (only print problems), `-v/--verbose` (add rule ids and notes, never values), `--no-color`, `--config FILE`.

**`check` options:** `--env FILE`, `--example FILE`, `--strict`, `--no-git`.
**`scan` options:** `--staged`, `--exclude GLOB`, `--strict`, `--list-rules`.
**`init` options:** `-y/--yes` (accept every suggestion without asking).
**`install-hook` options:** `--force` (replace an existing hook, keeping a backup).

### What `check` reports

| Problem | Severity |
| --- | --- |
| Variable in `.env.example` but missing from `.env` | error |
| Syntax error (no `=`, unclosed quote, text after a closing quote) | error |
| Invalid variable name (e.g. `my-key`, `1ABC`) | error |
| Same variable defined twice with **different** values | error |
| Real-looking credential in `.env.example` | error (confirmed) / warning (potential) |
| `.env` tracked by Git | error |
| `.env` file missing | error |
| Empty value | warning |
| Placeholder value such as `changeme` or `<your-key>` | warning |
| Variable not listed in `.env.example` | warning |
| Same variable defined twice with the same value | warning |
| `.env` not covered by `.gitignore` | warning |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No problems (warnings alone do not fail unless `--strict`). |
| `1` | Problems found, or an action was refused (for example an existing hook). |
| `2` | Usage or setup error: bad arguments, invalid config, files not found, not a Git repository. |
| `130` | Interrupted with Ctrl+C. |

### Supported `.env` syntax

```bash
# comments and blank lines
KEY=value
KEY = value               # spaces around '=' and inline comments
KEY="double quoted"       # supports \n \t \" \\ escapes, may span multiple lines
KEY='single quoted'       # taken literally
export KEY=value          # shell-style export prefix
EMPTY=
```

Values are never expanded or executed: `${OTHER}` and `$(command)` stay plain text.

## Configuration

Optional. `envguard init` creates an `envguard.toml` with every setting and its default:

```toml
[check]
env_file = ".env"
example_file = ".env.example"
allow_empty = ["SENTRY_DSN"]   # variables allowed to be empty
allow_extra = false            # true = don't warn about variables missing from the template
strict = false                 # true = warnings fail

[scan]
paths = ["."]
exclude = ["tests/fixtures"]   # added to built-in excludes (.git, node_modules, .venv, dist, build, ...)
ignore_rules = ["jwt"]         # rule ids from 'envguard scan --list-rules'
max_file_size_kb = 1024
strict = false                 # true = potential secrets fail
```

You can put the same tables in `pyproject.toml` as `[tool.envguard.check]` and `[tool.envguard.scan]`. envguard looks for `--config FILE`, then `envguard.toml`, then `pyproject.toml`, in the current folder. Typos are caught: `exclud = []` gives *"unknown setting 'exclud' in [scan]. Did you mean 'exclude'?"*.

**Handling false positives:** add the comment `envguard:ignore` on the line, exclude the file, or turn off the rule with `ignore_rules`.

## Git integration

```bash
envguard install-hook
```

After that, every `git commit` runs `envguard scan --staged`. The commit is stopped if:

- a staged file contains a confirmed secret,
- a local env file (`.env`, `.env.local`, `prod.env`, ...) is staged,
- a local env file is already tracked by Git.

Potential secrets are shown as warnings but do not block the commit (set `strict = true` under `[scan]` to change that).

Safety rules for the hook:

- An existing `pre-commit` hook is **never** overwritten without `--force`. With `--force` it is moved to `pre-commit.envguard-backup`, and `envguard uninstall-hook` puts it back.
- `core.hooksPath` is respected.
- If envguard cannot be found when the hook runs, the commit is stopped with instructions instead of silently passing.
- To skip the check once: `git commit --no-verify` (not recommended).

### Using the pre-commit framework

If your project uses [pre-commit](https://pre-commit.com), add envguard to `.pre-commit-config.yaml` instead of running `install-hook`:

```yaml
repos:
  - repo: https://github.com/savke999/envguard-cli
    rev: v1.0.0   # use the latest release tag
    hooks:
      - id: envguard
```

Then run `pre-commit install` once. The hook runs `envguard scan --staged`, so it blocks the same things as `install-hook` and reads your `envguard.toml` or `pyproject.toml` settings. pre-commit installs envguard into its own environment, so you do not need to install it separately.

Using another hook manager such as Husky or Lefthook? Add `envguard scan --staged --hook` as a step there.

## GitHub Actions

```yaml
name: envguard
on: [push, pull_request]
jobs:
  envguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: actions/setup-python@v6
        with:
          python-version: "3.12"
      - run: pip install envguard-scanner
      - run: envguard scan
      # Optional: validate a template-generated env file in CI
      # - run: envguard check --env .env.ci --example .env.example --strict
```

envguard needs nothing GitHub-specific, so the same commands work in GitLab CI, Jenkins, Azure Pipelines or any shell. When the `CI` environment variable is set, it never asks questions. Use `--json` to feed results into other tools.

## Security and privacy

- **Local only.** envguard makes no network connections and has no telemetry.
- **No secret values in output.** Only file names, line numbers, variable names, rule names and a masked preview are printed: a known non-secret prefix (such as `ghp_`), a fixed `********` and the length. This holds in verbose and JSON mode too.
- **No evaluation.** `.env` values are parsed as plain text: nothing is expanded, imported or executed. Git is called with argument lists, never through a shell.
- **No surprise changes.** `check` and `scan` are read-only. `init` creates new files only, and asks before touching `.gitignore` or creating `.env.example` (or does it with `--yes`). Hooks are never overwritten without `--force`.
- **Safe patterns.** Detection rules use bounded patterns that avoid catastrophic regex backtracking; very long lines are truncated and large files skipped.

## Limitations

- Secret detection is pattern-based. It cannot find every secret (for example a random password assigned without a recognisable name), and generic rules can produce false positives. Treat a clean scan as a safety net, not a guarantee.
- `scan` checks current files (or staged content with `--staged`), not your Git history. If a secret was committed before, rotate it and use a history tool such as `git filter-repo`.
- Multi-line secrets are detected by their first line (e.g. a private key header).
- Directory scans do not read `.gitignore`; use `exclude` for generated or vendored files. Local `.env` files are skipped during folder scans (they are expected to contain secrets); `check` verifies they are not committed.
- On Python 3.10, configuration is read by a small built-in TOML parser that supports tables, strings, booleans, integers and arrays (everything envguard's settings need). Python 3.11+ uses the standard `tomllib`.
- The pre-commit hook is a POSIX shell script; this is what Git uses on every platform, including Git for Windows.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). In short:

```bash
python -m unittest discover -t . -s tests -v
```

Please keep the runtime dependency-free, add tests for every change, and never put real credentials in tests (generate fake ones as `tests/helpers.py` does).

## License

MIT. See [LICENSE](LICENSE).
