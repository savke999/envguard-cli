# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-13

### Added

- `envguard check`: validates `.env` against `.env.example` (missing, empty,
  unexpected, duplicate and invalid variables, syntax errors, placeholder values),
  detects credentials committed in `.env.example`, and checks whether `.env` is
  tracked by Git or missing from `.gitignore`.
- `envguard scan`: local secret scanner with confirmed and potential findings,
  masked output, `envguard:ignore` comments, configurable excludes and rules,
  and `--staged` mode for pre-commit use.
- `envguard init`: creates `envguard.toml`, offers to generate `.env.example`
  (names only) and `.gitignore` rules; never overwrites existing files.
- `envguard install-hook` / `uninstall-hook`: Git pre-commit hook that refuses to
  replace foreign hooks without `--force` and restores backups on uninstall.
- Text output with optional colors, `--json`, `--quiet`, `--verbose`, `--strict`.
- Configuration via `envguard.toml` or `[tool.envguard]` in `pyproject.toml`.
- Zero runtime dependencies; Python 3.10+ on Windows, Linux and macOS.
- `.pre-commit-hooks.yaml`, so envguard can be used as a hook in the
  [pre-commit](https://pre-commit.com) framework (`id: envguard`).
- Published on PyPI as `envguard-scanner` (`pipx install envguard-scanner`); releases are
  built and uploaded by GitHub Actions with Trusted Publishing (no stored tokens).
