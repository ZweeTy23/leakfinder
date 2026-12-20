# leakfinder

[![CI](https://github.com/ZweeTy23/leakfinder/actions/workflows/ci.yml/badge.svg)](https://github.com/ZweeTy23/leakfinder/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

A small, dependency-free scanner that finds hardcoded secrets in directories and git repositories.

## Features

- Detects AWS access keys, GitHub tokens, private key blocks, JWTs, and high-entropy secret assignments
- Redacted output: secrets are never printed in full
- Text, JSON, and SARIF 2.1.0 reports (works with GitHub code scanning)
- `.leakignore` file and inline `leakfinder:ignore` comments
- Scan only staged changes, and install a git pre-commit hook with one command
- CI-friendly exit codes: `0` clean, `1` findings, `2` error
- Python 3.9+, standard library only

## Install

```bash
pip install git+https://github.com/ZweeTy23/leakfinder.git
```

## Usage

```bash
leakfinder scan .                         # scan a directory
leakfinder scan . --format sarif -o leakfinder.sarif
leakfinder scan . --format json
leakfinder scan --staged .                # only what is staged in git
leakfinder install-hook                   # add .git/hooks/pre-commit
```

Sample output:

```text
config/settings.py:12  [aws-access-key] AKIA************KEFA
deploy/.env:3  [generic-secret] api_key = "aB3$************pR5w"

2 potential secret(s) found.
```

### Ignoring

`.leakignore` takes one glob per line (`#` for comments):

```text
tests/fixtures/*
*.lock
docs/
```

Append `# leakfinder:ignore` to a line to skip it.

### CI

```yaml
- run: pip install git+https://github.com/ZweeTy23/leakfinder.git
- run: leakfinder scan . --format sarif -o leakfinder.sarif
```

## Roadmap

- [ ] Scan git history, not only the working tree
- [ ] Baseline file to suppress known findings
- [ ] More providers (Slack, Stripe, GCP, Azure)
- [ ] Configurable rules via TOML

## Development

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT. See [LICENSE](LICENSE).