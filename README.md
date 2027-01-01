# security-txt-lint

[![CI](https://github.com/mghdotco/security-txt-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/mghdotco/security-txt-lint/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](#development)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency Python 3.10+ CLI and library to validate, monitor expiration, inspect OpenPGP clearsigned armor, and generate **RFC 9116 `security.txt`** (`/.well-known/security.txt`) files.

## Features

- **Strict RFC 9116 field checks** — Required `Contact` (`https://`, `mailto:`, `tel:`) and `Expires` (ISO 8601 / RFC 3339 with timezone), plus `Canonical`, `Encryption` (`https://`, `openpgp4fpr:`, `dns:`), `Acknowledgments`, `Preferred-Languages` (BCP 47), `Policy`, `Hiring`, and `CSAF`.
- **Expiration monitoring** — Fails on expired files, warns when expiring within `--warn-days` (default: `30`), and flags timestamps more than 1 year out.
- **OpenPGP clearsign armor check** — Unwraps dash-escaped signed bodies, catches truncated signatures, and warns on weak signature hashes (`MD5`, `SHA1`, `RIPEMD160`).
- **Built-in generator (`generate`)** — Emits compliant `security.txt` files with valid UTC `Expires` dates (`1–365` days).
- **CI-ready outputs** — `text`, `json`, and `github` workflow annotations with `--strict` exit gating.

## Installation

```bash
git clone https://github.com/mghdotco/security-txt-lint.git
cd security-txt-lint
pip install .
```

Or run directly without installing:

```bash
PYTHONPATH=src python3 -m security_txt_lint.cli --help
```

## Quick Start

```bash
# Strict validation
security-txt-lint --strict examples/valid-security.txt

# Warn if expiring in the next 60 days and emit JSON
security-txt-lint --warn-days 60 --format json examples/valid-security.txt

# GitHub Actions annotations
security-txt-lint --format github examples/issues-security.txt

# Generate a fresh RFC 9116 security.txt and validate it via stdin
security-txt-lint generate \
  --contact mailto:security@example.com \
  --canonical https://example.com/.well-known/security.txt \
  --languages "en, fa" \
  --expires-days 180 | security-txt-lint --strict -
```

## CLI Reference

| Command / Option | Description |
| --- | --- |
| `security-txt-lint [lint] <file \| ->` | Validate a `security.txt` file or stdin |
| `--format <text\|json\|github>` | Output format (default: `text`) |
| `--warn-days <n>` | Warning threshold before expiration (default: `30`) |
| `--strict` | Exit `1` on warnings as well as errors |
| `security-txt-lint generate --contact <uri> [...]` | Emit a compliant `security.txt` document |
| `-v, --version` | Print CLI version |

Exit codes: `0` pass, `1` validation error / expired / strict warning, `2` CLI usage or I/O error.

## Development

```bash
python3 -m compileall -q src tests
python3 -m unittest discover -s tests -v
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md).

## License

MIT License © 2027 [MGH.CO](https://mghdotco.ir). Built as part of the open-source web security and DevOps toolkit at [MGH.CO](https://mghdotco.ir).
