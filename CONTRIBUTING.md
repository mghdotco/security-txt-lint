# Contributing to security-txt-lint

Thank you for helping improve `security-txt-lint`!

## Setup

Requirements: Python 3.10+ (zero external dependencies).

```bash
git clone https://github.com/mghdotco/security-txt-lint.git
cd security-txt-lint
python3 -m unittest discover -s tests -v
```

## Guidelines

1. Keep the package zero-dependency and compatible with Python 3.10+.
2. Add tests in `tests/test_security_txt.py` for new RFC 9116 rules or parser edge cases.
