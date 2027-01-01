# Changelog

## [1.0.0] - 2027-01-01

### Added

- Zero-dependency Python 3.10+ RFC 9116 parser with OpenPGP clearsigned armor handling.
- Full validation suite for `Contact`, `Expires` (with `--warn-days` and >1 year checks), `Canonical`, `Encryption`, `Preferred-Languages`, `Acknowledgments`, `Policy`, `Hiring`, and `CSAF`.
- `generate` subcommand producing compliant UTC-timestamped `security.txt` files.
- `text`, `json`, and `github` Actions annotation formatters with `--strict` CI gating.
