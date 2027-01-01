"""Command-line interface for security-txt-lint."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .formatters import format_report
from .validator import generate_security_txt, validate_security_txt


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="security-txt-lint",
        description="Zero-dependency RFC 9116 security.txt validator, expiry watcher & generator. Built by MGH.CO (https://mghdotco.ir).",
    )
    parser.add_argument("-v", "--version", action="version", version=f"security-txt-lint v{__version__}")
    sub = parser.add_subparsers(dest="command")

    lint_p = sub.add_parser("lint", help="Validate a security.txt file or stdin ('-')")
    lint_p.add_argument("target", help="Path to security.txt or '-' for stdin")
    lint_p.add_argument("--format", choices=("text", "json", "github"), default="text")
    lint_p.add_argument("--warn-days", type=int, default=30, help="Warn if expiring within N days (default: 30)")
    lint_p.add_argument("--strict", action="store_true", help="Exit 1 on warnings as well as errors")

    gen_p = sub.add_parser("generate", help="Generate an RFC 9116 compliant security.txt")
    gen_p.add_argument("--contact", action="append", required=True, help="Contact URI (repeatable)")
    gen_p.add_argument("--canonical", help="Canonical HTTPS URL ending in /.well-known/security.txt")
    gen_p.add_argument("--expires-days", type=int, default=180, help="Days until expiry (1-365, default: 180)")
    gen_p.add_argument("--languages", default="en", help="Comma-separated BCP 47 tags (default: en)")
    gen_p.add_argument("--policy", help="HTTPS vulnerability disclosure policy URL")
    gen_p.add_argument("--encryption", help="PGP key HTTPS URL or openpgp4fpr URI")
    gen_p.add_argument("--acknowledgments", help="HTTPS acknowledgments page URL")
    gen_p.add_argument("--hiring", help="HTTPS security careers URL")
    gen_p.add_argument("--csaf", help="HTTPS CSAF provider-metadata.json URL")

    return parser


def main(argv: list[str] | None = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    # Convenience shorthand: allow `security-txt-lint [options] <file|->` without `lint`
    if raw_args and raw_args[0] not in {"lint", "generate", "-h", "--help", "-v", "--version"}:
        raw_args.insert(0, "lint")

    parser = _build_parser()
    if not raw_args:
        parser.print_help()
        return 2

    args = parser.parse_args(raw_args)

    if args.command == "generate":
        try:
            content = generate_security_txt(
                contacts=args.contact,
                canonical=args.canonical,
                expires_days=args.expires_days,
                languages=args.languages,
                policy=args.policy,
                encryption=args.encryption,
                acknowledgments=args.acknowledgments,
                hiring=args.hiring,
                csaf=args.csaf,
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        sys.stdout.write(content)
        return 0

    if args.command == "lint":
        try:
            if args.target == "-":
                text = sys.stdin.read()
                source = "stdin"
            else:
                text = Path(args.target).read_text(encoding="utf-8")
                source = args.target
        except OSError as exc:
            print(f"Error reading {args.target}: {exc}", file=sys.stderr)
            return 2

        report = validate_security_txt(
            text,
            source=source,
            strict=args.strict,
            warn_days=args.warn_days,
        )
        out = format_report(report, args.format)
        if out:
            print(out)
        return 0 if report.valid else 1

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
