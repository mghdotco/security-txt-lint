"""Output formatters: text, JSON, and GitHub Actions workflow annotations."""

from __future__ import annotations

import json
from dataclasses import asdict

from .validator import ValidationReport


def _gh_escape_prop(value: str) -> str:
    return (
        value.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def _gh_escape_val(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def format_report(report: ValidationReport, fmt: str = "text") -> str:
    """Render a ValidationReport as text, json, or github annotations."""
    mode = fmt.lower().strip()
    if mode == "json":
        return json.dumps(asdict(report), indent=2)

    if mode == "github":
        file_prop = _gh_escape_prop(report.source)
        lines: list[str] = []
        for f in report.findings:
            level = "notice" if f.severity == "info" else f.severity
            msg = _gh_escape_val(f"[{f.rule}] {f.message} — {f.fix}")
            lines.append(f"::{level} file={file_prop},line={f.line}::{msg}")
        return "\n".join(lines)

    status = "PASS" if report.valid else "FAIL"
    header = (
        f"{status} {report.source} — score {report.score}/100 ({report.grade}) | "
        f"{report.errors} error(s), {report.warnings} warning(s), {report.info} info"
    )
    if report.days_until_expiry is not None:
        header += f" | expires in {report.days_until_expiry}d"
    lines = [header]
    for f in report.findings:
        lines.append(f"  {f.severity:<7} L{f.line:<4} {f.message} [{f.rule}]")
        lines.append(f"               fix: {f.fix}")
    return "\n".join(lines)
