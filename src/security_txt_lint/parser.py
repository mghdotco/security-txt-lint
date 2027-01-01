"""RFC 9116 security.txt parser with optional PGP clearsigned armor extraction."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ParsedField:
    name: str
    canonical_name: str
    value: str
    line: int


@dataclass
class ParsedSecurityTxt:
    fields: list[ParsedField] = field(default_factory=list)
    errors: list[tuple[int, str, str]] = field(default_factory=list)
    has_bom: bool = False
    has_crlf: bool = False
    is_signed: bool = False
    pgp_hash: str | None = None
    pgp_sig_present: bool = False
    pgp_sig_closed: bool = False
    pgp_headers_complete: bool = False
    trailing_whitespace_lines: list[int] = field(default_factory=list)


_CANONICAL_NAMES: dict[str, str] = {
    "contact": "Contact",
    "expires": "Expires",
    "encryption": "Encryption",
    "acknowledgments": "Acknowledgments",
    "preferred-languages": "Preferred-Languages",
    "canonical": "Canonical",
    "policy": "Policy",
    "hiring": "Hiring",
    "csaf": "CSAF",
}


def parse_security_txt(raw: str) -> ParsedSecurityTxt:
    """Parse raw security.txt content (plain text or OpenPGP clearsigned)."""
    doc = ParsedSecurityTxt()
    if raw.startswith("\ufeff"):
        doc.has_bom = True
        raw = raw[1:]

    if "\r\n" in raw:
        doc.has_crlf = True

    lines = raw.splitlines()
    in_pgp_header = False
    in_pgp_signature = False
    body_lines: list[tuple[int, str]] = []

    for idx, line in enumerate(lines, start=1):
        if line != line.rstrip(" \t"):
            doc.trailing_whitespace_lines.append(idx)

        stripped = line.strip()
        if stripped == "-----BEGIN PGP SIGNED MESSAGE-----":
            doc.is_signed = True
            in_pgp_header = True
            continue

        if in_pgp_header:
            if stripped == "":
                in_pgp_header = False
                doc.pgp_headers_complete = True
            elif stripped.lower().startswith("hash:"):
                doc.pgp_hash = stripped.split(":", 1)[1].strip()
            continue

        if stripped == "-----BEGIN PGP SIGNATURE-----":
            doc.pgp_sig_present = True
            in_pgp_signature = True
            continue

        if stripped == "-----END PGP SIGNATURE-----":
            if in_pgp_signature:
                doc.pgp_sig_closed = True
                in_pgp_signature = False
            continue

        if in_pgp_signature:
            continue

        # RFC 2440 dash-escaping inside signed body
        if doc.is_signed and line.startswith("- "):
            line = line[2:]

        body_lines.append((idx, line))

    for line_no, line in body_lines:
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("#"):
            continue
        if ":" not in trimmed:
            doc.errors.append(
                (line_no, "invalid-line", f"Missing ':' delimiter in line: {trimmed!r}.")
            )
            continue

        raw_name, raw_value = trimmed.split(":", 1)
        key = raw_name.strip().lower()
        val = raw_value.strip()
        if not key:
            doc.errors.append((line_no, "empty-field-name", "Field name is empty."))
            continue
        if not val:
            doc.errors.append((line_no, "empty-field-value", f"Field {raw_name.strip()!r} has an empty value."))
            continue

        canonical = _CANONICAL_NAMES.get(key, raw_name.strip())
        doc.fields.append(
            ParsedField(name=key, canonical_name=canonical, value=val, line=line_no)
        )

    return doc
