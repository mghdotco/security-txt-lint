"""RFC 9116 validation rules, expiration monitoring, and generator."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from .parser import parse_security_txt

_BCP47_RE = re.compile(r"^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$")
_FPR_RE = re.compile(r"^openpgp4fpr:[0-9A-Fa-f]{40,64}$")
_KNOWN_FIELDS = {
    "contact",
    "expires",
    "encryption",
    "acknowledgments",
    "preferred-languages",
    "canonical",
    "policy",
    "hiring",
    "csaf",
}
_SINGLE_VALUE_FIELDS = {"expires", "preferred-languages"}
_WEAK_PGP_HASHES = {"md5", "sha1", "ripemd160"}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str  # "error" | "warning" | "info"
    line: int
    message: str
    fix: str
    impact: int


@dataclass
class ValidationReport:
    source: str
    score: int
    grade: str
    valid: bool
    errors: int
    warnings: int
    info: int
    signed: bool
    expires_at: str | None
    days_until_expiry: int | None
    findings: list[Finding] = field(default_factory=list)


def _letter_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _parse_iso_datetime(value: str) -> datetime | None:
    candidate = value.strip()
    if candidate.endswith(("Z", "z")):
        candidate = candidate[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def _is_valid_https_url(value: str) -> bool:
    parsed = urlparse(value)
    return parsed.scheme == "https" and bool(parsed.netloc)


def _is_valid_http_url(value: str) -> bool:
    parsed = urlparse(value)
    return parsed.scheme == "http" and bool(parsed.netloc)


def validate_security_txt(
    raw: str,
    *,
    source: str = "security.txt",
    strict: bool = False,
    warn_days: int = 30,
    now: datetime | None = None,
) -> ValidationReport:
    """Validate an RFC 9116 security.txt document."""
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    doc = parse_security_txt(raw)
    findings: list[Finding] = []

    def add(rule: str, severity: str, line: int, message: str, fix: str, impact: int) -> None:
        findings.append(
            Finding(
                rule=rule,
                severity=severity,
                line=line,
                message=message,
                fix=fix,
                impact=impact,
            )
        )

    if doc.has_bom:
        add(
            "no-utf8-bom",
            "warning",
            1,
            "File starts with a UTF-8 BOM.",
            "Save security.txt as UTF-8 without BOM.",
            4,
        )

    for line_no, code, msg in doc.errors:
        add(code, "error", line_no, msg, "Use `Field-Name: value` syntax per RFC 9116.", 12)

    if doc.is_signed:
        if not doc.pgp_headers_complete or not doc.pgp_sig_present or not doc.pgp_sig_closed:
            add(
                "pgp-armor-incomplete",
                "error",
                1,
                "OpenPGP clearsigned armor is incomplete or malformed.",
                "Re-sign with `gpg --clearsign security.txt`.",
                18,
            )
        if doc.pgp_hash:
            hashes = [h.strip().lower() for h in doc.pgp_hash.split(",")]
            weak = [h for h in hashes if h in _WEAK_PGP_HASHES]
            if weak:
                add(
                    "pgp-weak-hash",
                    "warning",
                    2,
                    f"PGP signature uses weak hash algorithm(s): {', '.join(weak)}.",
                    "Re-sign using SHA256 or SHA512.",
                    8,
                )

    if not doc.fields:
        add(
            "empty-file",
            "error",
            1,
            "security.txt contains no valid fields.",
            "Define at least `Contact:` and `Expires:`.",
            100,
        )

    by_name: dict[str, list[tuple[int, str, str]]] = {}
    for f in doc.fields:
        by_name.setdefault(f.name, []).append((f.line, f.canonical_name, f.value))
        if f.name not in _KNOWN_FIELDS:
            add(
                "unknown-field",
                "warning",
                f.line,
                f"Unknown field {f.canonical_name!r} (not defined in RFC 9116).",
                "Check spelling or confirm custom extension usage.",
                4,
            )

    for single in _SINGLE_VALUE_FIELDS:
        entries = by_name.get(single, [])
        if len(entries) > 1:
            add(
                "duplicate-single-field",
                "error",
                entries[1][0],
                f"Field {entries[1][1]!r} must not appear more than once (RFC 9116).",
                f"Keep a single {entries[1][1]} line.",
                10,
            )

    # Required: Contact
    contacts = by_name.get("contact", [])
    if not contacts:
        add(
            "missing-contact",
            "error",
            1,
            "Missing required `Contact` field (RFC 9116 Section 2.5.3).",
            "Add `Contact: mailto:security@example.com` or an `https://` reporting URL.",
            30,
        )
    else:
        for line_no, _, val in contacts:
            low = val.lower()
            if low.startswith("mailto:"):
                addr = val[7:].strip()
                if "@" not in addr or "." not in addr.split("@")[-1]:
                    add(
                        "invalid-contact-uri",
                        "error",
                        line_no,
                        f"Malformed mailto Contact URI {val!r}.",
                        "Use a valid address like `mailto:security@example.com`.",
                        12,
                    )
            elif low.startswith("tel:"):
                if not re.match(r"^tel:\+?[0-9()\-.\s]+$", val, re.IGNORECASE):
                    add(
                        "invalid-contact-uri",
                        "error",
                        line_no,
                        f"Malformed tel Contact URI {val!r}.",
                        "Use E.164 format like `tel:+1-555-0100`.",
                        10,
                    )
            elif _is_valid_https_url(val):
                continue
            elif _is_valid_http_url(val):
                add(
                    "insecure-contact-url",
                    "error",
                    line_no,
                    f"Contact URL {val!r} uses HTTP instead of HTTPS (RFC 9116 requires HTTPS).",
                    "Switch the Contact URL to `https://`.",
                    14,
                )
            else:
                add(
                    "invalid-contact-uri",
                    "error",
                    line_no,
                    f"Contact value {val!r} must be an `https://`, `mailto:`, or `tel:` URI.",
                    "Prefix email addresses with `mailto:` or use an `https://` URL.",
                    14,
                )

    # Required: Expires
    expires_at: str | None = None
    days_until_expiry: int | None = None
    expires_entries = by_name.get("expires", [])
    if not expires_entries:
        add(
            "missing-expires",
            "error",
            1,
            "Missing required `Expires` field (RFC 9116 Section 2.5.5).",
            "Add an ISO 8601 UTC timestamp less than 1 year in the future (e.g., `2027-07-01T00:00:00.000Z`).",
            28,
        )
    else:
        line_no, _, val = expires_entries[0]
        dt = _parse_iso_datetime(val)
        if dt is None:
            add(
                "invalid-expires",
                "error",
                line_no,
                f"Invalid RFC 3339 / ISO 8601 `Expires` timestamp {val!r} (timezone required).",
                "Format as e.g. `2027-07-01T00:00:00.000Z`.",
                18,
            )
        else:
            expires_at = dt.isoformat().replace("+00:00", "Z")
            delta_secs = (dt - current).total_seconds()
            days_until_expiry = int(delta_secs // 86400)
            if delta_secs <= 0:
                add(
                    "expired",
                    "error",
                    line_no,
                    f"security.txt expired on {expires_at} ({abs(days_until_expiry)} day(s) ago).",
                    "Renew `Expires` to a date within the next 6–12 months.",
                    30,
                )
            elif days_until_expiry < warn_days:
                add(
                    "expiring-soon",
                    "warning",
                    line_no,
                    f"security.txt expires in {days_until_expiry} day(s) ({expires_at}).",
                    "Rotate and extend `Expires` before it lapses.",
                    10,
                )
            elif delta_secs > 366 * 86400:
                add(
                    "expires-too-far",
                    "warning",
                    line_no,
                    f"`Expires` ({expires_at}) is more than 1 year away (RFC 9116 recommends < 1 year).",
                    "Set `Expires` to 6–12 months from today.",
                    8,
                )

    # Optional: Canonical
    canonicals = by_name.get("canonical", [])
    if not canonicals:
        add(
            "missing-canonical",
            "info",
            1,
            "No `Canonical` field declared.",
            "Add `Canonical: https://example.com/.well-known/security.txt`.",
            2,
        )
    for line_no, _, val in canonicals:
        if not _is_valid_https_url(val):
            add(
                "invalid-canonical-url",
                "error",
                line_no,
                f"`Canonical` URL {val!r} must use `https://`.",
                "Use `https://<domain>/.well-known/security.txt`.",
                10,
            )
        elif not urlparse(val).path.endswith("/.well-known/security.txt"):
            add(
                "canonical-path-unusual",
                "warning",
                line_no,
                f"`Canonical` path in {val!r} does not end with `/.well-known/security.txt`.",
                "Host security.txt under `/.well-known/security.txt` per RFC 9116.",
                5,
            )

    # Optional URL fields: Acknowledgments, Policy, Hiring, CSAF
    for field_name, label in (
        ("acknowledgments", "Acknowledgments"),
        ("policy", "Policy"),
        ("hiring", "Hiring"),
        ("csaf", "CSAF"),
    ):
        for line_no, _, val in by_name.get(field_name, []):
            if not _is_valid_https_url(val):
                add(
                    f"invalid-{field_name}-url",
                    "error",
                    line_no,
                    f"`{label}` value {val!r} must be a valid `https://` URL.",
                    f"Serve `{label}` over HTTPS.",
                    10,
                )

    # Optional: Encryption
    for line_no, _, val in by_name.get("encryption", []):
        low = val.lower()
        if not (_is_valid_https_url(val) or _FPR_RE.match(val) or low.startswith("dns:")):
            add(
                "invalid-encryption-uri",
                "error",
                line_no,
                f"`Encryption` value {val!r} must be an `https://`, `openpgp4fpr:`, or `dns:` URI.",
                "Link to your PGP public key over HTTPS or provide `openpgp4fpr:<fingerprint>`.",
                10,
            )

    # Optional: Preferred-Languages
    for line_no, _, val in by_name.get("preferred-languages", []):
        tags = [t.strip() for t in val.split(",") if t.strip()]
        if not tags:
            add(
                "invalid-language-tag",
                "warning",
                line_no,
                "`Preferred-Languages` contains no valid language tags.",
                "Use comma-separated BCP 47 tags like `en, fa`.",
                5,
            )
        for tag in tags:
            if not _BCP47_RE.match(tag):
                add(
                    "invalid-language-tag",
                    "warning",
                    line_no,
                    f"Invalid language tag {tag!r} in `Preferred-Languages`.",
                    "Use standard RFC 5646 / BCP 47 tags such as `en`, `fa`, or `en-US`.",
                    4,
                )

    if doc.trailing_whitespace_lines:
        first_ws = doc.trailing_whitespace_lines[0]
        add(
            "trailing-whitespace",
            "info",
            first_ws,
            f"Trailing whitespace found on {len(doc.trailing_whitespace_lines)} line(s).",
            "Trim trailing spaces (especially important before OpenPGP signing).",
            1,
        )

    penalty = sum(f.impact for f in findings)
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    info = sum(1 for f in findings if f.severity == "info")
    score = max(0, min(100, 100 - penalty))
    valid = errors == 0 and (not strict or warnings == 0)

    return ValidationReport(
        source=source,
        score=score,
        grade=_letter_grade(score),
        valid=valid,
        errors=errors,
        warnings=warnings,
        info=info,
        signed=doc.is_signed,
        expires_at=expires_at,
        days_until_expiry=days_until_expiry,
        findings=findings,
    )


def generate_security_txt(
    *,
    contacts: list[str],
    canonical: str | None = None,
    expires_days: int = 180,
    languages: str = "en",
    policy: str | None = None,
    encryption: str | None = None,
    acknowledgments: str | None = None,
    hiring: str | None = None,
    csaf: str | None = None,
    now: datetime | None = None,
) -> str:
    """Generate an RFC 9116 compliant security.txt body."""
    if not contacts:
        raise ValueError("At least one contact URI is required.")
    if expires_days < 1 or expires_days > 365:
        raise ValueError("expires_days must be between 1 and 365 per RFC 9116.")

    base = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    expires = (base + timedelta(days=expires_days)).replace(microsecond=0)
    expires_str = expires.isoformat().replace("+00:00", "Z")

    lines = [f"Contact: {c}" for c in contacts]
    lines.append(f"Expires: {expires_str}")
    if encryption:
        lines.append(f"Encryption: {encryption}")
    if acknowledgments:
        lines.append(f"Acknowledgments: {acknowledgments}")
    if languages:
        lines.append(f"Preferred-Languages: {languages}")
    if canonical:
        lines.append(f"Canonical: {canonical}")
    if policy:
        lines.append(f"Policy: {policy}")
    if hiring:
        lines.append(f"Hiring: {hiring}")
    if csaf:
        lines.append(f"CSAF: {csaf}")

    return "\n".join(lines) + "\n"
