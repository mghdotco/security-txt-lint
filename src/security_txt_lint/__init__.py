"""Zero-dependency RFC 9116 security.txt validator, generator, and CI gate."""

from .formatters import format_report
from .parser import ParsedField, ParsedSecurityTxt, parse_security_txt
from .validator import Finding, ValidationReport, generate_security_txt, validate_security_txt

__all__ = [
    "Finding",
    "ParsedField",
    "ParsedSecurityTxt",
    "ValidationReport",
    "format_report",
    "generate_security_txt",
    "parse_security_txt",
    "validate_security_txt",
]

__version__ = "1.0.0"
