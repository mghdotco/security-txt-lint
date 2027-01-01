"""Unit and CLI tests for security-txt-lint."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

from security_txt_lint import (  # noqa: E402
    format_report,
    generate_security_txt,
    validate_security_txt,
)

FIXED_NOW = datetime(2027, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


class SecurityTxtLintTests(unittest.TestCase):
    def test_valid_example_scores_100_strict(self) -> None:
        raw = (ROOT / "examples/valid-security.txt").read_text(encoding="utf-8")
        rep = validate_security_txt(raw, source="valid-security.txt", strict=True, now=FIXED_NOW)
        self.assertTrue(rep.valid, rep.findings)
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.grade, "A+")
        self.assertEqual(rep.findings, [])

    def test_issues_example_detects_all_rfc9116_errors(self) -> None:
        raw = (ROOT / "examples/issues-security.txt").read_text(encoding="utf-8")
        rep = validate_security_txt(raw, source="issues-security.txt", now=FIXED_NOW)
        self.assertFalse(rep.valid)
        rules = {f.rule for f in rep.findings}
        for want in (
            "insecure-contact-url",
            "invalid-contact-uri",
            "expired",
            "duplicate-single-field",
            "invalid-canonical-url",
            "invalid-encryption-uri",
            "invalid-language-tag",
            "invalid-policy-url",
            "unknown-field",
            "invalid-line",
        ):
            self.assertIn(want, rules)

        gh = format_report(rep, "github")
        self.assertIn("::error file=issues-security.txt,line=", gh)
        payload = json.loads(format_report(rep, "json"))
        self.assertFalse(payload["valid"])

    def test_expiring_soon_and_too_far(self) -> None:
        soon = "Contact: mailto:sec@example.com\nExpires: 2027-01-15T00:00:00Z\nCanonical: https://example.com/.well-known/security.txt\n"
        rep_soon = validate_security_txt(soon, warn_days=30, strict=True, now=FIXED_NOW)
        self.assertFalse(rep_soon.valid)
        self.assertTrue(any(f.rule == "expiring-soon" for f in rep_soon.findings))

        far = "Contact: mailto:sec@example.com\nExpires: 2029-01-01T00:00:00Z\nCanonical: https://example.com/.well-known/security.txt\n"
        rep_far = validate_security_txt(far, now=FIXED_NOW)
        self.assertTrue(any(f.rule == "expires-too-far" for f in rep_far.findings))

    def test_pgp_clearsign_armor_and_weak_hash(self) -> None:
        signed_weak = (
            "-----BEGIN PGP SIGNED MESSAGE-----\n"
            "Hash: SHA1\n"
            "\n"
            "Contact: mailto:sec@example.com\n"
            "Expires: 2027-07-01T00:00:00Z\n"
            "Canonical: https://example.com/.well-known/security.txt\n"
            "-----BEGIN PGP SIGNATURE-----\n"
            "iQIzBAABCAAdFiEE\n"
            "-----END PGP SIGNATURE-----\n"
        )
        rep = validate_security_txt(signed_weak, now=FIXED_NOW)
        self.assertTrue(rep.signed)
        self.assertTrue(any(f.rule == "pgp-weak-hash" for f in rep.findings))
        self.assertFalse(any(f.rule == "pgp-armor-incomplete" for f in rep.findings))

        broken_sig = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nContact: mailto:sec@example.com\n"
        rep_broken = validate_security_txt(broken_sig, now=FIXED_NOW)
        self.assertTrue(any(f.rule == "pgp-armor-incomplete" for f in rep_broken.findings))

    def test_generate_round_trip(self) -> None:
        generated = generate_security_txt(
            contacts=["mailto:sec@example.com"],
            canonical="https://example.com/.well-known/security.txt",
            expires_days=180,
            languages="en, fa",
            policy="https://example.com/policy",
            now=FIXED_NOW,
        )
        rep = validate_security_txt(generated, strict=True, now=FIXED_NOW)
        self.assertTrue(rep.valid, rep.findings)
        self.assertEqual(rep.score, 100)
        with self.assertRaises(ValueError):
            generate_security_txt(contacts=[], expires_days=180)
        with self.assertRaises(ValueError):
            generate_security_txt(contacts=["mailto:a@b.co"], expires_days=400)

    def test_cli_end_to_end(self) -> None:
        env = {"PYTHONPATH": str(SRC)}
        proc = subprocess.run(
            [sys.executable, "-m", "security_txt_lint.cli", "--strict", "examples/valid-security.txt"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("PASS examples/valid-security.txt", proc.stdout)

        gen = subprocess.run(
            [
                sys.executable,
                "-m",
                "security_txt_lint.cli",
                "generate",
                "--contact",
                "mailto:sec@example.com",
                "--canonical",
                "https://example.com/.well-known/security.txt",
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(gen.returncode, 0, gen.stderr)
        pipe = subprocess.run(
            [sys.executable, "-m", "security_txt_lint.cli", "--strict", "--format", "json", "-"],
            cwd=ROOT,
            env=env,
            input=gen.stdout,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(pipe.returncode, 0, pipe.stdout)
        self.assertEqual(json.loads(pipe.stdout)["score"], 100)


if __name__ == "__main__":
    unittest.main()
