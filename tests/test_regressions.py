import base64
import tempfile
import unittest
from unittest.mock import patch

from analysis.findings import collect_findings_from_context
from analysis.risk_engine import compute_cvss
from core.config import merge_config, normalize_output_format
from core.context import ScanContext
from credential_tests.credential_reuse import _imap_quote
from dns_checks import dkim, spf_bypass
from reporting.markdown_report import generate as generate_markdown


class ConfigTests(unittest.TestCase):
    def test_normalize_output_format_falls_back_to_html(self):
        with self.assertLogs("mailt.config", level="WARNING"):
            self.assertEqual(normalize_output_format("pdf"), "html")
        self.assertEqual(normalize_output_format("JSON"), "json")

    def test_cli_format_does_not_override_when_absent(self):
        merged = merge_config({"output_format": "html"}, {"output_format": "markdown"}, {})
        self.assertEqual(merged["output_format"], "markdown")


class DnsParsingTests(unittest.TestCase):
    def test_dkim_public_key_parser_handles_base64_padding(self):
        public_key = base64.b64encode(b"x" * 128).decode("ascii")
        bits, weak = dkim._parse_public_key_bits(f"v=DKIM1; k=rsa; p={public_key};")
        self.assertEqual(bits, 1024)
        self.assertTrue(weak)

    def test_spf_bypass_skips_nonexistent_subdomains(self):
        ctx = ScanContext(target_domain="example.com")
        ctx.dns_data.update({
            "spf_record": "v=spf1 -all",
            "dkim_selectors": [{"selector": "default"}],
            "dmarc_record": "v=DMARC1; p=reject",
            "dmarc_parsed": {"policy": "reject"},
            "spf_all_qualifier": "-",
            "spf_lookup_count": 1,
        })

        def txt_side_effect(domain):
            if domain == "mail.example.com":
                return ([], "empty", "No records")
            return ([], "nxdomain", "Domain does not exist")

        def a_side_effect(domain):
            if domain == "mail.example.com":
                return (["192.0.2.10"], "ok", "")
            return ([], "nxdomain", "Domain does not exist")

        with (
            patch.object(spf_bypass, "resolve_txt_ex", side_effect=txt_side_effect),
            patch.object(spf_bypass, "resolve_a_ex", side_effect=a_side_effect),
            patch.object(spf_bypass, "resolve_aaaa_ex", return_value=([], "empty", "No records")),
            patch.object(spf_bypass, "resolve_mx_ex", return_value=([], "empty", "No records")),
        ):
            spf_bypass.run(ctx)

        self.assertEqual(ctx.dns_data["spf_bypass"]["subdomain_no_spf"], ["mail.example.com"])


class FindingTests(unittest.TestCase):
    def test_webmail_cookie_finding_requires_cookie_header(self):
        ctx = ScanContext(target_domain="example.com")
        ctx.smtp_data["webmail_security"] = {
            "safe_checks": {
                "status": 200,
                "set_cookie_present": False,
                "secure_cookie": False,
                "httponly_cookie": False,
            }
        }
        collect_findings_from_context(ctx)
        self.assertNotIn("webmail_insecure_cookies", {f["id"] for f in ctx.findings})

    def test_credential_plain_auth_uses_specific_cvss_metrics(self):
        finding = {"id": "credential_plain_auth_accepted", "severity_hint": "critical"}
        compute_cvss(finding)
        self.assertEqual(finding["cvss"]["severity"], "High")


class CredentialTests(unittest.TestCase):
    def test_imap_quote_escapes_special_characters(self):
        self.assertEqual(_imap_quote('a"b\\c'), '"a\\"b\\\\c"')
        with self.assertRaises(ValueError):
            _imap_quote("a\nb")


class ReportingTests(unittest.TestCase):
    def test_markdown_report_uses_cvss_severity(self):
        ctx = ScanContext(target_domain="example.com")
        ctx.findings.append({
            "title": "Test Finding",
            "category": "Test",
            "severity_hint": "critical",
            "cvss": {"severity": "High"},
        })
        with tempfile.TemporaryDirectory() as tmp:
            ctx.output_dir = tmp
            path = generate_markdown(ctx)
            with open(path, encoding="utf-8") as report:
                content = report.read()
        self.assertIn("| High | Test Finding | Test |", content)


if __name__ == "__main__":
    unittest.main()
