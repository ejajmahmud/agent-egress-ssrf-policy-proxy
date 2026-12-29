import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from agent_egress_ssrf_policy_proxy import (
    EgressPolicy,
    EgressPolicyError,
    decode_ip_literal,
    evaluate_egress_url,
    evaluate_redirect_chain,
)
from agent_egress_ssrf_policy_proxy.cli import main


class TestAgentEgressSsrfPolicyProxy(unittest.TestCase):
    def test_allows_allowlisted_https_with_dns_pinning(self):
        policy = EgressPolicy(
            allowed_domains=["api.example.com", "*.cdn.example.com"],
            dns_resolver=lambda h: ["93.184.216.34"],
        )
        d1 = evaluate_egress_url("https://api.example.com/v1/items", policy)
        d2 = evaluate_egress_url("https://img.cdn.example.com./logo.png", policy)
        self.assertTrue(d1.allowed)
        self.assertEqual(d1.pinned_ip, "93.184.216.34")
        self.assertTrue(d2.allowed)
        d3 = evaluate_egress_url("https://cdn.example.com/logo.png", policy)
        self.assertFalse(d3.allowed)
        self.assertEqual(d3.code, "DOMAIN_NOT_ALLOWLISTED")

    def test_blocks_obfuscated_and_ipv6_mapped_metadata_ips(self):
        policy = EgressPolicy(allow_http=True, allow_ip_literals=True)
        bad_urls = [
            "http://169.254.169.254/latest/meta-data/",
            "http://2130706433/",
            "http://0x7f.0.0.1/",
            "http://0177.0.0.1/",
            "http://[::ffff:127.0.0.1]/",
            "http://[64:ff9b::10.0.0.1]/",
        ]
        for url in bad_urls:
            res = evaluate_egress_url(url, policy)
            self.assertFalse(res.allowed, msg=f"Expected block for {url}")
            self.assertEqual(res.code, "BLOCKED_IP_LITERAL")
        self.assertIsNotNone(decode_ip_literal("0x7f000001"))

    def test_blocks_userinfo_backslash_and_non_http_schemes(self):
        policy = EgressPolicy(allowed_domains=["example.com"])
        self.assertEqual(evaluate_egress_url("https://user:pass@example.com/", policy).code, "CREDENTIAL_URL")
        self.assertEqual(evaluate_egress_url("https://example.com\\@127.0.0.1/", policy).code, "AUTHORITY_BACKSLASH")
        self.assertEqual(evaluate_egress_url("file:///etc/passwd", policy).code, "DISALLOWED_SCHEME")

    def test_blocks_dns_rebinding_when_any_record_is_private(self):
        policy = EgressPolicy(
            allowed_domains=["dual.example.com"],
            dns_resolver=lambda _: ["93.184.216.34", "10.20.0.5"],
        )
        res = evaluate_egress_url("https://dual.example.com/api", policy)
        self.assertFalse(res.allowed)
        self.assertEqual(res.code, "DNS_REBINDING_BLOCKED")

    def test_redirect_chain_stops_on_metadata_pivot(self):
        policy = EgressPolicy(allowed_domains=["api.example.com"])
        chain = evaluate_redirect_chain(
            [
                "https://api.example.com/redirect",
                "https://169.254.169.254/latest/meta-data/",
                "https://api.example.com/never-reached",
            ],
            policy,
        )
        self.assertEqual(len(chain), 2)
        self.assertTrue(chain[0].allowed)
        self.assertFalse(chain[1].allowed)

    def test_invalid_policy_or_url_raises(self):
        with self.assertRaises(EgressPolicyError):
            EgressPolicy(allowed_ports={99999})
        with self.assertRaises(EgressPolicyError):
            evaluate_egress_url("   ", EgressPolicy())

    def test_cli_demo_and_input_file(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        demo = json.loads(buf.getvalue())
        self.assertTrue(demo["decisions"][0]["allowed"])
        self.assertFalse(demo["decisions"][2]["allowed"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "req.json"
            p.write_text(json.dumps({"policy": {"allowed_domains": ["docs.python.org"]}, "urls": ["https://docs.python.org/3/"]}), encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["all_allowed"])
