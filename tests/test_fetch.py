"""Tests for the SSRF-hardened fetcher — mocks only, no network."""

import socket
import unittest
from unittest import mock

from solana_token_screen.fetch import (
    _NoRedirectHandler,
    _curl_json,
    get_json,
    host_of,
    validate_fetch_url,
)


def _addr(ip):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]


class TestValidateFetchUrl(unittest.TestCase):
    def setUp(self):
        # Default: every hostname resolves to a public IP.
        patcher = mock.patch("solana_token_screen.fetch.socket.getaddrinfo",
                             return_value=_addr("8.8.8.8"))
        self.getaddrinfo = patcher.start()
        self.addCleanup(patcher.stop)

    def test_allowlisted_host_ok(self):
        self.assertIsNone(
            validate_fetch_url("https://api.rugcheck.xyz/v1/tokens/X/report"))

    def test_trailing_dot_ok(self):
        self.assertIsNone(
            validate_fetch_url("https://api.rugcheck.xyz./v1/tokens/X/report"))

    def test_http_rejected(self):
        self.assertIsNotNone(
            validate_fetch_url("http://api.rugcheck.xyz/v1/tokens/X/report"))

    def test_unknown_host_rejected(self):
        self.assertIsNotNone(validate_fetch_url("https://evil.example.com/x"))

    def test_credentials_rejected(self):
        self.assertIsNotNone(
            validate_fetch_url("https://user:pass@api.rugcheck.xyz/x"))

    def test_localhost_rejected(self):
        self.assertIsNotNone(validate_fetch_url("https://localhost/x"))

    def test_loopback_ip_rejected(self):
        for url in ("https://127.0.0.1/x", "https://[::1]/x",
                    "https://[::ffff:127.0.0.1]/x"):
            with self.subTest(url=url):
                self.assertIsNotNone(validate_fetch_url(url))

    def test_private_and_metadata_ips_rejected(self):
        for url in ("https://10.0.0.5/x", "https://192.168.1.1/x",
                    "https://172.16.0.9/x",
                    "https://169.254.169.254/latest/meta-data/"):
            with self.subTest(url=url):
                self.assertIsNotNone(validate_fetch_url(url))

    def test_public_ip_literal_not_allowlisted(self):
        # Even a public IP literal is not one of the fixed API hosts.
        self.assertIsNotNone(validate_fetch_url("https://8.8.8.8/x"))

    def test_encoded_ip_forms_rejected(self):
        for host in ("2130706433", "0x7f000001", "0177.0.0.1", "127.1"):
            with self.subTest(host=host):
                self.assertIsNotNone(
                    validate_fetch_url("https://%s/x" % host,
                                       extra_host=host))

    def test_dns_resolving_to_private_ip_rejected(self):
        self.getaddrinfo.return_value = _addr("10.0.0.5")
        self.assertIsNotNone(
            validate_fetch_url("https://api.rugcheck.xyz/x"))

    def test_dns_resolving_to_egress_benchmarking_range_ok(self):
        # This VM's egress proxy resolves public hosts to 198.18/15.
        self.getaddrinfo.return_value = _addr("198.18.216.84")
        self.assertIsNone(
            validate_fetch_url("https://api.rugcheck.xyz/x"))

    def test_dns_failure_rejected(self):
        self.getaddrinfo.side_effect = socket.gaierror("no such host")
        self.assertIsNotNone(
            validate_fetch_url("https://api.rugcheck.xyz/x"))

    def test_extra_host_ok_when_public(self):
        self.assertIsNone(validate_fetch_url("https://rpc.example.com/",
                                             extra_host="rpc.example.com"))

    def test_extra_host_private_ip_rejected(self):
        self.assertIsNotNone(validate_fetch_url("https://10.0.0.5/",
                                                extra_host="10.0.0.5"))

    def test_extra_host_public_ip_ok(self):
        self.assertIsNone(validate_fetch_url("https://8.8.8.8/",
                                             extra_host="8.8.8.8"))

    def test_no_hostname_rejected(self):
        self.assertIsNotNone(validate_fetch_url("https:///x"))
        self.assertIsNotNone(validate_fetch_url("not a url"))

    def test_host_of(self):
        self.assertEqual(host_of("https://API.RugCheck.XYZ./x"),
                         "api.rugcheck.xyz")
        self.assertIsNone(host_of("https:///x"))


class TestGetJsonGuards(unittest.TestCase):
    def test_invalid_url_returns_none_without_network(self):
        # socket.getaddrinfo must never be reached: validation fails first.
        with mock.patch("solana_token_screen.fetch.socket.getaddrinfo",
                        side_effect=AssertionError("network touched")):
            self.assertIsNone(get_json("http://169.254.169.254/"))
            self.assertIsNone(get_json("ftp://api.rugcheck.xyz/x"))

    def test_redirect_handler_refuses_redirect(self):
        handler = _NoRedirectHandler()
        self.assertIsNone(
            handler.redirect_request(mock.Mock(), mock.Mock(), 302,
                                     "Found", {}, "https://evil.example/"))

    def test_curl_fallback_refuses_redirects_and_fails_on_http_error(self):
        with mock.patch("solana_token_screen.fetch.subprocess.run") as run:
            run.return_value = mock.Mock(returncode=0,
                                         stdout=b'{"ok": true}')
            self.assertEqual(_curl_json("https://api.rugcheck.xyz/x"),
                             {"ok": True})
            cmd = run.call_args.args[0]
            self.assertIn("-f", cmd)
            self.assertIn("--max-redirs", cmd)
            self.assertEqual(cmd[cmd.index("--max-redirs") + 1], "0")


if __name__ == "__main__":
    unittest.main()
