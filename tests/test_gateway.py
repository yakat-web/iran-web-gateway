#!/usr/bin/env python3
"""Unit tests: python3 -m unittest discover tests  (no network needed)."""
import os
import sys
import unittest

os.environ.setdefault("IRAN_GATEWAY_TOKEN", "test-token-0123456789abcdef0123456789")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "server"))
import gateway  # noqa: E402


class TestGateway(unittest.TestCase):
    def test_token(self):
        self.assertTrue(gateway.token_ok(os.environ["IRAN_GATEWAY_TOKEN"]))
        self.assertFalse(gateway.token_ok("wrong"))
        self.assertFalse(gateway.token_ok(""))

    def test_private_hosts_blocked(self):
        self.assertFalse(gateway.host_is_public("127.0.0.1"))
        self.assertFalse(gateway.host_is_public("10.0.0.5"))
        self.assertFalse(gateway.host_is_public("192.168.1.1"))

    def test_rewrite_html(self):
        html = '<a href="/page">x</a><img src="https://cdn.example.ir/a.png">'
        out = gateway.rewrite_html(html, "https://example.ir/dir/")
        self.assertIn("/browse?u=https%3A%2F%2Fexample.ir%2Fpage", out)
        self.assertIn("/browse?u=https%3A%2F%2Fcdn.example.ir%2Fa.png", out)

    def test_fetch_rejects_bad_scheme(self):
        with self.assertRaises(ValueError):
            gateway.fetch("file:///etc/passwd")


if __name__ == "__main__":
    unittest.main()
