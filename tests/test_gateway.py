#!/usr/bin/env python3
"""Unit tests: python3 -m unittest discover tests  (no network needed)."""
import base64
import importlib.util
import io
import os
import sys
import time
import unittest

os.environ.setdefault("IRAN_GATEWAY_TOKEN",
                      "test-token-0123456789abcdef0123456789")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "server"))
import gateway  # noqa: E402

_client_path = os.path.join(os.path.dirname(__file__), "..", "client",
                            "iran_fetch.py")
_spec = importlib.util.spec_from_file_location("iran_fetch", _client_path)
iran_fetch = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(iran_fetch)


class TestAuth(unittest.TestCase):
    def test_token(self):
        self.assertTrue(gateway.token_ok(os.environ["IRAN_GATEWAY_TOKEN"]))
        self.assertFalse(gateway.token_ok("wrong"))
        self.assertFalse(gateway.token_ok(""))

    def test_short_configured_token_rejected(self):
        old = gateway.TOKEN
        try:
            gateway.TOKEN = "short"
            self.assertFalse(gateway.token_ok("short"))
        finally:
            gateway.TOKEN = old

    def test_header_token_forms(self):
        self.assertEqual(gateway.header_token(
            {"Authorization": "Bearer abc"}), "abc")
        self.assertEqual(gateway.header_token(
            {"X-Gateway-Token": " xyz "}), "xyz")
        self.assertEqual(gateway.header_token({}), "")


class TestSSRF(unittest.TestCase):
    def test_private_hosts_blocked(self):
        for host in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "::1",
                     "169.254.1.1", "0.0.0.0"):
            self.assertFalse(gateway.host_is_public(host), host)

    def test_ip_is_public(self):
        self.assertTrue(gateway.ip_is_public("8.8.8.8"))
        self.assertTrue(gateway.ip_is_public("1.1.1.1"))
        for ip in ("100.64.0.1", "100.127.255.254", "::ffff:127.0.0.1",
                   "::ffff:10.0.0.1", "224.0.0.1", "fe80::1", "fd00::1",
                   "198.18.0.1", "not-an-ip"):
            self.assertFalse(gateway.ip_is_public(ip), ip)

    def test_fetch_rejects_bad_scheme(self):
        with self.assertRaises(ValueError):
            gateway.fetch("file:///etc/passwd")

    def test_fetch_rejects_private_target(self):
        with self.assertRaises(ValueError):
            gateway.fetch("http://127.0.0.1/admin")


class TestCallerLock(unittest.TestCase):
    def test_cidr_matching(self):
        nets = gateway.parse_cidrs("104.29.192.0/20, 87.81.224.0/19")
        self.assertTrue(gateway.ip_allowed("104.29.200.1", nets))
        self.assertTrue(gateway.ip_allowed("87.81.230.1", nets))
        self.assertFalse(gateway.ip_allowed("8.8.8.8", nets))

    def test_cidr_ipv6_and_empty(self):
        nets = gateway.parse_cidrs("2001:db8::/32")
        self.assertTrue(gateway.ip_allowed("2001:db8::1", nets))
        self.assertFalse(gateway.ip_allowed("2001:db9::1", nets))
        self.assertTrue(gateway.ip_allowed("8.8.8.8", []))


class TestSessions(unittest.TestCase):
    def setUp(self):
        gateway.SESSIONS.clear()

    def tearDown(self):
        gateway.SESSIONS.clear()

    def test_session_expiry(self):
        now = time.time()
        sid = gateway.create_session(now=now)
        self.assertIsNotNone(gateway.get_session(sid, now=now + 60))
        self.assertIsNone(
            gateway.get_session(sid, now=now + gateway.SESSION_TTL + 1))
        self.assertNotIn(sid, gateway.SESSIONS)

    def test_session_cap_evicts_oldest(self):
        now = time.time()
        first = gateway.create_session(now=now)
        for i in range(gateway.MAX_SESSIONS):
            gateway.create_session(now=now + i + 1)
        self.assertLessEqual(len(gateway.SESSIONS), gateway.MAX_SESSIONS)
        self.assertNotIn(first, gateway.SESSIONS)


class TestRewrite(unittest.TestCase):
    def test_rewrite_html(self):
        html = '<a href="/page">x</a><img src="https://cdn.example.ir/a.png">'
        out = gateway.rewrite_html(html, "https://example.ir/dir/")
        self.assertIn("/browse?u=https%3A%2F%2Fexample.ir%2Fpage", out)
        self.assertIn("/browse?u=https%3A%2F%2Fcdn.example.ir%2Fa.png", out)

    def test_rewrite_relative_and_protocol_relative(self):
        html = '<a href="../up">u</a><img src="//cdn.example.ir/a.png">'
        out = gateway.rewrite_html(html, "https://example.ir/blog/post")
        self.assertIn("/browse?u=https%3A%2F%2Fexample.ir%2Fup", out)
        self.assertIn("/browse?u=https%3A%2F%2Fcdn.example.ir%2Fa.png", out)


class TestClient(unittest.TestCase):
    def test_parse_error_response(self):
        with self.assertRaises(iran_fetch.GatewayError) as ctx:
            iran_fetch.parse_gateway_response('{"error": "bad token"}')
        self.assertIn("bad token", str(ctx.exception))

    def test_parse_non_json(self):
        with self.assertRaises(iran_fetch.GatewayError):
            iran_fetch.parse_gateway_response("<html>502</html>")

    def test_parse_missing_keys(self):
        with self.assertRaises(iran_fetch.GatewayError):
            iran_fetch.parse_gateway_response('{"status": 200}')

    def test_handle_result_ok_and_http_error(self):
        result = {"status": 200, "headers": {"x-a": ["1"]},
                  "body_b64": base64.b64encode(b"hello").decode()}
        stream, err = io.BytesIO(), io.StringIO()
        self.assertEqual(
            iran_fetch.handle_result(result, stream=stream, err=err), 0)
        self.assertEqual(stream.getvalue(), b"hello")
        result["status"] = 403
        self.assertEqual(iran_fetch.handle_result(
            result, stream=io.BytesIO(), err=io.StringIO()), 1)


if __name__ == "__main__":
    unittest.main()
