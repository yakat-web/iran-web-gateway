#!/usr/bin/env python3
"""Iran gateway: authenticated fetch + web-proxy service.

Runs on a server inside Iran. An AI agent / cloud browser that cannot
use a VPN or proxy reaches it over plain HTTPS, and target sites see
the Iranian server's IP.

Modes:
  POST /fetch            JSON API for scripts/cron (Bearer token)
  GET  /browse?u=<url>   Web proxy for the cloud browser (token once,
                         then a signed session cookie)
  GET  /health           {"ok": true}

Config via environment:
  IRAN_GATEWAY_TOKEN   required, long random secret
  IRAN_GATEWAY_PORT    default 8080 (put nginx/Caddy TLS in front)
  IRAN_GATEWAY_ALLOW_PRIVATE=1   allow fetching private IPs (off default)
"""
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = os.environ.get("IRAN_GATEWAY_TOKEN", "")
PORT = int(os.environ.get("IRAN_GATEWAY_PORT", "8080"))
ALLOW_PRIVATE = os.environ.get("IRAN_GATEWAY_ALLOW_PRIVATE") == "1"
MAX_BODY = 32 * 1024 * 1024
SESSIONS = {}  # sid -> {host: {name: value}} cookie jar


def token_ok(given):
    return bool(TOKEN) and bool(given) and hmac.compare_digest(given, TOKEN)


def session_sig(sid):
    return hmac.new(TOKEN.encode(), sid.encode(), hashlib.sha256).hexdigest()[:32]


def host_is_public(hostname):
    if ALLOW_PRIVATE:
        return True
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return False
    blocked = [ipaddress.ip_network(n) for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
        "169.254.0.0/16", "0.0.0.0/8", "::1/128", "fe80::/10", "fc00::/7")]
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if any(ip in net for net in blocked):
            return False
    return True


def fetch(url, method="GET", headers=None, body=None, timeout=30, jar=None):
    """Fetch url, optionally with a cookie jar dict {host:{name:value}}."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("only http/https URLs")
    if not host_is_public(parsed.hostname):
        raise ValueError("target host is not public")
    hdrs = dict(headers or {})
    hdrs.setdefault("User-Agent",
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/131.0 Safari/537.36")
    hdrs.setdefault("Accept-Language", "fa-IR,fa;q=0.9,en;q=0.8")
    if jar is not None:
        jar_cookies = jar.get(parsed.hostname, {})
        if jar_cookies and "Cookie" not in hdrs:
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar_cookies.items())
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    opener = urllib.request.build_opener(NoRedirect())
    try:
        resp = opener.open(req, timeout=timeout)
        status, resp_headers, data = resp.status, resp.headers, resp.read(MAX_BODY)
        final_url = url
    except urllib.error.HTTPError as e:
        status, resp_headers, data = e.code, e.headers, e.read(MAX_BODY)
        final_url = url
    out_headers = {}
    for k, v in resp_headers.items():
        out_headers.setdefault(k.lower(), []).append(v)
    if jar is not None:
        for sc in out_headers.get("set-cookie", []):
            first = sc.split(";", 1)[0]
            if "=" in first:
                name, value = first.split("=", 1)
                jar.setdefault(parsed.hostname, {})[name.strip()] = value.strip()
    return status, out_headers, data, final_url


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # surface 3xx to caller; browse mode rewrites Location


def rewrite_html(html, base_url):
    def proxify(url):
        absolute = urllib.parse.urljoin(base_url, url)
        if absolute.startswith(("http://", "https://")):
            return "/browse?u=" + urllib.parse.quote(absolute, safe="")
        return url

    def repl(m):
        attr, quote, url = m.group(1), m.group(2), m.group(3)
        if url.startswith(("#", "javascript:", "data:", "mailto:", "tel:")):
            return m.group(0)
        return f"{attr}={quote}{proxify(url)}{quote}"

    html = re.sub(r'\b(href|src|action)=(["\'])([^"\']+)\2', repl, html,
                  flags=re.IGNORECASE)
    html = re.sub(r'url\((["\']?)([^)"\']+)\1\)',
                  lambda m: f"url({m.group(1)}{proxify(m.group(2))}{m.group(1)})"
                  if not m.group(2).startswith(("data:", "#")) else m.group(0),
                  html, flags=re.IGNORECASE)
    return html


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep tokens/URLs out of logs
        pass

    def send_json(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            raise ValueError("body too large")
        return self.rfile.read(length) if length else b""

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def route(self, method):
        parsed = urllib.parse.urlparse(self.path)
        try:
            if parsed.path == "/health":
                return self.send_json(200, {"ok": True})
            if parsed.path == "/fetch" and method == "POST":
                return self.handle_fetch()
            if parsed.path == "/browse":
                return self.handle_browse(method, parsed)
            return self.send_json(404, {"error": "not found"})
        except Exception as e:  # noqa: BLE001 - report, never crash the daemon
            return self.send_json(502, {"error": str(e)})

    def handle_fetch(self):
        auth = self.headers.get("Authorization", "")
        if not token_ok(auth.removeprefix("Bearer ").strip()):
            return self.send_json(401, {"error": "bad token"})
        payload = json.loads(self.read_body() or b"{}")
        body = base64.b64decode(payload["body_b64"]) if payload.get("body_b64") else None
        status, headers, data, final_url = fetch(
            payload["url"], payload.get("method", "GET"),
            payload.get("headers"), body,
            timeout=min(int(payload.get("timeout", 30)), 120))
        return self.send_json(200, {
            "status": status, "headers": headers, "final_url": final_url,
            "body_b64": base64.b64encode(data).decode(),
        })

    def browse_session(self, query):
        """Return (sid, set_cookie_header_or_None) or (None, None)."""
        jar_cookie = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        raw = jar_cookie.get("igw")
        if raw and "." in raw.value:
            sid, sig = raw.value.rsplit(".", 1)
            if hmac.compare_digest(sig, session_sig(sid)):
                return sid, None
        if token_ok(query.get("t", [""])[0]):
            sid = hashlib.sha256(os.urandom(32)).hexdigest()[:24]
            SESSIONS[sid] = {}
            return sid, f"igw={sid}.{session_sig(sid)}; Path=/; HttpOnly; Secure; SameSite=Lax"
        return None, None

    def handle_browse(self, method, parsed):
        query = urllib.parse.parse_qs(parsed.query)
        sid, set_cookie = self.browse_session(query)
        if sid is None:
            return self.send_json(401, {"error": "bad token"})
        url = query.get("u", [""])[0]
        if not url:
            return self.send_json(400, {"error": "missing u"})
        body = self.read_body() if method == "POST" else None
        fwd = {k: v for k, v in self.headers.items()
               if k.lower() in ("content-type", "accept", "accept-language")}
        jar = SESSIONS.setdefault(sid, {})
        status, headers, data, _ = fetch(url, method, fwd, body, jar=jar)
        ctype = (headers.get("content-type") or [""])[0]
        if "text/html" in ctype or "text/css" in ctype:
            charset = "utf-8"
            m = re.search(r"charset=([\w-]+)", ctype)
            if m:
                charset = m.group(1)
            text = data.decode(charset, errors="replace")
            data = rewrite_html(text, url).encode("utf-8")
            ctype = ctype.split(";")[0] + "; charset=utf-8"
        self.send_response(status)
        for name, values in headers.items():
            if name in ("content-length", "content-encoding", "transfer-encoding",
                        "set-cookie", "content-security-policy", "x-frame-options",
                        "strict-transport-security", "content-type"):
                continue
            for v in values:
                if name == "location":
                    v = "/browse?u=" + urllib.parse.quote(
                        urllib.parse.urljoin(url, v), safe="")
                self.send_header(name, v)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    if not TOKEN:
        raise SystemExit("set IRAN_GATEWAY_TOKEN")
    print(f"iran-gateway on :{PORT} at {time.strftime('%H:%M:%S')}")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
