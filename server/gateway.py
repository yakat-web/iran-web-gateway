#!/usr/bin/env python3
"""Iran gateway: authenticated fetch + web-proxy service.

Runs on a server inside Iran. An AI agent / cloud browser that cannot
use a VPN or proxy reaches it over plain HTTPS, and target sites see
the Iranian server's IP.

Modes:
  POST /fetch   JSON API for scripts/cron. Token via Authorization: Bearer,
                X-Gateway-Token header, or JSON body "token" field.
  GET  /browse  Web proxy for the cloud browser. Unauthenticated requests
                get a POST login form (the token is never put in a URL);
                after login a signed session cookie carries auth.
  GET  /health  {"ok": true}; with a correct token header it also reports
                the caller's remote_addr (useful to measure agent egress).

Config via environment:
  IRAN_GATEWAY_TOKEN        required, at least 32 chars, long random secret
  IRAN_GATEWAY_PORT         default 8080 (put nginx/Caddy TLS in front)
  IRAN_GATEWAY_ALLOW_CIDR   optional comma-separated caller IP ranges,
                            e.g. "104.29.192.0/20,87.81.224.0/19".
                            Agent egress ranges change over time: measure
                            your own (health remote_addr) and re-check.
  IRAN_GATEWAY_MAX_BODY     response/request cap in bytes (default 32 MiB)
  IRAN_GATEWAY_ALLOW_PRIVATE=1   allow fetching private IPs (off default)

SSRF: the target host is resolved and validated once, then the connection
is pinned to a validated IP (Host header and TLS SNI/cert hostname stay the
original host), so DNS rebinding between check and connect cannot swap in
a private address.
"""
import base64
import hashlib
import hmac
import html
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import time
import urllib.parse
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = os.environ.get("IRAN_GATEWAY_TOKEN", "")
PORT = int(os.environ.get("IRAN_GATEWAY_PORT", "8080"))
ALLOW_PRIVATE = os.environ.get("IRAN_GATEWAY_ALLOW_PRIVATE") == "1"
MAX_BODY = int(os.environ.get("IRAN_GATEWAY_MAX_BODY", str(32 * 1024 * 1024)))
SESSION_TTL = 12 * 3600
MAX_SESSIONS = 100
SESSIONS = {}  # sid -> {"created": ts, "last": ts, "jar": {host: {name: value}}}


def parse_cidrs(raw):
    nets = []
    for part in (raw or "").split(","):
        part = part.strip()
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets


ALLOW_CIDRS = parse_cidrs(os.environ.get("IRAN_GATEWAY_ALLOW_CIDR", ""))


def token_ok(given):
    return (len(TOKEN) >= 32 and bool(given)
            and hmac.compare_digest(str(given), TOKEN))


def header_token(headers):
    """Token from Authorization: Bearer or X-Gateway-Token, else ''."""
    auth = headers.get("Authorization", "") or ""
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return (headers.get("X-Gateway-Token", "") or "").strip()


def session_sig(sid):
    return hmac.new(TOKEN.encode(), sid.encode(), hashlib.sha256).hexdigest()[:32]


def _unwrap(ip):
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def ip_is_public(ip):
    """True only for a globally routable unicast address."""
    try:
        ip = _unwrap(ipaddress.ip_address(ip))
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address) and \
            ip in ipaddress.ip_network("100.64.0.0/10"):  # CGNAT shared space
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified)


def resolve_host(hostname, port=443):
    """Resolve once and return validated IPs; raise ValueError if unsafe.

    Every resolved address must be public (unless ALLOW_PRIVATE), so a
    hostname answering with a mix of public and private IPs is rejected.
    """
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None
    if literal is not None:
        ips = [str(_unwrap(literal))]
    else:
        try:
            infos = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
        except socket.gaierror as e:
            raise ValueError(f"cannot resolve host: {e}") from None
        ips = []
        for info in infos:
            ip = str(_unwrap(ipaddress.ip_address(info[4][0])))
            if ip not in ips:
                ips.append(ip)
    if not ips:
        raise ValueError("cannot resolve host")
    if not ALLOW_PRIVATE and not all(ip_is_public(ip) for ip in ips):
        raise ValueError("target host is not public")
    return ips


def host_is_public(hostname):
    try:
        resolve_host(hostname)
        return True
    except ValueError:
        return False


def ip_allowed(client_ip, cidrs=None):
    nets = ALLOW_CIDRS if cidrs is None else cidrs
    if not nets:
        return True
    try:
        ip = _unwrap(ipaddress.ip_address(client_ip))
    except ValueError:
        return False
    return any(ip.version == net.version and ip in net for net in nets)


def prune_sessions(now=None):
    now = time.time() if now is None else now
    expired = [sid for sid, s in SESSIONS.items()
               if now - s["created"] > SESSION_TTL]
    for sid in expired:
        del SESSIONS[sid]
    while len(SESSIONS) > MAX_SESSIONS:
        oldest = min(SESSIONS, key=lambda sid: SESSIONS[sid]["created"])
        del SESSIONS[oldest]


def create_session(now=None):
    now = time.time() if now is None else now
    prune_sessions(now)
    while len(SESSIONS) >= MAX_SESSIONS:
        oldest = min(SESSIONS, key=lambda sid: SESSIONS[sid]["created"])
        del SESSIONS[oldest]
    sid = hashlib.sha256(os.urandom(32)).hexdigest()[:24]
    SESSIONS[sid] = {"created": now, "last": now, "jar": {}}
    return sid


def get_session(sid, now=None):
    now = time.time() if now is None else now
    sess = SESSIONS.get(sid)
    if sess is None:
        return None
    if now - sess["created"] > SESSION_TTL:
        del SESSIONS[sid]
        return None
    sess["last"] = now
    return sess


def fetch(url, method="GET", headers=None, body=None, timeout=30, jar=None):
    """Fetch url pinned to a validated IP; jar is {host:{name:value}}."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("only http/https URLs")
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    ips = resolve_host(host, port)
    pinned = ips[0]
    hdrs = {k: v for k, v in (headers or {}).items()
            if k.lower() not in ("host", "content-length")}
    hdrs.setdefault("User-Agent",
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/131.0 Safari/537.36")
    hdrs.setdefault("Accept-Language", "fa-IR,fa;q=0.9,en;q=0.8")
    host_header = host if (":" not in host) else f"[{host}]"
    if parsed.port:
        host_header += f":{parsed.port}"
    hdrs["Host"] = host_header
    if jar is not None:
        jar_cookies = jar.get(host, {})
        if jar_cookies and not any(k.lower() == "cookie" for k in hdrs):
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar_cookies.items())
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    raw_sock = socket.create_connection((pinned, port), timeout=timeout)
    try:
        if parsed.scheme == "https":
            context = ssl.create_default_context()
            sock = context.wrap_socket(raw_sock, server_hostname=host)
        else:
            sock = raw_sock
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.sock = sock
        try:
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            status = resp.status
            resp_headers = resp.getheaders()
            data = resp.read(MAX_BODY + 1)
            if len(data) > MAX_BODY:
                raise ValueError("response body too large")
        finally:
            conn.close()
    except Exception:
        try:
            raw_sock.close()
        except OSError:
            pass
        raise
    out_headers = {}
    for k, v in resp_headers:
        out_headers.setdefault(k.lower(), []).append(v)
    if jar is not None:
        for sc in out_headers.get("set-cookie", []):
            first = sc.split(";", 1)[0]
            if "=" in first:
                name, value = first.split("=", 1)
                jar.setdefault(host, {})[name.strip()] = value.strip()
    return status, out_headers, data, url


def rewrite_html(text, base_url):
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

    text = re.sub(r'\b(href|src|action)=(["\'])([^"\']+)\2', repl, text,
                  flags=re.IGNORECASE)
    text = re.sub(r'url\((["\']?)([^)"\']+)\1\)',
                  lambda m: f"url({m.group(1)}{proxify(m.group(2))}{m.group(1)})"
                  if not m.group(2).startswith(("data:", "#")) else m.group(0),
                  text, flags=re.IGNORECASE)
    return text


LOGIN_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<title>Iran Web Gateway</title></head><body>
<h1>Iran Web Gateway</h1>
{error}
<form method="post" action="/browse">
<label>Gateway token <input type="password" name="token" required></label><br>
<label>Target URL <input type="url" name="u" value="{u}" size="60"></label><br>
<button type="submit">Open</button>
</form></body></html>"""

URL_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<title>Iran Web Gateway</title></head><body>
<h1>Iran Web Gateway</h1>
<form method="get" action="/browse">
<label>Target URL <input type="url" name="u" size="60" required></label>
<button type="submit">Open</button>
</form></body></html>"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        # Never log request lines: browse target URLs would leak into logs.
        pass

    @property
    def client_ip(self):
        return self.client_address[0]

    def send_json(self, status, obj, extra_headers=None):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def send_html(self, status, text, extra_headers=None):
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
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
                obj = {"ok": True}
                if token_ok(header_token(self.headers)):
                    obj["remote_addr"] = self.client_ip
                return self.send_json(200, obj)
            if parsed.path == "/fetch" and method == "POST":
                return self.handle_fetch()
            if parsed.path == "/browse":
                return self.handle_browse(method, parsed)
            return self.send_json(404, {"error": "not found"})
        except ValueError as e:
            return self.send_json(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001 - report, never crash the daemon
            return self.send_json(502, {"error": str(e)})

    def handle_fetch(self):
        if not ip_allowed(self.client_ip):
            return self.send_json(401, {"error": "bad token"})
        try:
            payload = json.loads(self.read_body() or b"{}")
        except ValueError:
            return self.send_json(400, {"error": "invalid JSON body"})
        if not isinstance(payload, dict):
            return self.send_json(400, {"error": "JSON body must be an object"})
        given = header_token(self.headers) or payload.get("token", "")
        if not token_ok(given):
            return self.send_json(401, {"error": "bad token"})
        url = payload.get("url")
        if not url or not isinstance(url, str):
            return self.send_json(400, {"error": "missing url"})
        body = base64.b64decode(payload["body_b64"]) if payload.get("body_b64") else None
        status, headers, data, final_url = fetch(
            url, payload.get("method", "GET"),
            payload.get("headers"), body,
            timeout=min(int(payload.get("timeout", 30)), 120))
        return self.send_json(200, {
            "status": status, "headers": headers, "final_url": final_url,
            "body_b64": base64.b64encode(data).decode(),
        })

    def current_session(self):
        jar_cookie = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        raw = jar_cookie.get("igw")
        if raw and "." in raw.value:
            sid, sig = raw.value.rsplit(".", 1)
            if hmac.compare_digest(sig, session_sig(sid)):
                sess = get_session(sid)
                if sess is not None:
                    return sid, sess
        return None, None

    def handle_browse(self, method, parsed):
        # Caller-IP lock is rechecked on every browse request, not just login.
        if not ip_allowed(self.client_ip):
            return self.send_json(401, {"error": "bad token"})
        query = urllib.parse.parse_qs(parsed.query)
        url = query.get("u", [""])[0]
        sid, sess = self.current_session()
        body = self.read_body() if method == "POST" else None
        if sess is None:
            form = {}
            if method == "POST" and body:
                form = {k: v[0] for k, v in urllib.parse.parse_qs(
                    body.decode("utf-8", errors="replace")).items()}
            if method == "POST" and "token" in form:
                if not token_ok(form.get("token", "")):
                    return self.send_html(401, LOGIN_PAGE.format(
                        error="<p>Bad token.</p>",
                        u=html.escape(form.get("u", url), quote=True)))
                sid = create_session()
                target = form.get("u") or url
                cookie = (f"igw={sid}.{session_sig(sid)}; Path=/; HttpOnly; "
                          f"Secure; SameSite=Lax; Max-Age={SESSION_TTL}")
                if target:
                    return self.send_html(303, "", {
                        "Location": "/browse?u=" + urllib.parse.quote(target, safe=""),
                        "Set-Cookie": cookie})
                return self.send_html(200, URL_PAGE, {"Set-Cookie": cookie})
            return self.send_html(401, LOGIN_PAGE.format(
                error="", u=html.escape(url, quote=True)))
        if not url:
            return self.send_html(200, URL_PAGE)
        fwd = {k: v for k, v in self.headers.items()
               if k.lower() in ("content-type", "accept", "accept-language")}
        status, headers, data, _ = fetch(
            url, method, fwd, body if method == "POST" else None,
            jar=sess["jar"])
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
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    if len(TOKEN) < 32:
        raise SystemExit(
            "set IRAN_GATEWAY_TOKEN to a random secret of at least 32 chars")
    print(f"iran-gateway on :{PORT} at {time.strftime('%H:%M:%S')}")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
