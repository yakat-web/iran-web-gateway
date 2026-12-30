# Iran Web Gateway

A tiny authenticated web proxy that runs on **your own server inside Iran**, so
an AI agent or cloud browser that cannot use a VPN/proxy can still open
Iranian sites that block foreign IPs — over plain HTTPS.

[فارسی](README.fa.md) · Agents: read [AGENTS.md](AGENTS.md) first.

## Why

Some agent runtimes give the browser no proxy setting and allow only HTTPS
egress, so WireGuard/SOCKS5/HTTP-proxy routes never reach the browser.
Residential-proxy providers don't help either if you can't connect to their
ports. What works: a small service on an Iranian host that takes HTTPS
requests and fetches the target itself. The target site sees the Iranian
server's IP.

## Modes

1. **fetch** — JSON API for scripts and scheduled checks (version checks,
   downloads, page reads). Token-authenticated, returns status/headers and a
   base64 body.
2. **browse** — for a cloud browser: open the gateway browse URL
   (`…/gateway.php?action=browse` or `…/browse`), enter the token in the
   POST login form (it is never put in a URL), then navigate; links are
   rewritten so navigation stays behind the gateway. Target-site cookies
   are kept server-side, so logins can work. Heavily JavaScript-driven
   sites may be incomplete.

## Option A: shared hosting (cPanel) — simplest

1. Create a subdomain, e.g. `gw.example.ir`, enable SSL.
2. Put `server/gateway.php` in that subdomain's folder (PHP 8.1+ with cURL).
3. Set a long random token: env `IRAN_GATEWAY_TOKEN` if your host allows it,
   otherwise replace `CHANGE-ME-long-random-token` in the file
   (`openssl rand -hex 32`). Tokens shorter than 32 chars are rejected.
4. Health check: `https://gw.example.ir/gateway.php?action=health`
   → `{"ok":true}`.
5. Client: `IRAN_GATEWAY_URL=https://gw.example.ir/gateway.php
   IRAN_GATEWAY_TOKEN=… python3 client/iran_fetch.py https://example.ir/`

Optional extra locks (env, both editions):
`IRAN_GATEWAY_ALLOW_CIDR=104.29.192.0/20,87.81.224.0/19` restricts callers
to comma-separated IP ranges (IPv4 and/or IPv6). Agent egress ranges change
over time — measure your own agent's egress first (a health request with a
correct token header reports `remote_addr`) and re-check periodically
instead of copying someone else's range. `IRAN_GATEWAY_MAX_BODY` caps
response size in bytes (default 32 MiB).
`IRAN_GATEWAY_ALLOW_MEDU=1` enables a narrow exception for `*.medu.ir`, which
resolves to a private range on Iranian resolvers. Off by default.

## Option B: Iranian VPS (Python, no dependencies)

```bash
sudo cp server/gateway.py /opt/iran-gateway.py
echo "IRAN_GATEWAY_TOKEN=$(openssl rand -hex 32)" | sudo tee /etc/iran-gateway.env
sudo chmod 600 /etc/iran-gateway.env
```

systemd unit and Caddy reverse-proxy examples are in `deploy-examples/`.
The Python server binds `127.0.0.1:8080`; put TLS (Caddy/nginx) in front.
Client URL is then `https://gw.example.ir` (no `.php` suffix). Tokens
shorter than 32 chars are rejected in both editions.

## Giving it to your agent

Only two things: the gateway URL and the token. **Never paste the token in
chat** — use your agent runtime's secure-entry/secret store. Then verify, in
order: health → exit IP (fetch an IP-echo page through it) → a site that
blocks foreign IPs → wrong token is rejected.

## Security

- No token, no service. Use a long random token (≥32 chars in both
  editions); rotate by changing it on the server and in the agent's secret
  store.
- SSRF guard: targets resolving to private/reserved IPs are blocked
  (exceptions above are opt-in and narrow). The host is resolved and
  validated once and the connection is pinned to a validated IP, so DNS
  rebinding cannot swap in a private address between check and connect.
- The token is never put in a URL (headers, JSON body, or the browse POST
  login form), so it does not land in web-server access logs or browser
  history. Browse *target* URLs do travel in the query string and may
  appear in your web server's access logs — treat those logs accordingly.
- Do not publish your gateway address. Anyone with the token sends requests
  from your server's IP — treat it like a password, and use a host whose IP
  reputation you can afford. Kill switch: delete `gateway.php` (or stop the
  systemd service) and it is gone completely.
- This is for reaching sites from your own server with your own credentials,
  not for evading bans or abusing third-party services.

## Status

Verified live 2026-12-29 on shared hosting (PHP edition): health check,
Iranian exit IP, a product page that returned 403 directly opened through the
gateway, wrong token rejected, caller-IP restriction active, and a daily
scheduled version check rewired to run through it. The Python/VPS edition is
the same design and unit-tested, but was not the deployed one.

## Tests

```bash
python3 -m unittest discover tests
php -l server/gateway.php
```

## License

MIT — see [LICENSE](LICENSE).
