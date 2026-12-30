# Architecture & decisions

## Problem

An AI agent's cloud browser may have no proxy setting and HTTPS-only egress,
while target (Iranian) sites block its foreign IP. Checked and rejected:

| Route | Why not |
|---|---|
| VPN / WireGuard | Browser takes no proxy/VPN setting; egress is HTTPS-only. |
| SOCKS5 / HTTP proxy (incl. residential providers) | Agent VM cannot connect to those ports; browser can't use them anyway. |
| Third-party proxy SaaS | Tested; no Iran exit / never connected. |
| **Self-hosted HTTPS gateway on an Iranian server** | Chosen: plain HTTPS in, Iranian IP out, works on shared hosting. |

## Components

- `server/gateway.php` — single-file shared-hosting edition (PHP 8.1+, cURL):
  `?action=health|fetch|browse|dns`, header/form token auth (never in a
  URL), optional comma-separated caller-CIDR lock, SSRF guard with opt-in
  narrow exceptions, DNS-pinned connections (`CURLOPT_RESOLVE`), response
  size cap, link rewriting + server-side cookie jar for browse mode.
- `server/gateway.py` — dependency-free VPS edition: `/health`, `/fetch`,
  `/browse`, POST login form + signed session cookie with TTL/cap, same
  auth, CIDR lock, SSRF and DNS-pinning policy.
- `client/iran_fetch.py` — fetch client for scripts/cron (curl under the
  hood; urllib can hit IncompleteRead through some egress proxies).

## Invariants

- Token required everywhere except health; ≥32 chars in both editions.
- Private/reserved target IPs blocked (incl. CGNAT and IPv4-mapped IPv6);
  exceptions opt-in and narrow. Connections are pinned to a validated IP
  (anti DNS-rebinding) in both editions.
- The token never travels in a URL, so it stays out of access logs and
  browser history; browse target URLs may appear in access logs.
- Responses are capped (`IRAN_GATEWAY_MAX_BODY`, default 32 MiB).
- Kill switch is deletion of one file / stopping one service.

## Verification checklist

- [x] PHP edition live on shared hosting: health, Iranian exit IP, blocked
      site opened, wrong token rejected, caller-IP lock (2026-12-29)
- [x] Daily scheduled check rewired through the gateway
- [ ] Python/VPS edition deployed live by a second user
- [ ] Browse-mode login flow on a heavy-JS site (known limitation)
