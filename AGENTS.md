# AGENTS.md — Iran Web Gateway setup runbook

You are an AI agent setting this up for your user. Follow this exactly.
Human overview: README.md / README.fa.md. Architecture: docs/ARCHITECTURE.md.

## Hard rules (never break)

1. Never ask the user to paste the gateway token in chat, and never put it in
   a committed file, command argument, or log. Use the runtime's secret
   store / secure-entry flow, or an env var the user sets.
2. Verify the user owns (or is authorized to use) the host/domain before
   proposing to install anything there. Do not assume a domain is theirs.
3. State limits before promising: browse mode rewrites links and keeps
   cookies server-side; heavy-JS sites may break. Fetch mode is the reliable
   path for scripts and scheduled checks.
4. Keep the SSRF guard on. `IRAN_GATEWAY_ALLOW_PRIVATE=1` /
   `IRAN_GATEWAY_ALLOW_MEDU=1` only with explicit user need, narrowest scope.
5. Do not publish the user's gateway URL anywhere (issues, commits, docs).
6. A search snippet or a failed text fetch does not prove a site blocks you;
   verify through the gateway itself before claiming success or failure.

## Setup checklist (in order, verify each)

- [ ] Confirm which host: shared cPanel (PHP edition) or VPS (Python).
      Prefer a personal host over a work/school host — requests exit from
      that host's IP.
- [ ] Subdomain + SSL ready.
- [ ] Token generated (`openssl rand -hex 32`), set server-side, and given to
      you only through secure entry / secret store.
- [ ] Optional caller-IP lock: first measure your own egress IP/range over
      several requests, then set `IRAN_GATEWAY_ALLOW_CIDR` (PHP edition).
      Do not copy someone else's range blindly.
- [ ] Health: `?action=health` (PHP) or `/health` (Python) → `{"ok":true}`.
- [ ] Exit IP: fetch an IP-echo URL through the gateway; confirm it is the
      Iranian server's IP, not yours.
- [ ] Real target: fetch the actual site that blocked you; confirm content,
      not just status 200.
- [ ] Negative test: wrong token → 401. Private-IP target → blocked.
- [ ] Only now wire scheduled checks / browser use to it, and tell the user
      the kill switch (delete `gateway.php` / stop the service).

## Operating notes

- Client: `client/iran_fetch.py` with `IRAN_GATEWAY_URL` + `IRAN_GATEWAY_TOKEN`
  in env. URL ending `.php` → PHP edition endpoint; otherwise `/fetch`.
- Browse mode: open `…/gateway.php?action=browse&u=<url>&k=<token>` once
  (PHP) or `/browse?u=<url>&t=<token>` (Python); session cookie carries auth
  after that. The token appears in that first URL — treat the link as secret.
- On 401: token mismatch or caller-IP lock. On 502: target fetch failed —
  check `?action=dns&host=…&k=…` (PHP) to see resolution/public verdict.
- Rotate the token if it ever appears in chat, a log, or a shared link.
