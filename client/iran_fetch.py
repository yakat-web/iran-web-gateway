#!/usr/bin/env python3
"""Client: fetch a URL through the Iran gateway.

Usage:
  IRAN_GATEWAY_URL=https://gw.example.ir IRAN_GATEWAY_TOKEN=... \
      ./iran_fetch.py https://example.ir/some-page/
  ./iran_fetch.py --out file.zip https://example.ir/download.zip

For the PHP edition set IRAN_GATEWAY_URL=https://gw.example.ir/gateway.php
(the client appends ?action=fetch automatically when the URL ends .php).
Prints status + headers to stderr, body to stdout (or --out file).
"""
import argparse
import base64
import json
import os
import sys
import urllib.request


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--method", default="GET")
    ap.add_argument("--out")
    ap.add_argument("--header", action="append", default=[],
                    help="'Name: value', repeatable (e.g. Cookie)")
    ap.add_argument("--data-file", help="request body from file")
    args = ap.parse_args()

    base = os.environ["IRAN_GATEWAY_URL"].rstrip("/")
    token = os.environ["IRAN_GATEWAY_TOKEN"]
    endpoint = base + ("?action=fetch" if base.endswith(".php") else "/fetch")
    headers = dict(h.split(":", 1) for h in args.header)
    headers = {k.strip(): v.strip() for k, v in headers.items()}
    payload = {"url": args.url, "method": args.method, "headers": headers,
               "token": token}
    if args.data_file:
        payload["body_b64"] = base64.b64encode(
            open(args.data_file, "rb").read()).decode()
    # curl is more reliable than urllib through some egress proxies
    # (urllib can hit IncompleteRead on larger JSON responses).
    import subprocess
    result = None
    for attempt in range(3):
        proc = subprocess.run(
            ["curl", "-s", "--max-time", "150", "-X", "POST", endpoint,
             "-H", "Content-Type: application/json",
             "-H", f"X-Gateway-Token: {token}",
             "--data-binary", "@-"],
            input=json.dumps(payload).encode(), capture_output=True)
        try:
            result = json.loads(proc.stdout)
            break
        except Exception:
            if attempt == 2:
                raise SystemExit(
                    f"gateway request failed: {proc.stderr.decode()[:300]}")
    print(f"status: {result['status']}", file=sys.stderr)
    for k, vals in result["headers"].items():
        for v in vals:
            print(f"{k}: {v}", file=sys.stderr)
    body = base64.b64decode(result["body_b64"])
    if args.out:
        open(args.out, "wb").write(body)
        print(f"wrote {len(body)} bytes to {args.out}", file=sys.stderr)
    else:
        sys.stdout.buffer.write(body)
    return 0 if result["status"] < 400 else 1


if __name__ == "__main__":
    raise SystemExit(main())
