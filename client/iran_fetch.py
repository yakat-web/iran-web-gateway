#!/usr/bin/env python3
"""Client: fetch a URL through the Iran gateway.

Usage:
  IRAN_GATEWAY_URL=https://gw.example.ir IRAN_GATEWAY_TOKEN=... \
      ./iran_fetch.py https://example.ir/some-page/
  ./iran_fetch.py --out file.zip https://example.ir/download.zip

For the PHP edition set IRAN_GATEWAY_URL=https://gw.example.ir/gateway.php
(the client appends ?action=fetch automatically when the URL ends .php).
Prints status + headers to stderr, body to stdout (or --out file).
The token is sent only in Authorization / X-Gateway-Token headers and the
JSON body — never in the URL.
"""
import argparse
import base64
import binascii
import json
import os
import subprocess
import sys


class GatewayError(Exception):
    """The gateway returned an error or an unusable response."""


def parse_gateway_response(raw):
    """Parse a gateway JSON response, raising GatewayError on any problem."""
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    try:
        result = json.loads(raw)
    except (ValueError, TypeError):
        raise GatewayError(
            f"gateway returned a non-JSON response: {raw[:300]!r}") from None
    if not isinstance(result, dict):
        raise GatewayError(f"gateway returned unexpected JSON: {result!r:.300}")
    if "error" in result:
        raise GatewayError(f"gateway error: {result['error']}")
    missing = [k for k in ("status", "headers", "body_b64") if k not in result]
    if missing:
        raise GatewayError(
            f"gateway response missing {', '.join(missing)}: {result!r:.300}")
    return result


def handle_result(result, out=None, stream=None, err=None):
    """Write a parsed gateway result; return a process exit code."""
    stream = stream if stream is not None else sys.stdout.buffer
    err = err if err is not None else sys.stderr
    print(f"status: {result['status']}", file=err)
    headers = result.get("headers") or {}
    if isinstance(headers, dict):
        for k, vals in headers.items():
            if isinstance(vals, (list, tuple)):
                for v in vals:
                    print(f"{k}: {v}", file=err)
            else:
                print(f"{k}: {vals}", file=err)
    try:
        body = base64.b64decode(result["body_b64"], validate=True)
    except (binascii.Error, ValueError, TypeError) as e:
        raise GatewayError(f"gateway returned invalid body_b64: {e}") from None
    if out:
        with open(out, "wb") as fh:
            fh.write(body)
        print(f"wrote {len(body)} bytes to {out}", file=err)
    else:
        stream.write(body)
    try:
        return 0 if int(result["status"]) < 400 else 1
    except (TypeError, ValueError):
        raise GatewayError(
            f"gateway returned non-numeric status: {result['status']!r}") from None


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--method", default="GET")
    ap.add_argument("--out")
    ap.add_argument("--header", action="append", default=[],
                    help="'Name: value', repeatable (e.g. Cookie)")
    ap.add_argument("--data-file", help="request body from file")
    args = ap.parse_args(argv)

    base = os.environ.get("IRAN_GATEWAY_URL", "").rstrip("/")
    token = os.environ.get("IRAN_GATEWAY_TOKEN", "")
    if not base or not token:
        print("set IRAN_GATEWAY_URL and IRAN_GATEWAY_TOKEN", file=sys.stderr)
        return 2
    endpoint = base + ("?action=fetch" if base.endswith(".php") else "/fetch")
    headers = {}
    for h in args.header:
        if ":" not in h:
            print(f"bad --header (want 'Name: value'): {h}", file=sys.stderr)
            return 2
        k, v = h.split(":", 1)
        headers[k.strip()] = v.strip()
    payload = {"url": args.url, "method": args.method, "headers": headers,
               "token": token}
    if args.data_file:
        with open(args.data_file, "rb") as fh:
            payload["body_b64"] = base64.b64encode(fh.read()).decode()
    # curl is more reliable than urllib through some egress proxies
    # (urllib can hit IncompleteRead on larger JSON responses).
    result = None
    last_error = None
    for _attempt in range(3):
        proc = subprocess.run(
            ["curl", "-s", "--max-time", "150", "-X", "POST", endpoint,
             "-H", "Content-Type: application/json",
             "-H", f"Authorization: Bearer {token}",
             "-H", f"X-Gateway-Token: {token}",
             "--data-binary", "@-"],
            input=json.dumps(payload).encode(), capture_output=True)
        try:
            result = parse_gateway_response(proc.stdout)
            break
        except GatewayError as e:
            last_error = e
            # A well-formed gateway error (e.g. bad token) will not fix
            # itself on retry; only retry transport/non-JSON failures.
            if str(e).startswith("gateway error:"):
                break
            if proc.stderr:
                last_error = GatewayError(
                    f"{e} (curl: {proc.stderr.decode(errors='replace')[:300]})")
    if result is None:
        print(str(last_error or "gateway request failed"), file=sys.stderr)
        return 1
    try:
        return handle_result(result, out=args.out)
    except GatewayError as e:
        print(str(e), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
