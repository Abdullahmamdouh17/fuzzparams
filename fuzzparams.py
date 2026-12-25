#!/usr/bin/env python3
"""
fuzzparams - parameter fuzzer that flags anomalous responses.

Sends a baseline request, then the same request with each parameter replaced
by every payload in the list, and reports where the response differs from the
baseline in a way that suggests the input reached something it should not
have: status change, size jump, reflected payload, server error, or a big
change in response time.

It does not exploit anything and does not claim a vulnerability: it points at
the parameters worth a human look.

No third-party dependencies: Python 3.8+ standard library only.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "fuzzparams/1.0 (+authorised testing)"

PAYLOADS = [
    "'", '"', "';--", "1' OR '1'='1", "1 AND 1=1", "1 AND 1=2",
    "<script>alert(1)</script>", "\"><svg onload=alert(1)>", "{{7*7}}", "${7*7}",
    "../../../../etc/passwd", "....//....//etc/passwd", "%00", "A" * 5000,
    ";id", "|id", "`id`", "$(id)", "../../../windows/win.ini",
]


def build(url: str, params: dict[str, str]) -> str:
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    merged = dict(query)
    merged.update(params)
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(merged)))


def send(url: str, timeout: float) -> tuple[int, int, float, str]:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    start = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(300000).decode("utf-8", "replace")
            return resp.status, len(body), time.monotonic() - start, body
    except urllib.error.HTTPError as exc:
        body = exc.read(300000).decode("utf-8", "replace") if exc.fp else ""
        return exc.code, len(body), time.monotonic() - start, body
    except Exception as exc:
        return 0, 0, time.monotonic() - start, f"<error: {exc}>"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Fuzz URL parameters and flag responses that differ from the baseline.",
        epilog="Only use against applications you own or are authorised to test.",
    )
    parser.add_argument("-u", "--url", required=True, help="URL with at least one parameter, e.g. 'https://host/item?id=1'")
    parser.add_argument("-p", "--params", help="comma separated parameter names to fuzz (default: all in the URL)")
    parser.add_argument("--payloads", help="file with one payload per line")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--size-threshold", type=int, default=40, help="bytes of change that counts as an anomaly")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(args.url).query, keep_blank_values=True))
    if not params:
        parser.error("the URL needs at least one query parameter to fuzz")
    targets = [p.strip() for p in args.params.split(",")] if args.params else list(params)
    payloads = PAYLOADS
    if args.payloads:
        with open(args.payloads, encoding="utf-8") as fh:
            payloads = [line.rstrip("\n") for line in fh if line.strip()]

    base_status, base_size, base_time, base_body = send(args.url, args.timeout)
    print(f"[*] baseline: HTTP {base_status}, {base_size} bytes, {base_time*1000:.0f} ms", file=sys.stderr)

    results = []
    for param in targets:
        for payload in payloads:
            url = build(args.url, {param: payload})
            status, size, elapsed, body = send(url, args.timeout)
            flags = []
            if status != base_status:
                flags.append(f"status {base_status}->{status}")
            if abs(size - base_size) > args.size_threshold:
                flags.append(f"size {base_size}->{size}")
            # only markup-significant characters coming back unescaped are worth a flag;
            # a search box echoing your query is not a finding
            if any(ch in payload for ch in "<>\"'`") and payload in body and payload not in base_body:
                flags.append("reflected unescaped")
            if status >= 500 and base_status < 500:
                flags.append("server error")
            if base_time > 0 and elapsed > max(base_time * 4, base_time + 2.0):
                flags.append(f"slow {elapsed*1000:.0f} ms")
            results.append({"param": param, "payload": payload, "status": status, "bytes": size,
                            "ms": round(elapsed * 1000), "flags": flags})

    flagged = [r for r in results if r["flags"]]
    if args.json:
        print(json.dumps({"baseline": {"status": base_status, "bytes": base_size}, "results": results}, indent=2))
    else:
        if not flagged:
            print("no anomalies: every payload produced the same response as the baseline")
        for r in flagged:
            print(f"{r['param']:<14} {r['status']:<4} {r['bytes']:>7}b  {', '.join(r['flags'])}")
            print(f"{'':<14} payload: {r['payload'][:80]}")
    times = [r["ms"] for r in results]
    if times:
        print(f"[*] {len(results)} requests, median {statistics.median(times):.0f} ms, {len(flagged)} flagged", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
