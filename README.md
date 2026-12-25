# fuzzparams

Parameter fuzzer that flags the responses worth a human look: status changes, size jumps, server errors, unescaped reflection and slow paths.

## What it does

Takes a URL with query parameters, records a baseline response, then replaces each parameter with every payload in the list and compares:

- **status change** (200 to 500, 200 to 403)
- **size change** beyond a threshold
- **reflected unescaped**: the payload came back verbatim with markup characters intact (`<`, `>`, quotes, backtick), which is the first sign of XSS or injection
- **server error** on one payload and not the baseline
- **slow response**: four times the baseline, the classic blind-injection hint

It reports anomalies, not vulnerabilities. Nothing is exploited, and the README says so.

## Requirements

Python 3.8 or newer. No third-party packages.

```bash
git clone https://github.com/Abdullahmamdouh17/fuzzparams.git
cd fuzzparams
python3 fuzzparams.py --help
```

## Usage

```bash
python3 fuzzparams.py -u 'https://example.com/search?q=test'
python3 fuzzparams.py -u 'https://example.com/item?id=1&lang=en' -p id --json
python3 fuzzparams.py -u 'https://example.com/item?id=1' --payloads payloads.txt
```

## Example run

Real output, 25 December 2026, against a local lab app I wrote that reflects `q` into the page and throws a 500 on a quote character:

```console
$ python3 fuzzparams.py -u 'http://127.0.0.1:8098/search?q=test'
[*] baseline: HTTP 200, 29 bytes, 1 ms
[*] 19 requests, median 0 ms, 8 flagged
q              500       30b  status 200->500, server error
               payload: '
q              500       30b  status 200->500, server error
               payload: "
q              500       30b  status 200->500, server error
               payload: ';--
q              500       30b  status 200->500, server error
               payload: 1' OR '1'='1
q              200       50b  reflected unescaped
               payload: <script>alert(1)</script>
q              500       30b  status 200->500, server error
               payload: "><svg onload=alert(1)>
q              200     5025b  size 29->5025
               payload: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
q              200       29b  reflected unescaped
               payload: `id`
```

Eight anomalies out of nineteen requests, and the split is the useful part: the quote payloads cause a 500 (error-based SQL injection shape), the script tag comes back unescaped (XSS shape), and the 5000-character payload changes the response size.

## How it works

`urllib.parse` splits and rebuilds the query string per payload, each request is timed with `time.monotonic`, and the response is compared against the baseline on status, length, elapsed time and literal reflection. Twenty payloads are built in; `--payloads` takes a file.

## Limits

Single-request comparison, so a page that changes on every load (ads, timestamps, CSRF tokens) will produce noise: use `--size-threshold` or test a parameter at a time. No authentication handling beyond a plain URL.

## Legal

Only fuzz applications you own or have written permission to test. This sends about twenty requests per parameter; on someone else's site that is an attack.

## Licence

MIT, see [LICENSE](LICENSE).
