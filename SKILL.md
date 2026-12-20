---
name: web-scraper
version: 0.1.1
type: tool
language: en
status: active
visibility: public
license: MIT
description: "Standalone SSRF-guarded Python web scraper and headless Markdown content extractor (get, links, forms, headers, extract, screenshot) with zero mandatory runtime dependencies."
surfaces:
  - library
  - cli
entrypoints:
  cli: "web-scraper"
  module: "python -m web_scraper"
  python: "from web_scraper import WebScraper, extract, get, links, forms, headers, screenshot"
---

# web-scraper — Agent & Human Skill Specification

Standalone, local-first web fetcher and headless content extractor with built-in IDNA canonicalization, DNS-pinning, and hop-by-hop SSRF protection.

## Core Capabilities

- **Zero mandatory dependencies**: Core operations (`get`, `links`, `forms`, `headers`, `extract`) run purely on the Python 3.10+ standard library.
- **Fail-closed SSRF & DNS-rebinding defense**: Canonicalizes hostnames via NFKC/IDNA (Punycode) and blocks loopback, RFC 1918 private networks, link-local, site-local (`fec0::/10`), multicast, CGNAT (`100.64.0.0/10`), 6to4 relay (`192.88.99.0/24`), ORCHIDv2 (`2001:20::/28`), cloud metadata endpoints, and IPv6 transition tunnels (IPv4-mapped, 6to4, Teredo, NAT64, ISATAP, scoped Zone-IDs) on every redirect hop, pinning sockets directly to the validated IP.
- **Bounded resources**: Enforces a 5 MB response cap (`max_bytes=5_000_000`), bounded redirect chains (`max_redirects=10`), and deterministic socket timeouts (`timeout=20`).
- **Dual-use CLI & Python API**: Human-readable terminal output, `--json` structured output for LLM tool pipelines, and typed Python `dict` responses (`py.typed`).

## CLI Quick Reference

```bash
# Extract clean Markdown for LLM context
web-scraper extract https://example.com --json

# Inspect HTTP status and preview body
web-scraper get https://example.com --json

# List deduplicated absolute http/https links
web-scraper links https://example.com --json

# Inspect HTML forms and input fields
web-scraper forms https://example.com --json

# Inspect response headers
web-scraper headers https://example.com --json

# Render headless screenshot (requires optional [screenshot] extra)
web-scraper screenshot https://example.com --out shot.png
```

## CLI Exit Codes & Readback Contract

- **Exit `0`**: Operation succeeded; with `--json`, `stdout` contains a single UTF-8 JSON object (`{"operation": "...", "url": "...", ...}`). For `screenshot`, verify the returned `"path"` exists and has size `> 0` bytes.
- **Exit `1`**: Target blocked by SSRF guard (`BlockedTargetError`), network/HTTP error (`FetchError`), or runtime parameter validation error (`ValueError` / `TypeError`); diagnostic message written to `stderr` (`Fehler: ...`).
- **Exit `2`**: Invalid CLI flags or missing positional arguments (`argparse` usage error).

## Python API Quick Reference

```python
from web_scraper import BlockedTargetError, FetchError, WebScraper, extract

scraper = WebScraper(timeout=15, allow_private=False, max_redirects=5)
try:
    page = scraper.extract("https://example.com")
    print(page["content"])
except (BlockedTargetError, FetchError) as exc:
    print(f"Blocked or failed: {exc}")
```

## Safety Boundaries

- Never pass `--allow-private` or `--no-verify-ssl` for untrusted user-supplied URLs.
- Browser rendering (`screenshot`) keeps the Chromium renderer sandbox enabled by default (`browser_sandbox=True`), pins canonical Punycode host resolution via `--host-resolver-rules`, re-validates `driver.current_url` fail-closed before saving, and verifies output paths against symlinks/NTFS junctions immediately before disk write.
