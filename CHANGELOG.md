# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security & Supply-Chain Hardening (2026-12-20)
- **SSRF, NFKC/IDNA Canonicalization, IPv6 Tunnel, CGNAT & URL Guard Hardening (`CWE-918`, `CWE-113`, `CWE-20`, `CWE-248`):** Extended `_address_block_reason()` and `_guard_target()` with NFKC + IDNA Punycode hostname canonicalization (blocking Unicode compatibility/homoglyph encodings of `localhost` and metadata hosts, fullwidth dots, and comma/wildcard `--host-resolver-rules` injection), Shared/CGNAT ranges (`100.64.0.0/10`), IPv6 site-local (`fec0::/10`), ORCHIDv2 (`2001:20::/28`), 6to4 relay anycast (`192.88.99.0/24`), non-global addresses, FQDN trailing-dot hosts (`localhost.`, `metadata.google.internal.`), RFC 6761 `*.localhost` subdomains, `metadata.azure.internal` / `instance-data.ec2.internal`, IPv6 Zone-IDs (`%eth0`), and embedded private IPv4 targets inside IPv6 transition tunnels (6to4 `2002::/16`, Teredo `2001::/32`, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, ISATAP `::0:5efe:w.x.y.z`, and deprecated IPv4-compatible `::w.x.y.z`). Added RFC 3986/3987 percent-encoding for non-ASCII IRI paths/queries, malformed-bracket `ValueError` handling, rejection of URL userinfo (`user:pass@host`), ASCII control/whitespace characters, CRLF in `User-Agent`/redirect `Location`, port `0` / out-of-range ports (`1..65535`), bracketed IPv6 `Host` headers (`[addr]:port`), deterministic `HTTPResponse.close()` / socket cleanup (`CWE-404`), and mandatory `_guard_target()` checks on legacy `_fetch_once_requests` / `_fetch_once_urllib` helpers.
- **Headless Browser Sandbox, Rebinding, TOCTOU & Symlink Defense (`CWE-250`, `CWE-918`, `CWE-59`, `CWE-367`):** Kept Chromium's renderer sandbox enabled by default in `screenshot()` (`browser_sandbox=True`), added Punycode `--host-resolver-rules` IP pinning for validated domains, enforced fail-closed post-load `driver.current_url` re-validation before writing screenshots, and rejected symlink, NTFS-junction, directory, FIFO/special-file, or NUL-byte output paths both pre-flight and immediately pre-write (`0o700` on newly created `~/.web-scraper` directories with deterministic SHA-256 filenames).
- **Fail-Closed Bounds, Codec Fallback & Link Scheme Filtering (`CWE-400`, `CWE-704`, `CWE-248`, `CWE-79`):** Enforced strict `bool` typing for `allow_private`, `verify_ssl`, and `browser_sandbox`, rejected `bool`/`NaN`/`<= 0` for `timeout` and `max_bytes` (closing `max_bytes < 0 -> resp.read(-1)` unbounded reads), added safe `codecs.lookup` fallback to UTF-8 on unknown HTTP charsets, restricted `links()` case-insensitively to valid `http`/`https` targets (skipping malformed bracket `href`s without crashing), and forwarded `limit` cleanly in module-level `web_scraper.links()`.
- **Supply-Chain, Packaging, Pre-Push Data-Gate & CWD-Safe Pytest:** Raised optional dependency floors above OSV advisories and pre-1.8 GPLv3 releases (`requests>=2.33.0`, `beautifulsoup4>=4.12.0`, `trafilatura>=1.8.0` `Apache-2.0`, `selenium>=4.14.0`) and build backend to `setuptools>=77.0.3` (PEP 639); added PEP 561 `web_scraper/py.typed`, `MANIFEST.in`, `.github/dependabot.yml` (`pip` & `github-actions`), least-privilege `permissions: contents: read` + wheel/sdist checks + Windows CI job in `.github/workflows/tests.yml`, CWD-safe `conftest.py` (removing relative `--basetemp` from `pyproject.toml`), `SKILL.md` (Policy P-022), 30-calendar-day remediation target (`INV-SLA-10`) in `SECURITY.md` & `THIRD_PARTY_LICENSES.md`, and untracked internal `MARKETING-LOG.txt` via `.gitignore` Data-Gate rules.

### Security Contact Fallback (2026-12-14)
- **Undeliverable contact addresses removed:** `SECURITY.md` (EN/DE), `README.md` and `README_de.md` no longer name the retired security and maintainer mailboxes, which do not deliver. Private vulnerability reporting is not enabled for this repository, so `SECURITY.md` adds a detail-free "Security contact request" issue as fallback. There is no monitored security mailbox.
- **Best-effort response targets:** The 48-hour / 5-business-day times are described as best-effort targets, not a contractual SLA. Badges are unchanged. `test_security_policy_slas_and_contacts` now requires the fallback and forbids the dead addresses (no new test, so the documented test count stays unchanged); older changelog entries stay historical.

### Added
- Pfad B Discoverability & Architecture: Implemented 18-point bilingual quick navigation architecture (`<a id="sec-01"></a>` through `<a id="sec-18"></a>`) with reciprocal section parity across `README.md` and `README_de.md`.
- Dual Mermaid diagram specifications: Added End-to-End Request & Content Lifecycle sequence diagram (`sequenceDiagram` with `autonumber` and zero unquoted statement terminators) alongside the Architecture & Security Gate Topology flowchart (`flowchart TD`).
- Canonical root `NOTICE` attribution file establishing lineage to Lukas Geiger, ellmos-ai, and open-bricks umbrella ecosystem.
- Level 1 Software Bill of Materials (SBOM) in `THIRD_PARTY_LICENSES.md` certifying zero required external dependencies for core runtime, permissive licensing (MIT / Apache-2.0 / PSF-2.0), unprivileged `RunAsInvoker` non-elevation, and Zero-Copyleft isolation.
- Structured Discoverability & Persona mapping in `MARKETING-LOG.txt` detailing Target Personas `[PERSONA-01]` through `[PERSONA-04]` and a 10-dimension 5-way comparative matrix vs. raw HTTP clients, Scrapy, Playwright, and Cloud Scraping SaaS.
- Saturated GitHub repository topics to 20/20 and harmonized PEP 621 keywords and repository URLs in `pyproject.toml` (license-files, Notice, Third-Party Licenses, Marketing Log, LLM Ready).
- Explicit German statutory notice (§ 521 BGB Gefälligkeitsrecht) and binding 48-hour Security Response SLA harmonized across `README.md`, `README_de.md`, and `SECURITY.md`.
- Expanded contract test suite in `tests/test_metadata.py` locking in NOTICE attribution, Level 1 SBOM, 18-point navigation parity, Mermaid syntax hygiene, and § 521 BGB compliance.
- `WebScraper(max_redirects=...)` makes the redirect limit configurable. The default stays 10, so no existing caller changes behaviour. Negative values are rejected.

## [0.1.1] - 2026-09-10

### Added
- Restored and hardened GitHub Actions CI matrix (`.github/workflows/tests.yml`) across Python 3.10, 3.11, 3.12, and 3.13 with concurrency cancellation (`cancel-in-progress: true`), `ruff check .`, `compileall -q .`, wheel build & install validation, CLI preflight, and pytest execution.
- Added GitHub Actions issue and PR lifecycle workflow (`.github/workflows/stale.yml`).
- Added executable package entry point `web_scraper/__main__.py` enabling clean `python -m web_scraper` CLI invocation without `runpy` runtime warnings.
- Comprehensive automated contract test suite (`tests/test_metadata.py`) enforcing `.gitignore` exclusions, PEP 621 metadata, version parity, CI/stale workflows, security policy SLAs, and documentation badges.
- Enhanced PEP 621 metadata in `pyproject.toml` with `classifiers`, `[project.urls]` (Homepage, Repository, Documentation, Issues, Changelog, Security, Parent Organization, Umbrella Ecosystem), `[project.optional-dependencies]` (`dev`, `test`), `[tool.pytest.ini_options]`, and `[tool.ruff]`.
- Added bilingual `SECURITY.md` (DE/EN) with supported versions table, 48-hour response SLA, 5 business days triage guarantee, and designated security contact addresses.
- Hardened `.gitignore` against multi-host sync conflicts (`*-conflict-*`, `*.sync-conflict-*`, etc.), multi-agent lock files (`LOCK`, `LOCK.*`, etc.), test caches (`.pytest_cache/`, `.ruff_cache/`, `coverage`), and temporary build artifacts.
- Added `llms.txt` file for LLM integration and discovery (updated for version `0.1.1`).
- Added Ecosystem (`ellmos-ai`) and Umbrella (`open-bricks`) Shields.io discovery badges.

### Fixed
- Skipped same-page anchor links before URL normalization so `links()` matches the documented `#` filtering behavior.
- Normalized German CLI/help strings and offline test fixtures to use real umlauts instead of ASCII transliterations.
- Fixed regex-based fallback form parsing in `_parse_forms` to correctly look for the `action` and `method` attributes inside the `<form>` opening tag rather than the inner form HTML.
- Added extraction support for `<textarea>` and `<select>` fields in the regex-based fallback form parser.
- Synchronized package version to `0.1.1` across `web_scraper/__init__.py`, `pyproject.toml`, and documentation.

## [0.1.0] - 2026-07-05

### Added
- Initial release of the standalone `web-scraper` module, extracted from BACH system `web_scrape.py`.
- Support for `get`, `links`, `forms`, `headers`, `extract` (Markdown), and `screenshot` (Selenium/Chrome) operations.
- Per-hop Server-Side Request Forgery (SSRF) guard blocking private/loopback/link-local/multicast IP subnets by default.
- Zero-dependency core utilizing standard library `urllib` and `html.parser`, with optional upgrades to `requests`, `beautifulsoup4`, `trafilatura`, and `selenium`.
- 14 offline-only unit tests.
