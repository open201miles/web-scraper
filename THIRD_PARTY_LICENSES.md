# Third-Party Software & Licenses (SBOM)

- **Repository:** `open201miles/web-scraper`
- **Product:** web-scraper — Standalone SSRF-Guarded Web Scraper & Headless Content Extractor
- **Release Version:** 0.1.1
- **Last Re-Audit:** 2026-12-20 (AI Security & Dependency Audit — OSV & PyPI License Verification)
- **Author / Maintainer:** Lukas Geiger / ellmos-ai / open-bricks
- **Primary License:** MIT License ([LICENSE](LICENSE))
- **SPDX-License-Identifier:** MIT

---

## 1. Overview & Architectural Isolation

`web-scraper` is engineered as a local-first, lightweight web scraper and content extraction utility tailored for autonomous AI agents, developer tooling, and automated workflows.

By design, the core execution engine runs with **zero required external dependencies**, relying exclusively on the Python standard library. Optional extensions enhance extraction fidelity and enable screenshot capture, using only permissively licensed packages with verified non-vulnerable version floors.

### 1.1 Invariant Guarantees (INV-LOCAL-01 through INV-SLA-10)

| Invariant | Category | Description | Status |
|---|---|---|---|
| **INV-LOCAL-01** | Zero External Dependencies | Core operations (`get`, `links`, `forms`, `headers`, `extract`) run 100% on Python Standard Library (`http.client`, `urllib`, `html.parser`, `ipaddress`, `socket`, `re`). | **PASS** |
| **INV-LOCAL-02** | Fail-Closed SSRF Guard | All target hosts are resolved and validated against loopback (`127.0.0.0/8`, `::1`), private RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), multicast, reserved subnets, FQDN-dot/`*.localhost`, cloud metadata hosts, and IPv6 transition tunnels (mapped, 6to4, Teredo, NAT64, ISATAP, Zone-IDs) before socket connection. | **PASS** |
| **INV-LOCAL-03** | Hop-by-Hop Redirect & DNS-Pinning Guard | Sockets connect directly to the validated IP and every HTTP redirect hop (and Selenium `current_url`) is re-evaluated through the SSRF resolver gate up to `max_redirects`. | **PASS** |
| **INV-LOCAL-04** | Body Cap & Resource Bounds | Response payloads are capped at a strict positive byte limit (`max_bytes`, default 5 MB) and finite positive timeouts (`timeout`, default 20s) to prevent memory exhaustion and DoS. | **PASS** |
| **INV-LOCAL-05** | Headless Content Cascade | Content extraction gracefully falls back through a 3-tier cascade: Trafilatura -> BeautifulSoup4 -> Regex, guaranteeing usable output across environments. | **PASS** |
| **INV-LOCAL-06** | Zero-Egress Air-Gapped Operation | Zero background telemetry, analytics tracking, license checks, or third-party phone-home calls. The only network egress is directed to user-specified target URLs. | **PASS** |
| **INV-LOCAL-07** | Least-Privilege Execution & Sandbox | Runs entirely in standard unprivileged user mode (`RunAsInvoker`) with Chromium renderer sandboxing enabled by default (`browser_sandbox=True`) and symlink-guarded output paths. | **PASS** |
| **INV-LOCAL-08** | Level 1 SBOM & Zero-Copyleft Isolation | 100% permissive open-source licensing (MIT, Apache-2.0, PSF-2.0) enforced via `trafilatura>=1.8.0` floor. Zero copyleft contamination (GPL, AGPL, LGPL). | **PASS** |
| **INV-LOCAL-09** | Statutory Disclaimer | German statutory disclaimer under § 521 BGB (Gefälligkeitsrecht) limiting liability for free software to intent and gross negligence. | **PASS** |
| **INV-SLA-10** | Security Response & 30-Day Remediation Target | Vulnerability disclosures acknowledged within 48 hours, triaged within 5 business days, with a 30-calendar-day remediation target for confirmed security issues. | **PASS** |

### 1.2 Unprivileged RunAsInvoker Non-Elevation Certification

`web-scraper` is certified to operate strictly under unprivileged user execution (`RunAsInvoker`):
- Does not request or require Windows UAC elevation or Linux/macOS root/sudo rights.
- Does not install system-wide services, drivers, or scheduled kernel tasks.
- Confines all disk writes exclusively to symlink-checked caller-designated output paths (e.g., screenshot targets) or user-local `~/.web-scraper` (`0700`).

---

## 2. Runtime Dependencies (Level 1 SBOM)

### Core Runtime (Standard Library Only)

When installed without optional extras (`pip install .`), `web-scraper` requires **zero external third-party packages**:

| Component | Standard / Module | License | SPDX Identifier | Functionality |
|---|---|---|---|---|
| Python Standard Library | `>=3.10` | Python Software Foundation | `PSF-2.0` | Core pinned HTTP/HTTPS networking (`http.client`, `ssl`, `urllib`), IP/tunnel validation (`ipaddress`, `socket`), codecs, regex (`re`), CLI (`argparse`) |

### Optional Runtime Upgrades

Users may install optional extras for enhanced parsing, HTTP pooling, advanced Markdown extraction, or headless browser screenshot capture. Version floors are pinned above historical OSV advisories (`GHSA-gc5v-m9x4-r6x2`, `GHSA-9hjg-9r4m-mvj7`, `GHSA-9wx4-h78v-vm56`, `GHSA-j8r2-6x86-q33q`, `PYSEC-2023-206`) and pre-1.8.0 GPLv3 `trafilatura` releases:

| Package | Version Range | License | SPDX Identifier | Profile / Extra | Usage / Functionality |
|---|---|---|---|---|---|
| **requests** | `>=2.33.0` | Apache License 2.0 | `Apache-2.0` | `http`, `all` | Optional HTTP client helper (`0` open OSV advisories at `>=2.33.0`) |
| **beautifulsoup4** | `>=4.12.0` | MIT License | `MIT` | `parse`, `extract`, `all` | Robust DOM navigation and resilient link/form parsing (`0` OSV advisories) |
| **trafilatura** | `>=1.8.0` | Apache License 2.0 | `Apache-2.0` | `extract`, `all` | Main-text web content extraction to Markdown (`Apache-2.0` from `1.8.0+`, `0` OSV advisories) |
| **selenium** | `>=4.14.0` | Apache License 2.0 | `Apache-2.0` | `screenshot`, `all` | Sandboxed headless WebDriver automation for PNG screenshots (`0` open OSV advisories at `>=4.14.0`) |

---

## 3. Build, Development & Testing Dependencies

| Package | Version Range | License | SPDX Identifier | Purpose |
|---|---|---|---|---|
| **setuptools** | `>=77.0.3` | MIT License | `MIT` | PEP 621 / PEP 639 (`license-files`) wheel & sdist build backend |
| **build** | `>=1.2.0` (CI) | MIT License | `MIT` | Isolated package artifact builder in GitHub Actions CI |
| **pytest** | `>=7.0` | MIT License | `MIT` | Offline automated unit, security, and contract test suite |
| **ruff** | `>=0.4.0` | MIT | `MIT` | Fast Python linter and style verifier |
| **tomli** | `>=2.0` (`python_version < '3.11'`) | MIT License | `MIT` | TOML parser backport for Python 3.10 metadata contract tests |

---

## 4. Zero-Copyleft Contagion Guarantee

1. **User Freedom & Data Autonomy:** Any web content, extracted Markdown, links, forms, or screenshots retrieved using `web-scraper` remain the sole property and responsibility of the operator. `web-scraper` asserts **zero copyleft claim or licensing obligations** over fetched content or derivative outputs.
2. **Permissive Isolation:** All direct and optional dependencies at the declared version floors use exclusively MIT, Apache-2.0, or PSF-2.0 licenses. There is zero viral copyleft contamination affecting downstream proprietary or commercial applications.

---

## 5. Statutory Legal Notice (§ 521 BGB)

Die Bereitstellung dieser Software erfolgt unentgeltlich. Nach deutschem Recht gemäß § 521 BGB (Schenkungs- und Gefälligkeitsrecht) ist die Haftung des Anbieters auf Vorsatz und grobe Fahrlässigkeit beschränkt. Für Mangelfolgeschäden oder leichte Fahrlässigkeit besteht keine Haftung.
