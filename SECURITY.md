# Security Policy / Sicherheitsrichtlinie

## Supported Versions / Unterstützte Versionen

| Version | Supported / Unterstützt | Status |
| ------- |:-----------------------:| ------ |
| 0.1.x   | :white_check_mark:      | Active support (current) |
| < 0.1.0 | :x:                     | End-of-Life |

---

## English Security Policy

### Core Security Principles & Invariants

`web-scraper` is a standalone, lightweight web extraction engine and browser control utility (extracted from the BACH system). Because it executes network requests against external web endpoints, strict defense-in-depth safeguards are enforced:

1. **SSRF Guard, Tunnel Unwrapping & DNS-Pinning:**
   - Outbound requests to private, loopback, link-local, shared/CGNAT (`100.64.0.0/10`), multicast, reserved, and non-global IP ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`), cloud metadata endpoints (`metadata.google.internal`, `metadata.azure.internal`, `instance-data`), FQDN trailing-dot variants (`localhost.`), `*.localhost` subdomains, and IPv6 transition tunnels (IPv4-mapped, 6to4, Teredo, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, ISATAP, scoped Zone-IDs) are blocked fail-closed via `BlockedTargetError`.
   - **DNS-Pinning & Hop Verification:** Sockets bind directly to the pre-validated IP address (with peer-address verification) and every redirect hop is independently re-resolved and re-validated before following, preventing DNS rebinding (TOCTOU) and redirect pivot attacks.
   - Private endpoints can only be accessed by explicitly passing strict boolean `allow_private=True` or `--allow-private`.

2. **Scheme, URL & Header Hygiene:**
   - Only `http` and `https` schemes are permitted. Dangerous schemes (`file://`, `ftp://`, `gopher://`, `javascript:`, `vbscript:`, `data:`), embedded URL credentials (`user:pass@host`), out-of-range ports (`0` or `>65535`), and ASCII control/CRLF characters are rejected immediately. Extracted page links (`links()`) are normalized and filtered strictly to `http`/`https`.

3. **Bounded Resources & Browser Sandbox Defense:**
   - **Response Size Cap:** Positive integer `max_bytes` (default `5_000_000` bytes) prevents memory exhaustion and unbounded stream reads.
   - **Bounded Redirects & Timeouts:** Redirect chains (`max_redirects=10`) and finite positive timeouts (`timeout=20` seconds) prevent hanging workers.
   - **Headless Browser Hardening (`screenshot`):** Keeps Chromium's renderer sandbox enabled by default (`browser_sandbox=True`), pins host resolution via `--host-resolver-rules`, re-validates `driver.current_url` before saving any pixels, and rejects symlink/NTFS-junction output paths.

4. **Zero Credential Persistence:**
   - The module does not store, persist, or leak authentication tokens, API keys, or private session cookies.

### Reporting a Vulnerability

If you discover a security vulnerability or bypass in `web-scraper`, please report it privately:

1. **GitHub Security Advisory (Preferred):** Open a private report at [open201miles/web-scraper Security Advisories](https://github.com/open201miles/web-scraper/security/advisories/new) (GitHub Private Vulnerability Reporting is enabled).
2. **Fallback if the advisory form is unavailable:** Open a [detail-free security contact request](https://github.com/open201miles/web-scraper/issues/new?title=Security%20contact%20request) that contains only the words "Security contact request" — no vulnerability details, logs, paths, or data. A maintainer will then arrange a private channel. There is currently no monitored security mailbox; please do not report by e-mail.

**Response targets (`INV-SLA-10`, best effort, not a contractual SLA):**
- **Acknowledgment:** Within 48 hours.
- **Triage & Status Assessment:** Within 5 business days.
- **Remediation Target:** Within 30 calendar days for confirmed security vulnerabilities, verified by automated regression tests.

Please do not disclose vulnerability details publicly in issues or pull requests.

---

## Deutsche Sicherheitsrichtlinie (German)

### Sicherheits- und Schutzgrundsätze

`web-scraper` ist ein schlankes, eigenständiges Werkzeug zur Webseiten-Extraktion und Browsersteuerung (portiert aus dem BACH-System). Da das Modul ausgehende Netzwerkanfragen ausführt, gelten strikte Sicherheitsvorkehrungen:

1. **SSRF-Schutz, IPv6-Tunnel-Prüfung & DNS-Pinning:**
   - Anfragen an private, Loopback-, Link-Local-, CGNAT- (`100.64.0.0/10`), Multicast-, reservierte oder nicht-globale Adressbereiche (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`), Cloud-Metadaten-Hosts (`metadata.google.internal`, `metadata.azure.internal`, `instance-data`), FQDN-Punktvarianten (`localhost.`), `*.localhost`-Subdomains sowie IPv6-Übergangstunnel (IPv4-mapped, 6to4, Teredo, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, ISATAP, Zone-IDs) werden standardmäßig fail-closed via `BlockedTargetError` blockiert.
   - **DNS-Pinning & Hop-Validierung:** Verbindungen werden direkt an die vorab geprüfte IP gebunden (inkl. Peer-Prüfung), und jeder einzelne Weiterleitungs-Hop (Redirect) wird vor dem Folgen neu aufgelöst und validiert.
   - Private Ziele können nur durch explizite Übergabe des strikten Booleans `allow_private=True` bzw. `--allow-private` angesprochen werden.

2. **Protokoll-, URL- & Header-Hygiene:**
   - Ausschließlich `http` und `https` sind zugelassen. Gefährliche Schemata (`file://`, `ftp://`, `gopher://`, `javascript:`, `vbscript:`, `data:`), eingebettete URL-Zugangsdaten (`user:pass@host`), ungültige Ports (`0` oder `>65535`) sowie Steuer-/CRLF-Zeichen werden sofort abgewiesen. Extrahierte Seitenlinks (`links()`) lassen ausschließlich `http`/`https`-Ziele zu.

3. **Ressourcenbegrenzung & Browser-Sandbox:**
   - **Antwortgrößenbegrenzung:** Strikt positives `max_bytes` (Standard `5_000_000` Bytes) verhindert unbegrenzte Stream-Reads und Speichererschöpfung.
   - **Weiterleitungs- & Timeout-Grenzen:** Weiterleitungsketten (`max_redirects=10`) und endliche positive Timeouts (`timeout=20` Sekunden) verhindern blockierte Prozesse.
   - **Headless-Browser-Härtung (`screenshot`):** Lässt die Chromium-Renderer-Sandbox standardmäßig aktiv (`browser_sandbox=True`), pinnt die Namensauflösung via `--host-resolver-rules`, prüft `driver.current_url` vor dem Speichern erneut gegen das SSRF-Gate und weist Symlinks/NTFS-Junctions im Ausgabepfad ab.

4. **Keine Speicherung von Zugangsdaten:**
   - Das Modul speichert, überträgt oder persistiert keine Benutzer-Credentials, Tokens oder Sitzungsschlüssel.

### Sicherheitslücke melden

Wenn Sie eine Sicherheitslücke oder Schwachstelle in `web-scraper` entdecken, melden Sie diese bitte vertraulich:

1. **GitHub Security Advisory (Bevorzugt):** Erstellen Sie einen privaten Bericht unter [open201miles/web-scraper Security Advisories](https://github.com/open201miles/web-scraper/security/advisories/new) (GitHub Private Vulnerability Reporting ist aktiviert).
2. **Ausweichweg, falls das Meldeformular nicht erreichbar ist:** Eine [detailfreie Sicherheitskontakt-Anfrage](https://github.com/open201miles/web-scraper/issues/new?title=Security%20contact%20request) eröffnen, die nur die Worte „Security contact request“ enthält — keine Schwachstellendetails, Logs, Pfade oder Daten. Ein Maintainer vereinbart dann einen vertraulichen Kanal. Derzeit gibt es kein überwachtes Postfach für Sicherheitsmeldungen; bitte nicht per E-Mail melden.

**Reaktionsziele (`INV-SLA-10`, Best Effort, keine vertragliche SLA):**
- **Eingangsbestätigung:** Innerhalb von 48 Stunden.
- **Ersteinschätzung & Triage:** Innerhalb von 5 Werktagen.
- **Behebungsziel:** Innerhalb von 30 Kalendertagen für bestätigte Sicherheitslücken, abgesichert durch automatisierte Regressionstests.

---

## Gesetzlicher Hinweis / Statutory Legal Notice (§ 521 BGB)

Die Bereitstellung dieser Open-Source-Software erfolgt unentgeltlich. Die Haftung ist nach deutschem Recht gemäß § 521 BGB (Schenkungs- und Gefälligkeitsrecht) auf Vorsatz und grobe Fahrlässigkeit beschränkt.

This open-source software is provided free of charge. Under German statutory law (§ 521 BGB), liability is limited to intent and gross negligence.
