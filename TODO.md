# Pre-Release TODO: web-scraper

**Audit Date:** 2026-07-05 (Initial Release Gate) / **Last Security & Dependency Audit:** 2026-12-20
**Auditor:** Claude (claude-code) / Gemini 4 Carbon (High)
**Target Repo:** `open201miles/web-scraper`
**Last Care Check:** 2026-07-17 (Codex/GPT) — Same-page anchor filtering in `links()` fixed and regression-tested.

Erledigte Aufgaben gehören nach `DONE.md`.

## Offen (nach Release)

- [ ] Per-Hop-SSRF-Fix nach BACH `web_scrape.py` zurückportieren (BACH-Task 1139)
- [ ] Mehrsprachige CLI-/Fehlermeldungen (DE/EN/ZH/JA/ES/RU) — projektweites Ziel
- [ ] Optional: `robots.txt`-Beachtung als Opt-in-Flag
- [ ] Optional: einfaches Rate-Limiting / Retry-Backoff
- [ ] Release-Tag für den aktuellen Stand setzen (z. B. `v0.1.2` auf 3078116, der Commit mit
      `max_redirects`). BACH pinnt dieses Modul per vollem SHA, weil es
      hier keinen Tag gibt; mit Tag kann der Eintrag auf die lesbarere Form wie `accounts-core@v0.1.1`
      umgestellt werden. Angeregt im Zweitmodell-Review zu ellmos-ai/bach#42.

## AI Security & Dependency Audit (2026-12-20)

- [x] SSRF-Guard-Härtung für CGNAT (`100.64.0.0/10`), FQDN-Trailing-Dots (`localhost.`), `*.localhost`, IPv6-Übergangstunnel (6to4, Teredo, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, ISATAP, Zone-IDs), URL-Userinfo, Port-0-Desync und IPv6-`Host`-Header
- [x] Headless-Browser-Härtung (`screenshot`): Chromium-Sandbox per Default aktiv (`browser_sandbox=True`), `--host-resolver-rules`-Pinning, `driver.current_url`-Nachprüfung und Symlink-/Junction-Ausgabeschutz
- [x] Konstruktor-, Stream-Read- (`max_bytes > 0`), Charset-Fallback- und `links()`-Scheme-Härtung (`CWE-20`, `CWE-79`, `CWE-248`, `CWE-400`, `CWE-704`)
- [x] Supply-Chain-, Packaging- & Data-Gate-Härtung: OSV-/Lizenz-Mindestversionen (`requests>=2.33.0`, `trafilatura>=1.8.0` `Apache-2.0`, `selenium>=4.14.0`, `setuptools>=77.0.3`), PEP 561 `py.typed`, `.github/dependabot.yml`, Least-Privilege-CI, CWD-sicheres `conftest.py` (ohne relatives `--basetemp`), `SKILL.md` und Enttracking von `MARKETING-LOG.txt`

## Bekannte Grenzen

- Screenshot braucht `selenium` + Chrome/Chromedriver (Extra `[screenshot]`).
- Ohne Extras nutzt der Kern nur stdlib (http.client/urllib + Regex) — Extraktion ist dann gröber.
- SSRF-Schutz ist per Default an; interne Ziele nur mit `--allow-private`.

## STATUS

| Category | Status | Notes |
|----------|--------|-------|
| Secrets | :green_circle: | keine Secrets in tracked files |
| Private Data (PII) | :green_circle: | nur Autorname in LICENSE/pyproject |
| .gitignore | :green_circle: | minimum entries + Pre-Push Data-Gate vorhanden |
| Language (English) | :green_circle: | README.md EN (primär), README_de zusätzlich |
| BACH Internals | :green_circle: | nur Provenance-Verweis, keine internen Dokumente |
| Database Files | :green_circle: | keine |
| README.md | :green_circle: | vorhanden, Englisch |
| LICENSE | :green_circle: | MIT |
| **Overall** | **READY** | |

**Gate Check Exit Code:** `0` (siehe `RELEASE_GATE.md`)
