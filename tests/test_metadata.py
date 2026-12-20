# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
"""Automatisierte Vertragstestsuite (Hygiene, PEP 561/621/639, Data-Gate, CI-Matrix, Sicherheit, SBOM, 18-Punkte-Navigation)."""

import pathlib
import subprocess

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent


def test_gitignore_hygiene_and_datagate_patterns():
    """Prüft .gitignore auf Sync-Konflikte, Locks, Secrets, Caches und Pre-Push-Data-Gate-Muster."""
    gitignore_path = ROOT_DIR / ".gitignore"
    assert gitignore_path.is_file(), ".gitignore muss existieren"
    content = gitignore_path.read_text(encoding="utf-8")
    lines = {line.strip() for line in content.splitlines() if line.strip() and not line.startswith("#")}

    required_patterns = [
        "*-conflict-*",
        "*.sync-conflict-*",
        "*.conflict",
        "*-CONFLIT-*",
        "*.sync-temp-*",
        "*-ASUS-GEI.*",
        "*-WORKSTATION-LG.*",
        "*-IDEAPAD-GEI*",
        "CONFLICT_REVIEW_LOG*",
        "LOCK",
        "LOCK.*",
        "*.lock",
        "LOCK*.txt",
        "LOCK-CACHE*",
        "LOCK.permissions.json",
        ".pytest_cache/",
        ".pytest_temp/",
        ".ruff_cache/",
        "wheelhouse/",
        ".wheel-smoke/",
        "build/",
        "dist/",
        ".env",
        ".env.*",
        ".npmrc",
        "*.key",
        "*.pem",
        "*.db",
        "*.sqlite*",
        "*.bachdb*",
        "*export*.csv",
        "*dump*",
        "inbox_config*",
        "TO-DECIDE-USER*",
        "MARKETING-LOG.txt",
        "data/",
        "data/temp/**",
    ]
    for pattern in required_patterns:
        assert pattern in lines, f".gitignore muss das Muster '{pattern}' enthalten"


def test_forbidden_internal_files_untracked():
    """Stellt sicher, dass MARKETING-LOG.txt und Data-Gate-Dateien nicht im Git-Baum getrackt sind."""
    git_dir = ROOT_DIR / ".git"
    if git_dir.exists():
        proc = subprocess.run(
            ["git", "-C", str(ROOT_DIR), "ls-files"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        tracked = set(proc.stdout.splitlines())
        assert "MARKETING-LOG.txt" not in tracked
        assert not any(name.startswith("TO-DECIDE-USER") for name in tracked)
        assert not any(name.endswith((".db", ".sqlite", ".sqlite3", ".bachdb")) for name in tracked)


def test_pyproject_pep621_pep639_and_cwd_safe_pytest():
    """Prüft pyproject.toml auf PEP 561/621/639, OSV-bereinigte Extras und CWD-sicheres Pytest."""
    pyproject_path = ROOT_DIR / "pyproject.toml"
    assert pyproject_path.is_file(), "pyproject.toml muss existieren"
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))

    build_requires = data.get("build-system", {}).get("requires", [])
    assert any("setuptools>=77" in req for req in build_requires), build_requires

    project = data.get("project", {})
    assert project.get("name") == "web-scraper"
    assert project.get("version") == "0.1.1"
    assert project.get("requires-python") == ">=3.10"
    assert project.get("license") == "MIT"
    assert project.get("license-files") == ["LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.md"]
    assert project.get("dependencies") == []

    urls = project.get("urls", {})
    required_urls = [
        "Homepage",
        "Repository",
        "Documentation",
        "Issues",
        "Changelog",
        "Security",
        "Notice",
        "Third-Party Licenses",
        "Skill Specification",
        "LLM Ready",
        "Parent Organization",
        "Umbrella Ecosystem",
    ]
    for key in required_urls:
        assert key in urls, f"pyproject.toml project.urls muss '{key}' enthalten"
        assert urls[key].startswith("https://github.com/"), f"URL für {key} ungültig: {urls[key]}"
    assert "Marketing Log" not in urls

    classifiers = project.get("classifiers", [])
    assert "Operating System :: OS Independent" in classifiers
    assert "Programming Language :: Python :: 3.10" in classifiers
    assert "Programming Language :: Python :: 3.13" in classifiers
    assert "Typing :: Typed" in classifiers
    assert not any(c.startswith("License ::") for c in classifiers), "PEP 639 verbietet License-Classifier neben license='MIT'"

    opt = project.get("optional-dependencies", {})
    assert "requests>=2.33.0" in opt.get("http", [])
    assert "trafilatura>=1.8.0" in opt.get("extract", [])
    assert "selenium>=4.14.0" in opt.get("screenshot", [])

    pkg_data = data.get("tool", {}).get("setuptools", {}).get("package-data", {})
    assert "py.typed" in pkg_data.get("web_scraper", [])
    assert (ROOT_DIR / "web_scraper" / "py.typed").is_file()

    keywords = project.get("keywords", [])
    assert len(keywords) == 20, f"keywords muss genau 20 gesättigte Begriffe enthalten, erhalten: {len(keywords)}"
    for kw in ["web-scraping", "scraper", "zero-dependencies", "ssrf-protection", "zero-egress", "fail-closed"]:
        assert kw in keywords, f"Keyword '{kw}' fehlt in pyproject.toml"

    pytest_cfg = data.get("tool", {}).get("pytest", {}).get("ini_options", {})
    assert pytest_cfg.get("testpaths") == ["tests"]
    assert "." in pytest_cfg.get("pythonpath", [])
    addopts = pytest_cfg.get("addopts", "")
    assert "--basetemp" not in addopts, "Relatives --basetemp in addopts ist verboten (CWD-Gefahr)"
    assert "--strict-markers" in addopts
    assert "--strict-config" in addopts
    assert (ROOT_DIR / "conftest.py").is_file()


def test_version_and_p022_skill_parity():
    """Stellt sicher, dass __version__, pyproject.toml, CHANGELOG, SKILL.md und llms.txt synchron sind."""
    import web_scraper

    assert web_scraper.__version__ == "0.1.1"

    pyproject_data = tomllib.loads((ROOT_DIR / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject_data["project"]["version"] == web_scraper.__version__

    changelog_text = (ROOT_DIR / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## [{web_scraper.__version__}] - 2026-09-10" in changelog_text
    assert "2026-12-20" in changelog_text

    llms_text = (ROOT_DIR / "llms.txt").read_text(encoding="utf-8")
    assert f"Version: {web_scraper.__version__}" in llms_text
    assert "Last-checked: 2026-12-20" in llms_text
    assert "MARKETING-LOG.txt" not in llms_text

    skill_path = ROOT_DIR / "SKILL.md"
    assert skill_path.is_file(), "SKILL.md (Policy P-022) muss existieren"
    skill_text = skill_path.read_text(encoding="utf-8")
    assert "name: web-scraper" in skill_text
    assert f"version: {web_scraper.__version__}" in skill_text
    assert "visibility: public" in skill_text


def test_ci_matrix_and_dependabot_definitions():
    """Prüft .github/workflows/tests.yml und .github/dependabot.yml auf Least-Privilege und Supply-Chain-Abdeckung."""
    ci_path = ROOT_DIR / ".github" / "workflows" / "tests.yml"
    assert ci_path.is_file(), "tests.yml CI-Workflow muss existieren"
    content = ci_path.read_text(encoding="utf-8")

    assert "contents: read" in content
    assert "cancel-in-progress: true" in content
    for v in ["3.10", "3.11", "3.12", "3.13"]:
        assert f'"{v}"' in content or f"'{v}'" in content, f"Python-Version {v} fehlt in CI-Matrix"
    assert "windows-latest" in content
    assert "ruff check" in content
    assert "python -m compileall -q ." in content
    assert "web_scraper/py.typed" in content
    assert "pytest" in content

    dep_path = ROOT_DIR / ".github" / "dependabot.yml"
    assert dep_path.is_file(), ".github/dependabot.yml muss existieren"
    dep_text = dep_path.read_text(encoding="utf-8")
    assert 'package-ecosystem: "pip"' in dep_text
    assert 'package-ecosystem: "github-actions"' in dep_text


def test_stale_workflow_definition():
    """Prüft .github/workflows/stale.yml versionsunabhängig auf Standardvorgaben."""
    stale_path = ROOT_DIR / ".github" / "workflows" / "stale.yml"
    assert stale_path.is_file(), "stale.yml muss existieren"
    content = stale_path.read_text(encoding="utf-8")
    assert "actions/stale@v" in content
    assert "days-before-stale: 30" in content
    assert "days-before-close: 7" in content


def test_security_policy_slas_and_contacts():
    """Prüft SECURITY.md auf zweisprachige SLAs (48h / 5d / 30d), Versionstabelle und Kontakte."""
    sec_path = ROOT_DIR / "SECURITY.md"
    assert sec_path.is_file(), "SECURITY.md muss existieren"
    content = sec_path.read_text(encoding="utf-8")

    assert "48 hours" in content and "48 Stunden" in content
    assert "5 business days" in content and "5 Werktagen" in content
    assert "30 calendar days" in content and "30 Kalendertagen" in content
    assert content.count("https://github.com/open201miles/web-scraper/security/advisories/new") == 2
    assert content.count("issues/new?title=Security%20contact%20request") == 2
    for rel in ("SECURITY.md", "README.md", "README_de.md"):
        text = (ROOT_DIR / rel).read_text(encoding="utf-8")
        for domain in ("@ellmos.ai", "@open-bricks.org", "@lukasgeiger.com"):
            assert domain not in text, f"Undeliverable {domain} contact in {rel}"
    assert "0.1.x" in content
    assert "SSRF" in content
    assert "§ 521 BGB" in content


def test_cli_executable_and_main_entrypoint():
    """Prüft __main__.py und den CLI-Einstiegspunkt."""
    main_py = ROOT_DIR / "web_scraper" / "__main__.py"
    assert main_py.is_file(), "web_scraper/__main__.py muss existieren"

    from web_scraper.core import WebScraper, extract, forms, get, headers, links, main, screenshot

    assert callable(main)
    assert callable(WebScraper)
    assert callable(get)
    assert callable(links)
    assert callable(forms)
    assert callable(headers)
    assert callable(extract)
    assert callable(screenshot)


def test_notice_attribution_file():
    """Prüft die kanonische root NOTICE-Datei auf Urheberangaben und Invarianten."""
    notice_path = ROOT_DIR / "NOTICE"
    assert notice_path.is_file(), "NOTICE-Datei muss im Root existieren"
    content = notice_path.read_text(encoding="utf-8")
    assert "web-scraper" in content
    assert "Lukas Geiger" in content
    assert "ellmos-ai" in content
    assert "open-bricks" in content
    assert "BACH" in content
    assert "INV-LOCAL-01" in content
    assert "INV-SLA-10" in content
    assert "§ 521 BGB" in content


def test_sbom_third_party_licenses():
    """Prüft THIRD_PARTY_LICENSES.md auf Level 1 SBOM, Re-Audit 2026-12-20 und Invarianten."""
    sbom_path = ROOT_DIR / "THIRD_PARTY_LICENSES.md"
    assert sbom_path.is_file(), "THIRD_PARTY_LICENSES.md muss existieren"
    content = sbom_path.read_text(encoding="utf-8")
    assert "SPDX-License-Identifier" in content
    assert "2026-12-20" in content
    assert "30-calendar-day" in content
    assert "trafilatura" in content and ">=1.8.0" in content
    assert "requests" in content and ">=2.33.0" in content
    assert "selenium" in content and ">=4.14.0" in content
    assert "INV-LOCAL-01" in content
    assert "INV-SLA-10" in content
    assert "RunAsInvoker" in content
    assert "Zero-Copyleft" in content
    assert "§ 521 BGB" in content


def test_readme_bilingual_navigation_parity_18_points():
    """Prüft README.md und README_de.md auf vollständige 18-Punkte-Navigationsparität."""
    readme_en = (ROOT_DIR / "README.md").read_text(encoding="utf-8")
    readme_de = (ROOT_DIR / "README_de.md").read_text(encoding="utf-8")

    for num in range(1, 19):
        anchor = f'id="sec-{num:02d}"'
        assert anchor in readme_en, f"Anchor {anchor} fehlt in README.md"
        assert anchor in readme_de, f"Anchor {anchor} fehlt in README_de.md"

    for readme in [readme_en, readme_de]:
        assert "[English](README.md)" in readme
        assert "[Deutsch](README_de.md)" in readme
        assert "https://github.com/ellmos-ai" in readme
        assert "https://github.com/open-bricks" in readme
        assert "actions/workflows/tests.yml/badge.svg" in readme
        assert "astral-sh/ruff" in readme
        assert "llms.txt" in readme
        assert "NOTICE" in readme
        assert "THIRD_PARTY_LICENSES.md" in readme
        assert "[PERSONA-01]" in readme
        assert "[PERSONA-02]" in readme
        assert "[PERSONA-03]" in readme
        assert "[PERSONA-04]" in readme
        assert "§ 521 BGB" in readme


def test_mermaid_diagrams_syntax_and_guards():
    """Prüft README.md und README_de.md auf Flowchart und SequenceDiagram ohne unquotierte Semikolons."""
    readme_en = (ROOT_DIR / "README.md").read_text(encoding="utf-8")
    readme_de = (ROOT_DIR / "README_de.md").read_text(encoding="utf-8")

    for readme in [readme_en, readme_de]:
        assert "flowchart TD" in readme
        assert "sequenceDiagram" in readme
        assert "autonumber" in readme
        lines = readme.splitlines()
        in_sequence = False
        for line in lines:
            if "sequenceDiagram" in line:
                in_sequence = True
            elif in_sequence and line.startswith("```"):
                in_sequence = False
            elif in_sequence:
                assert ";" not in line, f"Semikolon im sequenceDiagram nicht erlaubt: {line}"
