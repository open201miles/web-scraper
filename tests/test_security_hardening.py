# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
"""Adversarielle Sicherheits- und Grenzwerttests (SSRF-Tunnel, IDNA, CGNAT, Browser-Sandbox, Symlinks, FD-Hygiene)."""

from __future__ import annotations

import ast
import email.message
import io
import ipaddress
import pathlib
import sys
import types

import pytest

from web_scraper import links as module_links
from web_scraper.core import (
    BlockedTargetError,
    FetchError,
    Response,
    WebScraper,
    _address_block_reason,
    _guard_target,
    _is_blocked_ip,
    main,
)

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_RFC1918_NET = ipaddress.IPv4Network("10.0.0.0/8")


# ---------------------------------------------------------------------------
# 1. CGNAT / Tailscale, Site-Local & IPv6-Tunnel-Entpackung (CWE-918)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "blocked_ip,expected_fragment",
    [
        # RFC 6598 Shared / CGNAT (100.64.0.0/10: untere Grenze, synthetische Mitte, obere Grenze)
        (str(_CGNAT_NET[1]), "CGNAT"),
        (str(_CGNAT_NET[65536]), "CGNAT"),
        (str(_CGNAT_NET[-2]), "CGNAT"),
        # RFC 3879 IPv6 Site-Local (fec0::/10, in Python ipaddress is_global==True!)
        ("fec0::1", "site-local"),
        ("fec0:0:0:ffff::1", "site-local"),
        # RFC 7343 ORCHIDv2 (2001:20::/28) & RFC 7526 6to4 Relay Anycast (192.88.99.0/24)
        ("2001:20::1", "reserved"),
        ("192.88.99.1", "reserved"),
        # RFC 6052 Well-Known NAT64 (64:ff9b::/96) mit eingebetteten internen IPv4-Zielen
        ("64:ff9b::7f00:1", "loopback"),
        ("64:ff9b::a00:1", "private"),
        ("64:ff9b::a9fe:a9fe", "link-local"),
        ("64:ff9b::6440:1", "CGNAT"),
        ("64:ff9b::0808:0808", "NAT64"),
        # RFC 8215 Local-Use NAT64 (64:ff9b:1::/48) -- selbst mit 8.8.8.8 im Suffix blockiert
        ("64:ff9b:1::808:808", "NAT64"),
        # 6to4 (2002::/16) mit eingebettetem Loopback (127.0.0.1) bzw. RFC-1918 (10.0.0.0/8)
        ("2002:7f00:0001::1", "loopback"),
        ("2002:0a00:0001::1", "private"),
        # Teredo (2001:0000::/32)
        ("2001:0000:4136:e378:8000:63bf:f7f7:f7f7", "private"),
        # RFC 5214 ISATAP (eingebettetes 127.0.0.1 unter globalem IPv6-Präfix)
        ("2606:4700::5efe:7f00:1", "loopback"),
        ("2606:4700::200:5efe:a00:1", "private"),
        # Veraltete IPv4-kompatible IPv6-Adressen
        ("::127.0.0.1", "loopback"),
        (f"::{_RFC1918_NET[1]}", "private"),
        # IPv6 Zone-IDs
        ("fe80::1%eth0", "Zone-ID"),
        ("[2606:4700:4700::1111%eth0]", "Zone-ID"),
    ],
)
def test_ssrf_blocks_cgnat_sitelocal_nat64_6to4_teredo_isatap_and_zone_ids(
    blocked_ip: str, expected_fragment: str
):
    reason = _address_block_reason(blocked_ip)
    assert reason is not None, f"{blocked_ip} hätte blockiert werden müssen"
    assert expected_fragment.lower() in reason.lower(), reason


def test_ssrf_allows_boundaries_outside_cgnat_and_public_ipv6():
    assert not _is_blocked_ip("100.63.255.254")
    assert not _is_blocked_ip("100.128.0.1")
    assert not _is_blocked_ip("2606:4700:4700::1111")
    host, ips = _guard_target("https://[2606:4700:4700::1111]:8443/api", allow_private=False)
    assert host == "2606:4700:4700::1111"
    assert ips == ["2606:4700:4700::1111"]


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://localhost./admin",
        "http://localhost.../admin",
        "http://sub.localhost/",
        "http://deep.sub.localhost.:8080/health",
        # Unicode-NFKC/IDNA-Verschleierung von localhost & metadata.google.internal
        "http://\u24db\u24de\u24d2\u24d0\u24db\u24d7\u24de\u24e2\u24e3/admin",
        "http://metadata\u3002google\u3002internal/computeMetadata/v1/",
        "http://\uff11\uff12\uff17.\uff10.\uff10.\uff11/",
        "http://metadata.google.internal./computeMetadata/v1/",
        "http://metadata.azure.internal/metadata/instance",
        "http://instance-data.ec2.internal./latest/meta-data/",
        "http://[fec0::1]/",
        "http://[2001:20::1]/",
        "http://192.88.99.1/",
        "http://[64:ff9b::7f00:1]/",
        "http://[2606:4700::5efe:7f00:1]/",
        "http://[fe80::1%25eth0]/",
        f"http://{_CGNAT_NET[65536]}:8080/",
        # Komma-/Wildcard-Hostnamen (verhindert Chromium --host-resolver-rules-Injection)
        "http://foo,bar.evil.test/",
        "http://*.evil.test/",
    ],
)
def test_guard_blocks_fqdn_idna_homoglyphs_tunnels_and_rule_injection(bad_url: str):
    with pytest.raises(BlockedTargetError):
        _guard_target(bad_url, allow_private=False)


def test_guard_canonicalizes_valid_idn_to_ascii_punycode(monkeypatch):
    monkeypatch.setattr(
        "web_scraper.core.socket.getaddrinfo",
        lambda host, *_a, **_k: (
            [(2, 1, 6, "", ("93.184.216.34", 0))] if host == "xn--mnchen-3ya.de" else []
        ),
    )
    host, ips = _guard_target("https://münchen.de/Größe", allow_private=False)
    assert host == "xn--mnchen-3ya.de"
    assert ips == ["93.184.216.34"]


# ---------------------------------------------------------------------------
# 2. URL-Userinfo, Malformed Brackets, Port-0 & CRLF/Control-Character-Schutz
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "malformed_url",
    [
        "",
        "http://[::1/",
        "http://[not-ipv6]/",
        "http://user:secret@8.8.8.8/",
        "http://admin@example.com/",
        "http://8.8.8.8:0/",
        "http://8.8.8.8:65536/",
        "http://8.8.8.8:notaport/",
        "http://8.8.8.8/path HTTP/1.1\r\nX-Injected: 1",
        "http://8.8.8.8/path\n evil",
        "http://8.8.8.8/path\x00null",
        "http://./",
        "http://a..b.example/",
    ],
)
def test_guard_rejects_userinfo_malformed_brackets_invalid_ports_and_control_chars(malformed_url: str):
    with pytest.raises(BlockedTargetError):
        _guard_target(malformed_url, allow_private=False)


def test_guard_rejects_non_bool_allow_private():
    with pytest.raises(TypeError):
        _guard_target("http://127.0.0.1/", allow_private="false")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 3. Konstruktor-Typen, Bounds & Unbounded-Read-Schutz (CWE-400 / CWE-704)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "kwargs,exc_cls",
    [
        ({"allow_private": "false"}, TypeError),
        ({"allow_private": 1}, TypeError),
        ({"verify_ssl": "false"}, TypeError),
        ({"verify_ssl": 0}, TypeError),
        ({"browser_sandbox": "true"}, TypeError),
        ({"timeout": True}, TypeError),
        ({"timeout": "15"}, TypeError),
        ({"timeout": 0}, ValueError),
        ({"timeout": -5}, ValueError),
        ({"timeout": float("nan")}, ValueError),
        ({"timeout": float("inf")}, ValueError),
        ({"max_bytes": True}, TypeError),
        ({"max_bytes": -2}, ValueError),  # verhinderter resp.read(-1)-DoS
        ({"max_bytes": 0}, ValueError),
        ({"max_redirects": True}, TypeError),
        ({"max_redirects": -1}, ValueError),
        ({"user_agent": "Bot\r\nX-Header: injected"}, ValueError),
        ({"user_agent": "Bot\x00Null"}, ValueError),
    ],
)
def test_webscraper_init_rejects_unsafe_types_and_bounds(kwargs: dict, exc_cls: type[Exception]):
    with pytest.raises(exc_cls):
        WebScraper(**kwargs)


# ---------------------------------------------------------------------------
# 4. IPv6/IDN Host-Header, IRI-Encoding, Response-Close & Redirect-Schutz
# ---------------------------------------------------------------------------

def test_fetch_from_ip_formats_ipv6_host_encodes_iri_and_closes_response(monkeypatch):
    sent_requests: list[tuple[str, str, dict]] = []
    lifecycle = {"resp_closed": False, "conn_closed": False}

    class FakeHTTPResponse:
        status = 200
        reason = "OK"

        def __init__(self):
            msg = email.message.EmailMessage()
            msg["Content-Type"] = "text/html; charset=nonexistent-bogus-codec-xyz"
            self.headers = msg
            self._stream = io.BytesIO("<html><body>Größe OK</body></html>".encode("utf-8"))

        def read(self, amt: int) -> bytes:
            assert amt > 0, "read() darf niemals mit <= 0 aufgerufen werden"
            return self._stream.read(amt)

        def close(self):
            lifecycle["resp_closed"] = True

    class FakePinnedConn:
        def __init__(self, host, port, pinned_ip, timeout):
            self.host = host
            self.port = port
            self.pinned_ip = pinned_ip

        def request(self, method, target, headers):
            # Simuliert http.client ASCII/Latin-1-Zwang auf Request-Target und Host-Header
            target.encode("ascii")
            headers["Host"].encode("ascii")
            sent_requests.append((method, target, dict(headers)))

        def getresponse(self):
            return FakeHTTPResponse()

        def close(self):
            lifecycle["conn_closed"] = True

    monkeypatch.setattr("web_scraper.core._PinnedHTTPConnection", FakePinnedConn)
    scraper = WebScraper(max_bytes=64)
    resp, redirect = scraper._fetch_from_ip(
        "http://[2606:4700:4700::1111]:8080/wiki/Größe?q=ä",
        "2606:4700:4700::1111",
    )
    assert redirect is None
    assert resp is not None
    assert "Größe OK" in resp.text
    assert lifecycle == {"resp_closed": True, "conn_closed": True}
    assert sent_requests == [
        (
            "GET",
            "/wiki/Gr%C3%B6%C3%9Fe?q=%C3%A4",
            {
                "Host": "[2606:4700:4700::1111]:8080",
                "User-Agent": scraper.user_agent,
                "Accept": "*/*",
            },
        )
    ]

    # Auch für Nicht-Latin-1-IDN (z. B. 例え.jp -> Punycode) und HTTP-Fehlerstatus muss resp geschlossen werden
    sent_requests.clear()
    lifecycle["resp_closed"] = False
    resp_idn, _ = scraper._fetch_from_ip("http://例え.jp/pfad", "93.184.216.34")
    assert resp_idn is not None
    assert sent_requests[0][2]["Host"] == "xn--r8jz45g.jp"
    assert lifecycle["resp_closed"] is True


def test_fetch_from_ip_closes_response_on_redirect_and_http_error(monkeypatch):
    closed_statuses: list[int] = []

    def run_for_status(status_code: int, location: str | None = None):
        class StatusResp:
            status = status_code
            reason = "Status"

            def __init__(self):
                msg = email.message.EmailMessage()
                if location is not None:
                    msg["Location"] = location
                self.headers = msg

            def close(self):
                closed_statuses.append(status_code)

        class FakeConn:
            def __init__(self, *_a, **_kw):
                pass

            def request(self, *_a, **_kw):
                pass

            def getresponse(self):
                return StatusResp()

            def close(self):
                pass

        monkeypatch.setattr("web_scraper.core._PinnedHTTPConnection", FakeConn)
        scraper = WebScraper()
        return scraper._fetch_from_ip("http://8.8.8.8/", "8.8.8.8")

    _, loc = run_for_status(302, "https://example.com/next")
    assert loc == "https://example.com/next"
    with pytest.raises(FetchError, match="HTTP 503"):
        run_for_status(503)
    assert closed_statuses == [302, 503]


def test_fetch_rejects_crlf_and_malformed_bracket_in_redirect_location():
    scraper = WebScraper()
    scraper._fetch_once = lambda url: (None, "https://example.com/next\r\nSet-Cookie: evil=1")
    with pytest.raises(FetchError, match="Redirect-Location"):
        scraper._fetch("http://8.8.8.8/")

    scraper._fetch_once = lambda url: (None, "http://[::1/broken")
    with pytest.raises(FetchError, match="Redirect"):
        scraper._fetch("http://8.8.8.8/")


def test_legacy_requests_and_urllib_helpers_enforce_ssrf_byte_cap_and_close_on_error():
    scraper = WebScraper(max_bytes=5)

    class FakeRequests:
        class exceptions:
            class SSLError(Exception):
                pass

        @staticmethod
        def get(*_a, **_kw):
            raise AssertionError("Netzwerk darf bei SSRF-Block nicht aufgerufen werden")

    with pytest.raises(BlockedTargetError):
        scraper._fetch_once_requests("http://127.0.0.1/secret", FakeRequests)

    with pytest.raises(BlockedTargetError):
        scraper._fetch_once_urllib(f"http://{_CGNAT_NET[65536]}/secret")

    # Byte-Cap-Clipping & Schließen bei Fehler
    class BigChunkResp:
        is_redirect = False
        headers = {"content-type": "text/plain"}
        encoding = "bogus-encoding-123"
        url = "http://8.8.8.8/big"
        status_code = 200
        closed = False

        def raise_for_status(self):
            pass

        def iter_content(self, chunk_size=16384):
            yield b"ABCDEFGHIJ"

        def close(self):
            self.closed = True

    resp_obj = BigChunkResp()

    class OkRequests:
        class exceptions:
            class SSLError(Exception):
                pass

        @staticmethod
        def get(*_a, **_kw):
            return resp_obj

    resp, redir = scraper._fetch_once_requests("http://8.8.8.8/big", OkRequests)
    assert redir is None and resp is not None
    assert resp.text == "ABCDE"
    assert resp_obj.closed is True

    class ErrResp(BigChunkResp):
        def raise_for_status(self):
            raise RuntimeError("HTTP 500")

    err_obj = ErrResp()

    class FailingRequests(OkRequests):
        @staticmethod
        def get(*_a, **_kw):
            return err_obj

    with pytest.raises(FetchError, match="HTTP 500"):
        scraper._fetch_once_requests("http://8.8.8.8/err", FailingRequests)
    assert err_obj.closed is True


# ---------------------------------------------------------------------------
# 5. links() Scheme-Filter, fehlerhafte Bracket-Links & Modul-Wrapper (CWE-79)
# ---------------------------------------------------------------------------

def test_links_filters_dangerous_schemes_skips_malformed_brackets_and_supports_module_limit(monkeypatch):
    malicious_html = """
    <a href="  JAVASCRIPT:alert(1) ">Upper JS</a>
    <a href="data:text/html,<script>alert(1)</script>">Data URI</a>
    <a href="VbScRiPt:msgbox(1)">VBS</a>
    <a href="file:///etc/passwd">Local File</a>
    <a href="MAILTO:admin@example.org">Mail</a>
    <a href="ftp://ftp.example.org/pub">FTP</a>
    <a href="http://[YOUR_IP]:8080/broken">Malformed Bracket Link</a>
    <a href="#top">Anchor</a>
    <a href="https://example.org/clean">Clean HTTPS</a>
    <a href="/relative/path">Relative</a>
    """
    monkeypatch.setattr(
        WebScraper,
        "_fetch",
        lambda self, url: Response(
            url="https://example.com/base",
            status=200,
            text=malicious_html,
            content_type="text/html",
        ),
    )
    scraper = WebScraper()
    out = scraper.links("https://example.com/base")
    hrefs = [item["href"] for item in out["links"]]
    assert hrefs == [
        "https://example.org/clean",
        "https://example.com/relative/path",
    ]

    # Modul-Wrapper web_scraper.links(url, limit=1, timeout=5) reicht limit an links() statt __init__()
    limited = module_links("https://example.com/base", limit=1, timeout=5)
    assert limited["count"] == 1
    assert limited["links"][0]["href"] == "https://example.org/clean"

    assert scraper.links("https://example.com/base", limit=0)["links"] == []
    with pytest.raises(ValueError):
        scraper.links("https://example.com/base", limit=-1)
    with pytest.raises(TypeError):
        scraper.links("https://example.com/base", limit=True)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 6. screenshot() Browser-Sandbox, Punycode-Pinning, Fail-Closed Redirect & TOCTOU
# ---------------------------------------------------------------------------

def _install_fake_selenium(
    monkeypatch,
    *,
    current_url: str | None = "https://example.com/page",
    on_get=None,
):
    state: dict = {"args": [], "saved_to": None, "quit_called": False}

    class FakeOptions:
        def add_argument(self, arg: str):
            state["args"].append(arg)

    class FakeDriver:
        def __init__(self, options):
            self.options = options
            self.current_url = current_url

        def set_page_load_timeout(self, timeout):
            state["timeout"] = timeout

        def get(self, url):
            state["visited"] = url
            if on_get is not None:
                on_get()

        def save_screenshot(self, path):
            state["saved_to"] = path

        def quit(self):
            state["quit_called"] = True

    sel_mod = types.ModuleType("selenium")
    wd_mod = types.ModuleType("selenium.webdriver")
    chrome_mod = types.ModuleType("selenium.webdriver.chrome")
    opt_mod = types.ModuleType("selenium.webdriver.chrome.options")
    wd_mod.Chrome = FakeDriver  # type: ignore[attr-defined]
    opt_mod.Options = FakeOptions  # type: ignore[attr-defined]
    sel_mod.webdriver = wd_mod  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "selenium", sel_mod)
    monkeypatch.setitem(sys.modules, "selenium.webdriver", wd_mod)
    monkeypatch.setitem(sys.modules, "selenium.webdriver.chrome", chrome_mod)
    monkeypatch.setitem(sys.modules, "selenium.webdriver.chrome.options", opt_mod)
    return state


def test_screenshot_keeps_sandbox_and_pins_punycode_host_resolver(monkeypatch, tmp_path):
    monkeypatch.setattr(
        "web_scraper.core.socket.getaddrinfo",
        lambda host, *_a, **_k: (
            [(2, 1, 6, "", ("93.184.216.34", 0))] if host == "xn--mnchen-3ya.de" else []
        ),
    )
    state = _install_fake_selenium(monkeypatch, current_url="https://xn--mnchen-3ya.de/landing")
    out_file = tmp_path / "shot.png"

    res = WebScraper().screenshot("https://münchen.de/landing", str(out_file))
    assert res["path"] == str(out_file)
    assert "--no-sandbox" not in state["args"]
    assert "--host-resolver-rules=MAP xn--mnchen-3ya.de 93.184.216.34, EXCLUDE localhost" in state["args"]
    assert state["saved_to"] == str(out_file)
    assert state["quit_called"] is True


@pytest.mark.parametrize("bad_final_url", ["http://127.0.0.1:8080/internal-admin", "", None])
def test_screenshot_blocks_internal_or_empty_post_navigation_url(monkeypatch, tmp_path, bad_final_url):
    monkeypatch.setattr(
        "web_scraper.core.socket.getaddrinfo",
        lambda *_a, **_k: [(2, 1, 6, "", ("93.184.216.34", 0))],
    )
    state = _install_fake_selenium(monkeypatch, current_url=bad_final_url)
    out_file = tmp_path / "leak.png"

    with pytest.raises(BlockedTargetError):
        WebScraper().screenshot("https://example.com/js-redirect", str(out_file))

    assert state["saved_to"] is None, "Bei internem/leerem Redirect darf kein Screenshot gespeichert werden"
    assert state["quit_called"] is True


def test_screenshot_rejects_symlink_directory_nul_and_toctou_swap(monkeypatch, tmp_path):
    scraper = WebScraper()

    with pytest.raises(ValueError, match="Verzeichnis"):
        scraper.screenshot("http://8.8.8.8/", str(tmp_path))

    with pytest.raises(ValueError, match="NUL"):
        scraper.screenshot("http://8.8.8.8/", str(tmp_path / "bad\x00.png"))

    fake_link = tmp_path / "link.png"
    fake_link.write_bytes(b"placeholder")
    monkeypatch.setattr(
        "web_scraper.core._is_reparse_or_symlink",
        lambda p: pathlib.Path(p) == fake_link,
    )
    with pytest.raises(ValueError, match="Symlink"):
        scraper.screenshot("http://8.8.8.8/", str(fake_link))

    # TOCTOU-Simulation: Pfad wird erst WÄHREND driver.get() zum Symlink umgebogen
    toctou_target = tmp_path / "late_swap.png"
    swapped = {"active": False}
    monkeypatch.setattr(
        "web_scraper.core._is_reparse_or_symlink",
        lambda p: swapped["active"] and pathlib.Path(p) == toctou_target,
    )

    def swap_during_load():
        toctou_target.write_bytes(b"race")
        swapped["active"] = True

    state = _install_fake_selenium(
        monkeypatch,
        current_url="http://8.8.8.8/",
        on_get=swap_during_load,
    )
    with pytest.raises(ValueError, match="Symlink"):
        scraper.screenshot("http://8.8.8.8/", str(toctou_target))
    assert state["saved_to"] is None
    assert state["quit_called"] is True


# ---------------------------------------------------------------------------
# 7. CLI main() & Zero-Required-External-Dependency AST-Guard
# ---------------------------------------------------------------------------

def test_cli_main_returns_clean_error_on_blocked_url_and_bad_timeout(capsys):
    rc_ssrf = main(["get", "http://127.0.0.1/admin"])
    err_ssrf = capsys.readouterr().err
    assert rc_ssrf == 1
    assert "Fehler:" in err_ssrf

    rc_timeout = main(["get", "http://8.8.8.8/", "--timeout", "0"])
    err_timeout = capsys.readouterr().err
    assert rc_timeout == 1
    assert "Fehler:" in err_timeout


def test_core_top_level_imports_are_strictly_stdlib():
    """Garantiert INV-LOCAL-01: Auf Modulebene dürfen nur Python-Stdlib-Module importiert werden."""
    stdlib_names = sys.stdlib_module_names
    for py_file in (ROOT_DIR / "web_scraper").glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in stdlib_names or top == "web_scraper", f"Nicht-Stdlib-Import {top} in {py_file.name}"
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                assert top in stdlib_names or top == "web_scraper", f"Nicht-Stdlib-Import {top} in {py_file.name}"
