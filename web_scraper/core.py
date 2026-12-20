# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
"""
web_scraper.core - Standalone Web-Scraper / Browser-Steuerung
=============================================================
Portiert und erweitert aus BACH ``system/hub/web_scrape.py`` (WebScrapeHandler).
Teile aus SentinelFleet, vom alleinigen Rechteinhaber Lukas Geiger am 25.10.2026 unter MIT neu lizenziert.

Operationen:
    get         HTTP GET, Body (gekürzt) zurückgeben
    links       Alle Links einer Seite extrahieren
    forms       Formular-Felder erkennen
    headers     Response-Headers anzeigen
    extract     Sauberen Haupttext (Markdown/Text) extrahieren
    screenshot  Screenshot rendern (braucht selenium-Extra)

Design:
    - Der Kern läuft mit der Standardbibliothek (urllib + html.parser/regex).
    - Optionale Extras verbessern das Ergebnis, wenn installiert:
        requests       -> robusterer HTTP-Client (Redirects, SSL-Fallback)
        beautifulsoup4 -> sauberes Link-/Form-/Text-Parsing
        trafilatura    -> beste Haupttext-Extraktion als Markdown
        selenium       -> Screenshots
    - SSRF-Schutz: interne/private Zieladressen sind per Default blockiert.

Rückgabe je Operation ist ein dict (programmatisch nutzbar). Die CLI
formatiert es lesbar; ``--json`` gibt das rohe dict aus.
"""
from __future__ import annotations

import argparse
import codecs
import hashlib
import http.client
import ipaddress
import json
import math
import os
import pathlib
import re
import socket
import ssl
import stat
import sys
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import quote, urljoin, urlparse

os.environ.setdefault("PYTHONIOENCODING", "utf-8")

__all__ = [
    "WebScraper",
    "FetchError",
    "BlockedTargetError",
    "Response",
    "get",
    "links",
    "forms",
    "headers",
    "extract",
    "screenshot",
    "main",
]

DEFAULT_USER_AGENT = "Mozilla/5.0 (compatible; web-scraper/0.1; +https://github.com/open201miles/web-scraper)"
DEFAULT_TIMEOUT = 20
DEFAULT_MAX_BYTES = 5_000_000  # 5 MB Schutz gegen Riesen-Downloads
DEFAULT_MAX_REDIRECTS = 10
BODY_PREVIEW_CHARS = 10_000


class FetchError(Exception):
    """Netzwerk-/HTTP-Fehler beim Abruf."""


class BlockedTargetError(FetchError):
    """Ziel wurde vom SSRF-Schutz abgelehnt (interne/private Adresse)."""


@dataclass
class Response:
    """Vereinheitlichte HTTP-Antwort, unabhängig vom Backend."""

    url: str
    status: int
    headers: dict = field(default_factory=dict)
    text: str = ""
    content_type: str = ""


METADATA_HOSTS = frozenset({
    "metadata.google.internal",
    "metadata.azure.internal",
    "metadata",
    "instance-data",
    "instance-data.ec2.internal",
})
LOCALHOST_NAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost"})

_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_SIXTOFOUR_RELAY_NET = ipaddress.IPv4Network("192.88.99.0/24")
_NAT64_WKP_NET = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.IPv6Network("64:ff9b:1::/48")
_ORCHIDV2_NET = ipaddress.IPv6Network("2001:20::/28")

_ASCII_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_IDNA_DOT_SEPARATORS = ("\u3002", "\uff0e", "\uff61")


# ---------------------------------------------------------------------------
# SSRF-Schutz, IDNA-Kanonisierung, IPv6-Tunnel-Entpackung & DNS-Pinning
# ---------------------------------------------------------------------------

def _direct_ip_block_label(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Optional[str]:
    """Prüft ein einzelnes IPv4/IPv6-Objekt auf nicht-öffentliche Adressbereiche."""
    for predicate, label in (
        (address.is_loopback, "loopback"),
        (address.is_link_local, "link-local"),
        (getattr(address, "is_site_local", False), "site-local"),
        (address.is_unspecified, "unspecified"),
        (address.is_multicast, "multicast"),
        (isinstance(address, ipaddress.IPv4Address) and address in _CGNAT_NET, "shared/CGNAT"),
        (isinstance(address, ipaddress.IPv4Address) and address in _SIXTOFOUR_RELAY_NET, "reserved"),
        (isinstance(address, ipaddress.IPv6Address) and address in _ORCHIDV2_NET, "reserved"),
        (address.is_private, "private"),
        (address.is_reserved, "reserved"),
        (not address.is_global, "non-global"),
    ):
        if predicate:
            return label
    return None


def _embedded_ipv4_addresses(address: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    """Extrahiert eingebettete IPv4-Ziele aus IPv6-Übergangs- und NAT64-Mechanismen."""
    embedded: list[ipaddress.IPv4Address] = []
    if address.ipv4_mapped is not None:
        embedded.append(address.ipv4_mapped)
    if address.sixtofour is not None:
        embedded.append(address.sixtofour)
    if address.teredo is not None:
        server_v4, client_v4 = address.teredo
        embedded.append(server_v4)
        embedded.append(client_v4)
    addr_int = int(address)
    # RFC 6052 Well-Known NAT64 (64:ff9b::/96) & RFC 8215 Local-Use NAT64 (64:ff9b:1::/48)
    if address in _NAT64_WKP_NET or address in _NAT64_LOCAL_NET:
        embedded.append(ipaddress.IPv4Address(addr_int & 0xFFFFFFFF))
    # Veraltete IPv4-kompatible IPv6-Adressen (::w.x.y.z, ohne :: und ::1)
    if addr_int > 1 and (addr_int >> 32) == 0:
        embedded.append(ipaddress.IPv4Address(addr_int & 0xFFFFFFFF))
    # RFC 5214 ISATAP (Interface-ID ::0:5efe:w.x.y.z bzw. ::200:5efe:w.x.y.z)
    if ((addr_int >> 32) & 0xFDFFFFFF) == 0x00005EFE:
        embedded.append(ipaddress.IPv4Address(addr_int & 0xFFFFFFFF))
    return embedded


def _strip_ip_brackets(raw_ip: str) -> str:
    cleaned = raw_ip.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        return cleaned[1:-1]
    return cleaned


def _canonicalize_hostname(raw_host: str, *, allow_private: bool = False) -> tuple[str, Optional[str]]:
    """Kanonisiert einen URL-Host zu (ascii_host, ip_literal_or_None) oder wirft BlockedTargetError."""
    if not raw_host:
        raise BlockedTargetError("Kein Host in URL")
    if "%" in raw_host and not allow_private:
        raise BlockedTargetError(f"IPv6-Zone-ID im Host blockiert: {raw_host}")

    literal_candidate = _strip_ip_brackets(raw_host)
    if "%" not in literal_candidate:
        try:
            parsed_ip = ipaddress.ip_address(literal_candidate)
        except ValueError:
            pass
        else:
            return str(parsed_ip), str(parsed_ip)
    elif allow_private:
        # Scoped IPv6 nur bei explizitem allow_private=True zulassen
        addr_part = literal_candidate.split("%", 1)[0]
        try:
            ipaddress.IPv6Address(addr_part)
        except ValueError:
            pass
        else:
            return literal_candidate, literal_candidate

    normalized = raw_host
    for sep in _IDNA_DOT_SEPARATORS:
        normalized = normalized.replace(sep, ".")
    normalized = normalized.rstrip(".")
    if not normalized or normalized.startswith(".") or ".." in normalized:
        raise BlockedTargetError(f"Ungültiger Hostname in URL: {raw_host!r}")

    # Unicode-Kompatibilitätsformen (z. B. ⓛⓞⓒⓐⓛⓗⓞⓢⓣ) via NFKC + IDNA auf ASCII-Punycode falten
    nfkc_host = unicodedata.normalize("NFKC", normalized).lower()
    for sep in _IDNA_DOT_SEPARATORS:
        nfkc_host = nfkc_host.replace(sep, ".")
    nfkc_host = nfkc_host.rstrip(".")
    if not nfkc_host or nfkc_host.startswith(".") or ".." in nfkc_host:
        raise BlockedTargetError(f"Ungültiger Hostname in URL: {raw_host!r}")

    try:
        ascii_host = nfkc_host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise BlockedTargetError(f"Ungültiger IDN-Hostname in URL ({raw_host!r}): {exc}") from exc

    if not ascii_host or len(ascii_host) > 253:
        raise BlockedTargetError(f"Ungültige Hostnamen-Länge: {raw_host!r}")

    labels = ascii_host.split(".")
    if any(not _ASCII_DNS_LABEL_RE.fullmatch(lbl) for lbl in labels):
        raise BlockedTargetError(f"Unzulässige Zeichen im Hostnamen: {raw_host!r}")

    # Falls NFKC-Faltung ein IP-Literal hervorgebracht hat (z. B. １２７.０.０.１)
    try:
        parsed_folded_ip = ipaddress.ip_address(ascii_host)
    except ValueError:
        return ascii_host, None
    return str(parsed_folded_ip), str(parsed_folded_ip)


def _encode_request_target(path: str, query: str) -> str:
    """Kodiert Nicht-ASCII-Zeichen (IRIs) RFC-3986/3987-konform für http.client."""
    raw_path = path or "/"
    safe_path = quote(raw_path, safe="/:@!$&'()*+,;=-._~%")
    if not query:
        return safe_path
    safe_query = quote(query, safe="/?:@!$&'()*+,;=-._~%=")
    return f"{safe_path}?{safe_query}"


def _address_block_reason(raw_ip: str) -> Optional[str]:
    """Grund nennen, warum eine Adresse unzulässig ist (oder None, wenn öffentlich)."""
    if not isinstance(raw_ip, str) or not raw_ip.strip():
        return f"'{raw_ip}' ist keine parsbare IP-Adresse"
    cleaned = _strip_ip_brackets(raw_ip)
    if "%" in cleaned:
        return f"'{raw_ip}' enthält eine lokale IPv6-Zone-ID"
    try:
        address = ipaddress.ip_address(cleaned)
    except ValueError:
        return f"'{raw_ip}' ist keine parsbare IP-Adresse"

    if isinstance(address, ipaddress.IPv6Address):
        if getattr(address, "scope_id", None):
            return f"{address} ist eine scoped-IPv6-Adresse"
        for v4 in _embedded_ipv4_addresses(address):
            v4_label = _direct_ip_block_label(v4)
            if v4_label is not None:
                return f"{v4} ist eine {v4_label}-Adresse"
        if address in _NAT64_LOCAL_NET or address in _NAT64_WKP_NET:
            return f"{address} ist eine private/NAT64-Adresse"

    label = _direct_ip_block_label(address)
    if label is not None:
        return f"{address} ist eine {label}-Adresse"
    return None


def _is_blocked_ip(ip: str) -> bool:
    return _address_block_reason(ip) is not None


def _resolve_ips(host: str) -> list[str]:
    """Alle IPs eines Hosts auflösen (leere Liste bei Fehler)."""
    try:
        infos = socket.getaddrinfo(host, None)
        return sorted({info[4][0] for info in infos})
    except socket.gaierror:
        return []


def _same_address(left: str, right: str) -> bool:
    try:
        addr_left = ipaddress.ip_address(_strip_ip_brackets(left))
        addr_right = ipaddress.ip_address(_strip_ip_brackets(right))
        mapped_l = getattr(addr_left, "ipv4_mapped", None)
        if mapped_l is not None:
            addr_left = mapped_l
        mapped_r = getattr(addr_right, "ipv4_mapped", None)
        if mapped_r is not None:
            addr_right = mapped_r
        return addr_left == addr_right
    except ValueError:
        return False


def _resolve_safe_charset(raw_charset: Optional[str]) -> str:
    """Validiert den HTTP-Charset-Namen gegen die Codec-Registry (Fallback UTF-8)."""
    if not raw_charset:
        return "utf-8"
    candidate = raw_charset.strip().strip("\"'")
    if not candidate:
        return "utf-8"
    try:
        codecs.lookup(candidate)
        return candidate
    except LookupError:
        return "utf-8"


def _is_reparse_or_symlink(path: pathlib.Path) -> bool:
    """Erkennt POSIX/Windows-Symlinks sowie Windows-NTFS-Junctions/Reparse-Points."""
    if os.path.islink(path):
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(file_attrs & reparse_flag)


def _validate_output_file_path(raw_path: str) -> str:
    """Prüft einen Screenshot-Zielpfad fail-closed gegen NUL-Bytes, Verzeichnisse, FIFOs und Symlinks."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("out_path darf nicht leer sein")
    if "\x00" in raw_path:
        raise ValueError("out_path darf kein NUL-Byte enthalten")

    expanded = pathlib.Path(os.path.expanduser(raw_path))
    target = expanded if expanded.is_absolute() else (pathlib.Path.cwd() / expanded)

    probe = target
    chain: list[pathlib.Path] = []
    while True:
        chain.append(probe)
        if probe.parent == probe:
            break
        probe = probe.parent
    for component in reversed(chain):
        if os.path.lexists(component) and _is_reparse_or_symlink(component):
            raise ValueError(f"Symlink oder NTFS-Junction im Ausgabepfad verboten: {component}")

    if target.exists():
        if target.is_dir():
            raise ValueError(f"out_path zeigt auf ein Verzeichnis statt eine Datei: {target}")
        if not target.is_file():
            raise ValueError(f"out_path zeigt auf keine reguläre Datei: {target}")
    parent = target.parent
    if not parent.exists() or not parent.is_dir():
        raise ValueError(f"Zielverzeichnis existiert nicht: {parent}")
    return str(target)


def _prepare_default_screenshot_dir(base_raw: str) -> pathlib.Path:
    """Erzeugt das Standard-Screenshot-Verzeichnis (~/.web-scraper) ohne Symlink-Traverse mit 0o700."""
    if not isinstance(base_raw, str) or not base_raw.strip() or "\x00" in base_raw:
        raise ValueError("Ungültiges WEB_SCRAPER_HOME-Verzeichnis")
    expanded = pathlib.Path(os.path.expanduser(base_raw))
    base = expanded if expanded.is_absolute() else (pathlib.Path.cwd() / expanded)

    probe = base
    chain: list[pathlib.Path] = []
    while True:
        chain.append(probe)
        if probe.parent == probe:
            break
        probe = probe.parent

    for component in reversed(chain):
        if not os.path.lexists(component):
            try:
                os.mkdir(component, 0o700)
                if os.name != "nt":
                    os.chmod(component, 0o700)
            except FileExistsError:
                pass
        if _is_reparse_or_symlink(component):
            raise ValueError(f"Symlink oder NTFS-Junction in WEB_SCRAPER_HOME verboten: {component}")
        if not component.is_dir():
            raise ValueError(f"Pfadkomponente ist kein Verzeichnis: {component}")
    return base


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float = DEFAULT_TIMEOUT):
        super().__init__(host, port, timeout=timeout)
        self.pinned_ip = pinned_ip

    def connect(self) -> None:
        raw = socket.create_connection((self.pinned_ip, self.port), self.timeout)
        try:
            peer = raw.getpeername()[0]
            if not _same_address(peer, self.pinned_ip):
                raise BlockedTargetError(
                    f"Connected peer {peer} differs from validated address {self.pinned_ip}"
                )
        except BaseException:
            raw.close()
            raise
        self.sock = raw


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int,
        pinned_ip: str,
        timeout: float = DEFAULT_TIMEOUT,
        context: Optional[ssl.SSLContext] = None,
    ):
        ctx = context or ssl.create_default_context()
        super().__init__(host, port, timeout=timeout, context=ctx)
        self.pinned_ip = pinned_ip

    def connect(self) -> None:
        raw = socket.create_connection((self.pinned_ip, self.port), self.timeout)
        try:
            peer = raw.getpeername()[0]
            if not _same_address(peer, self.pinned_ip):
                raise BlockedTargetError(
                    f"Connected peer {peer} differs from validated address {self.pinned_ip}"
                )
            server_hostname = _strip_ip_brackets(self.host).rstrip(".")
            wrapped = self._context.wrap_socket(raw, server_hostname=server_hostname)
        except BaseException:
            raw.close()
            raise
        self.sock = wrapped


def _guard_target(url: str, allow_private: bool = False) -> tuple[str, list[str]]:
    """Wirft BlockedTargetError, wenn das Ziel intern/privat oder syntaktisch unsicher ist.
    Gibt (canonical_ascii_host, resolved_ips) zurück.
    """
    if not isinstance(allow_private, bool):
        raise TypeError("allow_private muss ein bool sein")
    if not isinstance(url, str) or not url:
        raise BlockedTargetError("Leere oder ungültige URL")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        raise BlockedTargetError("URL enthält unzulässige Steuer- oder Leerzeichen")

    try:
        parsed = urlparse(url)
    except ValueError as exc:
        raise BlockedTargetError(f"Ungültige URL: {exc}") from exc

    if parsed.scheme.lower() not in ("http", "https"):
        raise BlockedTargetError(f"Nur http/https erlaubt, nicht: {parsed.scheme!r}")

    if parsed.username is not None or parsed.password is not None:
        raise BlockedTargetError("URLs mit eingebetteten Zugangsdaten (userinfo) sind blockiert")

    try:
        port = parsed.port
    except ValueError as exc:
        raise BlockedTargetError(f"Ungültiger Port in URL: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise BlockedTargetError(f"Ungültiger Port in URL: {port}")

    raw_host = (parsed.hostname or "").lower()
    host, ip_literal = _canonicalize_hostname(raw_host, allow_private=allow_private)

    if allow_private:
        if ip_literal is not None:
            return host, [ip_literal]
        ips = _resolve_ips(host)
        return host, (ips if ips else [host])

    if host in LOCALHOST_NAMES or host.endswith(".localhost"):
        raise BlockedTargetError("localhost ist blockiert (allow_private=True zum Erlauben)")
    if host in METADATA_HOSTS:
        raise BlockedTargetError(f"'{host}' ist ein Cloud-Instance-Metadata-Endpoint")

    if ip_literal is not None:
        reason = _address_block_reason(ip_literal)
        if reason:
            raise BlockedTargetError(
                f"Interne/private Zieladresse blockiert ({reason}): {raw_host} -> {ip_literal} "
                f"(allow_private=True zum Erlauben)"
            )
        return host, [ip_literal]

    ips = _resolve_ips(host)
    if not ips:
        raise BlockedTargetError(f"Host nicht auflösbar: {host}")
    for ip in ips:
        reason = _address_block_reason(ip)
        if reason:
            raise BlockedTargetError(
                f"Interne/private Zieladresse blockiert ({reason}): {host} -> {ip} "
                f"(allow_private=True zum Erlauben)"
            )
    return host, ips


# ---------------------------------------------------------------------------
# WebScraper
# ---------------------------------------------------------------------------

class WebScraper:
    """Konfigurierbarer Web-Scraper. Methoden geben je ein dict zurück."""

    def __init__(
        self,
        timeout: int | float = DEFAULT_TIMEOUT,
        user_agent: str = DEFAULT_USER_AGENT,
        max_bytes: int = DEFAULT_MAX_BYTES,
        verify_ssl: bool = True,
        allow_private: bool = False,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
        *,
        browser_sandbox: bool = True,
    ) -> None:
        if not isinstance(verify_ssl, bool):
            raise TypeError("verify_ssl muss ein bool sein")
        if not isinstance(allow_private, bool):
            raise TypeError("allow_private muss ein bool sein")
        if not isinstance(browser_sandbox, bool):
            raise TypeError("browser_sandbox muss ein bool sein")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise TypeError("timeout muss eine Zahl sein")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout muss endlich und > 0 sein")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
            raise TypeError("max_bytes muss ein int sein")
        if max_bytes <= 0:
            raise ValueError("max_bytes muss > 0 sein")
        if isinstance(max_redirects, bool) or not isinstance(max_redirects, int):
            raise TypeError("max_redirects muss ein int sein")
        if max_redirects < 0:
            raise ValueError("max_redirects darf nicht negativ sein")
        if not isinstance(user_agent, str) or any(ch in user_agent for ch in ("\r", "\n", "\x00")):
            raise ValueError("user_agent muss ein String ohne CR/LF/NUL-Steuerzeichen sein")

        self.timeout = timeout
        self.user_agent = user_agent
        self.max_bytes = max_bytes
        self.verify_ssl = verify_ssl
        self.allow_private = allow_private
        self.browser_sandbox = browser_sandbox
        # Eine Redirect-Grenze ist eine Sicherheitsgrenze: Wer strenger ist als der
        # Standard, muss das durchsetzen können. Sonst lockert ein Umstieg auf dieses
        # Modul die Grenze des Aufrufers, ohne dass es jemand bemerkt.
        self.max_redirects = max_redirects

    # -- HTTP ---------------------------------------------------------------

    def _fetch(self, url: str) -> Response:
        """HTTP GET mit DNS-Pinning, per-Hop-SSRF-Guard und begrenztem Redirect-Following.

        Jeder Redirect wird erneut aufgelöst und gegen den SSRF-Schutz geprüft,
        damit eine öffentliche URL nicht auf ein internes Ziel (z. B. Cloud-Metadata,
        127.0.0.1) weiterleiten kann. Die geprüfte IP wird für die Verbindung gepinnt,
        um DNS-Rebinding (TOCTOU) auszuschließen.
        """
        current = url
        for _ in range(self.max_redirects + 1):
            _, resolved_ips = _guard_target(current, self.allow_private)
            self._pinned_addresses = resolved_ips
            try:
                resp, redirect = self._fetch_once(current)
            finally:
                self._pinned_addresses = None
            if redirect is None:
                assert resp is not None
                return resp
            redirect_clean = redirect.strip(" \t")
            if not redirect_clean or any(ch in redirect_clean for ch in ("\r", "\n", "\x00")):
                raise FetchError("Ungültiger Redirect-Location-Header")
            try:
                current = urljoin(current, redirect_clean)
            except ValueError as exc:
                raise FetchError(f"Ungültiges Redirect-Ziel: {exc}") from exc
        raise FetchError(f"Zu viele Redirects (>{self.max_redirects})")

    def _fetch_from_ip(
        self,
        url: str,
        pinned_ip: str,
    ) -> tuple[Optional[Response], Optional[str]]:
        """Einzelner HTTP-Hop, streng an die vorab geprüfte IP gepinnt."""
        try:
            parsed = urlparse(url)
        except ValueError as exc:
            raise BlockedTargetError(f"Ungültige URL: {exc}") from exc

        scheme = parsed.scheme.lower()
        raw_host = (parsed.hostname or "").lower()
        host, _ = _canonicalize_hostname(raw_host, allow_private=self.allow_private)

        try:
            explicit_port = parsed.port
        except ValueError as exc:
            raise BlockedTargetError(f"Ungültiger Port in URL: {exc}") from exc
        if explicit_port is not None and not (1 <= explicit_port <= 65535):
            raise BlockedTargetError(f"Ungültiger Port in URL: {explicit_port}")
        port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)

        ssl_context: Optional[ssl.SSLContext] = None
        if scheme == "https":
            if self.verify_ssl:
                ssl_context = ssl.create_default_context()
            else:
                ssl_context = ssl.create_default_context()
                ssl_context.check_hostname = False
                ssl_context.verify_mode = ssl.CERT_NONE

        if scheme == "https":
            connection: http.client.HTTPConnection = _PinnedHTTPSConnection(
                host=host,
                port=port,
                pinned_ip=pinned_ip,
                timeout=self.timeout,
                context=ssl_context,
            )
        else:
            connection = _PinnedHTTPConnection(
                host=host,
                port=port,
                pinned_ip=pinned_ip,
                timeout=self.timeout,
            )

        target = _encode_request_target(parsed.path, parsed.query)
        host_for_header = f"[{host}]" if ":" in host and not host.startswith("[") else host
        host_header = host_for_header if explicit_port is None else f"{host_for_header}:{explicit_port}"
        req_headers = {
            "Host": host_header,
            "User-Agent": self.user_agent,
            "Accept": "*/*",
        }

        resp: Optional[http.client.HTTPResponse] = None
        try:
            connection.request("GET", target, headers=req_headers)
            resp = connection.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                location = resp.headers.get("location") or resp.headers.get("Location")
                if location:
                    location_clean = location.strip(" \t")
                    if any(ch in location_clean for ch in ("\r", "\n", "\x00")):
                        raise FetchError("Ungültiger Redirect-Location-Header")
                    return None, location_clean
            if resp.status >= 400:
                raise FetchError(f"HTTP {resp.status}: {resp.reason}")

            raw = resp.read(self.max_bytes + 1)
            if len(raw) > self.max_bytes:
                raw = raw[: self.max_bytes]

            hdrs = {k: v for k, v in resp.headers.items()}
            ctype = resp.headers.get("content-type", "")
            charset = _resolve_safe_charset(resp.headers.get_content_charset())

            return Response(
                url=url,
                status=resp.status,
                headers=hdrs,
                text=raw.decode(charset, errors="replace"),
                content_type=ctype,
            ), None
        finally:
            if resp is not None:
                resp.close()
            connection.close()

    def _fetch_once(
        self,
        url: str,
        pinned_ip: Optional[str] = None,
    ) -> tuple[Optional[Response], Optional[str]]:
        """Ein einzelner HTTP-Hop mit DNS-Pinning OHNE automatisches Redirect-Following.

        Rückgabe: (Response, None) bei finaler Antwort,
                  (None, location) bei einem Redirect.
        """
        addresses = [pinned_ip] if pinned_ip else getattr(self, "_pinned_addresses", None)
        if not addresses:
            _, addresses = _guard_target(url, self.allow_private)

        last_error: Optional[Exception] = None
        for candidate_ip in addresses:
            try:
                return self._fetch_from_ip(url, candidate_ip)
            except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
                last_error = exc
                continue
            except (BlockedTargetError, FetchError):
                raise
        if last_error is not None:
            raise FetchError(f"{type(last_error).__name__}: {last_error}") from last_error
        raise FetchError("Keine validierte Adresse für die Verbindung verfügbar")

    def _fetch_once_requests(self, url: str, requests: Any):
        _guard_target(url, self.allow_private)
        req_headers = {"User-Agent": self.user_agent}
        try:
            try:
                resp = requests.get(
                    url, timeout=self.timeout, headers=req_headers,
                    allow_redirects=False, stream=True,
                )
            except requests.exceptions.SSLError:
                if self.verify_ssl:
                    raise
                resp = requests.get(
                    url, timeout=self.timeout, headers=req_headers,
                    allow_redirects=False, stream=True, verify=False,
                )
            try:
                if resp.is_redirect and resp.headers.get("location"):
                    location = resp.headers["location"].strip(" \t")
                    if any(ch in location for ch in ("\r", "\n", "\x00")):
                        raise FetchError("Ungültiger Redirect-Location-Header")
                    return None, location
                resp.raise_for_status()
                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_content(chunk_size=16_384):
                    if not chunk:
                        continue
                    remaining = self.max_bytes - total
                    if remaining <= 0:
                        break
                    if len(chunk) > remaining:
                        chunks.append(chunk[:remaining])
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                raw = b"".join(chunks)
                encoding = _resolve_safe_charset(resp.encoding)
                text = raw.decode(encoding, errors="replace")
                return Response(
                    url=str(resp.url),
                    status=resp.status_code,
                    headers={k: v for k, v in resp.headers.items()},
                    text=text,
                    content_type=resp.headers.get("content-type", ""),
                ), None
            finally:
                resp.close()
        except (BlockedTargetError, FetchError):
            raise
        except Exception as exc:  # requests.RequestException u.a.
            raise FetchError(str(exc)) from exc

    def _fetch_once_urllib(self, url: str):
        import urllib.error
        import urllib.request

        _guard_target(url, self.allow_private)

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, hdrs, newurl):
                return None  # Redirects nicht automatisch folgen

        handlers: list[Any] = [_NoRedirect()]
        if not self.verify_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        opener = urllib.request.build_opener(*handlers)
        req = urllib.request.Request(url, headers={"User-Agent": self.user_agent})
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(self.max_bytes + 1)
                if len(raw) > self.max_bytes:
                    raw = raw[: self.max_bytes]
                hdrs = {k: v for k, v in resp.headers.items()}
                ctype = resp.headers.get("content-type", "")
                charset = _resolve_safe_charset(resp.headers.get_content_charset())
                return Response(
                    url=resp.geturl(),
                    status=getattr(resp, "status", 200) or 200,
                    headers=hdrs,
                    text=raw.decode(charset, errors="replace"),
                    content_type=ctype,
                ), None
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308):
                location = exc.headers.get("location")
                if location:
                    location_clean = location.strip(" \t")
                    if any(ch in location_clean for ch in ("\r", "\n", "\x00")):
                        raise FetchError("Ungültiger Redirect-Location-Header") from exc
                    return None, location_clean
            raise FetchError(f"HTTP {exc.code}: {exc.reason}") from exc
        except (BlockedTargetError, FetchError):
            raise
        except Exception as exc:
            raise FetchError(str(exc)) from exc

    # -- Operationen --------------------------------------------------------

    def get(self, url: str) -> dict:
        """HTTP GET. Body wird auf BODY_PREVIEW_CHARS gekürzt."""
        resp = self._fetch(url)
        body = resp.text
        truncated = len(body) > BODY_PREVIEW_CHARS
        return {
            "operation": "get",
            "url": resp.url,
            "status": resp.status,
            "content_type": resp.content_type,
            "length": len(body),
            "truncated": truncated,
            "body": body[:BODY_PREVIEW_CHARS] if truncated else body,
        }

    def headers(self, url: str) -> dict:
        """Response-Headers anzeigen."""
        resp = self._fetch(url)
        return {
            "operation": "headers",
            "url": resp.url,
            "status": resp.status,
            "headers": resp.headers,
        }

    def links(self, url: str, limit: int = 200) -> dict:
        """Alle (deduplizierten, absoluten http/https-) Links einer Seite."""
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise TypeError("limit muss ein int sein")
        if limit < 0:
            raise ValueError("limit darf nicht negativ sein")

        resp = self._fetch(url)
        if limit == 0:
            return {"operation": "links", "url": resp.url, "count": 0, "links": []}

        pairs = self._parse_links(resp.text)
        seen: set[str] = set()
        result: list[dict] = []
        for href, text in pairs:
            href_clean = href.strip()
            if not href_clean or href_clean.startswith("#"):
                continue
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in href_clean):
                continue
            lower_href = href_clean.lower()
            if lower_href.startswith(("javascript:", "mailto:", "tel:", "data:", "vbscript:", "file:")):
                continue
            try:
                absolute = urljoin(resp.url, href_clean)
                parsed_abs = urlparse(absolute)
            except ValueError:
                continue
            if parsed_abs.scheme.lower() not in ("http", "https") or not parsed_abs.netloc:
                continue
            if absolute in seen:
                continue
            seen.add(absolute)
            result.append({"text": text.strip()[:120], "href": absolute})
            if len(result) >= limit:
                break
        return {"operation": "links", "url": resp.url, "count": len(result), "links": result}

    def forms(self, url: str) -> dict:
        """Formulare mit Action/Method/Feldern erkennen."""
        resp = self._fetch(url)
        return {"operation": "forms", "url": resp.url, "forms": self._parse_forms(resp.text)}

    def extract(self, url: str) -> dict:
        """Sauberen Haupttext extrahieren (trafilatura > bs4 > regex)."""
        resp = self._fetch(url)
        text, method, fmt = self._extract_content(resp.text, resp.url)
        return {
            "operation": "extract",
            "url": resp.url,
            "method": method,
            "format": fmt,
            "length": len(text),
            "content": text,
        }

    def screenshot(self, url: str, out_path: Optional[str] = None) -> dict:
        """Screenshot via selenium (Extra). out_path default: ~/.web-scraper."""
        host, resolved_ips = _guard_target(url, self.allow_private)
        validated_out: Optional[str] = None
        if out_path is not None:
            validated_out = _validate_output_file_path(out_path)

        try:
            from selenium import webdriver  # type: ignore
            from selenium.webdriver.chrome.options import Options  # type: ignore
        except ImportError as exc:
            raise FetchError(
                "selenium nicht installiert: pip install web-scraper[screenshot]"
            ) from exc

        if validated_out is None:
            base_raw = os.environ.get(
                "WEB_SCRAPER_HOME", os.path.join(os.path.expanduser("~"), ".web-scraper")
            )
            base_dir = _prepare_default_screenshot_dir(base_raw)
            digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:12]
            validated_out = _validate_output_file_path(str(base_dir / f"screenshot_{digest}.png"))

        options = Options()
        options.add_argument("--headless=new")
        if not self.browser_sandbox:
            options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        options.add_argument("--disable-extensions")
        options.add_argument("--disable-background-networking")
        options.add_argument("--no-first-run")
        options.add_argument("--window-size=1280,1024")
        options.add_argument(f"--user-agent={self.user_agent}")

        if not self.allow_private and resolved_ips:
            is_ip_literal = False
            try:
                ipaddress.ip_address(_strip_ip_brackets(host))
                is_ip_literal = True
            except ValueError:
                is_ip_literal = False
            if not is_ip_literal:
                pinned = resolved_ips[0]
                pin_target = f"[{pinned}]" if ":" in pinned and not pinned.startswith("[") else pinned
                options.add_argument(
                    f"--host-resolver-rules=MAP {host} {pin_target}, EXCLUDE localhost"
                )

        driver = webdriver.Chrome(options=options)
        try:
            driver.set_page_load_timeout(self.timeout)
            driver.get(url)
            final_url = getattr(driver, "current_url", None)
            if not isinstance(final_url, str) or not final_url.strip():
                raise BlockedTargetError("Browser lieferte keine überprüfbare Ziel-URL nach dem Laden")
            _guard_target(final_url, self.allow_private)
            # Erneute Pfadprüfung unmittelbar vor dem Schreibzugriff (schließt Seitenlade-TOCTOU)
            validated_out = _validate_output_file_path(validated_out)
            driver.save_screenshot(validated_out)
        finally:
            driver.quit()
        return {"operation": "screenshot", "url": url, "path": validated_out}

    # -- Parsing-Hilfen (bs4-bevorzugt, Regex-Fallback) ---------------------

    @staticmethod
    def _soup(html: str):
        try:
            from bs4 import BeautifulSoup  # type: ignore
        except ImportError:
            return None
        return BeautifulSoup(html, "html.parser")

    def _parse_links(self, html: str) -> list[tuple[str, str]]:
        soup = self._soup(html)
        if soup is not None:
            out = []
            for a in soup.find_all("a", href=True):
                out.append((a["href"], a.get_text(" ", strip=True)))
            return out
        # Regex-Fallback
        pairs = re.findall(
            r'<a[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
            html, re.IGNORECASE | re.DOTALL,
        )
        return [(href, re.sub(r"<[^>]+>", "", text)) for href, text in pairs]

    def _parse_forms(self, html: str) -> list[dict]:
        soup = self._soup(html)
        forms_: list[dict] = []
        if soup is not None:
            for form in soup.find_all("form"):
                fields = []
                for inp in form.find_all("input"):
                    fields.append({
                        "tag": "input",
                        "type": inp.get("type", "text"),
                        "name": inp.get("name", ""),
                    })
                for ta in form.find_all("textarea"):
                    fields.append({"tag": "textarea", "name": ta.get("name", "")})
                for sel in form.find_all("select"):
                    fields.append({"tag": "select", "name": sel.get("name", "")})
                forms_.append({
                    "action": form.get("action", ""),
                    "method": (form.get("method") or "GET").upper(),
                    "fields": fields,
                })
            return forms_
        # Regex-Fallback
        for form_match in re.finditer(r"<form([^>]*)\s*>(.*?)</form>", html, re.DOTALL | re.IGNORECASE):
            attrs = form_match.group(1)
            form_html = form_match.group(2)
            action = re.search(r'action=["\']([^"\']*)["\']', attrs, re.IGNORECASE)
            method = re.search(r'method=["\']([^"\']*)["\']', attrs, re.IGNORECASE)
            fields = []
            for inp in re.finditer(r"<input[^>]+>", form_html, re.IGNORECASE):
                tag = inp.group()
                name = re.search(r'name=["\']([^"\']*)["\']', tag, re.IGNORECASE)
                itype = re.search(r'type=["\']([^"\']*)["\']', tag, re.IGNORECASE)
                fields.append({
                    "tag": "input",
                    "type": itype.group(1) if itype else "text",
                    "name": name.group(1) if name else "",
                })
            for ta in re.finditer(r"<textarea[^>]*>", form_html, re.IGNORECASE):
                tag = ta.group()
                name = re.search(r'name=["\']([^"\']*)["\']', tag, re.IGNORECASE)
                fields.append({
                    "tag": "textarea",
                    "name": name.group(1) if name else "",
                })
            for sel in re.finditer(r"<select[^>]*>", form_html, re.IGNORECASE):
                tag = sel.group()
                name = re.search(r'name=["\']([^"\']*)["\']', tag, re.IGNORECASE)
                fields.append({
                    "tag": "select",
                    "name": name.group(1) if name else "",
                })
            forms_.append({
                "action": action.group(1) if action else "",
                "method": (method.group(1).upper() if method else "GET"),
                "fields": fields,
            })
        return forms_

    def _extract_content(self, html: str, url: str) -> tuple[str, str, str]:
        """Gibt (text, method, format) zurück."""
        # 1) trafilatura -> bestes Markdown
        try:
            import trafilatura  # type: ignore
            md = trafilatura.extract(
                html, url=url, output_format="markdown",
                include_links=True, include_formatting=True,
            )
            if md:
                return md, "trafilatura", "markdown"
        except ImportError:
            pass
        except Exception:
            pass
        # 2) beautifulsoup4 -> bereinigter Text
        soup = self._soup(html)
        if soup is not None:
            for tag in soup(["script", "style", "nav", "header", "footer", "aside", "noscript"]):
                tag.decompose()
            text = soup.get_text(separator="\n", strip=True)
            text = re.sub(r"\n{3,}", "\n\n", text)
            return text, "beautifulsoup", "text"
        # 3) Regex-Notfall
        stripped = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", "", html)
        stripped = re.sub(r"<[^>]+>", "", stripped)
        stripped = re.sub(r"\n{3,}", "\n\n", stripped).strip()
        return stripped, "regex", "text"


# ---------------------------------------------------------------------------
# Modul-Level Convenience-Funktionen
# ---------------------------------------------------------------------------

def _scraper(**kwargs: Any) -> WebScraper:
    return WebScraper(**kwargs)


def get(url: str, **kwargs: Any) -> dict:
    return _scraper(**kwargs).get(url)


def links(url: str, limit: int = 200, **kwargs: Any) -> dict:
    return _scraper(**kwargs).links(url, limit=limit)


def forms(url: str, **kwargs: Any) -> dict:
    return _scraper(**kwargs).forms(url)


def headers(url: str, **kwargs: Any) -> dict:
    return _scraper(**kwargs).headers(url)


def extract(url: str, **kwargs: Any) -> dict:
    return _scraper(**kwargs).extract(url)


def screenshot(url: str, out_path: Optional[str] = None, **kwargs: Any) -> dict:
    return _scraper(**kwargs).screenshot(url, out_path)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _format_human(data: dict) -> str:
    op = data.get("operation")
    if op == "get":
        head = (
            f"URL: {data['url']}\nStatus: {data['status']}\n"
            f"Content-Type: {data['content_type']}\nGröße: {data['length']} Zeichen\n"
            + "=" * 40 + "\n\n"
        )
        body = data["body"]
        if data.get("truncated"):
            body += f"\n\n... (gekürzt auf {BODY_PREVIEW_CHARS} Zeichen)"
        return head + body
    if op == "headers":
        lines = [f"Headers für {data['url']}", f"Status: {data['status']}", "=" * 40]
        for k, v in data["headers"].items():
            lines.append(f"  {k}: {v}")
        return "\n".join(lines)
    if op == "links":
        lines = [f"Links auf {data['url']} ({data['count']} gefunden)", "=" * 40]
        for item in data["links"]:
            lines.append(f"  {item['text'] or '(kein Text)'}\n    {item['href']}")
        return "\n".join(lines)
    if op == "forms":
        forms_ = data["forms"]
        if not forms_:
            return f"Keine Formulare auf {data['url']}"
        lines = [f"Formulare auf {data['url']} ({len(forms_)} gefunden)", "=" * 40]
        for i, form in enumerate(forms_, 1):
            lines.append(f"  Form #{i}: action={form['action'] or '?'} method={form['method']}")
            for fld in form["fields"]:
                if fld["tag"] == "input":
                    lines.append(f"    input[{fld['type']}] name={fld['name'] or '?'}")
                else:
                    lines.append(f"    {fld['tag']} name={fld['name'] or '?'}")
        return "\n".join(lines)
    if op == "extract":
        head = (
            f"Extrakt von {data['url']} (Methode: {data['method']}, "
            f"Format: {data['format']}, {data['length']} Zeichen)\n" + "=" * 40 + "\n\n"
        )
        return head + data["content"]
    if op == "screenshot":
        return f"Screenshot gespeichert: {data['path']}"
    return json.dumps(data, ensure_ascii=False, indent=2)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="web-scraper",
        description="Standalone Web-Scraper (get/links/forms/headers/extract/screenshot)",
    )
    parser.add_argument(
        "operation",
        choices=["get", "links", "forms", "headers", "extract", "screenshot"],
    )
    parser.add_argument("url")
    parser.add_argument("--json", action="store_true", help="Rohes dict als JSON ausgeben")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--no-verify-ssl", action="store_true", help="SSL-Zertifikat nicht prüfen")
    parser.add_argument(
        "--allow-private", action="store_true",
        help="Interne/private Zieladressen erlauben (SSRF-Schutz aus)",
    )
    parser.add_argument("--out", help="Ausgabedatei für screenshot")
    args = parser.parse_args(argv)

    try:
        scraper = WebScraper(
            timeout=args.timeout,
            verify_ssl=not args.no_verify_ssl,
            allow_private=args.allow_private,
        )
        if args.operation == "screenshot":
            data = scraper.screenshot(args.url, args.out)
        else:
            data = getattr(scraper, args.operation)(args.url)
    except (FetchError, BlockedTargetError, ValueError, TypeError) as exc:
        print(f"Fehler: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        print(_format_human(data))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
