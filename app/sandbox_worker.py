"""Isolated subprocess worker for opt-in active link inspection (CLUEHUNTER_ACTIVE_SANDBOX=1).

Executed via ``python -I -m app.sandbox_worker`` with stripped environment variables:
- Zero API keys, zero DB paths, zero cookies, zero JavaScript execution, zero binary downloads.
- Linux resource limits (memory cap, CPU cap, zero disk writes).
- DNS-pinned anti-SSRF validation on every redirect hop (blocks private/loopback/link-local/metadata IPs).
- Extracts sanitized redirect chain, page title, meta description, form-field signals, and short visible text.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlparse

MAX_REDIRECTS = 4
MAX_BODY_BYTES = 128 * 1024  # 128 KB max HTML/text body
CONNECT_TIMEOUT_SECONDS = 5.0
MAX_VISIBLE_TEXT_CHARS = 1_500
MAX_SCRIPT_CHARS = 20_000
DOORWAY_TEXT_CHARS = 200  # a page with less text than this and no form only exists to send people on
MAX_TITLE_CHARS = 160
MAX_META_CHARS = 240
# Scam pages show something harmless to visitors that do not look like a phone, so ask the way a phone would
SAFE_USER_AGENT = (
    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Mobile Safari/537.36"
)

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_TEXT_CONTENT_PREFIXES = ("text/", "application/xhtml+xml", "application/json", "application/xml")
_BINARY_APK_TYPES = (
    "application/vnd.android.package-archive",
    "application/octet-stream",
    "application/x-msdownload",
    "application/x-dosexec",
    "application/zip",
)

_OTP_RE = re.compile(r"\b(otp|one[\s_-]?time|verification[\s_-]?code|m-?pin|mpin)\b", re.IGNORECASE)
_UPI_RE = re.compile(r"\b(upi|vpa|bhim|paytm|phonepe|gpay|pay[\s_-]?now|kyc)\b", re.IGNORECASE)
_CARD_RE = re.compile(r"\b(card[\s_-]?number|cvv|cvc|expiry|debit|credit[\s_-]?card|atm[\s_-]?pin)\b", re.IGNORECASE)
_REFRESH_RE = re.compile(r"\s*(\d+)[\d.]*\s*[;,]\s*(?:url\s*=\s*)?['\"]?([^'\"\s]+)", re.IGNORECASE)
_SCRIPT_JUMP_RE = re.compile(
    r"""\blocation(?:\.href)?\s*(?:=|\.(?:replace|assign)\()\s*["']((?:https?:)?/[^"'\s]+)["']""", re.IGNORECASE
)
_PHONE_RE = re.compile(r"\b(phone|mobile|whatsapp|contact[\s_-]?no)\b", re.IGNORECASE)
_TELEGRAM_BOT_RE = re.compile(r"\bapi\.telegram\.org/bot", re.IGNORECASE)

# What a page is built from. A scam kit is copied to many addresses with only its texts and colours changed.
_LAYOUT_TAGS = frozenset(
    "header nav main section article aside footer form fieldset label input select textarea button img video iframe "
    "table ul ol h1 h2 h3 h4".split()
)
_CHANGING_PART_RE = re.compile(r"[0-9a-f]{8,}|\d+")  # version numbers and random codes in names
_NOT_FILLED_IN = frozenset({"hidden", "submit", "button", "reset", "image", "search", "checkbox", "radio", "range", "color"})
_SEARCH_FIELD_RE = re.compile(r"search|find|query|keyword|^[qs]$")
_FILE_NAME_RE = re.compile(r".\.[a-z0-9]{2,5}$")
# The WordPress login, the cPanel webmail login and the PDF viewer look the same on every website that uses them
_SHARED_FORMS = frozenset({"wp-login.php", "webmail-logo.svg", "viewer.mjs"})
MIN_FIELDS_AND_LAYOUT = 8
MIN_FIELDS_AND_FILES = 5
MAX_FINGERPRINT_PARTS = 400


def apply_process_rlimits() -> None:
    """Apply hard Linux resource limits inside the isolated child worker."""
    try:
        import resource

        # 512 MiB virtual address space cap, 5s CPU cap, 0 bytes file creation cap. Python and TLS alone reserve about
        # 270 MiB on some systems, and with less every page fails without a word.
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    except Exception:
        # Non-Linux or restricted container where setrlimit cannot lower limits
        pass


def is_public_ip(ip_str: str) -> bool:
    """Return True strictly for globally routable unicast public IPs (blocks all SSRF targets)."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET:
        return False
    return bool(addr.is_global)


def resolve_public_ip(host: str, port: int) -> tuple[str, int]:
    """Resolve ``host`` and verify EVERY returned IP is public; return the first pinned (ip, family)."""
    clean_host = host.strip().lower().rstrip(".")
    if not clean_host or clean_host in {"localhost", "localhost.localdomain"}:
        raise ValueError(f"Blocked internal hostname: {host}")
    if clean_host.endswith((".local", ".internal", ".localhost", ".lan", ".home", ".arpa", ".example")):
        raise ValueError(f"Blocked non-public hostname suffix: {host}")

    try:
        # Handle literal IP hosts through the exact same public-only validator
        literal = ipaddress.ip_address(clean_host.strip("[]"))
        if not is_public_ip(str(literal)):
            raise ValueError(f"Blocked private/internal IP literal: {clean_host}")
        fam = socket.AF_INET6 if isinstance(literal, ipaddress.IPv6Address) else socket.AF_INET
        return str(literal), fam
    except ValueError as exc:
        if "Blocked" in str(exc):
            raise

    try:
        infos = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for {clean_host}: {exc}") from exc

    if not infos:
        raise ValueError(f"No DNS records returned for {clean_host}")

    pinned: tuple[str, int] | None = None
    for family, _, _, _, sockaddr in infos:
        ip_str = str(sockaddr[0])
        if not is_public_ip(ip_str):
            raise ValueError(f"SSRF blocked: {clean_host} resolved to non-public IP {ip_str}")
        if pinned is None:
            pinned = (ip_str, family)

    assert pinned is not None
    return pinned


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to a pre-validated public IP while preserving TLS SNI + cert verification."""

    def __init__(
        self,
        host: str,
        *,
        pinned_ip: str,
        port: int = 443,
        timeout: float = CONNECT_TIMEOUT_SECONDS,
        context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection pinned to a pre-validated public IP (prevents DNS rebinding SSRF)."""

    def __init__(
        self,
        host: str,
        *,
        pinned_ip: str,
        port: int = 80,
        timeout: float = CONNECT_TIMEOUT_SECONDS,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _SanitizedHTMLParser(HTMLParser):
    """Zero-execution HTML signal extractor for phishing form/title/APK cues."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self._skip_depth = 0
        self._in_title = False
        self.title_parts: list[str] = []
        self.meta_description: str = ""
        self.text_parts: list[str] = []
        self.form_count = 0
        self.has_password_field = False
        self.has_otp_field = False
        self.has_upi_field = False
        self.has_card_field = False
        self.has_phone_field = False
        self.form_actions: list[str] = []
        self.apk_links: list[str] = []
        self.site_name = ""
        self.refresh_to = ""
        self.script_count = 0
        self.script_text = ""
        self._in_script = False
        self.uses_telegram_bot = False
        self.field_names: set[str] = set()
        self.file_names: set[str] = set()
        self.layout: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        self._note_build(t, attr_map)
        if t in {"script", "style", "noscript", "svg", "template"}:
            self._skip_depth += 1
            if t == "script":
                self.script_count += 1
                self._in_script = True
            return
        if t == "title":
            self._in_title = True
            return
        if t == "meta":
            name = attr_map.get("name", "").lower()
            prop = attr_map.get("property", "").lower()
            if name == "description" or prop == "og:description":
                content = attr_map.get("content", "").strip()
                if content and not self.meta_description:
                    self.meta_description = content[:MAX_META_CHARS]
            elif prop == "og:site_name":
                self.site_name = attr_map.get("content", "").strip()[:MAX_TITLE_CHARS]
            elif attr_map.get("http-equiv", "").lower() == "refresh":
                refresh = _REFRESH_RE.match(attr_map.get("content", ""))
                if refresh and int(refresh.group(1)[:4]) <= 10:
                    self.refresh_to = refresh.group(2)
            return
        if t == "form":
            self.form_count += 1
            action = attr_map.get("action", "").strip()
            if action:
                resolved = urljoin(self.base_url, action)
                if len(self.form_actions) < 5:
                    self.form_actions.append(resolved)
            return
        if t == "input":
            itype = attr_map.get("type", "").lower()
            blob = " ".join(
                [
                    itype,
                    attr_map.get("name", ""),
                    attr_map.get("id", ""),
                    attr_map.get("placeholder", ""),
                    attr_map.get("aria-label", ""),
                    attr_map.get("autocomplete", ""),
                ]
            )
            if itype == "password":
                self.has_password_field = True
            if _OTP_RE.search(blob):
                self.has_otp_field = True
            if _UPI_RE.search(blob):
                self.has_upi_field = True
            if _CARD_RE.search(blob):
                self.has_card_field = True
            if itype == "tel" or _PHONE_RE.search(blob):
                self.has_phone_field = True
            return
        if t == "a":
            href = attr_map.get("href", "").strip()
            if href and ".apk" in href.lower():
                resolved = urljoin(self.base_url, href)
                if resolved not in self.apk_links and len(self.apk_links) < 5:
                    self.apk_links.append(resolved)

    def _note_build(self, tag: str, attrs: dict[str, str]) -> None:
        """Collect what the page is built from: form fields, file names and layout, never its texts."""
        if tag in _LAYOUT_TAGS and self.layout[-1:] != [tag] and len(self.layout) < MAX_FINGERPRINT_PARTS:
            self.layout.append(tag)
        if tag in {"input", "select", "textarea"}:
            kind = attrs.get("type", "").lower() or ("text" if tag == "input" else tag)
            name = _stable_name(attrs.get("name") or attrs.get("id") or "")
            if kind not in _NOT_FILLED_IN and not _SEARCH_FIELD_RE.search(name) and len(self.field_names) < MAX_FINGERPRINT_PARTS:
                self.field_names.add(f"{kind}:{name}")
        source = attrs.get("href" if tag == "link" else "action" if tag == "form" else "src", "")
        if tag == "form" and _TELEGRAM_BOT_RE.search(source):
            self.uses_telegram_bot = True
        if tag in {"link", "script", "img", "form"} and source and not source.startswith(("data:", "blob:")):
            name = _stable_name(urlparse(source).path.rstrip("/").rpartition("/")[2])
            if _FILE_NAME_RE.search(name) and len(self.file_names) < MAX_FINGERPRINT_PARTS:
                self.file_names.add(name)

    def fingerprints(self) -> list[str]:
        """Two copies of one page share at least one of these: fields with layout, or fields with file names.

        Copies often differ in one of the two. Empty when a page has too little to tell it from unrelated ones.
        """
        fields = sorted(self.field_names)
        if all(f.startswith("select:") for f in fields) or self.file_names & _SHARED_FORMS:
            return []
        builds = []
        if len(fields) + len(self.layout) >= MIN_FIELDS_AND_LAYOUT:
            builds.append(["layout", *fields, *self.layout])
        if len(fields) + len(self.file_names) >= MIN_FIELDS_AND_FILES:
            builds.append(["files", *fields, *sorted(self.file_names)])
        return [hashlib.sha256("\n".join(parts).encode("utf-8", "replace")).hexdigest()[:32] for parts in builds]

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script":
            self._in_script = False
        if t in {"script", "style", "noscript", "svg", "template"} and self._skip_depth > 0:
            self._skip_depth -= 1
        elif t == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_script and _TELEGRAM_BOT_RE.search(data):
            self.uses_telegram_bot = True
        if self._in_script and len(self.script_text) < MAX_SCRIPT_CHARS:
            self.script_text += data[:MAX_SCRIPT_CHARS]
        if self._skip_depth > 0:
            return
        cleaned = re.sub(r"\s+", " ", data).strip()
        if not cleaned:
            return
        if self._in_title:
            self.title_parts.append(cleaned)
        elif sum(len(p) for p in self.text_parts) < MAX_VISIBLE_TEXT_CHARS:
            self.text_parts.append(cleaned)


def _stable_name(name: str) -> str:
    return _CHANGING_PART_RE.sub("#", name.strip().lower())[:80]


def parse_html_signals(html_text: str, base_url: str) -> dict[str, Any]:
    """Parse sanitized HTML into structured phishing signals without executing scripts."""
    parser = _SanitizedHTMLParser(base_url)
    try:
        parser.feed(html_text)
        parser.close()
    except Exception:
        pass
    title = re.sub(r"\s+", " ", " ".join(parser.title_parts)).strip()[:MAX_TITLE_CHARS]
    visible_text = re.sub(r"\s+", " ", " ".join(parser.text_parts)).strip()[:MAX_VISIBLE_TEXT_CHARS]
    combined_text = f"{title} {visible_text[:600]}"
    is_doorway = len(visible_text) < DOORWAY_TEXT_CHARS and not parser.form_count
    script_jump = _SCRIPT_JUMP_RE.search(parser.script_text.replace("\\/", "/")) if is_doorway else None
    jump = parser.refresh_to or (script_jump.group(1) if script_jump else "")
    return {
        "page_title": title or None,
        "site_name": parser.site_name or None,
        "next_url": urljoin(base_url, jump) if jump else None,
        "needs_javascript": parser.script_count > 0 and len(visible_text) < 40 and not parser.form_count,
        "meta_description": parser.meta_description or None,
        "visible_text_snippet": visible_text or None,
        "form_count": parser.form_count,
        "has_password_field": parser.has_password_field,
        "has_otp_field": parser.has_otp_field or bool(_OTP_RE.search(combined_text) and parser.form_count > 0),
        "has_upi_field": parser.has_upi_field or bool(_UPI_RE.search(combined_text) and parser.form_count > 0),
        "has_card_field": parser.has_card_field,
        "has_phone_field": parser.has_phone_field,
        "form_actions": parser.form_actions,
        "apk_links_found": parser.apk_links,
        "sends_to_telegram_bot": parser.uses_telegram_bot,
        "page_fingerprints": parser.fingerprints(),
    }


def _single_hop_request(
    url: str,
    *,
    timeout: float = CONNECT_TIMEOUT_SECONDS,
    proxy_url: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Perform one isolated, anti-SSRF, cookie-less HTTP(S) GET request with capped body size."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme: {scheme}")
    host = parsed.hostname
    if not host:
        raise ValueError("Missing hostname")
    port = parsed.port or (443 if scheme == "https" else 80)
    if port not in {80, 443, 8080, 8443}:
        raise ValueError(f"Blocked non-standard port: {port}")

    # ALWAYS validate target hostname resolves solely to public IPs before touching network
    pinned_ip, _ = resolve_public_ip(host, port)

    target_path = parsed.path or "/"
    if parsed.query:
        target_path = f"{target_path}?{parsed.query}"

    req_headers = {
        "Host": host if (port in {80, 443}) else f"{host}:{port}",
        "User-Agent": SAFE_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,text/plain;q=0.8,*/*;q=0.1",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }

    if proxy_url:
        # Optional user-configured egress proxy for VPS IP isolation
        p = urlparse(proxy_url)
        if p.scheme not in {"http", "https"} or not p.hostname:
            raise ValueError("Invalid CLUEHUNTER_SANDBOX_PROXY URL")
        p_port = p.port or (443 if p.scheme == "https" else 8080)
        if p.scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                p.hostname, p_port, timeout=timeout, context=ssl.create_default_context()
            )
        else:
            conn = http.client.HTTPConnection(p.hostname, p_port, timeout=timeout)
        try:
            if scheme == "https":
                conn.set_tunnel(host, port)
                conn.request("GET", target_path, headers=req_headers)
            else:
                conn.request("GET", url, headers=req_headers)
            resp = conn.getresponse()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            ctype = headers.get("content-type", "").lower()
            is_text = any(ctype.startswith(pfx) for pfx in _TEXT_CONTENT_PREFIXES) or not ctype
            body = resp.read(MAX_BODY_BYTES) if (is_text and resp.status < 300) else b""
            return resp.status, headers, body
        finally:
            conn.close()

    if scheme == "https":
        conn = _PinnedHTTPSConnection(
            host,
            pinned_ip=pinned_ip,
            port=port,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
    else:
        conn = _PinnedHTTPConnection(host, pinned_ip=pinned_ip, port=port, timeout=timeout)

    try:
        conn.request("GET", target_path, headers=req_headers)
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        ctype = headers.get("content-type", "").lower()
        is_text = any(ctype.startswith(pfx) for pfx in _TEXT_CONTENT_PREFIXES) or not ctype
        body = resp.read(MAX_BODY_BYTES) if (is_text and 200 <= resp.status < 300) else b""
        return resp.status, headers, body
    finally:
        conn.close()


def inspect_url_isolated(
    url: str,
    *,
    timeout: float = CONNECT_TIMEOUT_SECONDS,
    max_redirects: int = MAX_REDIRECTS,
    proxy_url: str | None = None,
    requester: Any = None,
) -> dict[str, Any]:
    """Follow up to ``max_redirects`` safely (anti-SSRF every hop) and extract sanitized page signals."""
    current = url.strip()
    if "://" not in current:
        current = f"https://{current}"

    chain: list[dict[str, Any]] = []
    fetch_fn = requester or _single_hop_request
    status = 0
    headers: dict[str, str] = {}
    body = b""
    blocked_reason: str | None = None

    for hop in range(max_redirects + 1):
        try:
            status, headers, body = fetch_fn(current, timeout=timeout, proxy_url=proxy_url)
        except Exception as exc:
            blocked_reason = str(exc)
            headers, body = {}, b""  # what the previous stop sent says nothing about this one
            chain.append({"hop": hop, "url": current, "status": None, "error": blocked_reason})
            break

        chain.append({"hop": hop, "url": current, "status": status})
        if status in {301, 302, 303, 307, 308} and headers.get("location"):
            if hop >= max_redirects:
                blocked_reason = f"Exceeded maximum redirect limit ({max_redirects})."
                break
            next_url = urljoin(current, headers["location"].strip())
            current = next_url
            continue
        # Pages also send people on with HTML or a script instead of a redirect
        if body and 200 <= status < 300 and "html" in headers.get("content-type", ""):
            jump = parse_html_signals(body.decode("utf-8", errors="replace"), current)["next_url"]
            if jump and jump != current and hop < max_redirects:
                current = jump
                continue
        break

    final_parsed = urlparse(current)
    raw_final_host = (final_parsed.hostname or "").lower().rstrip(".")
    final_host = (
        raw_final_host.removeprefix("www.")
        if raw_final_host.startswith("www.") and raw_final_host.count(".") >= 2
        else raw_final_host
    )
    content_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
    content_disp = headers.get("content-disposition", "").lower()
    binary_download = (
        any(bt in content_type for bt in _BINARY_APK_TYPES)
        or ".apk" in content_disp
        or final_parsed.path.lower().endswith((".apk", ".xapk", ".exe", ".msi", ".zip"))
    )

    signals: dict[str, Any] = {}
    if body and not binary_download:
        decoded = body.decode("utf-8", errors="replace")
        signals = parse_html_signals(decoded, current)

    return {
        "executed": True,
        "reachable": status > 0 and blocked_reason is None,
        "blocked_reason": blocked_reason,
        "initial_url": url,
        "final_url": current,
        "final_domain": final_host or None,
        "redirect_count": max(0, len(chain) - 1),
        "redirect_chain": chain,
        "status_code": status or None,
        "content_type": content_type or None,
        "binary_download_detected": binary_download,
        "signals": signals,
    }


def main() -> int:
    apply_process_rlimits()
    raw = sys.stdin.read(16_384)
    try:
        req = json.loads(raw or "{}")
        url = str(req.get("url") or "").strip()
        timeout = float(req.get("timeout", CONNECT_TIMEOUT_SECONDS))
        max_redirects = int(req.get("max_redirects", MAX_REDIRECTS))
        proxy_url = os.environ.get("CLUEHUNTER_SANDBOX_PROXY", "").strip() or None
        if not url:
            raise ValueError("Missing url parameter")
        out = inspect_url_isolated(
            url,
            timeout=min(max(timeout, 1.0), 8.0),
            max_redirects=min(max(max_redirects, 0), 5),
            proxy_url=proxy_url,
        )
    except Exception as exc:
        out = {
            "executed": False,
            "reachable": False,
            "blocked_reason": str(exc),
            "initial_url": "",
            "final_url": "",
            "final_domain": None,
            "redirect_count": 0,
            "redirect_chain": [],
            "status_code": None,
            "content_type": None,
            "binary_download_detected": False,
            "signals": {},
        }
    sys.stdout.write(json.dumps(out, ensure_ascii=False))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
