"""Passive domain enrichment lookups (local fixtures + live cached RDAP and Certificate Transparency).

Strictly passive: never visits scam URLs, probes scammer servers, or executes APKs.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
import xml.etree.ElementTree as ElementTree
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from app.tricks import TRICKS

logger = logging.getLogger("cluehunter.lookups")

DEFAULT_FIXTURES_DIR = Path("data/fixtures")
DEFAULT_LOOKUP_CACHE_DIR = Path(".cache/lookups")
LOOKUP_TIMEOUT_SECONDS = 10.0
BLOCKLIST_URL = "https://security.cloudflare-dns.com/dns-query"  # refuses names Cloudflare knows as phishing or malware
BLOCKLIST_NAME = "Cloudflare"
BLOCKLIST_TIMEOUT_SECONDS = 4.0
SEARCH_TIMEOUT_SECONDS = 8.0
RDAP_URL = "https://rdap.org/domain/"  # forwards to the right registry, but sometimes hangs
RDAP_TIMEOUT_SECONDS = 5.0
REGISTRY_URLS = {tld: f"https://rdap.verisign.com/{tld}/v1/domain/" for tld in ("com", "net")}
NEWS_URL = "https://news.google.com/rss/search"
NEWS_TIMEOUT_SECONDS = 5.0
NEWS_RETRY_SECONDS = 300.0
NEWS_MAX_BYTES = 2_000_000
STATUS_MAX_AGE = timedelta(days=1)  # websites get switched off, and people post about them, long after registration

# Where people post about scams. Every other search result is ignored: anybody can put up a page that names a website,
# and "get your money back" scams do exactly that.
REPORT_SITES: dict[str, str] = {
    "truecaller.com": "Truecaller",
    "reddit.com": "Reddit",
    "quora.com": "Quora",
    "consumercomplaints.in": "Consumer Complaints",
    "voxya.com": "Voxya",
    "trustpilot.com": "Trustpilot",
}
_SCAM_WORD_RE = re.compile(r"scam|fraud|fake|phish|cheat|धोखा|धोखे|ठग|फ्रॉड|फर्जी|स्कैम", re.IGNORECASE)
_SWITCHED_OFF = {"clienthold", "serverhold", "redemptionperiod", "pendingdelete"}

# Per docs/PLAN.md Section 5: URL shorteners have no linking effect.
IGNORED_URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "rb.gy",
        "shorturl.at",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "rebrand.ly",
        "tiny.cc",
    }
)

# Genuine bank, government, courier, and utility domains (".bank.in" is restricted to RBI-regulated banks).
OFFICIAL_ROOTS: frozenset[str] = frozenset(
    {
        "bank.in", "gov.in", "nic.in",
        "sbi.co.in", "onlinesbi.sbi", "bank.sbi", "sbicard.com", "hdfcbank.com", "icicibank.com", "axisbank.com", "kotak.com",
        "canarabank.com", "pnbindia.in", "bankofbaroda.in", "unionbankofindia.co.in", "rbi.org.in",
        "npci.org.in", "paytm.com", "phonepe.com", "irctc.co.in",
        "delhivery.com", "bluedart.com", "dtdc.in", "dtdc.com",
        "mahadiscom.in", "bescom.org", "bescom.co.in", "tnebnet.org",
        "google.com", "sarvam.ai",
    }
)

# Websites of well-known companies, where only the company decides what a page says.
COMPANY_ROOTS: frozenset[str] = frozenset(
    {
        "apple.com", "amazon.in", "amazon.com", "flipkart.com",
        "swiggy.com", "swiggy.in", "zomato.com", "blinkit.com", "bigbasket.com", "myntra.com", "ajio.com",
        "meesho.com", "nykaa.com", "uber.com", "olacabs.com", "makemytrip.com", "goibibo.com", "bookmyshow.com",
        "jio.com", "airtel.in", "airtel.com", "airtelxstream.in", "myvi.in", "netflix.com", "hotstar.com", "spotify.com",
    }
)

# These open an app or its page in the app store. Anybody can make such a link, so they count only as the next stop of a
# company's own link.
APP_LINK_HOSTS: frozenset[str] = frozenset({"app.link", "onelink.me", "play.google.com", "apps.apple.com"})

# Platforms used by everybody: two messages mentioning one says nothing about a shared operator.
SHARED_PLATFORM_ROOTS: frozenset[str] = COMPANY_ROOTS | {
    "wa.me", "whatsapp.com", "t.me", "telegram.me", "telegram.org", "youtube.com", "youtu.be",
    "facebook.com", "fb.com", "instagram.com", "x.com", "twitter.com", "linkedin.com",
    "gmail.com", "outlook.com", "yahoo.com", "microsoft.com", "forms.gle", "g.co",
    "truecaller.com", "zoom.us", "github.com",
    "naukri.com", "indeed.com", "substack.com", "medium.com", "list-manage.com", "sendgrid.net",
}

# Anybody can open an account here, so the address itself, not its domain, points to one person.
FREE_MAIL_HOSTS: frozenset[str] = frozenset(
    {
        "gmail.com", "googlemail.com", "outlook.com", "outlook.in", "hotmail.com", "live.com", "msn.com",
        "yahoo.com", "yahoo.in", "yahoo.co.in", "ymail.com", "rediffmail.com", "icloud.com", "aol.com",
        "proton.me", "protonmail.com", "zohomail.in", "zohomail.com", "gmx.com", "mail.com", "yandex.com",
    }
)

# Google hosts where anybody can publish a page, so "google.com" is no evidence of safety there.
USER_CONTENT_HOSTS: frozenset[str] = frozenset(
    {"sites.google.com", "docs.google.com", "drive.google.com", "script.google.com", "forms.gle"}
)

# Anybody can publish under these for free, so the age of the main domain says nothing about the page.
FREE_SITE_HOSTS: frozenset[str] = frozenset(
    {
        "vercel.app", "netlify.app", "github.io", "gitlab.io", "pages.dev", "workers.dev", "r2.dev", "web.app",
        "firebaseapp.com", "blogspot.com", "wixsite.com", "weebly.com", "wordpress.com", "webflow.io", "square.site",
        "godaddysites.com", "herokuapp.com", "onrender.com", "replit.app", "glitch.me", "surge.sh",
        "000webhostapp.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
    }
)

_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$"
)
_BLOCKED_INTERNAL_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home", ".arpa")


def normalize_lookup_domain(domain: str) -> str:
    cleaned = domain.strip().lower().rstrip(".")
    if cleaned.startswith("www.") and cleaned.count(".") >= 2:
        cleaned = cleaned[4:]
    return cleaned


def is_ignored_shortener(domain: str) -> bool:
    return normalize_lookup_domain(domain) in IGNORED_URL_SHORTENERS


def _under(host: str, roots: frozenset[str]) -> bool:
    return any(host == root or host.endswith(f".{root}") for root in roots)


def is_official_domain(domain: str) -> bool:
    host = normalize_lookup_domain(domain)
    return _under(host, OFFICIAL_ROOTS) and not _under(host, USER_CONTENT_HOSTS)


def is_non_attributable_domain(domain: str) -> bool:
    """True when sharing ``domain`` cannot show that two messages come from the same scammer."""
    host = normalize_lookup_domain(domain)
    return is_ignored_shortener(host) or _under(host, OFFICIAL_ROOTS) or _under(host, SHARED_PLATFORM_ROOTS)


def registered_domain(host: str) -> str:
    """The part of a host name somebody registered: ``login.bank.co.in`` gives ``bank.co.in``."""
    labels = normalize_lookup_domain(host).split(".")
    if _under(host, FREE_SITE_HOSTS):
        return ".".join(labels)
    keep = 3 if len(labels[-1]) == 2 and len(labels) > 2 and labels[-2] in {"co", "com", "net", "org", "gov", "ac"} else 2
    return ".".join(labels[-keep:])


def is_well_known_site(domain: str) -> bool:
    """True on a site run by a known organisation, so using that organisation's name there is not a disguise."""
    host = normalize_lookup_domain(domain)
    return is_non_attributable_domain(host) and not _under(host, USER_CONTENT_HOSTS)


def is_organisations_own_site(domain: str) -> bool:
    """True on the real website of a bank, office or well-known company. Unlike WhatsApp, nobody else can post there."""
    return is_official_domain(domain) or _under(normalize_lookup_domain(domain), COMPANY_ROOTS)


def is_app_link(host: str) -> bool:
    return _under(normalize_lookup_domain(host), APP_LINK_HOSTS)


def is_own_website(host: str) -> bool:
    """True when the whole address belongs to one owner, not to somebody's page on a platform or a free host."""
    host = normalize_lookup_domain(host)
    site = registered_domain(host)
    return host in (site, f"www.{site}") and not is_non_attributable_domain(host) and not _under(host, FREE_SITE_HOSTS)


def is_publishable_site(site: str) -> bool:
    """False for sites that must never be called a scam: genuine and shared ones, demo addresses, and bad names."""
    try:
        host = validate_domain_for_lookup(site)
    except ValueError:
        return False
    return not (host.endswith(".example") or is_non_attributable_domain(host) or host in FREE_SITE_HOSTS)


def is_switched_off(rdap: dict[str, Any]) -> bool:
    """True when the registry or the seller of the name has taken it off the internet."""
    return any(re.sub(r"[^a-z]", "", str(s).lower()) in _SWITCHED_OFF for s in rdap.get("status") or [])


def _short_results(results: Any) -> list[dict[str, str]]:
    short = []
    for item in results if isinstance(results, list) else []:
        if not isinstance(item, dict):
            continue
        try:
            host = urlparse(str(item.get("url") or "")).hostname or ""
        except ValueError:
            continue
        title, text = (" ".join(str(item.get(key) or "").split()) for key in ("title", "description"))
        if host and (title or text):
            short.append({"found_on": registered_domain(host), "title": title[:140], "text": text[:300]})
    return short[:6]


def _reports_in(results: Any, site: str) -> list[dict[str, str]]:
    """Search results where people discuss exactly this website as a possible scam, one per place."""
    names_site = re.compile(rf"(?<![\w-]){re.escape(site)}(?![\w-]|\.\w)", re.IGNORECASE)
    found: dict[str, dict[str, str]] = {}
    for item in results if isinstance(results, list) else []:
        if not isinstance(item, dict):
            continue
        title, text = (" ".join(str(item.get(key) or "").split()) for key in ("title", "description"))
        try:
            url = urlparse(str(item.get("url") or ""))
            place = REPORT_SITES.get(registered_domain(url.hostname or ""))
        except ValueError:
            continue
        if place == "Trustpilot" and url.path not in (f"/review/{site}", f"/review/www.{site}"):
            continue  # its lists of companies quote complaints about the others
        said = f"{title} {text}".replace("[.]", ".")
        words = names_site.sub(" ", f"{url.path} {said}")
        if place and url.scheme == "https" and names_site.search(said) and _SCAM_WORD_RE.search(words):
            found.setdefault(place, {"source": place, "title": title, "url": f"https://{url.hostname}{url.path}"[:500]})
    return list(found.values())[:3]


def _news_articles(feed: bytes) -> list[dict[str, str]]:
    """The first three articles about scams in a news feed, at most one per newspaper."""
    found: dict[str, dict[str, str]] = {}
    for item in ElementTree.fromstring(feed).iter("item"):
        source = " ".join((item.findtext("source") or "").split())
        title = " ".join((item.findtext("title") or "").split()).removesuffix(f" - {source}")
        url = item.findtext("link") or ""
        try:
            date = parsedate_to_datetime(item.findtext("pubDate") or "").date().isoformat()
        except ValueError:
            continue
        if source and url.startswith("https://news.google.com/") and _SCAM_WORD_RE.search(title):
            found.setdefault(source, {"title": title[:200], "source": source[:60], "url": url, "date": date})
    return list(found.values())[:3]


def is_attributable_email(address: str) -> bool:
    """True when two messages using ``address`` probably come from one sender (big companies' addresses get faked)."""
    host = address.rpartition("@")[2].lower()
    return host in FREE_MAIL_HOSTS or not is_non_attributable_domain(host)


def validate_domain_for_lookup(domain: str) -> str:
    """Validate that ``domain`` is a safe public/synthetic hostname (blocks IPs, paths, localhost)."""
    norm = normalize_lookup_domain(domain)
    if not norm or len(norm) > 253:
        raise ValueError(f"Invalid domain for passive lookup: '{domain}'")
    if not _DOMAIN_RE.match(norm):
        raise ValueError(f"Invalid hostname format for passive lookup: '{domain}'")
    if norm == "localhost" or any(norm.endswith(sfx) for sfx in _BLOCKED_INTERNAL_SUFFIXES):
        raise ValueError(f"Internal/localhost domain rejected: '{domain}'")
    return norm


def _parse_rdap_payload(domain: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Extract registrar name and registration timestamp from a standard RDAP JSON object."""
    registrar: str | None = None
    for entity in payload.get("entities") or []:
        if not isinstance(entity, dict):
            continue
        roles = [str(r).lower() for r in (entity.get("roles") or [])]
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and str(prop[0]).lower() == "fn":
                    registrar = str(prop[3]).strip()
                    break
        if not registrar and entity.get("handle"):
            registrar = str(entity["handle"]).strip()
        if registrar:
            break

    registered_at: str | None = None
    for event in payload.get("events") or []:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction", "")).lower()
        if action in {"registration", "registered"} and event.get("eventDate"):
            registered_at = str(event["eventDate"]).strip()
            break

    return {
        "domain": domain,
        "registrar": registrar,
        "registered_at": registered_at,
        "status": list(payload.get("status") or []),
        "available": bool(registrar or registered_at),
        "fixture": False,
        "source": "rdap.org",
    }


def _parse_crtsh_payload(domain: str, rows: list[Any]) -> dict[str, Any]:
    """Normalize crt.sh JSON entries into deduplicated certificate metadata."""
    certs_by_key: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        cert_id = str(row.get("id") or row.get("serial_number") or "").strip()
        issuer = str(row.get("issuer_name") or "").strip()
        not_before = str(row.get("not_before") or "").strip()
        raw_names = str(row.get("name_value") or row.get("common_name") or "")
        sans = sorted(
            {
                normalize_lookup_domain(n.lstrip("*."))
                for n in raw_names.splitlines()
                if n.strip() and "." in n
            }
        )
        key = cert_id or hashlib.sha256(f"{issuer}|{not_before}|{','.join(sans)}".encode()).hexdigest()[:24]
        if key not in certs_by_key:
            certs_by_key[key] = {
                "fingerprint": f"crtsh:{key}",
                "issuer": issuer or "unknown",
                "not_before": not_before or None,
                "san_domains": sans or [domain],
            }
        else:
            merged = sorted(set(certs_by_key[key]["san_domains"]) | set(sans))
            certs_by_key[key]["san_domains"] = merged

    certs = list(certs_by_key.values())[:25]
    return {
        "domain": domain,
        "certificates": certs,
        "available": bool(certs),
        "fixture": False,
        "source": "crt.sh",
    }


class LookupService:
    """Passive RDAP, Certificate Transparency, and feed lookup service with fixtures & disk cache."""

    def __init__(
        self,
        *,
        fixtures_dir: str | Path = DEFAULT_FIXTURES_DIR,
        cache_dir: str | Path | None = None,
        allow_live: bool = True,
        timeout: float = LOOKUP_TIMEOUT_SECONDS,
        http_client: httpx.Client | None = None,
        search_url: str = "",
        search_key: str = "",
    ) -> None:
        self.search_url = re.sub(r"(?:/v\d)?/*$", "", search_url.strip())
        self.search_key = search_key
        self.fixtures_dir = Path(fixtures_dir)
        self.cache_dir = Path(
            cache_dir or os.getenv("CLUEHUNTER_LOOKUP_CACHE_DIR") or DEFAULT_LOOKUP_CACHE_DIR
        )
        self.allow_live = allow_live
        self.timeout = timeout
        self._external_client = http_client

        self._news_failed_at: dict[str, float] = {}
        self._saved_news = self._load_fixture_file("news.json")
        self._rdap_fixtures = self._load_fixture_file("rdap.json")
        self._cert_fixtures = self._load_fixture_file("certs.json")
        self._feed_fixtures = self._load_fixture_file("feeds.json")

    def _load_fixture_file(self, filename: str) -> dict[str, Any]:
        path = self.fixtures_dir / filename
        if not path.is_file():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {normalize_lookup_domain(k): v for k, v in data.items()}
        except (OSError, json.JSONDecodeError):
            return {}
        return {}

    def _cache_path(self, kind: str, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.cache_dir / kind / f"{digest}.json"

    def _read_cache(self, kind: str, key: str, *, max_age: timedelta | None = None) -> dict[str, Any] | None:
        path = self._cache_path(kind, key)
        if not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("result"), dict):
                oldest = (datetime.now(timezone.utc) - max_age).isoformat() if max_age else ""
                if str(data.get("cached_at") or "") < oldest:
                    return None
                return {**data["result"], "cached": True}
        except (OSError, json.JSONDecodeError):
            return None
        return None

    def _write_cache(self, kind: str, key: str, result: dict[str, Any]) -> None:
        path = self._cache_path(kind, key)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "cached_at": datetime.now(timezone.utc).isoformat(),
            "kind": kind,
            "key": key,
            "result": result,
        }
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    def _get_client(self) -> tuple[httpx.Client, bool]:
        if self._external_client is not None:
            return self._external_client, False
        return httpx.Client(timeout=self.timeout, follow_redirects=True), True

    @staticmethod
    def _ask_registry(client: httpx.Client, root: str) -> httpx.Response:
        """Ask once more if rdap.org hangs, is overloaded or is down: a missing answer hides how new a website is."""
        kwargs: dict[str, Any] = {
            "headers": {"Accept": "application/rdap+json, application/json"},
            "timeout": RDAP_TIMEOUT_SECONDS,
        }
        try:
            resp = client.get(f"{RDAP_URL}{root}", **kwargs)
            if resp.status_code != 429 and resp.status_code < 500:
                return resp
        except httpx.HTTPError:
            pass
        return client.get(f"{REGISTRY_URLS.get(root.rpartition('.')[2], RDAP_URL)}{root}", **kwargs)

    def rdap_lookup(self, domain: str, *, use_cache: bool = True) -> dict[str, Any]:
        """Passive RDAP registration date and registrar lookup (fixture -> cache -> live rdap.org)."""
        norm = validate_domain_for_lookup(domain)
        if is_ignored_shortener(norm):
            return {
                "domain": norm,
                "available": False,
                "ignored_shortener": True,
                "fixture": False,
                "note": "URL shortener domain ignored for campaign linking.",
            }

        if norm in self._rdap_fixtures:
            entry = self._rdap_fixtures[norm]
            return {**entry, "domain": norm, "available": True, "fixture": True, "cached": True}

        if norm.endswith(".example"):
            return {
                "domain": norm,
                "registrar": None,
                "registered_at": None,
                "available": False,
                "fixture": True,
                "note": "No fixture found for synthetic .example domain.",
            }

        root = registered_domain(norm)  # registries only know "example.com", not "login.example.com"
        if use_cache:
            cached = self._read_cache("rdap", root, max_age=STATUS_MAX_AGE if self.allow_live else None)
            if cached is not None:
                return {**cached, "domain": norm}

        if not self.allow_live:
            return {
                "domain": norm,
                "registrar": None,
                "registered_at": None,
                "available": False,
                "fixture": False,
                "note": "Live lookups disabled.",
            }

        stale = self._read_cache("rdap", root) if use_cache else None  # an old answer beats none if the registry is down
        client, own = self._get_client()
        try:
            resp = self._ask_registry(client, root)
            if resp.status_code >= 400:
                return {**stale, "domain": norm} if stale else {
                    "domain": norm,
                    "available": False,
                    "fixture": False,
                    "error": f"RDAP returned HTTP {resp.status_code}",
                }
            payload = resp.json()
            if not isinstance(payload, dict):
                raise ValueError("unexpected reply")
            parsed = _parse_rdap_payload(norm, payload)
            if use_cache:
                self._write_cache("rdap", root, parsed)
            return {**parsed, "cached": False}
        except (httpx.HTTPError, ValueError) as exc:
            return {**stale, "domain": norm} if stale else {
                "domain": norm,
                "available": False,
                "fixture": False,
                "error": f"RDAP lookup failed: {exc}",
            }
        finally:
            if own:
                client.close()

    def cert_lookup(self, domain: str, *, use_cache: bool = True) -> dict[str, Any]:
        """Passive Certificate Transparency lookup (fixture -> cache -> live crt.sh)."""
        norm = validate_domain_for_lookup(domain)
        if is_ignored_shortener(norm):
            return {
                "domain": norm,
                "certificates": [],
                "available": False,
                "ignored_shortener": True,
                "fixture": False,
                "note": "URL shortener domain ignored for campaign linking.",
            }

        if norm in self._cert_fixtures:
            entry = self._cert_fixtures[norm]
            return {**entry, "domain": norm, "available": True, "fixture": True, "cached": True}

        if norm.endswith(".example"):
            return {
                "domain": norm,
                "certificates": [],
                "available": False,
                "fixture": True,
                "note": "No certificate fixture found for synthetic .example domain.",
            }

        if use_cache:
            cached = self._read_cache("certs", norm)
            if cached is not None:
                return cached

        if not self.allow_live:
            return {
                "domain": norm,
                "certificates": [],
                "available": False,
                "fixture": False,
                "note": "Live lookups disabled.",
            }

        client, own = self._get_client()
        try:
            resp = client.get(
                "https://crt.sh/",
                params={"q": norm, "output": "json"},
                headers={"User-Agent": "ClueHunter/0.1 (passive CT lookup)"},
            )
            if resp.status_code >= 400:
                return {
                    "domain": norm,
                    "certificates": [],
                    "available": False,
                    "fixture": False,
                    "error": f"crt.sh returned HTTP {resp.status_code}",
                }
            rows = resp.json()
            if not isinstance(rows, list):
                rows = []
            parsed = _parse_crtsh_payload(norm, rows)
            if use_cache:
                self._write_cache("certs", norm, parsed)
            return {**parsed, "cached": False}
        except (httpx.HTTPError, ValueError) as exc:
            return {
                "domain": norm,
                "certificates": [],
                "available": False,
                "fixture": False,
                "error": f"Certificate lookup failed: {exc}",
            }
        finally:
            if own:
                client.close()

    def web_research(self, domain: str, *, page_name: str = "", use_cache: bool = True) -> dict[str, list[dict[str, str]]]:
        """What the web says about a website, found through the operator's Firecrawl account or server.

        ``reports`` are posts where people call it a scam, ``mentions`` is everything found about it, and ``same_name``
        is what turns up for the name its page uses. Only those two names are sent. A failed search counts as "nothing
        found", so it can never clear or flag a site.
        """
        nothing: dict[str, list[dict[str, str]]] = {"reports": [], "mentions": [], "same_name": []}
        if not self.search_url.startswith(("http://", "https://")) or not self.allow_live or not is_publishable_site(domain):
            return nothing
        site = registered_domain(domain)
        queries = {"mentions": f'"{site}" scam'}
        if page_name:
            queries["same_name"] = f"{page_name} official website"
        key = f"{site} {page_name}".strip()
        cached = self._read_cache("research", key, max_age=STATUS_MAX_AGE) if use_cache else None
        if cached is not None:
            return {part: list(cached[part]) for part in nothing}
        with ThreadPoolExecutor(max_workers=2) as pool:
            found = dict(zip(queries, pool.map(self._search, queries.values())))
        results = found["mentions"]
        research = {
            "reports": _reports_in(results, site),
            "mentions": _short_results(results),
            "same_name": _short_results(found.get("same_name")),
        }
        if use_cache and None not in found.values():
            self._write_cache("research", key, research)
        return research

    def _search(self, query: str) -> list[Any] | None:
        """None when the search failed, so that a failure is never saved as "nothing found"."""
        client, own = self._get_client()
        try:
            resp = client.post(
                f"{self.search_url}/v2/search",
                json={"query": query, "limit": 10, "sources": ["web"]},
                headers={"Authorization": f"Bearer {self.search_key}"} if self.search_key else {},
                timeout=SEARCH_TIMEOUT_SECONDS,
                follow_redirects=False,
            )
            resp.raise_for_status()
            results = resp.json()["data"].get("web")
            return results if isinstance(results, list) else []
        except (httpx.HTTPError, ValueError, KeyError, AttributeError, TypeError) as exc:
            logger.warning("The Firecrawl search failed (%s). Check CLUEHUNTER_FIRECRAWL_URL.", type(exc).__name__)
            return None
        finally:
            if own:
                client.close()

    def trick_news(self, trick: str) -> list[dict[str, str]]:
        """Recent news about a known scam. Only our own search words are sent, so it is the same for everyone who asks."""
        if trick not in TRICKS or not self.allow_live:
            return []
        cached = self._read_cache("news", trick, max_age=STATUS_MAX_AGE)
        if cached is not None:
            return list(cached["articles"])
        # Google refuses a server that asks a lot, so older articles are kept for that, each with its date
        saved = self._read_cache("news", trick) or {"articles": self._saved_news.get(trick, [])}
        if time.monotonic() - self._news_failed_at.get(trick, float("-inf")) < NEWS_RETRY_SECONDS:
            return list(saved["articles"])
        client, own = self._get_client()
        try:
            query = {"q": f"{TRICKS[trick].search} when:1y", "hl": "en-IN", "gl": "IN", "ceid": "IN:en"}
            resp = client.get(NEWS_URL, params=query, timeout=NEWS_TIMEOUT_SECONDS)
            resp.raise_for_status()
            if len(resp.content) > NEWS_MAX_BYTES:
                raise ValueError("the feed is too large")
            articles = _news_articles(resp.content)
        except (httpx.HTTPError, ValueError, ElementTree.ParseError) as exc:
            logger.warning("The news search failed (%s)", type(exc).__name__)
            self._news_failed_at[trick] = time.monotonic()
            return list(saved["articles"])
        finally:
            if own:
                client.close()
        articles = articles or list(saved["articles"])
        self._write_cache("news", trick, {"articles": articles})
        return articles

    def feed_check(self, domain_or_indicator: str) -> dict[str, Any]:
        """Ask Cloudflare whether it blocks this website as phishing or malware.

        Only the website's name is sent, and the website itself is never contacted. Sites of known organisations are
        not asked about, so a mistake on Cloudflare's side can never turn a real bank into a scam. "Not listed" says
        nothing about safety: new scam sites are usually missing.
        """
        key = domain_or_indicator.strip().lower()
        host = normalize_lookup_domain((urlparse(key if "://" in key else f"//{key}").hostname) or "")
        for known in (key, host):
            if known in self._feed_fixtures:
                return {**self._feed_fixtures[known], "query": key, "fixture": True}
        result = {"query": key, "listed": False, "feeds_checked": [], "fixture": host.endswith(".example")}
        if result["fixture"] or not self.allow_live or is_well_known_site(host):
            return result
        try:
            validate_domain_for_lookup(host)
        except ValueError:
            return result
        client, own = self._get_client()
        try:
            resp = client.get(
                BLOCKLIST_URL,
                params={"name": host, "type": "A"},
                headers={"Accept": "application/dns-json"},
                timeout=BLOCKLIST_TIMEOUT_SECONDS,
            )
            resp.raise_for_status()
            answers = resp.json().get("Answer") or []
            listed = any(isinstance(a, dict) and a.get("data") == "0.0.0.0" for a in answers)
            return {**result, "listed": listed, "feeds_checked": [BLOCKLIST_NAME]}
        except (httpx.HTTPError, ValueError, AttributeError, TypeError) as exc:
            return {**result, "error": f"Blocklist check failed: {type(exc).__name__}"}
        finally:
            if own:
                client.close()
