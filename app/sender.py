"""Who an email says it is from, and whether that adds up. Fixed rules only, and it never calls a sender genuine."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import NamedTuple

from app.extract import find_email_addresses
from app.link_sandbox import inspect_url_statically
from app.lookups import FREE_MAIL_HOSTS, is_non_attributable_domain

_HEADER_RE = re.compile(r"[\s>*]*(from|sender|reply[- ]to)\s*:\s*", re.IGNORECASE)
_FORWARDED_RE = re.compile(r"^.{0,20}\bforwarded message\b", re.IGNORECASE | re.MULTILINE)
_NAME_LINES = 8  # copied emails often start with a bare "Name <address>" line

# Genuine senders whose names would otherwise look like imitations. Not trusted for links.
_KNOWN_SENDER_HOSTS = (
    "hdfcbank.net", "hdfclife.com", "hdfcergo.com", "icicilombard.com", "icicidirect.com", "iciciprulife.com",
    "sbilife.co.in", "kotaksecurities.com", "pnb.co.in", "bankofbaroda.com",
)


class _Organisation(NamedTuple):
    label: str
    name: re.Pattern[str]
    glued: str = ""  # distinctive enough to spot inside an address such as "hdfcalerts"


def _org(label: str, name: str, glued: str = "") -> _Organisation:
    return _Organisation(label, re.compile(rf"\b(?:{name})\b", re.IGNORECASE), glued)


_ORGANISATIONS = (
    _org("State Bank of India", "state bank|sbi|yono"),
    _org("HDFC Bank", "hdfc", "hdfc"),
    _org("ICICI Bank", "icici", "icici"),
    _org("Axis Bank", "axis bank", "axisbank"),
    _org("Kotak Bank", "kotak (?:bank|mahindra)", "kotakbank"),
    _org("Punjab National Bank", "pnb|punjab national bank"),
    _org("the Reserve Bank of India", "rbi|reserve bank"),
    _org("the Income Tax Department", r"income[\s.-]?tax", "incometax"),
    _org("Aadhaar", "uidai|aadhaar|aadhar", "aadhaar"),
    _org("EPFO", "epfo", "epfo"),
    _org("IRCTC", "irctc", "irctc"),
    _org("India Post", "india ?post", "indiapost"),
    _org("customs", "india customs|indian customs|customs (?:department|office|officer|duty|clearance)"),
    _org("the police", "police|cbi|cyber ?crime|enforcement directorate", "cybercrime"),
    _org("the government", "government of|govt|ministry of"),
    _org("Paytm", "paytm", "paytm"),
    _org("PhonePe", "phonepe", "phonepe"),
    _org("Amazon", "amazon", "amazon"),
    _org("Flipkart", "flipkart", "flipkart"),
    _org("Netflix", "netflix", "netflix"),
    _org("Microsoft", "microsoft", "microsoft"),
    _org("Google", "google"),
)
# Plenty of real banks are not listed above, so this one only counts on a free account
_ANY_BANK = _org("a bank", "bank")


@dataclass(frozen=True)
class SenderCheck:
    address: str
    warnings: list[str] = field(default_factory=list)


def _claimed_in(name: str) -> _Organisation | None:
    return next((org for org in _ORGANISATIONS if org.name.search(name)), None)


def _find_sender(text: str) -> tuple[str, str, str]:
    """Return ``(name, address, reply_to)``, each empty when missing."""
    forwarded = _FORWARDED_RE.search(text)
    text = text[forwarded.end() :] if forwarded else text
    name = address = reply_to = ""
    for start, end, found, is_recipient in find_email_addresses(text):
        if is_recipient:
            continue
        line_start = text.rfind("\n", 0, start) + 1
        before = text[line_start:start][:200]
        header = _HEADER_RE.match(before)
        if header and header.group(1).lower().startswith("reply"):
            reply_to = reply_to or found
        elif not address and (
            header or (before.endswith("<") and text[end : end + 1] == ">" and text.count("\n", 0, start) < _NAME_LINES)
        ):
            name, address = before[header.end() if header else 0 :].strip(" \t\"'<>*"), found
    return name, address, reply_to


def check_sender(text: str) -> SenderCheck | None:
    """Look for an email sender in ``text`` and list what is wrong with it. ``None`` when no sender is shown."""
    name, address, reply_to = _find_sender(text)
    if not address:
        return None
    local, _, host = address.rpartition("@")
    warnings: list[str] = []
    claimed = _claimed_in(name)
    is_free = host in FREE_MAIL_HOSTS

    if is_free:
        words, letters = re.sub(r"[^a-z]+", " ", local), re.sub(r"[^a-z]+", "", local)
        claimed = (
            claimed
            or (_ANY_BANK if _ANY_BANK.name.search(name) else None)
            or _claimed_in(words)
            or next((org for org in _ORGANISATIONS if org.glued and org.glued in letters), None)
        )
        if claimed:
            warnings.append(f"It uses the name of {claimed.label}, but it was sent from a free {host} account.")
    elif not is_non_attributable_domain(host) and not any(
        host == known or host.endswith(f".{known}") for known in _KNOWN_SENDER_HOSTS
    ):
        imitated = claimed.label if claimed else inspect_url_statically(f"https://{host}", host)["impersonated_brand"]
        if imitated:
            warnings.append(f"It uses the name of {imitated}, but {host} is not an address we know for them.")

    reply_host = reply_to.rpartition("@")[2]
    if reply_host in FREE_MAIL_HOSTS and not is_free:
        warnings.append(f"Your reply would go to a different, free {reply_host} account.")
    return SenderCheck(address=address, warnings=warnings)
