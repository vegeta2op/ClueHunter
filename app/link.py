"""Deterministic campaign linking rules and confidence scoring (NO AI decision).

Implements docs/PLAN.md Section 5 exactly:
- Strong: same UPI ID, phone number, or non-shortener domain -> links two messages alone.
- Medium: domains share a TLS certificate, OR share a registrar and were registered within 48h, OR the links open
          pages built the same way (scam kits are sold to many people, so this proves no shared operator)
          -> requires a second medium signal OR a matching script (weak) signal.
- Weak:   same script (matching cues in a similar order) -> never links by itself.
- Ignored: URL shorteners, official bank/government domains, shared platforms (YouTube, WhatsApp),
  common registrars alone -> no effect.
"""

from __future__ import annotations

import re
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from itertools import combinations
from typing import Literal

from pydantic import BaseModel, Field

from app.lookups import (
    FREE_MAIL_HOSTS,
    LookupService,
    is_attributable_email,
    is_non_attributable_domain,
    normalize_lookup_domain,
)
from app.models import MessageRecord

EvidenceStrength = Literal["strong", "medium", "weak"]
ConfidenceLevel = Literal["High", "Medium", "Low"]

RDAP_TIMING_WINDOW_HOURS = 48.0

# A popular scam can reach thousands of messages. Above this size, a shared UPI, phone or domain links everybody to
# its first few messages instead of to each other: the same campaign, without millions of lines.
MAX_FULLY_LINKED = 40
HUB_MESSAGES = 5


PagesByMessage = dict[str, dict[str, str]]  # message ID -> fingerprint of a page its links open -> that page's website


class EvidenceItem(BaseModel):
    """One auditable piece of evidence explaining why two messages were linked."""

    strength: EvidenceStrength
    kind: str
    detail: str
    value: str | None = None
    fixture: bool = False


class LinkEdge(BaseModel):
    """Deterministic link between two messages with click-to-inspect evidence."""

    source: str
    target: str
    strength: Literal["strong", "medium"]
    evidence: list[EvidenceItem] = Field(default_factory=list)


class Campaign(BaseModel):
    """Connected component of 2+ linked messages under a neutral ID (e.g. CH-001)."""

    id: str
    message_ids: list[str]
    confidence: ConfidenceLevel
    possible: bool = False
    edges: list[LinkEdge] = Field(default_factory=list)
    shared_indicators: list[dict[str, str]] = Field(default_factory=list)
    dominant_tactics: list[str] = Field(default_factory=list)
    languages: list[str] = Field(default_factory=list)


class LinkingResult(BaseModel):
    """Full output of deterministic campaign linking over a set of MessageRecords."""

    campaigns: list[Campaign] = Field(default_factory=list)
    edges: list[LinkEdge] = Field(default_factory=list)
    unlinked_ids: list[str] = Field(default_factory=list)


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _lcs_length(seq_a: list[str], seq_b: list[str]) -> int:
    if not seq_a or not seq_b:
        return 0
    dp = [0] * (len(seq_b) + 1)
    for item_a in seq_a:
        prev = 0
        for j, item_b in enumerate(seq_b, start=1):
            temp = dp[j]
            if item_a == item_b:
                dp[j] = prev + 1
            else:
                dp[j] = max(dp[j], dp[j - 1])
            prev = temp
    return dp[-1]


_IMPERSONATION_CANONICAL_GROUPS: dict[str, set[str]] = {
    "bank": {"bank", "sbi", "hdfc", "icici", "axis", "pnb", "bob", "kotak", "rbi", "kyc", "upi", "npci"},
    "police": {"police", "cyber", "cbi", "crime", "narcotics", "court", "enforcement", "ed", "ncb", "inspector"},
    "customs": {"customs", "post", "indiapost", "parcel", "courier", "speedpost", "dhl", "fedex"},
    "electricity": {"electricity", "power", "bill", "discom", "bescom", "msedcl", "mahavitaran", "bijli"},
    "employer": {"employer", "hr", "job", "recruiter", "company"},
}


# Generic words that identify a kind of institution, never a person
IMPERSONATION_WORDS = frozenset(_IMPERSONATION_CANONICAL_GROUPS).union(*_IMPERSONATION_CANONICAL_GROUPS.values())


def _canonical_impersonation_tokens(target: str) -> set[str]:
    words = set(re.findall(r"[a-z0-9]+", target.lower()))
    canonical = set(words)
    for group_name, synonyms in _IMPERSONATION_CANONICAL_GROUPS.items():
        if words & synonyms:
            canonical.add(group_name)
    return canonical


def compute_script_match(rec_a: MessageRecord, rec_b: MessageRecord) -> EvidenceItem | None:
    """Return a Weak EvidenceItem if two messages share matching cues in a similar order."""
    seq_a = [c.type for c in rec_a.cues]
    seq_b = [c.type for c in rec_b.cues]
    if len(seq_a) < 2 or len(seq_b) < 2:
        return None

    # Deduplicate consecutive duplicates while preserving tactic flow order
    def _collapse(seq: list[str]) -> list[str]:
        out: list[str] = []
        for item in seq:
            if not out or out[-1] != item:
                out.append(item)
        return out

    flow_a = _collapse(seq_a)
    flow_b = _collapse(seq_b)
    set_a = set(flow_a)
    set_b = set(flow_b)
    shared = set_a & set_b
    if len(shared) < 2:
        return None

    # If both messages specify impersonation targets (e.g. "SBI bank" vs "bank"), check canonical overlap
    targets_a: set[str] = set()
    for c in rec_a.cues:
        if c.type == "impersonation" and c.target:
            targets_a.update(_canonical_impersonation_tokens(c.target))
    targets_b: set[str] = set()
    for c in rec_b.cues:
        if c.type == "impersonation" and c.target:
            targets_b.update(_canonical_impersonation_tokens(c.target))
    if targets_a and targets_b and not (targets_a & targets_b):
        return None

    jaccard = len(shared) / len(set_a | set_b)
    lcs = _lcs_length(flow_a, flow_b)
    order_ratio = lcs / min(len(flow_a), len(flow_b))

    if jaccard >= 0.5 and order_ratio >= 0.6:
        ordered_shared = sorted(shared)
        return EvidenceItem(
            strength="weak",
            kind="similar_script",
            value=",".join(ordered_shared),
            detail=(
                f"Matching tactic script ({', '.join(ordered_shared)}; "
                f"overlap={jaccard:.2f}, order={order_ratio:.2f})"
            ),
            fixture=False,
        )
    return None


def _extract_strong_sets(record: MessageRecord) -> dict[str, set[str]]:
    result: dict[str, set[str]] = {"upi": set(), "phone": set(), "email": set(), "domain": set()}
    for ind in record.indicators:
        if ind.type == "upi":
            result["upi"].add(ind.value.lower())
        elif ind.type == "phone":
            result["phone"].add(ind.value)
        elif ind.type == "email" and is_attributable_email(ind.value):
            result["email"].add(ind.value)
            host = ind.value.rpartition("@")[2]
            if host not in FREE_MAIL_HOSTS:
                result["domain"].add(normalize_lookup_domain(host))
        elif ind.type == "domain":
            norm = normalize_lookup_domain(ind.value)
            if not is_non_attributable_domain(norm):
                result["domain"].add(norm)
    return result


def evaluate_pair(
    rec_a: MessageRecord,
    rec_b: MessageRecord,
    *,
    rdap_by_domain: dict[str, dict],
    certs_by_domain: dict[str, dict],
    pages_by_message: PagesByMessage | None = None,
) -> LinkEdge | None:
    """Apply deterministic Strong / Medium / Weak / Ignored linking rules to a message pair."""
    strong_items: list[EvidenceItem] = []
    medium_items: list[EvidenceItem] = []

    sets_a = _extract_strong_sets(rec_a)
    sets_b = _extract_strong_sets(rec_b)

    # 1. Strong evidence: same UPI, phone, email address, or non-shortener domain
    for ind_type, label in (
        ("upi", "shared_upi"),
        ("phone", "shared_phone"),
        ("email", "shared_email"),
        ("domain", "shared_domain"),
    ):
        for val in sorted(sets_a[ind_type] & sets_b[ind_type]):
            strong_items.append(
                EvidenceItem(
                    strength="strong",
                    kind=label,
                    value=val,
                    detail=f"Both messages share the same {ind_type}: {val}",
                    fixture=False,
                )
            )

    # 2. Medium evidence across distinct non-shortener domains
    domains_a = sorted(sets_a["domain"])
    domains_b = sorted(sets_b["domain"])
    seen_medium_keys: set[tuple[str, str]] = set()

    for dom_a in domains_a:
        for dom_b in domains_b:
            if dom_a == dom_b:
                continue  # already captured as Strong shared_domain

            # 2a. Shared TLS certificate (fingerprint intersection OR one-sided SAN proof if one lookup timed out)
            cert_a = certs_by_domain.get(dom_a) or {}
            cert_b = certs_by_domain.get(dom_b) or {}
            certs_list_a = [c for c in (cert_a.get("certificates") or []) if isinstance(c, dict)]
            certs_list_b = [c for c in (cert_b.get("certificates") or []) if isinstance(c, dict)]
            fps_a = {str(c.get("fingerprint")): c for c in certs_list_a if c.get("fingerprint")}
            fps_b = {str(c.get("fingerprint")): c for c in certs_list_b if c.get("fingerprint")}

            matched_fps: set[str] = set(fps_a) & set(fps_b)
            for c in certs_list_a:
                sans = {normalize_lookup_domain(str(s)) for s in (c.get("san_domains") or [])}
                if dom_b in sans and c.get("fingerprint"):
                    matched_fps.add(str(c["fingerprint"]))
            for c in certs_list_b:
                sans = {normalize_lookup_domain(str(s)) for s in (c.get("san_domains") or [])}
                if dom_a in sans and c.get("fingerprint"):
                    matched_fps.add(str(c["fingerprint"]))

            for fp in sorted(matched_fps):
                mkey = ("shared_cert", fp)
                if mkey not in seen_medium_keys:
                    seen_medium_keys.add(mkey)
                    is_fix = bool(cert_a.get("fixture") or cert_b.get("fixture"))
                    medium_items.append(
                        EvidenceItem(
                            strength="medium",
                            kind="shared_certificate",
                            value=fp,
                            detail=f"Domains {dom_a} and {dom_b} share TLS certificate {fp}",
                            fixture=is_fix,
                        )
                    )

            # 2b. Same registrar AND registered within 48 hours
            rdap_a = rdap_by_domain.get(dom_a) or {}
            rdap_b = rdap_by_domain.get(dom_b) or {}
            reg_a = (rdap_a.get("registrar") or "").strip()
            reg_b = (rdap_b.get("registrar") or "").strip()
            dt_a = _parse_iso_dt(rdap_a.get("registered_at"))
            dt_b = _parse_iso_dt(rdap_b.get("registered_at"))
            if reg_a and reg_b and reg_a.lower() == reg_b.lower() and dt_a and dt_b:
                delta_hours = abs((dt_a - dt_b).total_seconds()) / 3600.0
                if delta_hours <= RDAP_TIMING_WINDOW_HOURS:
                    pair_key = "|".join(sorted([dom_a, dom_b]))
                    mkey = ("rdap_48h", pair_key)
                    if mkey not in seen_medium_keys:
                        seen_medium_keys.add(mkey)
                        is_fix = bool(rdap_a.get("fixture") or rdap_b.get("fixture"))
                        medium_items.append(
                            EvidenceItem(
                                strength="medium",
                                kind="same_registrar_48h",
                                value=reg_a,
                                detail=(
                                    f"Domains {dom_a} and {dom_b} share registrar '{reg_a}' "
                                    f"and were registered {delta_hours:.1f}h apart (<= 48h)"
                                ),
                                fixture=is_fix,
                            )
                        )

    # 2c. Links that open copies of one page. A page has two fingerprints, but matching on both is still one signal.
    pages_a = (pages_by_message or {}).get(rec_a.id) or {}
    pages_b = (pages_by_message or {}).get(rec_b.id) or {}
    copies = sorted((pages_a[fp], pages_b[fp]) for fp in pages_a.keys() & pages_b.keys())
    if copies:
        site_a, site_b = copies[0]
        medium_items.append(
            EvidenceItem(
                strength="medium",
                kind="same_page_build",
                value=" and ".join(sorted({site_a, site_b})),
                detail=(
                    f"Both links open the same page on {site_a}"
                    if site_a == site_b
                    else f"The pages on {site_a} and {site_b} are built the same way (form fields with layout or files)"
                ),
            )
        )

    # 3. Weak evidence: matching script (never links by itself)
    script_item = compute_script_match(rec_a, rec_b)

    # 4. Fixed decision rules (docs/PLAN.md Section 5)
    if strong_items:
        all_evidence = list(strong_items) + list(medium_items)
        if script_item is not None:
            all_evidence.append(script_item)
        return LinkEdge(source=rec_a.id, target=rec_b.id, strength="strong", evidence=all_evidence)

    if len(medium_items) >= 2:
        all_evidence = list(medium_items)
        if script_item is not None:
            all_evidence.append(script_item)
        return LinkEdge(source=rec_a.id, target=rec_b.id, strength="medium", evidence=all_evidence)

    if len(medium_items) >= 1 and script_item is not None:
        return LinkEdge(
            source=rec_a.id,
            target=rec_b.id,
            strength="medium",
            evidence=[*medium_items, script_item],
        )

    return None


def _compute_campaign_confidence(member_ids: list[str], edges: list[LinkEdge]) -> ConfidenceLevel:
    """Apply Section 5 confidence definitions: High, Medium, or Low ('possible')."""
    strong_edges = [e for e in edges if e.strength == "strong"]
    medium_edges = [e for e in edges if e.strength == "medium"]

    if not strong_edges:
        return "Low"

    strong_members: set[str] = set()
    for edge in strong_edges:
        strong_members.add(edge.source)
        strong_members.add(edge.target)

    if not medium_edges:
        return "High"

    # If most members (> 50%) are joined by strong evidence and strong edges dominate
    if len(strong_members) > len(member_ids) / 2 and len(strong_edges) >= len(medium_edges):
        return "High"
    return "Medium"


def _group_campaigns(records: list[MessageRecord], edges: list[LinkEdge]) -> LinkingResult:
    records_by_id = {r.id: r for r in records}
    adj: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        adj[edge.source].add(edge.target)
        adj[edge.target].add(edge.source)

    visited: set[str] = set()
    components: list[list[str]] = []
    for rec in sorted(records, key=lambda r: r.id):
        if rec.id in visited:
            continue
        if not adj[rec.id]:
            visited.add(rec.id)
            continue
        comp: list[str] = []
        stack = [rec.id]
        visited.add(rec.id)
        while stack:
            curr = stack.pop()
            comp.append(curr)
            for nxt in sorted(adj[curr]):
                if nxt not in visited:
                    visited.add(nxt)
                    stack.append(nxt)
        components.append(sorted(comp))

    # Deterministic ordering: largest campaigns first, tie-broken by lowest message ID
    components.sort(key=lambda c: (-len(c), c[0]))
    component_of = {mid: idx for idx, comp in enumerate(components) for mid in comp}
    edges_by_component: dict[int, list[LinkEdge]] = defaultdict(list)
    for edge in edges:
        edges_by_component[component_of[edge.source]].append(edge)

    campaigns: list[Campaign] = []
    linked_ids: set[str] = set()
    for idx, comp_ids in enumerate(components, start=1):
        linked_ids.update(comp_ids)
        comp_edges = edges_by_component[idx - 1]
        confidence = _compute_campaign_confidence(comp_ids, comp_edges)

        # Summarize shared strong/medium indicators & tactics for UI/reporting
        ind_counts: dict[tuple[str, str], int] = defaultdict(int)
        tactic_counts: dict[str, int] = defaultdict(int)
        langs: set[str] = set()
        for mid in comp_ids:
            rec = records_by_id[mid]
            langs.add(rec.language)
            for ind_type, values in _extract_strong_sets(rec).items():
                for value in values:
                    ind_counts[(ind_type, value)] += 1
            for cue_type in {c.type for c in rec.cues}:
                tactic_counts[cue_type] += 1

        shared_inds = [
            {"type": t, "value": v, "count": str(cnt)}
            for (t, v), cnt in sorted(ind_counts.items(), key=lambda x: (-x[1], x[0]))
            if cnt >= 2
        ]
        dominant_tactics = [
            t for t, _ in sorted(tactic_counts.items(), key=lambda x: (-x[1], x[0]))[:5]
        ]

        campaigns.append(
            Campaign(
                id=f"CH-{idx:03d}",
                message_ids=comp_ids,
                confidence=confidence,
                possible=(confidence == "Low"),
                edges=comp_edges,
                shared_indicators=shared_inds,
                dominant_tactics=dominant_tactics,
                languages=sorted(langs),
            )
        )

    unlinked = sorted(r.id for r in records if r.id not in linked_ids)
    return LinkingResult(campaigns=campaigns, edges=edges, unlinked_ids=unlinked)


def _candidate_pairs(
    records: list[MessageRecord],
    *,
    rdap_by_domain: dict[str, dict],
    certs_by_domain: dict[str, dict],
    pages_by_message: PagesByMessage,
) -> list[tuple[int, int]]:
    """Return index pairs that share at least one linkable signal.

    ``evaluate_pair`` can only link messages with a common UPI/phone/domain, certificate, registrar, or page, so
    bucketing on those keys gives the same campaigns as comparing every pair without the quadratic cost.
    """
    strong: dict[tuple[str, str], list[int]] = defaultdict(list)
    # Messages sharing a domain are already linked, so a few per domain are enough to test medium evidence
    medium: dict[tuple[str, ...], dict[str, list[int]]] = defaultdict(lambda: defaultdict(list))
    listed_on_cert: dict[str, set[int]] = defaultdict(set)
    window = RDAP_TIMING_WINDOW_HOURS * 3600
    for idx, rec in enumerate(records):
        for fingerprint in pages_by_message.get(rec.id) or {}:
            strong[("page", fingerprint)].append(idx)
        for ind_type, values in _extract_strong_sets(rec).items():
            for value in values:
                strong[(ind_type, value)].append(idx)
                if ind_type != "domain" or len(strong[(ind_type, value)]) > MAX_FULLY_LINKED:
                    continue
                for cert in (certs_by_domain.get(value) or {}).get("certificates") or []:
                    if not isinstance(cert, dict) or not cert.get("fingerprint"):
                        continue
                    medium[("cert", str(cert["fingerprint"]))][value].append(idx)
                    for san in cert.get("san_domains") or []:
                        listed_on_cert[normalize_lookup_domain(str(san))].add(idx)
                rdap = rdap_by_domain.get(value) or {}
                registrar = (rdap.get("registrar") or "").strip().lower()
                registered = _parse_iso_dt(rdap.get("registered_at"))
                if registrar and registered:
                    # Two dates within one window of each other always share one of these slots
                    slot = int(registered.timestamp() // window)
                    for near in (slot, slot + 1):
                        medium[("registrar", registrar, str(near))][value].append(idx)

    pairs: set[tuple[int, int]] = set()
    for members in strong.values():
        if len(members) <= MAX_FULLY_LINKED:
            pairs.update(combinations(members, 2))
        else:
            for pos, hub in enumerate(members[:HUB_MESSAGES]):
                pairs.update((hub, other) for other in members[pos + 1 :])
    for by_domain in medium.values():
        pairs.update(combinations(sorted({i for members in by_domain.values() for i in members}), 2))
    for domain, listers in listed_on_cert.items():
        owners = strong.get(("domain", domain), [])[:MAX_FULLY_LINKED]
        pairs.update((min(a, b), max(a, b)) for a in listers for b in owners if a != b)
    return sorted(pairs)


def link_records(
    records: list[MessageRecord],
    *,
    lookup_service: LookupService | None = None,
    use_cache: bool = True,
    pages_by_message: PagesByMessage | None = None,
) -> LinkingResult:
    """Deterministically link ``records`` into campaigns using Strong, Medium, and Weak rules."""
    service = lookup_service or LookupService(allow_live=False)

    # Pre-fetch passive RDAP & CT metadata once per unique non-shortener domain
    all_domains = {domain for rec in records for domain in _extract_strong_sets(rec)["domain"]}

    def _safe_rdap(dom: str) -> dict:
        try:
            return service.rdap_lookup(dom, use_cache=use_cache)
        except ValueError:
            return {"domain": dom, "available": False, "fixture": False}

    def _safe_cert(dom: str) -> dict:
        try:
            return service.cert_lookup(dom, use_cache=use_cache)
        except ValueError:
            return {"domain": dom, "certificates": [], "available": False, "fixture": False}

    ordered_domains = sorted(all_domains)
    rdap_by_domain: dict[str, dict] = {}
    certs_by_domain: dict[str, dict] = {}
    if service.allow_live and ordered_domains:
        # Run RDAP and CT lookups concurrently (2 workers) so slow crt.sh does not stack on rdap.org
        with ThreadPoolExecutor(max_workers=2) as pool:
            rdap_futs = {dom: pool.submit(_safe_rdap, dom) for dom in ordered_domains}
            cert_futs = {dom: pool.submit(_safe_cert, dom) for dom in ordered_domains}
            for dom in ordered_domains:
                rdap_by_domain[dom] = rdap_futs[dom].result()
                certs_by_domain[dom] = cert_futs[dom].result()
    else:
        for dom in ordered_domains:
            rdap_by_domain[dom] = _safe_rdap(dom)
            certs_by_domain[dom] = _safe_cert(dom)

    ordered = sorted(records, key=lambda r: r.id)
    edges: list[LinkEdge] = []
    pages = pages_by_message or {}
    for i, j in _candidate_pairs(
        ordered, rdap_by_domain=rdap_by_domain, certs_by_domain=certs_by_domain, pages_by_message=pages
    ):
        edge = evaluate_pair(
            ordered[i],
            ordered[j],
            rdap_by_domain=rdap_by_domain,
            certs_by_domain=certs_by_domain,
            pages_by_message=pages,
        )
        if edge is not None:
            edges.append(edge)

    return _group_campaigns(ordered, edges)


def drop_harmless_groups(linking: LinkingResult, harmless: set[str]) -> LinkingResult:
    """Ungroup messages when none of the group shows a warning sign, such as two newsletters from one paper."""
    campaigns = [c for c in linking.campaigns if not harmless.issuperset(c.message_ids)]
    if len(campaigns) == len(linking.campaigns):
        return linking
    grouped = {mid for c in campaigns for mid in c.message_ids}
    dropped = {mid for c in linking.campaigns for mid in c.message_ids} - grouped
    return LinkingResult(
        campaigns=campaigns,
        edges=[e for e in linking.edges if e.source in grouped],
        unlinked_ids=sorted({*linking.unlinked_ids, *dropped}),
    )


def link_records_baseline_exact(records: list[MessageRecord]) -> LinkingResult:
    """Naive exact-indicator baseline (docs/PLAN.md Section 7): exact UPI/phone/domain only.

    No passive RDAP/CT lookups, no script correlation, and no URL-shortener ignore list,
    showing both what medium evidence adds (recall) and what ignoring shorteners prevents (precision).
    """
    ordered = sorted(records, key=lambda r: r.id)
    edges: list[LinkEdge] = []
    for i in range(len(ordered)):
        for j in range(i + 1, len(ordered)):
            rec_a, rec_b = ordered[i], ordered[j]
            inds_a = {(x.type, x.value.lower()) for x in rec_a.indicators if x.type in {"upi", "phone", "domain"}}
            inds_b = {(x.type, x.value.lower()) for x in rec_b.indicators if x.type in {"upi", "phone", "domain"}}
            shared = sorted(inds_a & inds_b)
            if shared:
                evidence = [
                    EvidenceItem(
                        strength="strong",
                        kind=f"exact_{t}",
                        value=v,
                        detail=f"Exact {t} match: {v}",
                    )
                    for t, v in shared
                ]
                edges.append(LinkEdge(source=rec_a.id, target=rec_b.id, strength="strong", evidence=evidence))
    return _group_campaigns(ordered, edges)
