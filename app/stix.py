"""STIX 2.1 threat-intelligence exporter for high-confidence ClueHunter campaigns.

Strict privacy & quality policy:
- Exports ONLY High-confidence campaigns (never Low/possible or Medium clusters).
- Exports ONLY non-PII infrastructure indicators (non-shortener phishing domains,
  non-shortener malicious APK URLs, and observed TLS certificate IDs).
- NEVER exports phone numbers, UPI handles, or raw message text.
- Labels everything that comes from the built-in demo messages as synthetic.
- Adds websites from real reports only after a person approved them.
- Marks all objects with the official OASIS STIX 2.1 TLP:CLEAR marking definition.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from app.link import LinkingResult
from app.lookups import LookupService, is_non_attributable_domain
from app.models import MessageRecord
from app.report import mask_text_identifiers

# Official OASIS STIX 2.1 TLP:CLEAR marking definition UUID
TLP_CLEAR_MARKING_ID = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
DEMO_LABEL = "synthetic-demo-data"
_HOST_RE = re.compile(r"^(?:https?://)?([^/]+)", re.IGNORECASE)


def _stix_id(stix_type: str, key: str) -> str:
    return f"{stix_type}--{uuid.uuid5(uuid.NAMESPACE_URL, f'cluehunter:{stix_type}:{key}')}"


def _stix_time(iso: str) -> str:
    return datetime.fromisoformat(iso).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def build_stix_bundle(
    linking: LinkingResult,
    records_by_id: dict[str, MessageRecord],
    lookup_service: LookupService,
    *,
    include_user_reports: bool = False,
    site_reviews: dict[str, dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], str]:
    """Return ``(stix_bundle_dict, weak_etag)`` for all High-confidence campaigns.

    Anyone can submit two messages naming an innocent website, which is enough to form a High-confidence cluster.
    So a reported website is published only once a reviewer approved it (``site_reviews``), or when the operator sets
    ``include_user_reports``. A rejected website is never published.
    """
    approved = {site: row for site, row in (site_reviews or {}).items() if row["decision"] == "publish"}
    rejected = {site for site, row in (site_reviews or {}).items() if row["decision"] == "reject"}
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    objects: list[dict[str, Any]] = []
    seen_object_ids: set[str] = set()

    # Official OASIS TLP:CLEAR marking definition
    objects.append(
        {
            "type": "marking-definition",
            "spec_version": "2.1",
            "id": TLP_CLEAR_MARKING_ID,
            "created": "2017-01-20T00:00:00.000Z",
            "definition_type": "tlp",
            "name": "TLP:CLEAR",
            "definition": {"tlp": "clear"},
        }
    )
    seen_object_ids.add(TLP_CLEAR_MARKING_ID)

    identity_id = _stix_id("identity", "cluehunter-open-feed")
    objects.append(
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": now_iso,
            "modified": now_iso,
            "name": "ClueHunter Campaign Intelligence",
            "identity_class": "system",
            "description": (
                "Passive Indian-language scam campaign linker "
                "(high-confidence infrastructure only; zero PII)."
            ),
            "object_marking_refs": [TLP_CLEAR_MARKING_ID],
        }
    )
    seen_object_ids.add(identity_id)

    exported_campaigns = demo_campaigns = 0
    for camp in linking.campaigns:
        if camp.confidence != "High" or camp.possible:
            continue
        publishable = [
            rec
            for mid in camp.message_ids
            if (rec := records_by_id.get(mid)) is not None and (include_user_reports or rec.origin == "synthetic")
        ]
        if not publishable:
            continue
        exported_campaigns += 1
        is_demo = all(rec.origin == "synthetic" for rec in publishable)
        demo_campaigns += is_demo

        camp_stix_id = _stix_id("campaign", camp.id)
        tactics_clean = [t.replace("_", " ") for t in camp.dominant_tactics]
        objects.append(
            {
                "type": "campaign",
                "spec_version": "2.1",
                "id": camp_stix_id,
                "created": now_iso,
                "modified": now_iso,
                "created_by_ref": identity_id,
                "object_marking_refs": [TLP_CLEAR_MARKING_ID],
                "name": f"ClueHunter {camp.id}" + (" (synthetic demo data)" if is_demo else ""),
                "description": (
                    ("Synthetic demo data, not a real campaign. " if is_demo else "")
                    + f"High-confidence scam campaign spanning {len(camp.message_ids)} messages across "
                    f"{', '.join(camp.languages)}. Tactics: {', '.join(tactics_clean) or 'unspecified'}. "
                    "Neutral cluster ID; does not attribute identity."
                ),
                "objective": ", ".join(tactics_clean) if tactics_clean else "financial fraud",
                "labels": [
                    *([DEMO_LABEL] if is_demo else []), "scam-campaign", "confidence-high", *camp.dominant_tactics
                ],
            }
        )
        seen_object_ids.add(camp_stix_id)

        domains: set[str] = set()
        apk_urls: set[str] = set()
        cert_fps: dict[str, bool] = {}  # fingerprint -> made up for the demo

        for rec in publishable:
            for ind in rec.indicators:
                if ind.type == "domain" and not is_non_attributable_domain(ind.value) and ind.value.lower() not in rejected:
                    domains.add(ind.value.lower())
                elif ind.type == "apk_link":
                    host_match = _HOST_RE.search(ind.value)
                    host = host_match.group(1).lower() if host_match else ""
                    # Query strings often carry a victim's phone number or tracking ID
                    clean_url = re.split(r"[?#]", ind.value, maxsplit=1)[0]
                    has_pii = mask_text_identifiers(clean_url, test_mode=True) != clean_url
                    if host and not is_non_attributable_domain(host) and host not in rejected and not has_pii:
                        apk_urls.add(clean_url)

        for dom in sorted(domains):
            try:
                cert_info = lookup_service.cert_lookup(dom, use_cache=True)
            except ValueError:
                cert_info = {}
            for cert in cert_info.get("certificates") or []:
                if isinstance(cert, dict) and cert.get("fingerprint"):
                    cert_fps[str(cert["fingerprint"])] = dom.endswith(".example")

        def _add_indicator(kind: str, value: str, pattern: str, label: str, *, demo: bool) -> None:
            ind_id = _stix_id("indicator", f"{camp.id}:{kind}:{value}")
            if ind_id not in seen_object_ids:
                seen_object_ids.add(ind_id)
                objects.append(
                    {
                        "type": "indicator",
                        "spec_version": "2.1",
                        "id": ind_id,
                        "created": now_iso,
                        "modified": now_iso,
                        "created_by_ref": identity_id,
                        "object_marking_refs": [TLP_CLEAR_MARKING_ID],
                        "name": f"Demo {label[0].lower() + label[1:]}: {value}" if demo else f"{label}: {value}",
                        **({"description": "Synthetic demo data. This is not a real threat."} if demo else {}),
                        "indicator_types": ["unknown" if demo else "malicious-activity"],
                        "pattern_type": "stix",
                        "pattern": pattern,
                        "valid_from": now_iso,
                        "confidence": 0 if demo else 85,
                        "labels": [*([DEMO_LABEL] if demo else []), kind, camp.id],
                    }
                )
            rel_id = _stix_id("relationship", f"{ind_id}:indicates:{camp_stix_id}")
            if rel_id not in seen_object_ids:
                seen_object_ids.add(rel_id)
                objects.append(
                    {
                        "type": "relationship",
                        "spec_version": "2.1",
                        "id": rel_id,
                        "created": now_iso,
                        "modified": now_iso,
                        "created_by_ref": identity_id,
                        "object_marking_refs": [TLP_CLEAR_MARKING_ID],
                        "relationship_type": "indicates",
                        "source_ref": ind_id,
                        "target_ref": camp_stix_id,
                    }
                )

        for dom in sorted(domains):
            escaped = dom.replace("'", "\\'")
            _add_indicator("domain", dom, f"[domain-name:value = '{escaped}']", "Phishing domain", demo=dom.endswith(".example"))
        for apk in sorted(apk_urls):
            escaped = apk.replace("'", "\\'")
            made_up = (_HOST_RE.search(apk).group(1).lower()).endswith(".example")
            _add_indicator("apk_link", apk, f"[url:value = '{escaped}']", "Malicious APK URL", demo=made_up)
        for fp, made_up in sorted(cert_fps.items()):
            algo, _, digest = fp.partition(":")
            if algo != "sha256" or not digest.isalnum():
                continue  # crt.sh row IDs are not a certificate property that STIX consumers can match
            _add_indicator(
                "tls_cert",
                fp,
                f"[x509-certificate:hashes.'SHA-256' = '{digest}']",
                "Observed TLS certificate",
                demo=made_up,
            )

    for site, review in sorted(approved.items()):
        ind_id = _stix_id("indicator", f"reviewed:domain:{site}")
        seen_object_ids.add(ind_id)
        decided = _stix_time(review["decided_at"])
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": decided,
                "modified": decided,
                "created_by_ref": identity_id,
                "object_marking_refs": [TLP_CLEAR_MARKING_ID],
                "name": f"Reported scam website: {site}",
                "description": "Sent in by a member of the public and approved by a reviewer before publishing.",
                "indicator_types": ["malicious-activity"],
                "pattern_type": "stix",
                "pattern": f"[domain-name:value = '{site}']",
                "valid_from": _stix_time(review["first_reported_at"]),
                "confidence": 85,
                "labels": ["reviewed-report", "domain"],
            }
        )

    stable_key = ",".join(sorted(seen_object_ids))
    etag_digest = hashlib.sha256(f"v2:{stable_key}".encode("utf-8")).hexdigest()[:20]  # v2: demo labels
    bundle = {
        "type": "bundle",
        "id": _stix_id("bundle", stable_key or "empty"),
        "spec_version": "2.1",
        "x_cluehunter_meta": {
            "exported_campaigns": exported_campaigns,
            "demo_campaigns": demo_campaigns,
            "reviewed_sites": len(approved),
            "notice": (
                f"Objects labelled '{DEMO_LABEL}' are synthetic demo data. Objects labelled 'reviewed-report' are websites from "
                "real reports that a person approved. "
                + ("Other objects are real reports that nobody reviewed." if include_user_reports else "Nothing else is included.")
            ),
            "tlp": "TLP:CLEAR",
            "policy": (
                "High-confidence campaigns only; infrastructure indicators only; "
                "zero PII (no phone numbers or UPI IDs)."
            ),
        },
        "objects": objects,
    }
    return bundle, f'W/"stix-{etag_digest}"'
