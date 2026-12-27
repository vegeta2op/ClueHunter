"""STIX 2.1 threat-intelligence exporter for high-confidence ClueHunter campaigns.

Strict privacy & quality policy:
- Exports ONLY High-confidence campaigns (never Low/possible or Medium clusters).
- Exports ONLY non-PII infrastructure indicators (non-shortener phishing domains,
  non-shortener malicious APK URLs, and observed TLS certificate IDs).
- NEVER exports phone numbers, UPI handles, or raw message text.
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
_HOST_RE = re.compile(r"^(?:https?://)?([^/]+)", re.IGNORECASE)


def _stix_id(stix_type: str, key: str) -> str:
    return f"{stix_type}--{uuid.uuid5(uuid.NAMESPACE_URL, f'cluehunter:{stix_type}:{key}')}"


def build_stix_bundle(
    linking: LinkingResult,
    records_by_id: dict[str, MessageRecord],
    lookup_service: LookupService,
    *,
    include_user_reports: bool = False,
) -> tuple[dict[str, Any], str]:
    """Return ``(stix_bundle_dict, weak_etag)`` for all High-confidence campaigns.

    Anyone can submit two messages naming an innocent website, which is enough to form a High-confidence cluster.
    Nobody reviews submissions, so they are published only when the operator sets ``include_user_reports``.
    """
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

    exported_campaigns = 0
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
                "name": f"ClueHunter {camp.id}",
                "description": (
                    f"High-confidence scam campaign spanning {len(camp.message_ids)} messages across "
                    f"{', '.join(camp.languages)}. Tactics: {', '.join(tactics_clean) or 'unspecified'}. "
                    "Neutral cluster ID; does not attribute identity."
                ),
                "objective": ", ".join(tactics_clean) if tactics_clean else "financial fraud",
                "labels": ["scam-campaign", "confidence-high", *camp.dominant_tactics],
            }
        )
        seen_object_ids.add(camp_stix_id)

        domains: set[str] = set()
        apk_urls: set[str] = set()
        cert_fps: set[str] = set()

        for rec in publishable:
            for ind in rec.indicators:
                if ind.type == "domain" and not is_non_attributable_domain(ind.value):
                    domains.add(ind.value.lower())
                elif ind.type == "apk_link":
                    host_match = _HOST_RE.search(ind.value)
                    host = host_match.group(1).lower() if host_match else ""
                    # Query strings often carry a victim's phone number or tracking ID
                    clean_url = re.split(r"[?#]", ind.value, maxsplit=1)[0]
                    has_pii = mask_text_identifiers(clean_url, test_mode=True) != clean_url
                    if host and not is_non_attributable_domain(host) and not has_pii:
                        apk_urls.add(clean_url)

        for dom in sorted(domains):
            try:
                cert_info = lookup_service.cert_lookup(dom, use_cache=True)
            except ValueError:
                cert_info = {}
            for cert in cert_info.get("certificates") or []:
                if isinstance(cert, dict) and cert.get("fingerprint"):
                    cert_fps.add(str(cert["fingerprint"]))

        def _add_indicator(kind: str, value: str, pattern: str, label: str) -> None:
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
                        "name": f"{label}: {value}",
                        "indicator_types": ["malicious-activity"],
                        "pattern_type": "stix",
                        "pattern": pattern,
                        "valid_from": now_iso,
                        "confidence": 85,
                        "labels": [kind, camp.id],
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
            _add_indicator("domain", dom, f"[domain-name:value = '{escaped}']", "Phishing domain")
        for apk in sorted(apk_urls):
            escaped = apk.replace("'", "\\'")
            _add_indicator("apk_link", apk, f"[url:value = '{escaped}']", "Malicious APK URL")
        for fp in sorted(cert_fps):
            algo, _, digest = fp.partition(":")
            if algo != "sha256" or not digest.isalnum():
                continue  # crt.sh row IDs are not a certificate property that STIX consumers can match
            _add_indicator(
                "tls_cert",
                fp,
                f"[x509-certificate:hashes.'SHA-256' = '{digest}']",
                "Observed TLS certificate",
            )

    stable_key = ",".join(sorted(seen_object_ids))
    etag_digest = hashlib.sha256(stable_key.encode("utf-8")).hexdigest()[:20]
    bundle = {
        "type": "bundle",
        "id": _stix_id("bundle", stable_key or "empty"),
        "spec_version": "2.1",
        "x_cluehunter_meta": {
            "exported_campaigns": exported_campaigns,
            "tlp": "TLP:CLEAR",
            "policy": (
                "High-confidence campaigns only; infrastructure indicators only; "
                "zero PII (no phone numbers or UPI IDs)."
            ),
        },
        "objects": objects,
    }
    return bundle, f'W/"stix-{etag_digest}"'
