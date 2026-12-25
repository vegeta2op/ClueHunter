"""Public identifier masking, multi-language campaign warnings (Sarvam Translate), and Bulbul TTS."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from app.extract import extract_indicators
from app.languages import INDIAN_LANGUAGES, normalize_language_code
from app.models import Indicator
from app.sarvam import SarvamAPIError, SarvamClient

_URL_SCHEME_RE = re.compile(r"\bhttps?://", re.IGNORECASE)


def mask_phone(phone: str) -> str:
    """Mask an Indian phone number so public outputs never expose an individual."""
    digits = re.sub(r"\D", "", phone)
    if len(digits) >= 10:
        last2 = digits[-2:]
        return f"+91 ••••• •••{last2}"
    return "••••••••"


def mask_upi(upi: str) -> str:
    """Mask the local part of a UPI handle while keeping the PSP suffix for campaign clarity."""
    if "@" not in upi:
        return "•••"
    local, psp = upi.split("@", 1)
    prefix = local[:3] if len(local) > 3 else local[:1]
    return f"{prefix}•••@{psp}"


def defang_url(url_or_domain: str) -> str:
    """Render a URL non-clickable as plain text (hxxp/hxxps + [.])."""
    defanged = _URL_SCHEME_RE.sub(lambda m: m.group(0).lower().replace("http", "hxxp"), url_or_domain)
    return defanged.replace(".", "[.]")


def mask_indicator(indicator: Indicator, *, defang: bool = False) -> dict[str, str]:
    """Return a public-safe view of an Indicator."""
    if indicator.type == "phone":
        value = mask_phone(indicator.value)
    elif indicator.type == "upi":
        value = mask_upi(indicator.value)
    elif defang and indicator.type in {"url", "apk_link", "domain"}:
        value = defang_url(indicator.value)
    else:
        value = indicator.value
    return {"type": indicator.type, "value": value, "method": indicator.method}


def mask_text_identifiers(text: str, *, test_mode: bool | None = None) -> str:
    """Mask phone numbers and UPI IDs inside a text snippet for public display."""
    masked = text
    indicators = extract_indicators(text, test_mode=test_mode)
    for ind in indicators:
        if ind.type == "upi":
            masked = re.sub(re.escape(ind.value), mask_upi(ind.value), masked, flags=re.IGNORECASE)
        elif ind.type == "phone":
            last10 = ind.value[-10:]
            spaced = r"[\s-]*".join(re.escape(ch) for ch in last10)
            masked = re.sub(rf"(?:\+91|91|0)?[\s-]*{spaced}", mask_phone(ind.value), masked)
    return masked


def build_campaign_warning(
    *,
    campaign_id: str,
    message_count: int,
    tactics: list[str],
    confidence: str = "High",
) -> str:
    """Create a neutral, actionable English warning without attributing blame to individuals."""
    human_tactics = [t.replace("_", " ").strip() for t in tactics if t.strip()]
    tactics_text = ", ".join(sorted(set(human_tactics))) if human_tactics else "urgency and payment pressure"
    qualifier = "Possible coordinated" if confidence.lower() == "low" else "Linked"
    return (
        f"Scam Campaign Alert ({campaign_id}, Confidence: {confidence}): "
        f"{qualifier} scam operation spanning {message_count} messages using {tactics_text}. "
        "Do not send verification payments via UPI, do not install unknown APK files, and do not share OTPs or remote-access codes. "
        "Phone numbers and UPI handles can be spoofed or belong to mule accounts. "
        "Report suspected cyber fraud immediately to the National Cyber Crime Helpline 1930 or at cybercrime.gov.in."
    )


def translate_campaign_warning(
    warning_text: str,
    *,
    target_language: str,
    client: SarvamClient,
    source_language: str = "en-IN",
    use_cache: bool = True,
) -> dict[str, Any]:
    """Translate a campaign warning into any of the 10 supported Indian languages via Sarvam Translate."""
    norm_target = normalize_language_code(target_language)
    return client.translate_text(
        warning_text,
        target_language_code=norm_target,
        source_language_code=source_language,
        model="sarvam-translate:v1",
        mode="formal",
        use_cache=use_cache,
    )


def generate_spoken_warning(
    warning_text: str,
    *,
    language_code: str,
    client: SarvamClient,
    out_path: str | Path | None = None,
    speaker: str = "shubh",
    use_cache: bool = True,
) -> dict[str, Any]:
    """Synthesize a spoken warning using Sarvam Bulbul TTS and optionally write it to disk."""
    norm_lang = normalize_language_code(language_code)
    result = client.synthesize_speech(
        warning_text,
        language_code=norm_lang,
        model="bulbul:v3",
        speaker=speaker,
        output_audio_codec="wav",
        use_cache=use_cache,
    )
    if out_path is not None:
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(result["audio_bytes"])
        result["saved_to"] = str(dest)
    return result


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.report",
        description="Translate a ClueHunter campaign warning across 10 Indian languages and optionally speak it via Bulbul TTS.",
    )
    parser.add_argument("--campaign-id", default="CH-001", help="Neutral campaign ID.")
    parser.add_argument("--count", type=int, default=14, help="Message count in the campaign.")
    parser.add_argument(
        "--tactics",
        default="urgency,impersonation,payment_request",
        help="Comma-separated tactic types.",
    )
    parser.add_argument("--confidence", default="High", choices=["High", "Medium", "Low"])
    parser.add_argument(
        "--lang",
        default="hi-IN",
        help=f"Target Indian language ({', '.join(INDIAN_LANGUAGES)}) or en-IN.",
    )
    parser.add_argument("--speak-out", type=Path, default=None, help="Optional WAV path for Bulbul TTS spoken warning.")
    parser.add_argument("--speaker", default="shubh", help="Bulbul v3 speaker name.")
    parser.add_argument("--no-cache", action="store_true", help="Bypass local Sarvam disk cache.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    tactics = [t.strip() for t in args.tactics.split(",") if t.strip()]
    base_warning = build_campaign_warning(
        campaign_id=args.campaign_id,
        message_count=args.count,
        tactics=tactics,
        confidence=args.confidence,
    )
    client = SarvamClient()
    try:
        translated = translate_campaign_warning(
            base_warning,
            target_language=args.lang,
            client=client,
            use_cache=not args.no_cache,
        )
        payload: dict[str, Any] = {
            "campaign_id": args.campaign_id,
            "language": translated["target_language_code"],
            "warning_en": base_warning,
            "warning_translated": translated["translated_text"],
            "cached": translated["cached"],
        }
        if args.speak_out is not None:
            spoken = generate_spoken_warning(
                translated["translated_text"],
                language_code=translated["target_language_code"],
                client=client,
                out_path=args.speak_out,
                speaker=args.speaker,
                use_cache=not args.no_cache,
            )
            payload["audio_path"] = spoken["saved_to"]
            payload["audio_bytes"] = len(spoken["audio_bytes"])
    except (ValueError, SarvamAPIError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
