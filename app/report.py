"""Public identifier masking, sanitization, multi-language warnings (Sarvam Translate), and Bulbul TTS."""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from app.extract import extract_indicators, find_phone_spans, normalize_unicode_digits
from app.languages import INDIAN_LANGUAGES, normalize_language_code
from app.models import Indicator
from app.sarvam import SarvamAPIError, SarvamClient

_URL_SCHEME_RE = re.compile(r"\bhttps?://", re.IGNORECASE)


def mask_phone(phone: str) -> str:
    """Mask an Indian phone number (ASCII or Indic digits) so public outputs never expose an individual."""
    ascii_phone = normalize_unicode_digits(phone)
    digits = re.sub(r"\D", "", ascii_phone)
    if len(digits) >= 10:
        last2 = digits[-2:]
        return f"+91 ••••• •••{last2}"
    return "••••••••"


def mask_upi(upi: str) -> str:
    """Mask the local part of a UPI handle while keeping the PSP suffix for campaign clarity."""
    cleaned = upi.strip()
    if "@" not in cleaned:
        return "•••"
    local, psp = cleaned.split("@", 1)
    if not local or not psp:
        return "•••"
    prefix = local[:3] if len(local) > 3 else local[:1]
    return f"{prefix}•••@{psp}"


def mask_email(address: str) -> str:
    """Keep the first letter and the domain, which shows where a mail came from without naming a person."""
    local, _, host = address.strip().rpartition("@")
    return f"{local[:1]}•••@{host}"


def defang_url(url_or_domain: str) -> str:
    """Render a URL or domain non-clickable as plain text (hxxp/hxxps + [.])."""
    defanged = _URL_SCHEME_RE.sub(lambda m: m.group(0).lower().replace("http", "hxxp"), url_or_domain)
    return defanged.replace(".", "[.]")


def public_url(url: str) -> str:
    """Defang a URL and hide any phone number, UPI ID, or account number embedded in its path or query."""
    return defang_url(mask_text_identifiers(url, test_mode=True, defang_urls=False))


_EMAIL_RE = re.compile(r"(?<![\w.+-])([A-Za-z0-9][A-Za-z0-9._%+-]*)@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24})")
_PAN_CARD_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Za-z0-9])")
# Card (4-4-4-4), Aadhaar (4-4-4), or an unbroken 9-18 digit account number. Certificate log IDs are not personal.
_LONG_NUMBER_RE = re.compile(
    r"(?<![0-9A-Za-z•])(?<!crtsh:)(?:\d{4}[ -]\d{4}[ -]\d{4}(?:[ -]\d{1,7})?|\d{9,18})(?![0-9A-Za-z])"
)
_OTP_AFTER_RE = re.compile(
    r"\b(?:otp|one[ -]?time (?:password|pin|code)|verification code|cvv|m?pin|password)\b([^0-9\n]{0,20})(\d{3,8})(?!\d)",
    re.IGNORECASE,
)
_OTP_BEFORE_RE = re.compile(
    r"(?<!\d)(\d{4,8})(?= (?:is|hai)\b[^0-9\n]{0,25}\b(?:otp|password|pin|code)\b)", re.IGNORECASE
)
_CURRENCY_RE = re.compile(r"(?:\brs\b|\binr\b|₹|rupees)", re.IGNORECASE)


def _mask_personal_numbers(text: str) -> str:
    """Mask emails, PAN cards, Aadhaar/card/account numbers, and one-time codes (ASCII or Indic digits)."""
    masked = _EMAIL_RE.sub(lambda m: mask_email(m.group(0)), text)
    masked = _PAN_CARD_RE.sub(lambda m: f"{m.group(0)[:2]}•••••••{m.group(0)[-1]}", masked)

    ascii_text = normalize_unicode_digits(masked)  # same length, so spans line up with ``masked``
    spans: list[tuple[int, int, str]] = [
        (*m.span(), f"•••• {m.group(0)[-4:]}") for m in _LONG_NUMBER_RE.finditer(ascii_text)
    ]
    spans += [
        (*m.span(2), "••••") for m in _OTP_AFTER_RE.finditer(ascii_text) if not _CURRENCY_RE.search(m.group(1))
    ]
    spans += [(*m.span(1), "••••") for m in _OTP_BEFORE_RE.finditer(ascii_text)]
    cursor = len(masked)
    for start, end, replacement in sorted(set(spans), reverse=True):
        if end <= cursor:
            masked = masked[:start] + replacement + masked[end:]
            cursor = start
    return masked


def mask_indicator(indicator: Indicator, *, defang: bool = False) -> dict[str, str]:
    """Return a public-safe view of an Indicator."""
    if indicator.type == "phone":
        value = mask_phone(indicator.value)
    elif indicator.type == "upi":
        value = mask_upi(indicator.value)
    elif indicator.type == "email":
        value = mask_email(indicator.value)
    elif defang and indicator.type in {"url", "apk_link", "domain"}:
        value = public_url(indicator.value)
    else:
        value = indicator.value
    return {"type": indicator.type, "value": value, "method": indicator.method}


def mask_text_identifiers(
    text: str,
    *,
    test_mode: bool | None = None,
    defang_urls: bool = False,
) -> str:
    """Mask phone numbers (including Indic-digit/dotted/parenthesized formats), UPIs, and optionally URLs."""
    if test_mode is None:
        test_mode = os.getenv("CLUEHUNTER_TEST_MODE", "0").strip().lower() in {"1", "true", "yes"}

    # 1. Replace exact phone spans from right to left so offsets stay valid (works on Indic digits too).
    masked = text
    for start, end, norm_phone in reversed(find_phone_spans(masked, test_mode=test_mode)):
        masked = masked[:start] + mask_phone(norm_phone) + masked[end:]

    # 2. Mask UPI handles and optionally defang URLs/APKs/domains cleanly
    # (re-run URL scheme defanging after UPI masking so URLs containing UPI query params are also defanged).
    indicators = extract_indicators(masked, test_mode=test_mode)
    for ind in indicators:
        if ind.type == "upi":
            masked = re.sub(re.escape(ind.value), mask_upi(ind.value), masked, flags=re.IGNORECASE)

    # 3. Mask other personal identifiers, then re-read URLs so tokens match the masked text
    masked = _mask_personal_numbers(masked)

    if defang_urls:
        indicators = extract_indicators(masked, test_mode=test_mode)
        masked = _URL_SCHEME_RE.sub(lambda m: m.group(0).lower().replace("http", "hxxp"), masked)
        url_like = sorted(
            (i.value for i in indicators if i.type in {"apk_link", "url", "domain"}),
            key=len,
            reverse=True,
        )
        for token in url_like:
            # Defang both raw token and scheme-defanged token (e.g. if UPI inside query string was masked)
            scheme_defanged = _URL_SCHEME_RE.sub(
                lambda m: m.group(0).lower().replace("http", "hxxp"), token
            )
            masked = re.sub(re.escape(scheme_defanged), defang_url(token), masked, flags=re.IGNORECASE)

    return masked


def sanitize_public_html(
    text: str,
    *,
    test_mode: bool | None = None,
    defang_urls: bool = True,
) -> str:
    """Mask sensitive identifiers, defang scam URLs, and HTML-escape untrusted text for web display."""
    masked = mask_text_identifiers(text, test_mode=test_mode, defang_urls=defang_urls)
    return html.escape(masked, quote=True)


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


def spoken_text(warning_text: str) -> str:
    """The helpline number digit by digit: some voices read 1930 as "nineteen hundred and thirty"."""
    return re.sub(r"(?<!\d)1930(?!\d)", "1 9 3 0", warning_text)


def generate_spoken_warning(
    warning_text: str,
    *,
    language_code: str,
    client: SarvamClient,
    out_path: str | Path | None = None,
    speaker: str | None = None,
    use_cache: bool = True,
) -> dict[str, Any]:
    """Synthesize a spoken warning using Sarvam Bulbul TTS and optionally write it to disk."""
    norm_lang = normalize_language_code(language_code)
    result = client.synthesize_speech(
        spoken_text(warning_text),
        language_code=norm_lang,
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
    parser.add_argument("--speaker", default=None, help="Bulbul v4 voice. Default: one made for the language.")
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
