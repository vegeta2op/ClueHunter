"""Supported Indian languages registry and Unicode script helpers for ClueHunter."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class LanguageSpec:
    code: str
    name: str
    native_name: str
    script: str
    font_family: str
    indian_language: bool = True


# 10 Indian languages supported across Sarvam Document AI, Saaras v4 REST, Sarvam-105B,
# Sarvam Translate (sarvam-translate:v1 / mayura:v1), and Bulbul v4 Flash TTS.
# Note: All four REST endpoints expect "od-IN" for Odia.
INDIAN_LANGUAGES: dict[str, LanguageSpec] = {
    "hi-IN": LanguageSpec("hi-IN", "Hindi", "हिन्दी", "Devanagari", "Noto Sans Devanagari"),
    "ta-IN": LanguageSpec("ta-IN", "Tamil", "தமிழ்", "Tamil", "Noto Sans Tamil"),
    "te-IN": LanguageSpec("te-IN", "Telugu", "తెలుగు", "Telugu", "Noto Sans Telugu"),
    "bn-IN": LanguageSpec("bn-IN", "Bengali", "বাংলা", "Bengali", "Noto Sans Bengali"),
    "mr-IN": LanguageSpec("mr-IN", "Marathi", "मराठी", "Devanagari", "Noto Sans Devanagari"),
    "kn-IN": LanguageSpec("kn-IN", "Kannada", "ಕನ್ನಡ", "Kannada", "Noto Sans Kannada"),
    "ml-IN": LanguageSpec("ml-IN", "Malayalam", "മലയാളം", "Malayalam", "RIT Rachana"),
    "gu-IN": LanguageSpec("gu-IN", "Gujarati", "ગુજરાતી", "Gujarati", "Noto Sans Gujarati"),
    "pa-IN": LanguageSpec("pa-IN", "Punjabi", "ਪੰਜਾਬੀ", "Gurmukhi", "Noto Sans Gurmukhi"),
    "od-IN": LanguageSpec("od-IN", "Odia", "ଓଡ଼ିଆ", "Odia", "Noto Sans Oriya"),
}

ENGLISH_INDIA = LanguageSpec(
    "en-IN", "English (India)", "English", "Latin", "Noto Sans", indian_language=False
)

SUPPORTED_LANGUAGES: dict[str, LanguageSpec] = {
    **INDIAN_LANGUAGES,
    "en-IN": ENGLISH_INDIA,
}

# A Bulbul v4 voice made for each language. Every one was checked on 29 December 2026: it read the 1930 helpline
# sentence aloud and Saaras v4 wrote it down again.
SPOKEN_VOICES: dict[str, str] = {
    "hi-IN": "aarti_hi_customer",
    "ta-IN": "nila_ta_customer",
    "te-IN": "srinath_te_customer",
    "bn-IN": "roopa_bn_conversational",
    "mr-IN": "neha_mr_narration",
    "kn-IN": "sahana_kn_customer",
    "ml-IN": "sreejith_ml_customer",
    "gu-IN": "pooja_gu_customer",
    "pa-IN": "anand_pa_customer",
    "od-IN": "ipsita_or_customer",
    "en-IN": "simran_en_customer",
}

# Accept ISO 639-1, ISO 639-2, underscore locales (hi_IN), and common language names.
LANGUAGE_ALIASES: dict[str, str] = {
    "or-in": "od-IN",
    "or": "od-IN",
    "od": "od-IN",
    "ori": "od-IN",
    "ory": "od-IN",
    "odia": "od-IN",
    "oriya": "od-IN",
    "hi": "hi-IN",
    "hin": "hi-IN",
    "hindi": "hi-IN",
    "hinglish": "hi-IN",
    "ta": "ta-IN",
    "tam": "ta-IN",
    "tamil": "ta-IN",
    "te": "te-IN",
    "tel": "te-IN",
    "telugu": "te-IN",
    "bn": "bn-IN",
    "ben": "bn-IN",
    "bengali": "bn-IN",
    "bangla": "bn-IN",
    "mr": "mr-IN",
    "mar": "mr-IN",
    "marathi": "mr-IN",
    "kn": "kn-IN",
    "kan": "kn-IN",
    "kannada": "kn-IN",
    "ml": "ml-IN",
    "mal": "ml-IN",
    "malayalam": "ml-IN",
    "gu": "gu-IN",
    "guj": "gu-IN",
    "gujarati": "gu-IN",
    "pa": "pa-IN",
    "pan": "pa-IN",
    "punjabi": "pa-IN",
    "en": "en-IN",
    "eng": "en-IN",
    "english": "en-IN",
    "en-us": "en-IN",
    "en-gb": "en-IN",
}

# Unicode codepoint blocks for lightweight offline script detection.
_SCRIPT_RANGES: list[tuple[int, int, str]] = [
    (0x0900, 0x097F, "hi-IN"),  # Devanagari (Hindi / Marathi; defaults to hi-IN)
    (0x0980, 0x09FF, "bn-IN"),  # Bengali
    (0x0A00, 0x0A7F, "pa-IN"),  # Gurmukhi (Punjabi)
    (0x0A80, 0x0AFF, "gu-IN"),  # Gujarati
    (0x0B00, 0x0B7F, "od-IN"),  # Odia
    (0x0B80, 0x0BFF, "ta-IN"),  # Tamil
    (0x0C00, 0x0C7F, "te-IN"),  # Telugu
    (0x0C80, 0x0CFF, "kn-IN"),  # Kannada
    (0x0D00, 0x0D7F, "ml-IN"),  # Malayalam
]


def normalize_language_code(code: str) -> str:
    """Normalize a BCP-47 code, underscore locale, ISO-639-2 code, or language name to Sarvam's code."""
    cleaned = code.strip().replace("_", "-")
    if cleaned in SUPPORTED_LANGUAGES:
        return cleaned
    lower = cleaned.lower()
    if lower in LANGUAGE_ALIASES:
        return LANGUAGE_ALIASES[lower]
    for canonical in SUPPORTED_LANGUAGES:
        if lower == canonical.lower():
            return canonical
    raise ValueError(
        f"Unsupported language code '{code}'. Supported codes: {', '.join(SUPPORTED_LANGUAGES)}"
    )


def detect_script_language(text: str, *, default: str = "en-IN") -> str:
    """Lightweight offline script detector returning the dominant Indian language code in ``text``.

    Note: Hindi and Marathi both use Devanagari, so Devanagari text defaults to ``hi-IN``
    unless the caller supplies ``mr-IN`` explicitly.
    """
    counts: dict[str, int] = {}
    for ch in text:
        cp = ord(ch)
        for lo, hi, lang in _SCRIPT_RANGES:
            if lo <= cp <= hi:
                counts[lang] = counts.get(lang, 0) + 1
                break
    if not counts:
        return default
    return max(counts.items(), key=lambda item: item[1])[0]


# Common romanized Hindi words that do not double as English words.
_HINGLISH_WORDS = frozenset(
    "aap aapka aapke aapki apka apke apki hai hain ho hoga hogi jayega jaega jayegi raha rahi rahe karo kare karein "
    "karen kijiye kariye turant abhi nahi nahin mat ke ki ka ko se mein liye bhej bhejo bheje bhejein wala wale "
    "paisa paise rupaye khata khate bijli kal aaj kripya warna varna band chalu jaldi sirf yeh kya".split()
)


def detect_message_language(text: str) -> str:
    """Detect language from script, separating romanized Hindi (Hinglish) from English for Latin text."""
    by_script = detect_script_language(text, default="")
    if by_script:
        return by_script
    hits = sum(word in _HINGLISH_WORDS for word in re.findall(r"[a-z]+", text.lower()))
    return "hi-IN" if hits >= 2 else "en-IN"


def list_indian_language_codes() -> list[str]:
    """Return the 10 supported Indian language BCP-47 codes."""
    return list(INDIAN_LANGUAGES.keys())
