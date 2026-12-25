"""Supported Indian languages registry for ClueHunter intake, extraction, translation, and TTS."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class LanguageSpec:
    code: str
    name: str
    native_name: str
    script: str
    font_family: str
    indian_language: bool = True


# 10 Indian languages supported across Sarvam Document AI, Saaras v4, Sarvam-105B,
# Sarvam Translate (sarvam-translate:v1 / mayura:v1), and Bulbul TTS.
# Note: Sarvam APIs use "od-IN" for Odia.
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

# Accept standard ISO 639-1 alias "or-IN" and normalize to Sarvam's "od-IN".
LANGUAGE_ALIASES: dict[str, str] = {
    "or-IN": "od-IN",
    "or": "od-IN",
    "od": "od-IN",
    "hi": "hi-IN",
    "ta": "ta-IN",
    "te": "te-IN",
    "bn": "bn-IN",
    "mr": "mr-IN",
    "kn": "kn-IN",
    "ml": "ml-IN",
    "gu": "gu-IN",
    "pa": "pa-IN",
    "en": "en-IN",
}


def normalize_language_code(code: str) -> str:
    """Normalize a BCP-47 language code or short alias to Sarvam's expected code."""
    cleaned = code.strip()
    if cleaned in SUPPORTED_LANGUAGES:
        return cleaned
    lower = cleaned.lower()
    for alias, target in LANGUAGE_ALIASES.items():
        if lower == alias.lower():
            return target
    for canonical in SUPPORTED_LANGUAGES:
        if lower == canonical.lower():
            return canonical
    raise ValueError(
        f"Unsupported language code '{code}'. Supported codes: {', '.join(SUPPORTED_LANGUAGES)}"
    )


def list_indian_language_codes() -> list[str]:
    """Return the 10 supported Indian language BCP-47 codes."""
    return list(INDIAN_LANGUAGES.keys())
