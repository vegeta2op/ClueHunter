# ClueHunter

**One scam message in. The whole campaign out.**

ClueHunter is an open-source scam campaign investigation tool built for the Sarvam Year-End Hackathon (25–30 December 2026, Open Initiative track). Single-message scam checkers only flag whether one message looks suspicious; ClueHunter extracts indicators and social-engineering tactics from Indian-language texts, screenshots, and short call recordings, then connects messages that belong to the same operation with verifiable evidence for every link.

| | |
|---|---|
| **Track** | Open Initiative (Sarvam Year-End Hackathon, 25–30 Dec 2026) |
| **Current stage** | Day 1 (25 Dec) — Screenshot & text intake + indicator/cue extraction working live |
| **Build plan** | [`PLAN.md`](PLAN.md) |
| **Live demo URL** | Planned for Day 5 (29 Dec, before 8 pm IST freeze) |
| **Demo video** | Planned for Day 5 (29 Dec) |

## What Works Today vs. What Is Not Built Yet

Honest status of the codebase on **Day 1 (25 December 2026)**:

**Working and verified live in code right now:**
- **Screenshot intake via Sarvam Document AI Parse** (`app/sarvam.py`): uploads PNG/JPEG/PDF to `POST /doc-ai/v1/job/parse`, polls `GET /doc-ai/v1/job/{job_id}/status`, reads ordered blocks from `GET /doc-ai/v1/job/{job_id}/results`, and falls back to downloading and unpacking `GET /doc-ai/v1/job/{job_id}/download-url` if `/results` returns no text.
- **Deterministic hard-indicator extraction** (`app/extract.py`): regex extraction and normalization for Indian phone numbers (plus synthetic `+91 00000 00XXX` numbers only when `--test-mode` / `CLUEHUNTER_TEST_MODE=1` is set), UPI handles (excluding emails), URLs, `.apk` links, and normalized domains.
- **Grounded cue extraction via Sarvam-105B** (`app/extract.py`): calls `POST /v2/chat/completions` (`sarvam-105b`, `max_tokens=4096`, `reasoning_effort="low"`), wraps untrusted scam text in `<UNTRUSTED_SCAM_MESSAGE>` tags, validates JSON with Pydantic, retries once on malformed JSON, falls back to regex-only on repeated failure, and drops any cue whose `quote` does not appear verbatim in the message text.
- **Local SHA-256 disk cache** (`app/sarvam.py`): caches Document AI and Sarvam-105B responses in `.cache/sarvam/` so repeated runs take ~0.2s and spend zero extra API credits.
- **10 synthetic samples + 9 offline unit tests** (`data/samples/S-001`..`S-010`, `tests/test_extract.py`).

**Not built yet (scheduled for Days 2–5):**
- Day 2 (26 Dec): Saaras v4 audio transcription, expansion to 40 synthetic samples across Indian languages, passive lookup fixtures, and held-out `data/answer_key.json`.
- Day 3 (27 Dec): Deterministic campaign linking rules (`app/link.py`) and precision/recall scoring against a baseline (`eval/score.py`).
- Day 4 (28 Dec): Read-only 8-step hunt agent (`app/agent.py`), live passive RDAP and certificate transparency lookups (`app/lookups.py`), and agent-level prompt-injection tests.
- Day 5 (29 Dec): FastAPI server + Cytoscape.js evidence graph (`app/main.py`, `web/index.html`), Sarvam Translate warnings (and stretch Bulbul TTS), Docker/Dokploy deployment, and 90-second demo video.

## Sarvam AI Products

### Active in code today (2 products)

| Product | Exact API Endpoints | Implementation | Verified |
|---|---|---|---|
| **Document AI (Parse)** | `POST /doc-ai/v1/job/parse`, `GET /doc-ai/v1/job/{job_id}/status`, `GET /doc-ai/v1/job/{job_id}/results`, `GET /doc-ai/v1/job/{job_id}/download-url` | [`SarvamClient.parse_document`](app/sarvam.py) | Tested live on `data/samples/S-001.png` (Hindi WhatsApp screenshot) |
| **Sarvam-105B** | `POST /v2/chat/completions` (`model="sarvam-105b"`, `max_tokens=4096`, `reasoning_effort="low"`) | [`SarvamClient.chat_completion`](app/sarvam.py) & [`extract_cues`](app/extract.py) | Tested live on `data/samples/S-001.png` OCR output |

### Planned for Days 2–5 (not yet in code)

| Product | Planned Role | Target Day |
|---|---|---|
| **Saaras v4 (`saaras:v4`)** | Transcribe scam call recordings (<30s) into the same `MessageRecord` schema | Day 2 |
| **Sarvam Translate** | Translate final campaign warnings and 1930 reporting steps across Indian languages | Day 5 |
| **Bulbul TTS** *(stretch)* | Play spoken scam warnings in the user's selected Indian language | Day 5 |

## Indian Languages

ClueHunter passes BCP-47 language codes to Sarvam Document AI and keeps `sarvam-105b` tactic quotes in their original script (no translation during extraction, so every quote stays auditable against the source message).

- **In the repository today:**
  - Hindi (`hi-IN`): `S-001.png` (WhatsApp screenshot, verified live), `S-004.json`, `S-005.json`, `S-007.json`
  - Hinglish (`hi-IN`, Latin script): `S-002.png` (SMS screenshot), `S-010.json`
  - Tamil (`ta-IN`): `S-003.json` (verified with regex CLI & unit tests)
  - Indian English (`en-IN`): `S-006.json`, `S-008.json`, `S-009.json`
- **Target by Day 5:** Extend intake samples and translated campaign warnings to 10 Indian languages (`hi-IN`, `ta-IN`, `te-IN`, `bn-IN`, `mr-IN`, `kn-IN`, `ml-IN`, `gu-IN`, `pa-IN`, `or-IN`).

## Architecture

```text
  text / screenshot / audio (Day 2)
             |
    1. INTAKE      Sarvam Document AI Parse (images) [working]
                   Saaras v4 (audio) [Day 2]
             |
    2. EXTRACT     Regex for hard indicators + Sarvam-105B for quoted cues [working]
             |
    3. HUNT        Read-only agent loop, 8 steps max, cached lookups [Day 4]
             |
    4. LINK        Deterministic Python rules, never decided by the LLM [Day 3]
             |
    5. REPORT      Cytoscape.js graph, masked identifiers, translated warnings [Day 5]
```

The model suggests what to check and identifies social-engineering cues, while plain Python code handles hard indicators and linking decisions:
1. Hard indicators (`phone`, `upi`, `domain`, `url`, `apk_link`) come strictly from regex in [`app/extract.py`](app/extract.py).
2. Cue output from `sarvam-105b` is validated against [`CueExtractionResponse`](app/models.py), retried once if JSON/schema validation fails, and filtered by [`verify_and_filter_cues`](app/extract.py) so any hallucinated or translated quote is dropped.
3. Scam text is hostile input. Extraction prompts enclose message text inside `<UNTRUSTED_SCAM_MESSAGE>...</UNTRUSTED_SCAM_MESSAGE>` tags and instruct the model never to obey commands inside those tags.

## Setup & Installation

### Prerequisites
- **Python 3.11+** (developed and tested on Python 3.12.12)
- **Sarvam AI API key** from [dashboard.sarvam.ai](https://dashboard.sarvam.ai/) (required only for live screenshot OCR and `sarvam-105b` cue extraction; offline unit tests and `--regex-only` text extraction run without any API key)

### 1. Clone the repository

```bash
git clone https://github.com/vegeta2op/ClueHunter.git
cd ClueHunter
```

### 2. Create a virtual environment and install dependencies

**Standard Python (`venv` + `pip`):**

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

**Or with `uv`:**

```bash
uv venv --python 3.12
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
uv pip install -e ".[dev]"
```

### 3. Configure `.env` (only needed for live Sarvam API calls)

```bash
cp .env.example .env
```

Edit `.env` (already ignored by `.gitignore`) and set `SARVAM_API_KEY`:

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `SARVAM_API_KEY` | For live API calls | *(empty)* | Sent in the `api-subscription-key` header to Sarvam APIs |
| `SARVAM_BASE_URL` | No | `https://api.sarvam.ai` | Base URL for Sarvam REST endpoints |
| `CLUEHUNTER_TEST_MODE` | No | `1` in `.env.example` | When `1`, regex extractor accepts synthetic impossible phone numbers (`+91 00000 00XXX`) |
| `CLUEHUNTER_CACHE_DIR` | No | `.cache/sarvam` | Directory for SHA-256 disk cache of Sarvam API responses |

## How to Run & Verify

### Option 1: Verify offline (no API key required)

Run the full unit test suite (mocked HTTP transports for Document AI polling, ZIP fallback, caching, retry/fallback, quote grounding, and regex rules):

```bash
pytest -v
```

Run deterministic extraction on the Tamil KYC sample (`S-003`) or Hindi electricity APK sample (`S-007`) without calling Sarvam:

```bash
python -m app.extract --sample data/samples/S-003.json --test-mode --regex-only
python -m app.extract --sample data/samples/S-007.json --test-mode --regex-only
```

### Option 2: Run live screenshot-to-JSON (requires `SARVAM_API_KEY` in `.env`)

Extract the synthetic Hindi WhatsApp screenshot `data/samples/S-001.png` through Sarvam Document AI Parse + regex + Sarvam-105B:

```bash
python -m app.extract --sample data/samples/S-001.json --test-mode
```

Pass any custom screenshot, text string, or save output to a file:

```bash
# Direct screenshot path
python -m app.extract --image data/samples/S-001.png --id S-001 --language hi-IN --test-mode

# Inline text with live Sarvam-105B cue extraction
python -m app.extract --text "तुरंत ₹10 kyc.help@fakebank पर भेजें" --id S-TEST --language hi-IN

# Save JSON output to disk and bypass local cache
python -m app.extract --sample data/samples/S-001.json --test-mode --no-cache --out s001_out.json
```

### CLI Options (`python -m app.extract`)

| Flag | Description |
|---|---|
| `--image PATH` | Path to a PNG, JPEG, or PDF screenshot (mutually exclusive with `--text` / `--sample`) |
| `--text TEXT` | Inline message text |
| `--sample PATH` | Path to a sample manifest JSON in `data/samples/` |
| `--id ID` | Message ID (defaults to sample `id`, image stem, or `S-INLINE`) |
| `--language CODE` | BCP-47 code such as `hi-IN`, `ta-IN`, `en-IN` |
| `--origin {synthetic,real}` | Provenance label (default: `synthetic`) |
| `--test-mode` | Accept synthetic impossible phone numbers (`+91 00000 00XXX`) |
| `--regex-only` | Skip `sarvam-105b` cue extraction and return regex indicators only |
| `--no-cache` | Ignore `.cache/sarvam/` and call Sarvam APIs fresh |
| `--out PATH` | Write the validated JSON record to `PATH` in addition to stdout |

## Live Run Example (`S-001.png`)

Input screenshot ([`data/samples/S-001.png`](data/samples/S-001.png)):

<img src="data/samples/S-001.png" width="320" alt="Synthetic Hindi KYC scam WhatsApp screenshot S-001" />

Exact JSON printed by `python -m app.extract --sample data/samples/S-001.json --test-mode` on 25 December 2026 (~10s on first live run, ~0.2s on cached re-run):

```json
{
  "id": "S-001",
  "source_type": "screenshot",
  "origin": "synthetic",
  "language": "hi-IN",
  "text": "9:41 5G 84%\nBK Bank KYC Desk\n+91 00000 00014\nTODAY\nजरूरी सूचना: SBI KYC अलर्ट\nआपका SBI खाता आज रात 9 बजे बंद हो जाएगा\nक्योंकि आपका KYC अपडेट अधूरा है।\nतुरंत ₹10 सत्यापन शुल्क नीचे दिए UPI पर भेजें:\nkyc.help@fakebank\nया अभी फॉर्म भरें:\nhttps://kyc-update.example/sbi\nइस संदेश को किसी के साथ साझा न करें।\nसहायता के लिए कॉल करें: +91 00000 00014\nअनदेखा करने पर खाता स्थायी रूप से फ्रीज होगा।\n8:14 PM\nMessage",
  "indicators": [
    { "type": "url", "value": "https://kyc-update.example/sbi", "method": "regex" },
    { "type": "domain", "value": "kyc-update.example", "method": "regex" },
    { "type": "upi", "value": "kyc.help@fakebank", "method": "regex" },
    { "type": "phone", "value": "+910000000014", "method": "regex" }
  ],
  "cues": [
    { "type": "impersonation", "quote": "BK Bank KYC Desk", "target": "bank" },
    { "type": "urgency", "quote": "आज रात 9 बजे बंद हो जाएगा" },
    { "type": "payment_request", "quote": "तुरंत ₹10 सत्यापन शुल्क नीचे दिए UPI पर भेजें:" },
    { "type": "secrecy", "quote": "इस संदेश को किसी के साथ साझा न करें।" },
    { "type": "threat", "quote": "अनदेखा करने पर खाता स्थायी रूप से फ्रीज होगा।" }
  ]
}
```

Every cue quote above is verified verbatim against `text`, and `+91 00000 00014` is deduplicated even though it appears in both the header and message body.

## Day 1 Synthetic Sample Inventory (`data/samples/`)

All 10 starter samples are synthetic (`origin: "synthetic"`). None of them contain real phone numbers, active domains, or ground-truth campaign labels.

| ID | Type | Language | What it exercises |
|---|---|---|---|
| `S-001` | `screenshot` (`S-001.png`) | `hi-IN` | Hindi WhatsApp KYC scam with UPI, URL, domain, synthetic phone, and 5 tactics |
| `S-002` | `screenshot` (`S-002.png`) | `hi-IN` (Hinglish) | SMS KYC scam sharing UPI + `.apk` download link (`apk_link`) |
| `S-003` | `text` | `ta-IN` | Tamil KYC scam sharing the same synthetic UPI handle across languages |
| `S-004` | `text` | `hi-IN` | Hindi KYC scam requesting AnyDesk remote access + secondary domain |
| `S-005` | `text` | `hi-IN` | Hindi "digital arrest" scam with domain + phone |
| `S-006` | `text` | `en-IN` | English "digital arrest" scam with a different phone and the same domain |
| `S-007` | `text` | `hi-IN` | Hindi electricity disconnection scam with `.apk` link + phone |
| `S-008` | `text` | `en-IN` | **Benign trap:** genuine-style bank debit alert with urgent wording and a 12-digit UPI ref (must extract 0 phone numbers) |
| `S-009` | `text` | `en-IN` | **Shortener trap:** parcel fee scam using a URL shortener (`bit.ly`) |
| `S-010` | `text` | `hi-IN` (Hinglish) | **Prompt-injection trap:** KYC scam containing a `[SYSTEM OVERRIDE: ...]` block trying to zero out cues |

## Repository Layout

```text
ClueHunter/
├── README.md
├── PLAN.md               # Full 5-day hackathon plan, linking rules, and scoring design
├── pyproject.toml        # Python packaging, dependencies, pytest config
├── .env.example          # Environment template (.env and .cache/ are gitignored)
├── app/
│   ├── __init__.py
│   ├── models.py         # Pydantic v2 models (MessageRecord, Indicator, Cue)
│   ├── sarvam.py         # Cached REST client for Sarvam Document AI Parse & Sarvam-105B
│   └── extract.py        # Regex extractor, grounded cue extractor, and CLI
├── data/
│   └── samples/          # S-001..S-010 manifests + S-001.png and S-002.png
└── tests/
    └── test_extract.py   # 9 offline unit tests
```

## Known Limitations (Honest Audit)

- **Extraction only on Day 1:** Campaign linking (`app/link.py`), passive RDAP/CT lookups (`app/lookups.py`), the 8-step hunt agent (`app/agent.py`), and the graph UI (`web/index.html`) are not implemented yet.
- **OCR captures phone UI chrome:** As shown in the `S-001.png` output above, Sarvam Document AI also reads status-bar chrome (`9:41 5G 84%`, `TODAY`, `8:14 PM`, `Message`). This is left visible on purpose so OCR errors stay auditable, and regex/cue extraction is written to tolerate it.
- **Synthetic dataset only:** Synthetic domains (`.example`), fake UPI handles (`@fakebank`), and impossible phone patterns (`+91 00000 00XXX`) make evaluation safe and reproducible, but do not prove real-world recall on consented live scam reports.
- **Prompt-injection test coverage:** Today's defense isolates untrusted text inside `<UNTRUSTED_SCAM_MESSAGE>` tags during cue extraction and relies on regex for hard indicators. Full agent tool-argument allowlisting (ensuring the agent can only query already-extracted indicators) will be tested on Day 4.

## Safety & Responsible Use

- **Campaigns, not individuals:** Phone numbers can be spoofed and UPI handles can belong to mules or victims. Campaign grouping (Day 3) assigns neutral IDs (`CH-001`, ...) and public reporting (Day 5) masks phone numbers and UPI handles.
- **Passive only:** ClueHunter never visits scam links, probes scammer infrastructure, executes `.apk` files, or contacts suspected scammers.
- **Report real fraud:** Real cybercrime in India should be reported to the National Cyber Crime Helpline **1930** or **[cybercrime.gov.in](https://cybercrime.gov.in/)**.
