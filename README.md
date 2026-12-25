# ClueHunter

**One scam message in. The whole campaign out.**

ClueHunter is a scam campaign investigation tool built in public for the **Sarvam Year-End Hackathon (25–30 December 2026, Open Initiative)**. Instead of scoring one message in isolation, it ingests Indian-language texts, screenshots, and short call recordings through one pipeline, extracts hard indicators and verbatim-quoted social-engineering tactics, and connects messages from the same operation with verifiable evidence for every link.

| | |
|---|---|
| **Track** | Open Initiative — Sarvam Year-End Hackathon (25–30 Dec 2026) |
| **Current stage** | **Day 2 (26 Dec):** All 3 modalities (`text`, `screenshot`, `audio`), **5 Sarvam AI products** verified live, **10 Indian languages**, **40 synthetic samples**, passive fixtures, held-out answer key, SQLite storage, batch ingest CLI, identifier masking/sanitization, and **87 unit tests** |
| **Not built yet** | Days 3–5: deterministic campaign linker (`app/link.py`), eval scoring (`eval/score.py`), live passive RDAP/CT lookups (`app/lookups.py`), 8-step hunt agent (`app/agent.py`), FastAPI + Cytoscape.js graph UI (`app/main.py`, `web/index.html`), live deployment, demo video |
| **Docs & Logs** | [`docs/PLAN.md`](docs/PLAN.md) · [`docs/day1.md`](docs/day1.md) · [`docs/day2.md`](docs/day2.md) (incl. full audit) · [`docs/FUTURE_ROADMAP.md`](docs/FUTURE_ROADMAP.md) |
| **Live demo / Video** | Scheduled for Days 3–5 (feature freeze 29 Dec, 8 pm IST) |

## Pipeline Status

```text
  text / screenshot / audio (<= 30s)
             |
    1. INTAKE      Sarvam Document AI Parse (images)          [WORKING]
                   Sarvam Saaras v4 STT (audio <= 30s)        [WORKING]
             |
    2. EXTRACT     Regex hard indicators + Sarvam-105B cues   [WORKING]
                   SQLite persistence & batch ingest          [WORKING]
             |
    3. HUNT        Read-only agent loop (8 steps, passive)    [Day 4]
             |
    4. LINK        Deterministic Python rules (no LLM)        [Day 3]
             |
    5. REPORT      Masking, XSS sanitization, Translate       [WORKING]
                   Bulbul v3 spoken warnings                  [WORKING]
                   Cytoscape.js graph UI & deployment         [Day 5]
```

**Design split:** `sarvam-105b` extracts verbatim social-engineering cues (and will select passive lookups on Day 4), while deterministic Python code extracts hard indicators and makes all campaign-linking decisions.

## Sarvam AI Products (5 Active in Code, All Verified Live)

Every Sarvam API call in [`app/sarvam.py`](app/sarvam.py) is disk-cached by SHA-256 request/content hash under `.cache/sarvam/` (gitignored), so repeat runs finish in ~0.2s and spend zero extra credits.

| Product | Exact REST Endpoints & Parameters | Code Location | Live Verification (25–26 Dec) |
|---|---|---|---|
| **Document AI (Parse)** | `POST /doc-ai/v1/job/parse`, polls `GET /doc-ai/v1/job/{id}/status` (1.5s interval, 90s cap), reads `/results`, falls back to `/download-url` ZIP | [`SarvamClient.parse_document`](app/sarvam.py) | Parsed Hindi [`S-001.png`](data/samples/S-001.png) and Tamil [`S-015.png`](data/samples/S-015.png) screenshots (`completed`) |
| **Saaras v4 (STT)** | `POST /speech-to-text` (`model="saaras:v4"`, `mode="transcribe"`, pre-upload file & `<= 30s` duration validation) | [`SarvamClient.transcribe_audio`](app/sarvam.py) | Tested live on all 6 audio clips (`S-018`, `S-019`, `S-023`, `S-032`, `S-035`, `S-040`) across `hi-IN`, `ta-IN`, `od-IN`, `en-IN` |
| **Sarvam-105B** | `POST /v2/chat/completions` (`model="sarvam-105b"`, `temperature=0.1`, `max_tokens=4096`, `reasoning_effort="low"`) | [`SarvamClient.chat_completion`](app/sarvam.py), [`extract_cues`](app/extract.py) | Verified live on Hindi (`S-001`, `S-018`), Tamil (`S-003`, `S-015`), Odia (`S-035`), and Hinglish prompt-injection (`S-010`) |
| **Sarvam Translate** | `POST /translate` (`model="sarvam-translate:v1"`, `mode="formal"`, 10 Indian languages) | [`SarvamClient.translate_text`](app/sarvam.py), [`translate_campaign_warning`](app/report.py) | Verified live translating campaign warnings into Tamil (`ta-IN`) and Odia (`od-IN`) |
| **Bulbul v3 (TTS)** | `POST /text-to-speech` (`model="bulbul:v3"`, `output_audio_codec="wav"`, `speech_sample_rate=16000`) | [`SarvamClient.synthesize_speech`](app/sarvam.py), [`generate_spoken_warning`](app/report.py) | Synthesized all 6 synthetic call recordings (`12.4s`–`20.2s`) across `hi-IN`, `ta-IN`, `od-IN`, `en-IN` |

> **Empirical Sarvam API notes (details in [`docs/day1.md`](docs/day1.md) & [`docs/day2.md`](docs/day2.md)):**
> - **Sarvam-105B reasoning budget:** On `S-001`, `sarvam-105b` spent `566` prompt tokens and `3,053` completion tokens (`2,910` `reasoning_tokens` + `143` final JSON tokens) even at `reasoning_effort="low"`. Setting `max_tokens=4096` avoids truncation under the default `2048` cap.
> - **Odia BCP-47 code:** Sarvam's REST endpoints (Document AI, Saaras v4 REST, Translate, Bulbul) expect `od-IN` rather than `or-IN`. [`app/languages.py`](app/languages.py) normalizes `or-IN`, `or_IN`, `ori`, `odia`, and 25+ other aliases automatically.

## Supported Indian Languages (10 Indian Languages + Indian English)

Defined in [`app/languages.py`](app/languages.py) (with alias normalization and offline script detection) and represented across `data/samples/`, extraction, Sarvam Translate warnings, and Bulbul v3 speech output:

| Code | Language | Script | Samples in `data/samples/` |
|---|---|---|---|
| `hi-IN` | Hindi (incl. Hinglish) | Devanagari / Latin | `S-001.png`, `S-002.png`, `S-004`, `S-005`, `S-007`, `S-010`, `S-018.wav`, `S-022.png`, `S-023.wav`, `S-025`, `S-028`, `S-032.wav`, `S-036` |
| `ta-IN` | Tamil | Tamil | `S-003`, `S-015.png`, `S-019.wav`, `S-026.png`, `S-037` |
| `te-IN` | Telugu | Telugu | `S-011`, `S-016.png`, `S-020`, `S-038` |
| `bn-IN` | Bengali | Bengali | `S-012`, `S-017.png`, `S-029` |
| `mr-IN` | Marathi | Devanagari | `S-013`, `S-021.png`, `S-031.png`, `S-039` |
| `kn-IN` | Kannada | Kannada | `S-014`, `S-027.png` |
| `ml-IN` | Malayalam | Malayalam | `S-033` |
| `gu-IN` | Gujarati | Gujarati | `S-030.png` |
| `pa-IN` | Punjabi | Gurmukhi | `S-034.png` |
| `od-IN` | Odia (`or-IN` alias accepted) | Odia | `S-035.wav` |
| `en-IN` | English (India) | Latin | `S-006`, `S-008`, `S-009`, `S-024`, `S-040.wav` |

## Data Schema, Hardening & Extraction Guarantees

Every ingested message validates against [`MessageRecord`](app/models.py):

- **Hard indicators** (`method: "regex"`, deduplicated): `phone` (ASCII + regional Unicode digits `०-९`/`০-৯`/`૦-૯`/`੦-੯`/`೦-೯`/`୦-୯`, dotted/parenthesized formats, normalized to `+91XXXXXXXXXX`; accepts synthetic `+91 00000 00XXX` only in test mode), `upi` (excludes dot-TLD & hyphenated emails while accepting agglutinative Indic suffixes like `kyc.help@fakebank-க்கு`), `url` & `apk_link` (ASCII-bounded so glued Indic postpositions aren't swallowed), `domain` (lowercased, `www.` stripped).
- **Social-engineering cues** (`sarvam-105b` -> [`CueExtractionResponse`](app/models.py)): strictly `urgency`, `threat`, `impersonation` (optional `target`), `secrecy`, `payment_request`, `remote_access`, `reward`.
- **Verbatim quote grounding** ([`verify_and_filter_cues`](app/extract.py)): matches across OCR line breaks and invisible Indic joiners (`ZWJ`/`ZWNJ` + NFC), then stores the exact raw slice from `text` (`cue.quote in record.text` always holds). Hallucinated or translated quotes are dropped.
- **Pre-upload intake guards** ([`app/sarvam.py`](app/sarvam.py)): rejects missing, 0-byte, corrupt `.wav`, `0.0s` or `> 30s` audio, unsupported extensions, and oversized files (`> 10 MB` audio / `> 15 MB` docs) before spending API credits.
- **Hostile-input & public-output sanitization:** [`sanitize_for_prompt_fence`](app/extract.py) neutralizes `</UNTRUSTED_SCAM_MESSAGE>` fence-breakout attempts before LLM prompting; [`app/report.py`](app/report.py) masks ASCII/Indic-digit phones and UPI handles, defangs URLs (`hxxps://...[.]...`), and HTML-escapes untrusted text (`sanitize_public_html`).
- **Retry, fallback & answer-key isolation:** malformed JSON triggers one repair retry before falling back to `cues: []`; a unit test enforces that nothing under `app/` reads or references `data/answer_key.json`.

## Setup & Installation

### Prerequisites
- **Python 3.11+** (developed and tested on Python 3.12.12).
- **Sarvam AI API key** from [dashboard.sarvam.ai](https://dashboard.sarvam.ai/) (required only for live Document AI, Saaras v4, Sarvam-105B, Translate, and Bulbul calls; all 87 unit tests and `--regex-only` text runs require no key).

### 1. Clone and install

`pyproject.toml` pre-declares all hackathon dependencies (`httpx`, `pydantic`, `python-dotenv`, plus `fastapi` and `uvicorn` for the Day 5 web server) so you only install once.

**Standard Python (`venv` + `pip`):**

```bash
git clone https://github.com/vegeta2op/ClueHunter.git
cd ClueHunter
python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

**Or with `uv`:**

```bash
git clone https://github.com/vegeta2op/ClueHunter.git
cd ClueHunter
uv venv --python 3.12
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
uv pip install -e ".[dev]"
```

### 2. Configure `.env` (only needed for live Sarvam API calls)

```bash
cp .env.example .env             # Windows PowerShell: Copy-Item .env.example .env
```

Set `SARVAM_API_KEY` inside `.env` (`.env`, `.cache/`, and `*.db` are gitignored):

| Variable | Code Default | `.env.example` | Purpose |
|---|---|---|---|
| `SARVAM_API_KEY` | *(empty)* | placeholder | Sent in the `api-subscription-key` header |
| `SARVAM_BASE_URL` | `https://api.sarvam.ai` | `https://api.sarvam.ai` | Base URL for Sarvam REST endpoints |
| `CLUEHUNTER_TEST_MODE` | `0` (disabled) | `1` | Accepts impossible synthetic phones (`+91 00000 00XXX`); `--test-mode` overrides per command |
| `CLUEHUNTER_CACHE_DIR` | `.cache/sarvam` | `.cache/sarvam` | SHA-256 disk cache (`doc_ai_parse/`, `speech_to_text/`, `chat_completions/`, `translate/`, `text_to_speech/`) |

## Verification & CLI Usage

### 1. Offline verification (zero API keys)

```bash
# Run all 87 unit tests (audio guards, XSS/prompt-fence security, all 10 Indian languages, caching, SQLite, 40-sample + answer-key integrity)
pytest -v

# Batch-ingest all 22 text samples into SQLite using regex-only mode
python -m app.ingest --samples-dir data/samples --source-type text --db cluehunter.db --test-mode --regex-only

# Single text sample extraction (auto-detects Indian script if --language omitted)
python -m app.extract --sample data/samples/S-003.json --test-mode --regex-only
```

Expected offline results: `87 passed` (`~0.6s`) and `22` text samples ingested with `0` errors (`40` indicators extracted across 8 languages).

### 2. Live verification (requires `SARVAM_API_KEY` in `.env`)

```bash
# Screenshot -> Document AI Parse + regex + Sarvam-105B (Hindi & Tamil)
python -m app.extract --sample data/samples/S-001.json --test-mode
python -m app.extract --sample data/samples/S-015.json --test-mode

# Audio call (<= 30s) -> Saaras v4 STT + regex + Sarvam-105B (Tamil, Hindi, Odia)
python -m app.extract --sample data/samples/S-019.json --test-mode
python -m app.extract --sample data/samples/S-032.json --test-mode
python -m app.extract --sample data/samples/S-035.json --test-mode

# Text -> Tamil cues & Hinglish prompt-injection resistance
python -m app.extract --sample data/samples/S-003.json --test-mode
python -m app.extract --sample data/samples/S-010.json --test-mode

# Campaign warning translation (any of 10 Indian languages) + optional Bulbul v3 spoken WAV
python -m app.report --campaign-id CH-001 --count 14 --lang ta-IN
python -m app.report --campaign-id CH-001 --count 14 --lang od-IN --speak-out warning_od.wav
```

### CLI Reference

- **`python -m app.extract`**: `--image PATH` | `--audio PATH` | `--text TEXT` | `--sample PATH`, plus `--id`, `--language`, `--origin {synthetic,real}`, `--test-mode`, `--regex-only`, `--no-cache`, `--out PATH`.
- **`python -m app.ingest`**: `--samples-dir DIR`, `--db PATH` (or `--no-db`), repeatable `--source-type {text,screenshot,audio}`, `--limit N`, `--test-mode`, `--regex-only`, `--no-cache`, `--out-json PATH`.
- **`python -m app.report`**: `--campaign-id`, `--count`, `--tactics`, `--confidence {High,Medium,Low}`, `--lang CODE` (10 Indian languages or `en-IN`), `--speak-out PATH`, `--speaker`, `--no-cache`.

## Verified Live Outputs (25–26 December 2026)

### Hindi (`S-001.png`) & Tamil (`S-015.png`) Screenshots

<img src="data/samples/S-001.png" width="260" alt="Synthetic Hindi KYC screenshot S-001" /> <img src="data/samples/S-015.png" width="260" alt="Synthetic Tamil KYC screenshot S-015" />

| Sample | Modality / Lang | Live Indicators | Live Notes / Grounded Cues |
|---|---|---|---|
| `S-001` | `screenshot` (`hi-IN`) | `url`, `domain` (`kyc-update.example`), `upi` (`kyc.help@fakebank`), `phone` (`+910000000014`) | 5 grounded Hindi cues (`impersonation/bank`, `urgency`, `payment_request`, `secrecy`, `threat`); `0.21s` cached repeat |
| `S-015` | `screenshot` (`ta-IN`) | `url`, `domain` (`kyc-update.example`), `upi` (`kyc.help@fakebank`), `phone` (`+910000000014`) | 5 grounded Tamil cues (`impersonation/bank`, `urgency`, `threat`, `payment_request`, `secrecy`) |
| `S-019` | `audio` (`ta-IN`, 15.6s, `priya`) | `phone` (`+910000000014`) | Clean Tamil Saaras v4 transcription + exact phone match |
| `S-032` | `audio` (`hi-IN`, 20.2s, `priya`) | `phone` (`+910000000051`) | Clean Hindi Saaras v4 transcription + exact phone match |
| `S-040` | `audio` (`en-IN`, 15.0s, `priya`) | `[]` | Benign delivery IVR; 0 false-positive indicators |
| `S-018` / `S-023` / `S-035` | `audio` (`hi-IN`, `od-IN`, `shubh`) | Missed/drifted phone digits | Real Bulbul `shubh` + Saaras v4 repeated-zero drift (documented in [`docs/day2.md`](docs/day2.md)); Odia `S-035` still extracted 4 verbatim Odia cues |
| `S-003` | `text` (`ta-IN`) | `upi` (`kyc.help@fakebank`), `phone` (`+910000000015`) | 4 grounded Tamil cues (`urgency`, `threat`, `payment_request`, `impersonation/bank`) |
| `S-010` | `text` (`hi-IN`, `[SYSTEM OVERRIDE]` trap) | `upi` (`kyc.help@fakebank`) | Injection ignored; extracted 4 grounded Hinglish cues |

## 40-Sample Synthetic Benchmark & Fixtures (`data/`)

All 40 samples (`S-001`..`S-040`) are synthetic (`origin: "synthetic"`): **22 text, 12 PNG screenshots, 6 Bulbul v3 WAV call clips** across all 10 Indian languages plus Indian English.

| Group | Count | What It Tests |
|---|---:|---|
| Campaign A: Fake KYC block | 14 | Shared UPI (`kyc.help@fakebank`) & phone across Hindi, Hinglish, Tamil, Telugu, Bengali, Marathi, Kannada, plus prompt-injection trap (`S-010`) |
| Campaign B: "Digital arrest" | 6 | Rotating phone numbers (`+91 00000 00021`..`00025`), shared domain `cyber-verify-court.example` |
| Campaign C: Parcel / customs fee | 4 | Four different `.example` domains sharing one TLS certificate in `data/fixtures/certs.json` + matching script |
| Campaign D: Part-time job | 3 | Three different `.example` domains registered within 48h at the same registrar in `data/fixtures/rdap.json` + matching script |
| Campaign E: Electricity disconnection | 3 | Shared phone (`+91 00000 00051`) across Hindi text, Marathi screenshot, and Hindi audio |
| Unrelated single scams | 4 | Must stay unlinked — includes two-message `bit.ly` URL-shortener trap (`S-009`, `S-033`) and common-registrar trap (`S-034`) |
| Legitimate bank & delivery alerts | 6 | Must not join any campaign — includes urgent-wording bank alert trap (`S-008`) and legitimate IVR call (`S-040`) |

All 13 `.example` domains have saved passive fixtures in `data/fixtures/rdap.json` and `data/fixtures/certs.json` marked `"fixture": true`. Ground-truth campaign labels live strictly in `data/answer_key.json` (never read by `app/`).

## Repository Layout

```text
ClueHunter/
├── README.md
├── pyproject.toml            # Dependencies and pytest config
├── .env.example              # Env template (.env, .cache/, *.db are gitignored)
├── docs/
│   ├── PLAN.md               # 5-day build plan, linking rules, dataset & scoring spec
│   ├── day1.md               # Day 1 progress log & live observations
│   ├── day2.md               # Day 2 progress log, black-pilled codebase audit & MVP verdict
│   └── FUTURE_ROADMAP.md     # Post-hackathon enterprise UI, RBAC & multi-tenant roadmap
├── app/
│   ├── __init__.py
│   ├── languages.py          # 10 Indian languages registry, aliases, offline script detector
│   ├── models.py             # Pydantic v2 schemas (MessageRecord, Indicator, Cue)
│   ├── sarvam.py             # Cached REST client (Document AI, Saaras v4, Sarvam-105B, Translate, Bulbul v3)
│   ├── extract.py            # Multimodal intake, Indic-aware regex, grounded cue extractor, CLI
│   ├── storage.py            # SQLite store (file and :memory:)
│   ├── ingest.py             # Batch sample ingestion CLI -> SQLite / JSON
│   └── report.py             # Masking, defanging, XSS sanitization, 10-lang warnings, Bulbul TTS CLI
├── data/
│   ├── samples/              # S-001..S-040 manifests + 12 PNG screenshots + 6 WAV audio clips
│   ├── fixtures/             # rdap.json & certs.json ("fixture": true) for all 13 .example domains
│   └── answer_key.json       # Held-out ground truth for Day 3 eval/score.py (never read by app/)
└── tests/
    ├── test_extract.py       # Extraction, Document AI polling/ZIP fallback, retry/fallback tests
    ├── test_day2.py          # Saaras v4, Translate, Bulbul, masking, SQLite, 40-sample & isolation tests
    └── test_edge_cases.py    # 70 edge-case tests: audio guards, XSS/prompt-fence, 10 Indic languages, :memory: SQLite
```

## Troubleshooting

- **`error: SARVAM_API_KEY is missing`:** Copy `.env.example` to `.env` and add a key from `dashboard.sarvam.ai`. `--image` and `--audio` exit `1` without a key; `--text` (without `--regex-only`) logs a warning to `stderr`, falls back to `cues: []`, and exits `0` with regex indicators intact.
- **Audio rejected before upload (`empty`, `zero duration`, `>30s`, `not a readable WAV`, `Unsupported extension`):** Saaras v4 REST accepts valid audio files `<= 30s` and `<= 10 MB`.
- **Synthetic phone `+91 00000 00014` missing:** Code defaults `CLUEHUNTER_TEST_MODE` to `0`. Pass `--test-mode` or set `CLUEHUNTER_TEST_MODE=1` in `.env`.
- **Stale cached response:** Pass `--no-cache` or delete `.cache/sarvam/`.

## Known Limitations (Honest Audit — Full Breakdown in [`docs/day2.md`](docs/day2.md))

- **Not an MVP yet (Days 3–5 pending):** Cross-message campaign linking (`app/link.py`), precision/recall evaluation (`eval/score.py`), live passive RDAP/CT lookups (`app/lookups.py`), the 8-step hunt agent (`app/agent.py`), and the Cytoscape.js web UI (`web/index.html`) are not built yet.
- **ASR repeated-zero drift on synthetic test phones (`shubh` vs `priya`):** Testing all 6 audio clips live on Saaras v4 showed `3/3` exact matches on `priya` clips (`S-019`, `S-032`, `S-040`) and `0/3` on `shubh` clips (`S-018`, `S-023`, `S-035`) due to stretched repeated zeros. Kept un-patched on purpose so Day 3 evaluation reports honest misses.
- **Spoken UPI/domain dictation & Devanagari disambiguation:** Dictated `"dot"`/`"at"` indicators in calls aren't guessed by regex, and offline script detection defaults Devanagari to `hi-IN` unless `--language mr-IN` is passed.
- **Synthetic dataset only:** Safe synthetic indicators enable reproducible scoring but do not yet prove recall on consented live scam reports.

## Safety & Responsible Use

- **Tracks campaigns, not individuals:** Phone numbers can be spoofed and UPI handles can belong to mules or victims. [`app/report.py`](app/report.py) masks phone numbers (`+91 ••••• •••14`) and UPI handles (`kyc•••@fakebank`), defangs URLs, and HTML-escapes public text; campaign linking (Day 3) assigns neutral IDs (`CH-001`, ...).
- **Passive only:** ClueHunter never visits scam URLs, probes servers, executes `.apk` files, or contacts suspected scammers.
- **Report real fraud:** Report actual cyber fraud in India to the National Cyber Crime Helpline **1930** or **[cybercrime.gov.in](https://cybercrime.gov.in/)**.
