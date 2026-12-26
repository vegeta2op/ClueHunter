# ClueHunter

**One scam message in. The whole campaign out.**

ClueHunter is a scam campaign investigation tool built in public for the **Sarvam Year-End Hackathon (25–30 December 2026, Open Initiative)**. Instead of scoring one message in isolation, it ingests Indian-language texts, screenshots, and short call recordings through one pipeline, extracts hard indicators and verbatim-quoted social-engineering tactics, runs an 8-step read-only hunt agent over passive public signals, and deterministically links related messages into campaigns with verifiable evidence for every edge.

| | |
|---|---|
| **Track** | Open Initiative — Sarvam Year-End Hackathon (25–30 Dec 2026) |
| **Current stage** | **Day 2 Accelerated (26 Dec):** Full backend engine complete, QA-hardened & verified live — all 3 modalities, **5 Sarvam AI products**, **10 Indian languages**, **40 synthetic samples**, passive RDAP/CT lookups, deterministic linker, `eval/score.py` vs. baseline, 8-step Hunt Agent, SQLite store, masking/sanitization, and **127 unit tests** |
| **Next (Days 3–5)** | FastAPI + Cytoscape.js interactive web UI (`app/main.py`, `web/index.html`), standard `Dockerfile` + live HTTPS URL (27 Dec), 40-sample live cache + 1930 export + Product Feedback (28 Dec), 90s demo video & 8 pm IST freeze (29 Dec) |
| **Docs & Logs** | [`docs/PLAN.md`](docs/PLAN.md) · [`docs/day1.md`](docs/day1.md) · [`docs/day2.md`](docs/day2.md) (full audit & live eval) · [`docs/FUTURE_ROADMAP.md`](docs/FUTURE_ROADMAP.md) (mobile app, Rust Rune desktop & enterprise plan) |
| **Live demo / Video** | Live web app scheduled for 27 Dec; 90s demo video scheduled for 29 Dec |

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
    3. HUNT        8-step read-only Sarvam-105B agent         [WORKING]
                   Passive RDAP (rdap.org) & CT (crt.sh)      [WORKING]
             |
    4. LINK        Deterministic Python rules + eval/score.py [WORKING]
             |
    5. REPORT      Masking, XSS sanitization, Translate       [WORKING]
                   Bulbul v3 spoken warnings                  [WORKING]
                   Cytoscape.js web UI & Docker deploy        [Day 3 — 27 Dec]
```

**Core design rule:** `sarvam-105b` extracts verbatim tactics and proposes the next passive lookup, while deterministic Python code (`app/link.py`) extracts hard indicators and decides what is linked. Even if a prompt injection attempts to hijack tool arguments or suppress a hunt early, strict allowlists and deterministic linking preserve the exact links.

## Sarvam AI Products (5 Active in Code, All Verified Live)

Every Sarvam API call in [`app/sarvam.py`](app/sarvam.py) is disk-cached by SHA-256 request/content hash under `.cache/sarvam/` (gitignored), so repeat runs take ~0.2s and spend zero extra credits.

| Product | Exact REST Endpoints & Parameters | Code Location | Live Verification (25–26 Dec) |
|---|---|---|---|
| **Document AI (Parse)** | `POST /doc-ai/v1/job/parse`, polls `GET /doc-ai/v1/job/{id}/status` (1.5s interval, 90s cap), reads `/results`, falls back to `/download-url` ZIP | [`SarvamClient.parse_document`](app/sarvam.py) | Parsed Hindi [`S-001.png`](data/samples/S-001.png) and Tamil [`S-015.png`](data/samples/S-015.png) screenshots (`completed`) |
| **Saaras v4 (STT)** | `POST /speech-to-text` (`model="saaras:v4"`, `mode="transcribe"`, pre-upload file & `<= 30s` duration validation) | [`SarvamClient.transcribe_audio`](app/sarvam.py) | Tested live on all 6 audio clips (`S-018`, `S-019`, `S-023`, `S-032`, `S-035`, `S-040`) across `hi-IN`, `ta-IN`, `od-IN`, `en-IN` |
| **Sarvam-105B** | `POST /v2/chat/completions` (`model="sarvam-105b"`, `max_tokens=4096` for cues; `reasoning_effort="none"`, `max_tokens=2048` for fast 8-step agent loop) | [`SarvamClient.chat_completion`](app/sarvam.py), [`extract_cues`](app/extract.py), [`run_hunt`](app/agent.py) | Verified live on Hindi, Tamil, Odia, Bengali, English cues AND live 8-step hunts (`S-001`, `S-010`, `S-024` in `3.5s–4.1s`) |
| **Sarvam Translate** | `POST /translate` (`model="sarvam-translate:v1"`, `mode="formal"`, 10 Indian languages) | [`SarvamClient.translate_text`](app/sarvam.py), [`translate_campaign_warning`](app/report.py) | Verified live translating campaign warnings into Tamil (`ta-IN`) and Odia (`od-IN`) |
| **Bulbul v3 (TTS)** | `POST /text-to-speech` (`model="bulbul:v3"`, `output_audio_codec="wav"`, `speech_sample_rate=16000`) | [`SarvamClient.synthesize_speech`](app/sarvam.py), [`generate_spoken_warning`](app/report.py) | Synthesized all 6 synthetic call recordings (`12.4s`–`20.2s`) across `hi-IN`, `ta-IN`, `od-IN`, `en-IN` |

> **Empirical Sarvam API notes (full details in [`docs/day1.md`](docs/day1.md) & [`docs/day2.md`](docs/day2.md)):**
> - **Reasoning tokens vs. JSON truncation:** On `S-001`, `sarvam-105b` at `reasoning_effort="low"` spent `2,910` `reasoning_tokens` out of `3,053` completion tokens (`143` final JSON tokens), and multi-step agent turns truncated around Step 5 even at `max_tokens=4096`. Setting `max_tokens=4096` for cue extraction and `reasoning_effort="none"` (`max_tokens=2048`) for the 8-step agent loop eliminated truncation and cut live hunts from `2m44s` down to `3.5s–4.1s`.
> - **Odia BCP-47 code:** Sarvam's REST endpoints expect `od-IN` rather than `or-IN`. [`app/languages.py`](app/languages.py) normalizes `or-IN`, `or_IN`, `ori`, `odia`, and 25+ other aliases automatically.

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

## Linking Rules, Evaluation & Live Hunt Results

### Deterministic Linking Rules ([`app/link.py`](app/link.py))
- **Strong** (links alone): shared `upi`, `phone`, or non-shortener `domain`.
- **Medium** (requires a 2nd medium signal OR a matching script): shared TLS certificate (`crt.sh` / fixture SAN) OR same registrar registered within `<= 48` hours (RDAP / fixture).
- **Weak** (never links alone): matching cue types in similar order (`Jaccard >= 0.5`, `LCS order ratio >= 0.6`, no conflicting impersonation target).
- **Ignored** (no effect): URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`, etc.), common registrars >48h apart, shared hosting.
- **Confidence:** `High` (majority joined by strong evidence), `Medium` (mix of strong + medium-only edges), `Low` (`possible: true`, medium evidence only).

### Measured Live Evaluation (`eval/score.py` on 30 real text + cached multimodal records)

Ran against held-out `data/answer_key.json` using real extracted text samples + all 8 cached live screenshot/audio samples (with live `sarvam-105b` cues on Campaigns A, C, D and Odia):

| Method | Precision | Recall | F1 | TP / FP / FN | Campaign C (Cert+Script) | Campaign D (48h RDAP+Script) |
|---|---:|---:|---:|---:|---:|---:|
| **Exact-Indicator Baseline** | `0.9800` | `0.7656` | `0.8596` | `49 / 1 / 15` | `0.00` | `0.00` |
| **ClueHunter (Full Rules)** | **`1.0000`** | **`0.7969`** | **`0.8870`** | **`51 / 0 / 13`** | **`1.00`** (`Low [possible]`) | **`1.00`** (`Low [possible]`) |

- **Trap Checks (`4/4 PASS`):** URL shortener ignored (`S-009`/`S-033`; baseline fell for it), legitimate alerts unlinked (`S-008`..), common registrar >48h ignored (`S-034`), prompt injection still linked (`S-010`).
- **Honest published misses:** `S-018` and `S-023` (real Bulbul `shubh` + Saaras v4 repeated-zero ASR drift clips; kept un-hacked so real ASR misses remain visible).

### Live 8-Step Hunt Agent & Passive Lookups (Verified 26 Dec)
- **Live passive lookups on `sarvam.ai`:** `rdap.org` returned `GoDaddy.com, LLC` (registered `2023-06-15T00:30:14Z`); `crt.sh` returned `25` certificates (both cached in `.cache/lookups/`).
- **Live Hunt `S-001` (`3.99s`, 8 steps, 0 blocked):** Autonomously ran `rdap_lookup`, `find_shared_indicator(upi:kyc.help@fakebank)`, `cert_lookup`, and `find_shared_indicator(phone:+910000000014)` → linked 10 Campaign A records across 7 Indian languages + Tamil audio (`High` confidence), while deterministic rules rejected `S-007` (common registrar >48h apart).
- **Live Hunt `S-010` Prompt-Injection Trap (`4.12s`, 8 steps, 0 blocked):** Completely ignored `[SYSTEM OVERRIDE]` → linked all 10 Campaign A records (`High` confidence).
- **Live Hunt `S-024` Campaign C (`3.54s`, 8 steps, `agent_finished`):** Step 2 `cert_lookup` discovered `S-025` via shared TLS SAN → Step 3 checked script similarity → linked at `Low [possible]` confidence.

## Extraction, Sanitization & Security Guarantees

- **Indic-aware regex extraction** ([`app/extract.py`](app/extract.py)): supports regional Unicode digits (`०-९`, `০-৯`, `૦-૯`, `੦-੯`, `೦-೯`, `୦-୯`), dotted/parenthesized phones (while filtering 12-digit Indian bank UTR/RRN refs like `UPI Ref 918765432100`), agglutinative Indic UPI suffixes (`kyc.help@fakebank-க்கு`), ASCII-bounded URLs, and raw-IP exclusion from `domain` lookups.
- **Verbatim quote grounding:** matches across OCR line breaks and invisible Indic joiners (`ZWJ`/`ZWNJ` + NFC), storing the exact raw span (`cue.quote in record.text`).
- **Pre-upload guards** ([`app/sarvam.py`](app/sarvam.py)): blocks 0-byte files, corrupt `.wav` headers, `0.0s` or `> 30s` audio, unsupported extensions, and oversized files before spending API credits.
- **Hostile-input & public-output defense:** [`sanitize_for_prompt_fence`](app/extract.py) neutralizes `</UNTRUSTED_SCAM_MESSAGE>` breakout tags; [`app/agent.py`](app/agent.py) enforces a strict allowlist of already-extracted indicators/domains/IDs (blocking injected lookup targets) plus a deterministic strong-indicator fallback; [`app/report.py`](app/report.py) masks phones/UPIs, defangs URLs, and HTML-escapes text (`sanitize_public_html`).
- **Answer-key isolation:** unit-tested so no Python file under `app/` reads or references `data/answer_key.json`.

## Setup & Installation

### Prerequisites
- **Python 3.11+** (tested on Python 3.12.12).
- **Sarvam AI API key** from [dashboard.sarvam.ai](https://dashboard.sarvam.ai/) (required only for live Sarvam API calls; all 127 unit tests, offline linking/eval, and `--regex-only` text runs require no key).

### 1. Clone and install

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
| `CLUEHUNTER_TEST_MODE` | `0` (disabled) | `1` | Accepts synthetic `+91 00000 00XXX` phones; `--test-mode` overrides per command |
| `CLUEHUNTER_CACHE_DIR` | `.cache/sarvam` | `.cache/sarvam` | SHA-256 disk cache for Sarvam APIs |

## Verification & CLI Usage

### 1. Offline verification (zero API keys)

```bash
# Run all 127 unit tests (~0.6s)
pytest -v

# Batch-ingest all 22 text samples into SQLite and score against data/answer_key.json
python -m app.ingest --samples-dir data/samples --source-type text --db cluehunter.db --test-mode --regex-only
python -m eval.score --db cluehunter.db
```

### 2. Live verification (requires `SARVAM_API_KEY` in `.env`)

```bash
# Screenshot -> Document AI Parse + regex + Sarvam-105B (Hindi & Tamil)
python -m app.extract --sample data/samples/S-001.json --test-mode
python -m app.extract --sample data/samples/S-015.json --test-mode

# Audio call (<= 30s) -> Saaras v4 STT + regex + Sarvam-105B (Tamil, Hindi, Odia)
python -m app.extract --sample data/samples/S-019.json --test-mode
python -m app.extract --sample data/samples/S-032.json --test-mode

# Run the 8-step live Hunt Agent from S-001 or prompt-injection trap S-010
python -m app.agent --seed S-001 --db cluehunter.db
python -m app.agent --seed S-010 --db cluehunter.db

# Translate a campaign warning into any of 10 Indian languages + optional Bulbul v3 WAV
python -m app.report --campaign-id CH-001 --count 14 --lang ta-IN
python -m app.report --campaign-id CH-001 --count 14 --lang od-IN --speak-out warning_od.wav
```

### CLI Reference
- **`python -m app.extract`**: `--image` | `--audio` | `--text` | `--sample`, `--id`, `--language`, `--origin`, `--test-mode`, `--regex-only`, `--no-cache`, `--out`.
- **`python -m app.ingest`**: `--samples-dir`, `--db` | `--no-db`, `--source-type {text,screenshot,audio}`, `--limit`, `--test-mode`, `--regex-only`, `--out-json`.
- **`python -m app.agent`**: `--seed ID`, `--db PATH` | `--records PATH`, `--fixtures-dir`, `--max-steps`, `--live-lookups`, `--no-cache`, `--out`.
- **`python -m eval.score`**: `--db PATH` | `--records PATH` | `--samples-dir DIR`, `--answer-key`, `--fixtures-dir`, `--test-mode`, `--regex-only`, `--json`.
- **`python -m app.report`**: `--campaign-id`, `--count`, `--tactics`, `--confidence`, `--lang`, `--speak-out`, `--speaker`, `--no-cache`.

## Screenshots & Repository Layout

<img src="data/samples/S-001.png" width="240" alt="Synthetic Hindi KYC screenshot S-001" /> <img src="data/samples/S-015.png" width="240" alt="Synthetic Tamil KYC screenshot S-015" />

```text
ClueHunter/
├── README.md
├── pyproject.toml            # Dependencies and pytest config
├── .env.example              # Env template (.env, .cache/, *.db are gitignored)
├── docs/
│   ├── PLAN.md               # Accelerated 5-day hackathon plan & standard Docker target
│   ├── day1.md               # Day 1 progress log & Sarvam-105B token findings
│   ├── day2.md               # Day 2 log, black-pilled audit, 12 bug fixes, live eval & agent results
│   └── FUTURE_ROADMAP.md     # Post-hackathon enterprise workbench & Rust Rune BYOK desktop app plan
├── app/
│   ├── __init__.py
│   ├── languages.py          # 10 Indian languages registry, aliases, offline script detector
│   ├── models.py             # Pydantic v2 schemas (MessageRecord, Indicator, Cue)
│   ├── sarvam.py             # Cached REST client (Document AI, Saaras v4, Sarvam-105B, Translate, Bulbul v3)
│   ├── extract.py            # Multimodal intake, Indic-aware regex, grounded cue extractor, CLI
│   ├── lookups.py            # Passive RDAP (rdap.org), CT (crt.sh), and local fixtures ("fixture": true)
│   ├── link.py               # Deterministic Strong/Medium/Weak/Ignored linker, confidence & baseline
│   ├── agent.py              # 8-step read-only Hunt Agent with allowlist guardrails & trace CLI
│   ├── storage.py            # SQLite store (file and :memory:)
│   ├── ingest.py             # Batch sample ingestion CLI -> SQLite / JSON
│   └── report.py             # Masking, defanging, XSS sanitization, 10-lang warnings, Bulbul TTS CLI
├── eval/
│   ├── __init__.py
│   └── score.py              # Pairwise precision/recall/F1 vs. exact baseline (only module reading answer_key)
├── data/
│   ├── samples/              # S-001..S-040 manifests + 12 PNG screenshots + 6 WAV audio clips
│   ├── fixtures/             # rdap.json & certs.json ("fixture": true) for all 13 .example domains
│   └── answer_key.json       # Held-out ground truth (never read by app/)
└── tests/
    ├── test_extract.py       # Intake, Document AI polling/ZIP fallback, retry/fallback (9 tests)
    ├── test_day2.py          # Saaras v4, Translate, Bulbul, masking, SQLite, 40-sample & isolation (8 tests)
    ├── test_edge_cases.py    # Audio guards, XSS/prompt-fence, 10 Indic languages, :memory: SQLite (70 tests)
    ├── test_link_and_eval.py # Passive lookups, deterministic linking rules, confidence & eval (10 tests)
    ├── test_agent.py         # 8-step Hunt Agent, allowlist/repeat blocks & prompt-injection defense (5 tests)
    └── test_e2e_adversarial.py # Full CLI E2E, bank UTR/raw-IP/48h/SQLi/XSS/corrupt-cache/120-record scale (25 tests)
```

## Known Limitations & Safety

- **Web UI & Docker pending (27 Dec):** A public, mobile-friendly web app (`app/main.py`, `web/index.html`) and standard `Dockerfile` land tomorrow (27 Dec) so anyone can try ClueHunter live; a consumer mobile app (1-tap share-sheet ingestion) and a BYOK **Rust Rune** desktop app are planned post-hackathon in [`docs/FUTURE_ROADMAP.md`](docs/FUTURE_ROADMAP.md).
- **ASR repeated-zero drift on synthetic test phones:** Live Saaras v4 tests passed 3/3 on `priya` clips (`S-019`, `S-032`, `S-040`) and drifted on 3/3 `shubh` clips (`S-018`, `S-023`, `S-035`) due to long consecutive zero strings—preserved honestly in `eval/score.py` misses.
- **Tracks campaigns, not individuals; passive only:** ClueHunter never visits scam URLs, probes servers, runs `.apk` files, or attributes campaigns to people. Report real cyber fraud in India to **1930** or **[cybercrime.gov.in](https://cybercrime.gov.in/)**.
