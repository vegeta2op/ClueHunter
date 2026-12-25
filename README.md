# ClueHunter

**One scam message in. The whole campaign out.**

ClueHunter is an AI investigation agent built for the **Sarvam Year-End Hackathon (25–30 December 2026 — Open Initiative)**. Given a scam text, screenshot, or call recording in an Indian language, ClueHunter extracts hard indicators and social-engineering tactics, passively correlates public infrastructure signals, and links related messages into a single campaign with inspectable evidence for every edge.

> **Why not just a scam checker?** A scam checker tells you whether one message looks suspicious. ClueHunter connects screenshots, texts, and calls across Hindi, Tamil, Hinglish, and other Indian languages to expose the broader operation behind them.

---

## Sarvam AI Products Used

Every Sarvam product below sits on the critical path of the pipeline—not as a bolt-on wrapper:

| Sarvam Product | Endpoint / Model | Role in ClueHunter | Code Location | Status |
|---|---|---|---|---|
| **Document AI (Parse)** | `POST /doc-ai/v1/job/parse` (async job poll + `/results` & ZIP fallback) | Reads Indian-language WhatsApp/SMS scam screenshots into ordered text | [`app/sarvam.py`](app/sarvam.py) (`SarvamClient.parse_document`) | Working (Day 1) |
| **Sarvam-105B** | `POST /v2/chat/completions` (`sarvam-105b`, `max_tokens=4096`) | Extracts verbatim-quoted social-engineering cues (and drives the read-only hunt loop & campaign summaries) | [`app/sarvam.py`](app/sarvam.py) (`SarvamClient.chat_completion`), [`app/extract.py`](app/extract.py) (`extract_cues`) | Working (Day 1) |
| **Saaras v4** | `saaras:v4` Speech-to-Text | Transcribes short scam call recordings (<30s) into the same pipeline | `app/sarvam.py` | Planned (Day 2) |
| **Sarvam Translate** | Sarvam Translate API | Translates final campaign warnings & reporting guidance across Indian languages | `app/report.py` | Planned (Day 5) |
| **Bulbul TTS** *(stretch)* | Sarvam TTS | Spoken campaign warning playback in the user's language | `app/report.py` | Stretch (Day 5) |

All live Sarvam API calls are disk-cached by SHA-256 request/content hash in `.cache/sarvam/` (gitignored) so repeat runs finish in `<0.3s` without re-spending credits.

---

## Supported Indian Languages

ClueHunter passes BCP-47 language codes directly through Sarvam Document AI and `sarvam-105b`, keeping extracted tactic quotes in their original script:

- **Included in Day 1 samples**: Hindi (`hi-IN`), Tamil (`ta-IN`), Hinglish (`hi-IN` Latin script), Indian English (`en-IN`)
- **Planned expansion (Days 2–5)**: Multi-language intake and translated campaign warnings targeting up to 10 Indian languages (`hi-IN`, `ta-IN`, `te-IN`, `bn-IN`, `mr-IN`, `kn-IN`, `ml-IN`, `gu-IN`, `pa-IN`, `or-IN`)

---

## Architecture

```text
 text / screenshot / audio
            |
   1. INTAKE      Sarvam Document AI Parse (images), Saaras v4 (audio)
            |
   2. EXTRACT     Regex for hard indicators + Sarvam-105B for verbatim-quoted cues
            |
   3. HUNT        Read-only agent loop (8 steps max, cached passive lookups)
            |
   4. LINK        Deterministic Python rule engine (strong / medium / weak / ignored)
            |
   5. REPORT      Cytoscape.js evidence graph, masked identifiers, translated warnings
```

**Core design rule:** *The model suggests what to check; deterministic code decides what is linked.*
- Hard indicators (`phone`, `upi`, `domain`, `url`, `apk_link`) are extracted with regex.
- Every `sarvam-105b` cue is validated with Pydantic, retried once on malformed JSON, and dropped unless its `quote` appears verbatim in the message text.
- Untrusted scam text is wrapped in `<UNTRUSTED_SCAM_MESSAGE>` tags so embedded prompt injections cannot hijack extraction or linking.

See [`PLAN.md`](PLAN.md) for the complete architecture, linking thresholds, dataset blueprint, and schedule.

---

## Setup & Installation

### Prerequisites
- Python **3.11+** (tested on Python 3.12)
- A Sarvam AI API key (`SARVAM_API_KEY`) for live OCR and cue extraction (not required to run unit tests or `--regex-only` on text samples)

### 1. Clone the repository

```bash
git clone https://github.com/vegeta2op/ClueHunter.git
cd ClueHunter
```

### 2. Create a virtual environment and install dependencies

**Option A — standard `venv` + `pip`:**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

**Option B — `uv`:**

```bash
uv venv --python 3.12
source .venv/bin/activate
uv pip install -e ".[dev]"
```

### 3. Configure environment variables

```bash
cp .env.example .env
```

Open `.env` (already gitignored) and set your key:

```env
SARVAM_API_KEY=your_actual_sarvam_api_key
SARVAM_BASE_URL=https://api.sarvam.ai
CLUEHUNTER_TEST_MODE=1
CLUEHUNTER_CACHE_DIR=.cache/sarvam
```

---

## Usage

### Turn a Hindi scam screenshot into validated JSON (live Sarvam Document AI + Sarvam-105B)

```bash
python -m app.extract --sample data/samples/S-001.json --test-mode
```

Or pass any screenshot directly:

```bash
python -m app.extract \
  --image data/samples/S-001.png \
  --id S-001 \
  --language hi-IN \
  --test-mode
```

### Run extraction on a text sample (no API key needed with `--regex-only`)

```bash
python -m app.extract --sample data/samples/S-003.json --test-mode --regex-only
```

### Verified Example Output (`S-001.png`)

Output produced live by Sarvam Document AI Parse + regex + Sarvam-105B on [`data/samples/S-001.png`](data/samples/S-001.png):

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

### Run Automated Tests

```bash
pytest -v
```

Tests run completely offline using mocked HTTP transports and verify indicator regexes, quote grounding, Document AI async polling + ZIP fallback, disk cache hits, malformed-JSON retry/fallback, and CLI output.

---

## Repository Structure

```text
ClueHunter/
├── README.md
├── PLAN.md               # Full 5-day hackathon build plan & architecture
├── pyproject.toml        # Dependencies and pytest config
├── .env.example          # Environment template (.env is gitignored)
├── app/
│   ├── models.py         # Pydantic v2 schemas (MessageRecord, Indicator, Cue)
│   ├── sarvam.py         # Disk-cached REST client for Sarvam Document AI & Sarvam-105B
│   └── extract.py        # Regex extractor, grounded cue extractor, and CLI
├── data/
│   └── samples/          # Synthetic test samples (S-001..S-010, incl. 2 PNG screenshots)
└── tests/
    └── test_extract.py   # Offline unit test suite (9 tests)
```

---

## Build Progress

- [x] **Day 1 (25 Dec)**: Repo setup with `.gitignore` first, cached Sarvam Document AI + Sarvam-105B client, regex & grounded cue extractor, 10 synthetic samples (incl. 2 screenshots), live screenshot-to-JSON verified.
- [ ] **Day 2 (26 Dec)**: Saaras v4 audio intake, full 40-sample dataset across Indian languages, lookup fixtures, and held-out `answer_key.json`.
- [ ] **Day 3 (27 Dec)**: Deterministic linking engine (`app/link.py`) and precision/recall evaluation with baseline (`eval/score.py`).
- [ ] **Day 4 (28 Dec)**: Read-only 8-step hunt agent (`app/agent.py`), live passive RDAP/CT lookups (`app/lookups.py`), prompt-injection test.
- [ ] **Day 5 (29 Dec)**: FastAPI + Cytoscape.js interactive graph UI, multi-language Sarvam Translate warnings, live deployment, and 90-second demo video.

---

## Scope, Safety & Responsible Use

- **Tracks campaigns, not people.** Phone numbers can be spoofed and UPI handles can belong to mules or victims. Identifiers are masked publicly, and campaigns receive neutral IDs (`CH-001`, …).
- **Passive lookups only.** ClueHunter never visits scam URLs, probes scammer infrastructure, executes APKs, or contacts suspected scammers.
- **Safe synthetic data.** All test domains use `.example`, fake UPI handles use `@fakebank`, and synthetic test phone numbers use impossible `+91 00000 00XXX` patterns (enabled only via `--test-mode` / `CLUEHUNTER_TEST_MODE=1`).
- **Reporting guidance.** Real cyber fraud in India should be reported to the National Cyber Crime Helpline **1930** or **cybercrime.gov.in**.
