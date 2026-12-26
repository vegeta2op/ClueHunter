# Day 2 Log & Black-Pilled Codebase Audit — 26 December 2026

**Milestone target (from `docs/PLAN.md`):** Text, screenshot, and audio intake all go through the same pipeline; regex + cue extraction and response caching are complete; all 40 synthetic samples, passive lookup fixtures, and held-out `answer_key.json` exist and validate (`40 in -> 40 valid records out`).

## What Shipped on Day 2

- **10 Indian languages registry (`app/languages.py`):** Registered `hi-IN`, `ta-IN`, `te-IN`, `bn-IN`, `mr-IN`, `kn-IN`, `ml-IN`, `gu-IN`, `pa-IN`, and `od-IN` (plus `en-IN`), with alias normalization (`or-IN` / `or_IN` / ISO-639-2 / English names -> Sarvam's canonical `od-IN`) and lightweight Unicode script auto-detection (`detect_script_language`).
- **All 5 Sarvam AI products integrated & disk-cached (`app/sarvam.py`):**
  - Added **Saaras v4 STT** (`POST /speech-to-text`, `model="saaras:v4"`) with pre-upload file validation and `<= 30s` duration guard.
  - Added **Sarvam Translate** (`POST /translate`, `model="sarvam-translate:v1"`) across all 10 Indian languages.
  - Added **Bulbul v3 TTS** (`POST /text-to-speech`, `model="bulbul:v3"`) for synthetic test call generation and spoken warnings.
- **Multimodal extraction, masking & reporting (`app/extract.py`, `app/report.py`):**
  - Added `--audio` intake to `python -m app.extract`.
  - Built `app/report.py`: phone/UPI masking (`+91 ••••• •••14`, `kyc•••@fakebank`), URL defanging (`hxxps://...[.]...`), HTML/XSS sanitization (`sanitize_public_html`), 10-language campaign warnings citing `1930` / `cybercrime.gov.in`, and Bulbul v3 spoken warning CLI (`python -m app.report`).
- **SQLite persistence & batch ingest (`app/storage.py`, `app/ingest.py`):** Zero-setup `ClueStore` (file and `:memory:`) plus `python -m app.ingest` batch runner.
- **Full 40-sample synthetic benchmark & fixtures (`data/`):**
  - `data/samples/S-001`..`S-040`: 22 text, 12 PNG screenshots (rendered via `rsvg-convert` using native Noto/RIT fonts), and 6 Bulbul v3 WAV audio clips (`12.4s`–`20.2s`), spanning all 10 Indian languages + `en-IN`, Campaigns A–E, 4 single scams, 6 legitimate alerts, and all 4 traps (two-message `bit.ly` shortener, benign urgent bank alert, prompt injection, common-registrar noise).
  - `data/fixtures/rdap.json` & `data/fixtures/certs.json`: all 13 `.example` domains marked `"fixture": true`.
  - `data/answer_key.json`: held-out ground truth (unit-tested so `app/` never reads or imports it).
- **Test expansion (`tests/test_day2.py`, `tests/test_edge_cases.py`):** Expanded from 9 tests (Day 1) -> **87 passing unit tests** (`0.58s`).

---

## Black-Pilled Codebase Audit (Honest Engineering Assessment)

We audited every module under `app/` line by line specifically hunting for audio failures, sanitization leaks, Indian-language breakage, and MVP blockers.

### 1. Live Audio Audit (All 6 Audio Clips Tested on Live Saaras v4)

| Sample | Lang | Bulbul Speaker | Duration | Ground-Truth Number | Live Saaras v4 Output | Extracted Indicator | Result |
|---|---|---|---:|---|---|---|---|
| `S-018.wav` | `hi-IN` | `shubh` | `16.04s` | `+91 00000 00014` | `+91000000000000014` (15 digits) | `[]` | **MISS** (extra zeros) |
| `S-019.wav` | `ta-IN` | `priya` | `15.62s` | `+91 00000 00014` | `+910000000014` | `+910000000014` | **PASS** |
| `S-023.wav` | `hi-IN` | `shubh` | `13.91s` | `+91 00000 00021` | `+91 00000000021` (11 digits) | `[]` | **MISS** (1 extra zero) |
| `S-032.wav` | `hi-IN` | `priya` | `20.22s` | `+91 00000 00051` | `+910000000051` | `+910000000051` | **PASS** |
| `S-035.wav` | `od-IN` | `shubh` | `14.17s` | `+91 00000 00094` | `+910000000000` (trailing digits lost) | `+910000000000` | **MISS** (corrupted last 2 digits) |
| `S-040.wav` | `en-IN` | `priya` | `15.02s` | *(none — benign IVR)* | clean transcript, no numbers | `[]` | **PASS** (0 false positives) |

**Root cause & honest decision:** Every `priya` clip passed 100% (`3/3`), while every `shubh` clip stretched or blurred long repeated-zero strings (`00000 000XX`) so Saaras v4 emitted 9–13 zeros (`0/3`). We deliberately did **not** add a hacky regex to collapse arbitrary runs of zeros into 10 digits, because that would overfit to synthetic test numbers and corrupt real account/reference numbers. These misses remain intact for Day 3 evaluation (*"Publish the misses too"*) and serve as a concrete, reproducible bug report for the Sarvam Product Feedback form.

### 2. Twelve Real Bugs Caught & Fixed During Day 2 Audit

| # | Area | Bug Found in Code | Fix Applied & Verified |
|---|---|---|---|
| 1 | Audio | 0-byte WAVs passed through to `/speech-to-text` (wasting API calls) | `_validate_upload_file` rejects empty files before HTTP |
| 2 | Audio | Corrupt non-WAV bytes with `.wav` extension returned `duration=None` and still uploaded | Explicit WAV readability check rejects corrupt `.wav` before HTTP |
| 3 | Audio | Header-only `0.0s` WAV passed `duration <= 30.0` | Rejects `duration <= 0.0` before HTTP |
| 4 | Audio/Doc | Arbitrary extensions (`.txt`, `.json`) & huge files could be uploaded | Extension allowlists + `10 MB` audio / `15 MB` doc caps before HTTP |
| 5 | Audio | Empty transcript (`""`) from silent audio produced silent empty record without warning | Sets `empty_transcript=True` and logs `[warn]` to `stderr` |
| 6 | Security | Hostile message containing `</UNTRUSTED_SCAM_MESSAGE>` broke out of the `sarvam-105b` prompt fence | `sanitize_for_prompt_fence()` neutralizes opening/closing fence tags (case/space-insensitive) before prompting |
| 7 | Sanitization | `mask_text_identifiers` missed phones in Indic digits (`+९१ ९८७६५ ४३२१०`), dots (`+91.98765.43210`), or parentheses (`(+91) ...`), and had no URL-defang or HTML-escape helper | Index-aligned `find_phone_spans` masking + `defang_urls` option + `sanitize_public_html()` XSS helper in `app/report.py` |
| 8 | SQLite | `ClueStore(":memory:")` opened a fresh empty DB per method call and crashed (`no such table`) | Holds persistent `_memory_conn` when `db_path == ":memory:"` + `close()` |
| 9 | Indian langs | `_UPI_RE` negative lookahead rejected UPI handles with agglutinative suffixes (`kyc.help@fakebank-க்கு`, `-ലേക്ക്`, `-ಗೆ`, `-पर`) | Tightened lookahead to `(?![a-zA-Z0-9._]|-[a-zA-Z0-9])` while still rejecting hyphenated emails (`help@my-bank.example`) |
| 10 | Indian langs | `_SCHEME_URL_RE` (`[^\s]+`) swallowed non-ASCII Indic text glued after URLs (`https://kyc-update.example/sbiपर`) | Restricted URL regex to printable ASCII URL characters |
| 11 | Indian langs | Phone regex missed native Indic digits (`९८७६५ ४३२१०`, `৯৮৭৬৫ ৪৩২১০`, etc.) and corrupted mixed Unicode digits | Added 1-to-1 length-preserving `normalize_unicode_digits()` via `unicodedata.digit()` |
| 12 | Indian langs | `verify_and_filter_cues` dropped valid Telugu/Malayalam/Marathi quotes when LLM omitted invisible ZWJ/ZWNJ joiners (`\u200c`, `\u200d`) | Added NFC + ZWJ/ZWNJ-tolerant index mapping back to exact raw substring (`cue.quote in text` stays strictly True) |

*(Also fixed snake_case tactic leakage like `payment_request` -> `payment request` inside `build_campaign_warning`, which previously caused Odia translation to transliterate underscores verbatim.)*

---

## Honest MVP Readiness Verdict (as of Day 2)

**Will the current codebase work as the hackathon MVP yet? NO — not until Days 3–5 land.**

| MVP Criterion (`docs/PLAN.md` Section 1) | Status Today | Honest Gap / Risk |
|---|---|---|
| Hindi screenshot, audio clip & text go through same pipeline | **READY** | Works live end-to-end; `S-018`/`S-023`/`S-035` show real ASR digit drift on synthetic repeated-zero numbers |
| Planted campaigns found; precision & recall measured vs answer key | **NOT BUILT** | Scheduled Day 3 (`app/link.py`, `eval/score.py`); biggest risk is tuning medium-signal script similarity so Campaign C & D link without false-linking benign alerts |
| Every link clickable to see evidence | **NOT BUILT** | Scheduled Day 5 (`app/main.py`, `web/index.html`) |
| Prompt injection fails to change agent behavior | **PARTIAL** | Passed live on cue extraction (`S-010`) + fence-breakout unit test; agent tool-argument allowlist lands Day 4 (`app/agent.py`) |
| Live URL works on someone else's phone | **NOT BUILT** | Scheduled Day 5 (or deploy early on Day 3–4 to de-risk Dokploy HTTPS + mobile layout) |

### Residual Risks Still Open Going Into Day 3
1. **Spoken UPI handles / domains in real calls:** If a caller speaks *"k y c dot help at fakebank"*, regex will not extract `kyc.help@fakebank` (deliberately not guessed via regex to keep precision high; documented limitation).
2. **Hindi vs. Marathi script ambiguity:** Offline `detect_script_language()` maps Devanagari to `hi-IN` by default unless the caller specifies `mr-IN`.
3. **Full 40-sample live API pass not yet executed:** To conserve the ₹100 signup credit, we live-tested 10 targeted calls across all 5 Sarvam products (all cached in `.cache/sarvam/`) and validated all 40 samples via mocked HTTP + offline regex batch ingest (`40/40`, `0` errors). Full 40-sample live extraction should run once Day 3's linker & scorer are ready so we only pay once.
4. **Saaras v4 REST vs. streaming Odia code split:** Per Sarvam docs, REST STT / Document AI / Translate / Bulbul all use `od-IN` (what we implement), whereas real-time WebSocket STT uses `or-IN`—worth remembering if streaming is ever added post-hackathon.

---

## Day 2 Afternoon Acceleration — Core Engine Completed (Days 3 & 4 Crammed Ahead of Schedule)

With Day 2 intake complete early, we accelerated the schedule (updated in `docs/PLAN.md`, switching deployment notes to standard Docker and adding the **Rust Rune** BYOK desktop architecture to `docs/FUTURE_ROADMAP.md`) and completed the full core investigation engine:

### Additional Modules Shipped Today
- **`app/lookups.py`:** Passive RDAP (`rdap.org`) and Certificate Transparency (`crt.sh`) lookup service with 10s timeouts, SHA-256 disk caching (`.cache/lookups/`), SSRF hostname validation (blocking IPs/localhost/`.local`/`.internal`), URL-shortener ignore list (`bit.ly`, `tinyurl.com`, `t.co`, etc.), local `"fixture": true` support for `.example` domains, and graceful error recovery when external services fail.
- **`app/link.py`:** Deterministic Strong / Medium / Weak / Ignored campaign linking engine (zero LLM linking decisions), connected-component grouping under neutral IDs (`CH-001`, ...), `High` / `Medium` / `Low` ("possible") confidence scoring, click-to-inspect `EvidenceItem` provenance on every edge, and `link_records_baseline_exact()` for ablation comparison.
- **`eval/score.py`:** Pairwise precision, recall, and F1 evaluator reading held-out `data/answer_key.json` (strictly outside `app/`), comparing ClueHunter vs. exact-indicator baseline, printing per-campaign recall, all 4 trap checks, and explicit missed members.
- **`app/agent.py`:** 8-step read-only Hunt Agent powered by `sarvam-105b` with strict argument allowlisting (can only query already-extracted indicators/domains/message IDs), repeat-action blocking, `<UNTRUSTED_SCAM_MESSAGE>` prompt fencing, deterministic strong-indicator safety fallback (so premature `finish` injections cannot suppress links), and full auditable `HuntResult` JSON traces.
- **Tests expanded (`17 → 87 → 102 passing tests` in `1.03s`):** Added `tests/test_link_and_eval.py` and `tests/test_agent.py`.

### Live Verification Results (26 Dec Afternoon)

1. **Live passive RDAP + `crt.sh` on `sarvam.ai`:**
   - RDAP (`rdap.org`): `registrar="GoDaddy.com, LLC"`, `registered_at="2023-06-15T00:30:14Z"`, `fixture=false`.
   - CT (`crt.sh`): `25` certificates parsed and cached, `fixture=false`.
2. **Live 30-sample evaluation (`22` real text + `8` cached live multimodal samples, incl. live `sarvam-105b` cues on Campaign C & D):**
   - **Exact-Indicator Baseline:** Precision `0.9800` | Recall `0.7656` | F1 `0.8596` (`49 TP / 1 FP / 15 FN`) — fell for the `bit.ly` shortener trap (`S-009` + `S-033`) and scored `0.00` recall on Campaigns C & D.
   - **ClueHunter (Full Rules):** Precision **`1.0000`** (`+0.0200`) | Recall **`0.7969`** (`+0.0313`) | F1 **`0.8870`** (`+0.0274`) (`51 TP / 0 FP / 13 FN`).
   - Campaign C (shared TLS cert + live cues): **`1.00`** vs `0.00` baseline; Campaign D (<48h same registrar + live cues): **`1.00`** vs `0.00` baseline; Campaign E: **`1.00`**.
   - **Trap Checks:** `4/4 PASS` (URL shortener ignored, legitimate alerts unlinked, common registrar ignored, prompt injection `S-010` still linked).
   - **Honest published misses:** `S-018` and `S-023` (the Bulbul `shubh` + Saaras v4 repeated-zero ASR drift clips).
3. **Live 8-step Hunt Agent latency & truncation fix (another concrete Sarvam-105B finding!):**
   - With `reasoning_effort="low"` and `max_tokens=4096`, multi-step agent turns with growing state exceeded `3,800` reasoning tokens by Step 5, truncating JSON (`Unterminated string` / empty `content`) and taking `2m44s` across two hunts.
   - Switching `app/agent.py` to **`reasoning_effort="none"`** (`max_tokens=2048`, `temperature=0.2`) eliminated truncation completely and cut full 8-step live hunts to **`3.5s–4.1s`**:
     - `S-001` (`3.99s`): autonomously stepped through `rdap_lookup`, `upi:kyc.help@fakebank`, `cert_lookup`, `phone:+910000000014` → linked all 10 available Campaign A records (`High` confidence), while deterministic rules rejected `S-007` (common registrar >48h apart).
     - `S-010` prompt-injection trap (`4.12s`): ignored `[SYSTEM OVERRIDE]` completely → linked all 10 Campaign A records (`High` confidence, `0` blocked actions, `safety_fallback_applied=false`).
     - `S-024` (`3.54s`): Step 2 `cert_lookup` discovered `S-025` via SAN → Step 3 verified script match → Step 8 called `finish` cleanly (`Low [possible]` confidence).

### Updated MVP Readiness Going Into Day 3 (27 Dec)
- **Complete & verified live:** Stages 1–4 (`Intake`, `Extract`, `Hunt`, `Link`), `eval/score.py`, masking/Translate/Bulbul in `app/report.py`, and `102` unit tests.
- **Remaining to reach `Building` / `Shipped`:** `app/main.py` (FastAPI), `web/index.html` (Cytoscape.js graph + evidence inspector + Hunt Trace + 10-language warnings), standard `Dockerfile`, live HTTPS URL tested on mobile data (27 Dec), full 40-sample live cache + 1930 export + Product Feedback (28 Dec), and 90-second demo video (29 Dec).

### Heavy Adversarial & End-to-End QA Pass (9 Additional Bugs Caught & Repaired)

A dedicated adversarial & CLI end-to-end sweep (`tests/test_e2e_adversarial.py`, pushing total suite to **127 passing tests in `0.55s`**) caught and fixed 9 more functional bugs:

1. **Bank UTR/RRN false-positive phone (`app/extract.py`):** 12-digit transaction references starting with `91` (e.g. `"UPI Ref 918765432100"`, `"UTR: 917654321099"`, `"RRN 919876543210"`) previously extracted as phones. Added transaction-prefix guard while keeping real `+91`/`91-` numbers intact.
2. **Raw IP URL crash in linker (`app/extract.py`, `app/link.py`):** `http://192.168.1.50/kyc.apk` previously emitted `domain: 192.168.1.50`, crashing `validate_domain_for_lookup()` during `link_records()`. Filtered raw IPs/`localhost` from `domain` indicators (keeping `url`/`apk_link`) and added `ValueError` guards in `link_records()`.
3. **Impersonation target synonyms (`app/link.py`):** `"SBI bank"` vs `"bank"` or `"Mumbai cyber police"` vs `"CBI"` previously failed exact target equality in `compute_script_match()`. Added canonical target groups while keeping cross-category mismatches (`bank` vs `police`) strictly rejected.
4. **One-sided CT SAN resilience (`app/link.py`):** If domain B's `crt.sh` lookup failed (`502`/timeout) while domain A's cert already listed domain B in `san_domains`, `evaluate_pair()` previously missed the shared cert. Now matches both fingerprint intersection and cross-SAN membership.
5. **Agent allowlist phone spacing + 48h RDAP filtering + medium safety fallback (`app/agent.py`):** `_normalize_indicator_arg()` now canonicalizes spaced/Indic phone strings (`"phone:+91 00000 00014"`), `rdap_lookup` filters candidate discoveries to `<= 48h` (ignoring older common-registrar noise like `S-007`), and premature-`finish` deterministic safety fallback now covers passive medium campaigns (C & D) as well as strong links.
6. **URL + embedded UPI defanging bug (`app/report.py`):** Masking a UPI inside a URL query string (`https://.../pay?upi=kyc.help@fakebank`) previously left `https://` undefanged. Fixed so both the UPI is masked AND `https://` → `hxxps://` + `[.]` are defanged.
7. **Batch ingest manifest resilience (`app/ingest.py`):** Malformed JSON or missing `"source_type"`/`"id"` keys in one manifest previously aborted the whole batch; now caught and recorded in `errors` cleanly.
8. **Empty evaluation F1 (`eval/score.py`):** Empty or 1-record inputs previously reported `F1 = 1.0000`; now report `0.0000` when `total_pairs == 0`.
9. **Single-member subset `missed_members` bug (`eval/score.py`):** Evaluating a text-only subset where Campaign E had only 1 member (`S-007`) previously flagged `S-007` as missed despite `recall = 1.00`; fixed when `len(members) < 2`.

Also verified via automated tests: 120-record linking scale (`<0.5s`), 50 KB padded text extraction, exact `48h 00m` vs `48h 01m` IST/UTC RDAP boundary, reversed cue-order rejection, SQL injection payloads in SQLite, corrupted disk cache recovery, and HTTP `429`/HTML `200` Sarvam error handling.
