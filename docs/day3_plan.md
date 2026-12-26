# Day 3 Detailed Execution Plan — 27 December 2026

**Objective:** Ship ClueHunter's public, mobile-friendly **Web App** (`app/main.py` + `web/index.html`) packaged in **standard Docker**, backed by a **100% live 40-sample pre-computed demo cache**, **2-tier VirusTotal-style SHA-256 deduplication**, **OCR-safe slow-network upload compression**, **SSE streaming Hunt Traces**, and a **measured latency/cost/compression benchmark**.

**Expected hackathon score impact on Day 3:**
- `Progress`: `Started (10)` → **`Building (30)`** (`+20 pts`) once the live URL performs ClueHunter's core job
- `Live link`: `0` → **`10`** (`+10 pts`)
- `Build streak`: `10` → **`15`** (`+5 pts`, Day 3 locked)
- `Project score`: `32/50` → **`~44–48/50`** (closing the `Does it work?` and `Polish` gaps)

**Resource & Credit Discipline:**
- Available Sarvam credit budget: `~₹1,900`.
- Planned Day 3 live spend (full 40-sample pass + 10-language warnings + compression/codec/latency benchmark): **`~₹50–₹100`**, with every response SHA-256 disk-cached in `.cache/sarvam/` so repeat runs cost `₹0`.
- Zero heavy local PC load: no Node/React/Webpack build, no headless browser, no local `ffmpeg` inside Docker (`mutagen` handles pure-Python audio probing).

---

## Stage 1 — Stack Hardening, Latency Optimization, 2-Tier Dedup & Live 40-Sample Benchmark

### 1.1 Dependencies (`pyproject.toml`)
Add two tiny, multi-arch-safe Python dependencies (official wheels for both `linux/amd64` and `linux/arm64`, no C compiler needed):
- `python-multipart>=0.0.20` — required by FastAPI for `UploadFile` / `Form` screenshot and audio uploads.
- `mutagen>=1.47.0` — ~250 KB pure-Python audio duration reader for `.mp3`, `.m4a`, `.ogg`, `.opus`, `.flac`, and `.wav` inside `python:3.12-slim` Docker images without installing 70+ MB `ffmpeg`.

### 1.2 SQLite Concurrency & VirusTotal-Style 2-Tier `SHA-256` Dedup (`app/storage.py`)
Upgrade `ClueStore` for multi-thread FastAPI use and instant repeat-file hits:
- Enable `PRAGMA journal_mode=WAL;` and `PRAGMA busy_timeout=5000;` on file-backed DBs so concurrent reads never block behind a write.
- Add columns to `messages` (with safe auto-migration on existing DBs):
  - `content_sha256 TEXT` (indexed) — SHA-256 of raw uploaded file bytes (or normalized pasted text).
  - `text_sha256 TEXT` (indexed) — SHA-256 of whitespace-collapsed NFC extracted text (catches WhatsApp JPEG re-compression where raw file bytes change but OCR text matches).
  - `submission_count INTEGER NOT NULL DEFAULT 1`
  - `last_seen_at TEXT NOT NULL`
- Add helper methods:
  - `find_by_content_sha256(digest: str) -> MessageRecord | None`
  - `find_by_text_sha256(digest: str) -> MessageRecord | None`
  - `increment_submission(record_id: str) -> int` (increments `submission_count`, updates `last_seen_at`, returns new count)
- **Expected latency on duplicate file upload:** `<5 ms`, **₹0 Sarvam API spend**, zero duplicate graph nodes.

### 1.3 Live API Latency Optimizations (`app/sarvam.py`, `app/link.py`, `app/agent.py`)
- **Shared `httpx.Client` connection pool** inside `SarvamClient` (keep-alive TLS session to `api.sarvam.ai` instead of a fresh TCP+TLS handshake per agent step → saves ~150–300 ms × 8 steps ≈ **1.5–2 s** per live hunt), plus clean `close()` context-manager support.
- **Adaptive Document AI polling** (`[0.5, 0.75, 1.0, 1.5]` s schedule instead of fixed `1.5s` sleep) → shaves ~1–2 s off live screenshot OCR.
- **Document AI block confidence capture:** Store `ocr_confidence` (mean / min block confidence from `/results` when present) so the UI can flag low-clarity screenshots honestly.
- **Pure-Python `mutagen` duration probe** in `probe_audio_duration_seconds()` before falling back to `ffprobe`.
- **Parallel passive RDAP + `crt.sh` lookups** (`ThreadPoolExecutor(max_workers=2)`, strict `10s` timeout) in `app/link.py` so slow `crt.sh` never stacks sequentially onto `rdap.org`.
- **Hunt Agent early-finish prompt nudge** (`app/agent.py`): instruct `sarvam-105b` to call `finish` promptly once all unvisited strong indicators and passive domain lookups are checked (targets **2–3 s** live hunts instead of spending Steps 6–8 on redundant checks).

### 1.4 Full 40-Sample Live Extraction & Latency/Cost/Compression Benchmark (`eval/benchmark.py`)
Build a lightweight benchmark runner (`eval/benchmark.py`) and run it once (all responses cached!):
1. **Full 40-sample live pass (`S-001`..`S-040`):**
   - Run all remaining 10 screenshots (`Document AI`), all 6 audio clips (`Saaras v4`, already cached), and all 40 cue extractions (`Sarvam-105B`), exporting:
     - `data/demo_records.json` — all 40 validated `MessageRecord` objects (with `content_sha256` & `text_sha256` pre-populated so re-uploading `S-001.png` triggers an instant VirusTotal hash hit!).
     - `data/eval_summary.json` — full 40-sample `eval/score.py` report (Precision, Recall, F1 vs. exact-indicator baseline, per-campaign breakdown, 4/4 trap checks, honest misses). **Invariant preserved:** `app/main.py` reads `data/eval_summary.json` only and **never** touches `data/answer_key.json`.
     - `data/demo_hunts.json` — pre-computed live 8-step Hunt Traces for hero seeds (`S-001` Campaign A, `S-010` Prompt Injection Trap, `S-024` Campaign C shared TLS cert, `S-028` Campaign D 48h registrar + script).
     - `data/demo_warnings.json` — pre-cached Sarvam Translate warnings for `CH-001` across all 10 Indian languages so switching languages in the demo is instant (`₹0` on public clicks).
2. **Controlled Stress Benchmarks (saved to `docs/day3.md` & Sarvam Product Feedback notes):**
   - **Image compression curve (Document AI):** Re-encode `S-001.png` (Hindi) and `S-015.png` (Tamil) at `1080px Q82`, `720px Q65`, `500px Q40`, `360px Q20` → record exact KB, latency (s), and indicator/text accuracy.
   - **Audio codec curve (Saaras v4):** Convert `S-032.wav` (`20.2s`) to `MP3 32 kbps` and `OGG/Opus 24 kbps` via local `ffmpeg` → record exact KB, latency (s), and `+910000000051` extraction accuracy.
   - **Sarvam-105B speed/cost comparison:** Measure `reasoning_effort="none"` vs `"low"` on 5 diverse samples (`prompt_tokens`, `completion_tokens`, `reasoning_tokens`, wall-clock latency, cue grounding accuracy).

**Stage 1 Gate:**
- All existing 127 tests + new WAL / 2-tier dedup / `mutagen` / pooling tests pass.
- `data/demo_records.json` (40 records), `data/eval_summary.json`, `data/demo_hunts.json`, and `data/demo_warnings.json` generated and validated.

---

## Stage 2 — FastAPI Backend, SSE Streaming & Security Layer

**Files:** `app/main.py`, `tests/test_api.py`

### 2.1 Architecture & Safety Rules
- **Non-blocking `def` routes** (run in Starlette's threadpool) for every blocking Sarvam/SQLite/lookup call so live uploads never block graph browsing.
- **HTTP security headers middleware:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and strict `Content-Security-Policy` allowing only `'self'` scripts/styles/media (possible because `cytoscape.min.js` is vendored locally!).
- **Reverse-proxy-aware per-IP rate limiting:** Reads first hop of `X-Forwarded-For` (falling back to `request.client.host`), enforcing strict rate limits on live Sarvam endpoints (`POST /api/analyze`, uncached `POST /api/hunt`, uncached `POST /api/report/*`) plus a configurable daily server-key cap.
- **Dual-auth live uploads (Public-Safe + BYOK):**
  - Mode A (**Demo Passcode**): `X-Demo-Passcode` header matching `CLUEHUNTER_UPLOAD_PASSCODE` env var (uses server's `SARVAM_API_KEY`, rate-limited).
  - Mode B (**BYOK**): `X-Sarvam-Api-Key` header provided by the user (instantiates a request-scoped `SarvamClient(api_key=..., use_cache=False)` strictly in memory — **never logged, never written to disk**, bypasses server credit cap!).
  - Public visitors without either key can still explore all 40 pre-computed messages, graphs, hunt traces, 10-language demo warnings, STIX export, and eval scores freely at `₹0`.
- **Explicit consent & immediate cleanup:** `POST /api/analyze` requires `consent=true` (confirming the user understands content is sent to Sarvam APIs), processes files strictly inside `tempfile.TemporaryDirectory()`, and guarantees deletion in `finally:`.

### 2.2 Complete HTTP API Contract (`app/main.py`)

| Method & Path | Purpose | Caching / Cost |
|---|---|---|
| `GET /` | Serves responsive `web/index.html` | Static (`₹0`) |
| `GET /health` | Docker healthcheck (`{"status":"ok","records":40,"campaigns":5}`) | RAM (`₹0`) |
| `GET /media/{filename}` | Read-only allowlisted serving of synthetic `S-*.png` / `S-*.wav` from `data/samples/` (strict filename regex, zero path traversal) | Static (`₹0`) |
| `GET /api/overview` | Active Sarvam products, 10 Indian languages, dataset counts, and `data/eval_summary.json` | RAM (`₹0`) |
| `GET /api/graph` | Deterministic campaign graph (`campaigns`, `nodes` with masked indicators & defanged URLs, `edges` with full `EvidenceItem` arrays, `unlinked_ids`); supports `?language=`, `?source_type=`, `?confidence=` filters | In-memory cache invalidated on new ingest (`₹0`) |
| `GET /api/messages/{id}` | Full masked detail for one node: media URL (screenshot/audio), sanitized + plain OCR/ASR text, masked indicators, defanged links, verbatim cues, `submission_count`, `content_sha256` | SQLite / RAM (`₹0`) |
| `GET /api/check-hash/{sha256}` | **VirusTotal zero-byte pre-check:** validates 64-hex SHA-256, checks `content_sha256`, returns `{"found": true, "message_id": "...", "campaign_id": "...", "submission_count": N}` or `{"found": false}` | SQLite (`<5ms`, `₹0`) |
| `POST /api/hunt` | Runs (or returns pre-computed/cached) 8-step Hunt Agent from `seed_id`, returning full `HuntResult` | Demo cache (`₹0`) or cached Sarvam-105B |
| `GET /api/hunt/stream?seed=S-001` | **SSE stream** emitting `step`, `edge`, and `done` events progressively so the UI animates the hunt step by step | Demo replay or live SSE stream |
| `POST /api/report/warning` | Generates neutral campaign warning in any of the 10 Indian languages (`Sarvam Translate`) + copyable masked `1930` / `cybercrime.gov.in` text packet | Pre-cached for demo / disk-cached |
| `POST /api/report/speak` | Synthesizes/streams spoken campaign warning WAV (`Bulbul v3`) in selected Indian language (`audio/wav`) | Disk-cached on demand |
| `GET /api/feed/stix.json` | Read-only **STIX 2.1 JSON bundle** exporting `High`-confidence campaigns only (phishing domains, `.apk` URLs, TLS fingerprints, tactic patterns — never raw PII or `Low` possible links) | Computed in RAM (`₹0`) |
| `POST /api/analyze` | Live multimodal submission (`text`, `screenshot`, or `<=30s` `audio`) with passcode or BYOK key, `consent=true`, 2-tier `SHA-256` dedup, extraction, linking, and temp-file deletion | `<5ms` (`₹0`) on dedup hit; live Sarvam on novel input |
| `POST /api/lookup/passive` | *(Optional Stage 5 refinement)* Passive RDAP + `crt.sh` check for a single user-entered public domain (SSRF-validated, cached, `10s` cap) to demonstrate live `fixture: false` lookups | Cached passive lookup (`₹0` Sarvam) |

### 2.3 API Test Suite (`tests/test_api.py`)
Using FastAPI `TestClient` (100% offline with mocked Sarvam transports):
- Verify every endpoint status code and schema (`/`, `/health`, `/api/overview`, `/api/graph`, `/api/messages/S-001`, `/api/feed/stix.json`).
- Verify path-traversal rejection on `/media/../.env` and `/media/../../etc/passwd` (`404`/`400`).
- Verify `GET /api/check-hash/{sha256}` returns `found: true` for pre-loaded `S-001.png` hash and `found: false` for unknown hash.
- Verify `POST /api/analyze`:
  - Rejects missing consent (`400`), missing passcode/BYOK (`401`/`403`), oversized file, unsupported extension, `>30s` audio.
  - Dedup hit on identical file hash skips Sarvam completely, increments `submission_count`, and deletes temp upload.
  - Novel upload with BYOK `X-Sarvam-Api-Key` succeeds, links into campaign graph, never persists the BYOK key to disk, and deletes temp upload.
  - Rate-limit returns `429` after threshold.
- Verify STIX 2.1 bundle exports ONLY `High`-confidence campaigns (never `Low [possible]` or `bit.ly` shorteners) and never includes unmasked phone/UPI PII.
- Verify `test_app_code_never_references_answer_key` STILL passes after adding `app/main.py`!

**Stage 2 Gate:**
- Full `pytest -v` passes (~150+ tests in `<1.5s`).
- Local `uvicorn app.main:app` starts cleanly and serves all routes.

---

## Stage 3 — Public, Mobile-Friendly Web UI (`web/index.html`)

**Files:** `web/index.html`, `web/vendor/cytoscape.min.js`

### 3.1 Visual & Architectural Direction
- **Vendored Cytoscape.js:** Download single pinned `cytoscape.min.js` (~300 KB) into `web/vendor/cytoscape.min.js` so zero external CDN hiccups break mobile/corporate networks and strict CSP stays `'self'`.
- **Aesthetic & Readability:** Clean, high-contrast forensic workspace (warm slate/off-white or crisp investigative dark console, zero generic AI gradient slop), native system Indic font stack (`system-ui, "Noto Sans", "Noto Sans Devanagari", "Noto Sans Tamil", ...`), prominent **`SYNTHETIC DEMO DATA`** badge, and mobile-first responsive layout (graph stacked cleanly above inspector drawers on screens `<900px`).
- **Strict XSS Safety:** Every untrusted message text, quote, and indicator rendered strictly via `document.createTextNode()` / `.textContent` — **never `innerHTML`** on user/sample data; all URLs shown defanged as non-clickable plain text; all phones/UPIs masked.

### 3.2 Five Interactive Panels
1. **Top Guided Story Bar (Zero-Friction Judge Tour):**
   - `1. Hindi Screenshot Hunt (S-001 → CH-001)`
   - `2. Prompt-Injection Defense (S-010)`
   - `3. Hidden TLS Cert Cluster (S-024 → Campaign C)`
   - `4. Full 40-Message Campaign Graph`
   - `+ Try Your Own (Upload / BYOK)`
2. **Interactive Campaign Graph (Cytoscape.js):**
   - Nodes shaped/badged by modality (`text`, `screenshot`, `audio`) and colored by campaign (`CH-001`..`CH-005`, muted grey for unlinked single scams & legitimate alerts).
   - Edges styled by strength: **solid thick line (`4px`)** = `Strong`, **dashed line (`3.5px`)** = `Medium (possible)`.
   - Filter pills: Campaign, Language (all 10 Indian languages + `en-IN`), Modality (`text` / `screenshot` / `audio`), Confidence (`High` / `Medium` / `Low`).
   - **Mobile Tap Accessibility:** Alongside the Cytoscape canvas, a collapsible **"Links & Evidence List"** lets phone users tap any link directly with a thumb without struggling to tap thin canvas lines.
3. **Click-to-Inspect Evidence Panel (Node & Edge Views):**
   - **Node selected:** original screenshot thumbnail (or inline `<audio controls>` player!) side-by-side with extracted OCR/ASR text, OCR clarity badge, masked indicators (`+91 ••••• •••14`, `kyc•••@fakebank`), defanged links (`hxxps://...`), verbatim-highlighted cues in original script, and `SHA-256` / `Seen N times` metadata.
   - **Edge selected:** exact deterministic proof list (`Strong: shared UPI kyc•••@fakebank` or `Medium: shared TLS cert + matching script`) with explicit `[fixture]` badge when synthetic.
4. **Live SSE Step-by-Step Hunt Trace Player:**
   - Streams Steps 1–8 (`hypothesis → action → argument → observation → newly discovered nodes`), highlighting discovered nodes & edges progressively on the Cytoscape graph, with a dedicated **Guardrail Status** pill showing blocked injections / deterministic linking confirmation.
5. **10-Language Warnings, Bulbul Audio, Exports & Honest Eval Drawer:**
   - **Warning tab:** Language selector across all **10 Indian languages** → displays Sarvam Translate warning + **Play Spoken Warning (`Bulbul v3`)** button (`<audio>`) + **Copy Masked 1930 Report** button + **Download STIX 2.1 JSON** link (`GET /api/feed/stix.json`).
   - **Eval Score tab:** ClueHunter vs. Exact-Indicator Baseline table (Precision, Recall, F1), 4/4 Trap Scorecard, per-campaign recall bars, and an explicit **Published Misses** callout explaining the `shubh` ASR zero-drift clips transparently.

### 3.3 Slow-Network Smart Upload Drawer (`+ Try Your Own`)
- Modality tabs: **Screenshot** (PNG/JPEG/PDF), **Audio** (`<=30s`), or **Text**.
- **Client-side zero-byte VirusTotal pre-check:** Computes `crypto.subtle.digest('SHA-256', fileBytes)` before upload → calls `GET /api/check-hash/{sha256}` → if already analyzed, opens the existing campaign instantly with **0 KB uploaded**!
- **Client-side OCR-safe compression (for images > 300 KB):** HTML5 `<canvas>` downscales width `> 1080px` (never `< 720px`) and encodes `image/jpeg` at quality `0.82`, showing live feedback (*"Optimized 3.4 MB → 118 KB for fast upload"*) with an optional *"Keep original"* checkbox.
- **Auth & consent controls:** Choice of **Demo Passcode** or **Your Own Sarvam API Key (BYOK — stays in memory for this request only)** + mandatory consent checkbox (*"I understand this content is sent to Sarvam AI APIs for extraction and deleted immediately after processing"*).
- **Progressive stage indicator:** `1/3 Reading media` → `2/3 Extracting clues` → `3/3 Linking campaign`.

**Stage 3 Gate:**
- Local desktop & mobile-viewport (`390×844`) manual walkthrough passes with zero browser console errors, zero XSS vectors, and all 5 Sarvam products interactive end to end.

---

## Stage 4 — Standard Docker Packaging, Live Deploy & Real-Phone QA

**Files:** `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `.env.example` (updated with optional `CLUEHUNTER_UPLOAD_PASSCODE`)

### 4.1 Standard Multi-Arch Docker Spec (`Dockerfile`)
- Base image: `python:3.12-slim` (no `gcc`, no `ffmpeg`, no Node — ~160 MB final image, `<100 MB` runtime RAM).
- Installs package cleanly via `pip install --no-cache-dir .`.
- Copies `app/`, `web/`, `data/samples/`, `data/fixtures/`, `data/demo_records.json`, `data/demo_hunts.json`, `data/demo_warnings.json`, `data/eval_summary.json` (explicitly excludes `.env`, `.cache/`, `*.db`, `.git/`, `tests/`, and `data/answer_key.json` via `.dockerignore`!).
- Runs as a **non-root user** (`appuser`), binds `0.0.0.0:${PORT:-8000}` with `--workers 1`, and includes `HEALTHCHECK` against `GET /health`.
- `docker-compose.yml` provides one-command local startup (`docker compose up --build`) reading `.env`.

### 4.2 Deployment & Real-Phone Verification Checklist
1. Build and run container locally (`docker build -t cluehunter . && docker run -p 8000:8000 --env-file .env cluehunter`) and verify `/health`, `/`, `/api/graph`, and `/api/feed/stix.json`.
2. Deploy standard Docker container to your chosen HTTPS host (Render / Railway / Fly.io / VPS) with env vars set via host secrets (`SARVAM_API_KEY`, `CLUEHUNTER_TEST_MODE=1`, `CLUEHUNTER_UPLOAD_PASSCODE`).
3. **Real-phone test over mobile data (private/incognito window):**
   - [ ] Page loads fast (`<2s`) and layout fits cleanly with no horizontal overflow.
   - [ ] Guided Story 1 (`S-001` Hindi screenshot) plays Hunt Trace and opens Campaign `CH-001`.
   - [ ] Clicking/tapping a node shows the screenshot + OCR text + masked indicators; tapping a link shows deterministic evidence.
   - [ ] Guided Story 2 (`S-010`) proves prompt injection fails to hijack or suppress the campaign.
   - [ ] Switching warning language across Hindi / Tamil / Odia / Bengali works and Bulbul v3 audio plays on phone speakers.
   - [ ] Uploading a screenshot triggers `<canvas>` compression feedback, and re-uploading the same file hits the `SHA-256` zero-byte dedup check.
   - [ ] Browser DevTools / Network tab confirms `SARVAM_API_KEY` never appears anywhere in client responses.

**Stage 4 Gate:** Live HTTPS URL verified on a real phone over mobile data in a private window.

---

## Stage 5 — Refinements, Docs & Day 3 Leaderboard Push

**Files:** `docs/day3.md`, `README.md`, `docs/PLAN.md`

### 5.1 Afternoon Refinement Buffer (Polish & Bonus High-Impact Items)
After Stage 4's live phone test, use remaining Day 3 time to refine based on real observations:
- Polish any mobile touch/font/scrolling rough edges discovered on the phone.
- Add **low-clarity OCR badge** (from Document AI block confidence + uploaded image width `< 350px`).
- Add a clean **Live Passive Domain Check** mini-box (`POST /api/lookup/passive`) so a judge can test real live `fixture: false` RDAP + `crt.sh` on any public domain they own (e.g., `sarvam.ai`).
- Add a **printable / one-click masked 1930 evidence card** view for real-world citizen usefulness.

### 5.2 Documentation, Git Push & Leaderboard Update
- Write `docs/day3.md` recording:
  - Full 40-sample live `eval/score.py` precision/recall vs. baseline (including misses).
  - Measured latency, token, compression curve (`1080px Q82` → `360px Q20`), and audio codec (`WAV` vs `MP3` vs `OGG`) benchmark tables.
  - Live HTTPS URL & mobile-data verification results.
  - Concrete Sarvam API notes ready for Day 4's Product Feedback form (`+10 pts`).
- Update `README.md` with the **Live Demo URL**, **1-command Docker Quickstart** (`docker compose up` & `docker run`), full 40-sample eval numbers, and updated test count.
- Commit and push all Day 3 commits (along with held commit `d03fa7a` from 26 Dec) → locks **Day 3 Build Streak**.
- Submit Day 3 update on the Sarvam hackathon dashboard with the **Live Link** filled in (`Building +20`, `Live link +10`, `Streak +5`, higher `Project score`).
