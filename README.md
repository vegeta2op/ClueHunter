<div align="center">

<img src="web/favicon.svg" width="96" alt="ClueHunter logo">

# ClueHunter

**One scam message in. The whole campaign out.**

[![Live site](https://img.shields.io/badge/Live_site-cluehunter.harshit.wiki-1f883d?style=for-the-badge&logo=googlechrome&logoColor=white)](https://cluehunter.harshit.wiki/)

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)
![Cytoscape.js](https://img.shields.io/badge/Cytoscape.js-F7DF1E?logo=cytoscapedotjs&logoColor=black)
![Docker](https://img.shields.io/badge/Docker-2496ED?logo=docker&logoColor=white)
![Cloudflare DNS](https://img.shields.io/badge/Cloudflare_DNS-F38020?logo=cloudflare&logoColor=white)
![Render](https://img.shields.io/badge/Render-000000?logo=render&logoColor=white)
![594 tests passing](https://img.shields.io/badge/tests-594_passing-1f883d?logo=pytest&logoColor=white)

🌐 [**Try it live**](https://cluehunter.harshit.wiki/) · 📡 [Threat feed (STIX 2.1, mostly demo data)](https://cluehunter.harshit.wiki/api/feed/stix.json) · 🧩 [API docs](https://cluehunter.harshit.wiki/docs) · 💚 [Server status](https://cluehunter.harshit.wiki/ready)

</div>

ClueHunter is a scam-campaign investigation tool built in public for the **Sarvam Year-End Hackathon (25–30 December 2026, Open Initiative)**. Instead of scoring one message in isolation, it ingests Indian-language texts, screenshots, and short call recordings through one pipeline, extracts hard indicators and verbatim-quoted social-engineering tactics, runs an 8-step read-only hunt agent over passive public signals, and deterministically links related messages into campaigns with click-to-inspect evidence for every edge.

| | |
|---|---|
| 🏆 **Track** | Open Initiative — Sarvam Year-End Hackathon (25–30 Dec 2026) |
| ✅ **Current stage** | **Live since 27 Dec (Day 3)** at [cluehunter.harshit.wiki](https://cluehunter.harshit.wiki/). Simple View gives a verdict and what to do; Advanced View shows the campaigns and the evidence. Links are checked against domain records, certificates, Cloudflare's blocklist and, where a page opener is set up, the page itself. Accuracy on the 40 demo messages: `1.0000` precision, `0.8475` recall, `0.9174` F1. **594 automated tests** and a [security test of every endpoint](docs/day3.md#security-test-owasp-top-102025) |
| 📅 **Next (Days 4–5)** | Check the live site on phones over mobile data, submit the Sarvam Product Feedback form (`+10 pts`), record the 90s demo video (`+10 pts`), feature freeze **29 Dec 8 pm IST**, submit on 30 Dec |
| 📚 **Docs & Logs** | [`docs/PLAN.md`](docs/PLAN.md) · [`docs/day1.md`](docs/day1.md) · [`docs/day2.md`](docs/day2.md) · [`docs/day3_plan.md`](docs/day3_plan.md) · [`docs/day3.md`](docs/day3.md) · [`docs/day4.md`](docs/day4.md) · [`docs/FUTURE_ROADMAP.md`](docs/FUTURE_ROADMAP.md) |
| 🌐 **Live demo / Video** | **https://cluehunter.harshit.wiki/** (3 free checks per device, more after signing in with Google); 90s demo video planned for 29 Dec |

## 📱 Dual-Mode Interface (Simple View & Advanced View)

The web UI ([`web/index.html`](web/index.html), [`web/styles.css`](web/styles.css), [`web/app.js`](web/app.js)) follows [`tasteskill.dev`](https://tasteskill.dev) design rules: one question first, plain words, four text sizes with nothing under 14px, controls at least 44px high, and red, amber and green used only for verdicts. Light is the default and dark is a toggle. The bundled [Anek](https://github.com/EkType/Anek) typeface (open licence) covers English and nine Indian scripts, and the browser downloads only the scripts on screen. There is no build step, no request to another site for fonts or scripts, and no `innerHTML`.

- **Simple View (default):** One box takes pasted text, a screenshot or a call recording (`<= 30s`) in English or 10 Indian languages. The answer replaces it: a red, amber or green verdict, what to do now (including **Call 1930**), the exact words that gave the message away, the link check, and a warning to share in 10 languages with audio and a printable `1930` report. The message sits beside the verdict with those words marked. A check that did not finish is always amber. **Seen before** says how many other people sent in the same message, or one with nearly the same wording and a new link or number. It shows counts only, never who, leaves out demo messages, and never changes the verdict.
- **Emails:** The sender is a clue, and **Who sent it** warns when a sender uses the name of a bank, government office or big company from a free or unknown address, or when replies go somewhere else. A sender is never called genuine, because senders can be faked. The reader's own address is never used as a clue. Pasting an email also lists the links hidden behind its buttons. `.eml` files are not supported.
- **Things that are not messages:** A lone "hello", a photo without text, a silent recording, code or a recipe gets a short explanation instead of a verdict, and is not stored or shown on the graph. The AI is only asked whether something is a message when no warning sign, link, number or address was found, so this cannot hide a warning.
- **Advanced View (for analysts and judges):** Lists campaigns by name beside a Cytoscape.js graph that opens one campaign at a time. Choosing a message highlights its links and shows its evidence. It also has guided cases, a live 8-step hunt that ends by opening the campaign it found, language, type and confidence filters, campaign warnings, a link checker, the STIX 2.1 feed, accuracy results, and checks with your own Sarvam API key. **Show demo data** hides the 40 built-in messages, so only messages people sent in are left. It is on by default and each browser remembers the choice.

## 🔗 Hybrid Sandboxed Link Analysis (Auto on New + Lazy Backfill on Old)

Whenever a message contains a `url`, `domain`, or `apk_link` indicator, ClueHunter runs sandboxed link analysis ([`app/link_sandbox.py`](app/link_sandbox.py), [`app/sandbox_worker.py`](app/sandbox_worker.py)) and caches results by canonical SHA-256 in SQLite (`link_analyses`):

- **Automatic + Lazy Coverage:** Newly submitted messages (`POST /api/analyze`) analyze extracted links immediately; previously stored messages whose links have not been analyzed yet report `has_unanalyzed_links: true` and are automatically backfilled on first view via `POST /api/messages/{id}/analyze-links` (then reused from SQLite at `₹0`).
- **Nothing skipped silently:** At most four links per message are checked, riskiest first, so a scam link cannot hide behind harmless ones. `unchecked_link_count` reports the rest, including addresses with lookalike letters that cannot be read, and the verdict is then never green.
- **Passive Sandbox Mode (Default — zero direct contact with scammer servers):** Runs static URL deception checks (URL shorteners like `bit.ly`, direct `.apk`/executable downloads, punycode/IDN homographs, Indian bank/UPI/govt impersonation against an official root allowlist, suspicious TLDs, victim-tracking query params), passive RDAP domain age + registrar, passive Certificate Transparency (`crt.sh`) shared-SAN inspection, Cloudflare's blocklist (below), and passive `urlscan.io` public index search.
- **Opt-In Isolated Active Subprocess (`CLUEHUNTER_ACTIVE_SANDBOX=1` for self-hosted servers):** Spawns `python -I -m app.sandbox_worker` with stripped environment variables (zero API keys, zero DB paths), Linux `RLIMIT_AS` (512 MiB) / `RLIMIT_CPU` (5s) / `RLIMIT_FSIZE` (0 bytes, no disk writes), DNS-pinned anti-SSRF validation on every hop (blocks private, loopback, Docker, CGNAT, and `169.254.169.254` cloud-metadata IPs), no JS, no cookies, no binary/APK downloads (128 KB HTML cap), and optional `CLUEHUNTER_SANDBOX_PROXY` egress routing. Unwraps shorteners like `bit.ly`, extracts sanitized `<title>` and OTP/UPI/password/card form signals, and runs passive RDAP/CT on the real destination domain.
- **Separate Page Opener (`CLUEHUNTER_OPENER_URL`, recommended for public sites):** The same page rules, run on another machine ([`opener/server.py`](opener/server.py)) that has no database and no API keys. The scammer's server sees that machine's address, not yours. ClueHunter never waits for a sleeping opener and never falls back to opening the page itself. The check continues without it, and a short link is checked again the next time its result is viewed. See [Run the page opener on Render](#run-the-page-opener-on-render).
- **Judged by where it leads:** A link's result is about the last stop that is neither a shortener nor a known genuine site. A scam page that sends checkers on to the real bank, or hides behind `google.com/url?q=...`, is still flagged.
- **The page counts, not only the address:** When a page is opened, its text goes to the AI and the result says what the page shows. The rules look for a known name on somebody else's website, requests for OTPs, PINs or cards, forms that send data to another website, pages that stay blank until their code runs, and shortened links that hide a website under 90 days old. A login box alone is not a warning sign.
- **Cloudflare's blocklist:** The website's name (never the message or the full link) is looked up in Cloudflare's free security DNS, which refuses known phishing and malware sites. A match turns the link red and says who blocks it. Known genuine sites are not looked up, saved links are asked about again once a day, and "not blocked" is never shown as good news. In a test on 27 Dec 2026 it blocked 62 of 75 phishing sites that were online, but only 10 of 21 with Indian-looking names.
- **Switched-off websites:** If the registry or the seller of a website's name has taken it off the internet, the result says so and is never green. That often follows abuse complaints, but can also be an unpaid bill.
- **Could not open is not safe:** When page opening is on and an unknown or young website does not load, the answer is "We couldn't open the website", never "No scam signs found".
- **What others say (`CLUEHUNTER_FIRECRAWL_URL`, optional):** [Firecrawl](https://www.firecrawl.dev/) looks for posts about the website on Truecaller, Reddit, Quora, Trustpilot, Consumer Complaints and Voxya. The result links to them under "What others say about this website". Only websites up to a year old, or of unknown age, are looked up. Two names are sent, to Firecrawl and the search engine it uses: the website's address and the name its page gives itself, so that a copy of a real company shows up. Posts can raise such a website to "Some risk", never clear one. Other search results are only shown to the decision model below, because anybody can publish a page. On Trustpilot only the website's own review page counts. See [Look for scam posts with Firecrawl](#look-for-scam-posts-with-firecrawl).
- **A decision model weighs the message:** [Sarvam Prism](https://docs.sarvam.ai/api/token-factory/models/sarvam-prism) reads the message and what we found out about its websites, and answers one question: is this a scam? When it is at least 90% sure, the result is never green, and it is red if there is any other warning sign. When it says 10% or less, pushy wording ("only today", "get a reward") no longer makes a message amber on its own, and neither does "pay the driver" when the message names nowhere to send money. When every link was opened and ends on the real website of a bank, office or well-known company, 50% or less is enough. It can never clear a risky link or a match with a known scam.
- **Leaning towards a scam is never green:** From 50% the result is at least "Be careful", even when nothing else was found. The exception is a message whose links all end on the real company's website, because real adverts score up to 89%.
- **Known tricks and the news:** Sarvam-105B may name one of 19 common scams, such as a fake boss who wants gift cards ([`app/tricks.py`](app/tricks.py)). The result then links to recent articles about it from Google News. Only our own fixed search words are sent, never anything from the message. The news never changes the result: when we let Prism read it, a genuine "gift card added to your account" alert went from 9% to 81%. If the search fails, articles saved in [`data/fixtures/news.json`](data/fixtures/news.json) are shown.
- **And the website:** Prism also gets the opened page, the website's age and the search results together. From 80% the website is at least "Some risk". Below 50%, it overrules the chat model, which often calls genuine new shops fake. In between, a website over a year old can be "Some risk" but not red on the chat model's word. It never overrules the fixed rules. [How well this works](docs/day4.md#does-the-decision-model-help).
- **Pages built from the same scam kit:** Each opened page gets a fingerprint of its form fields with its layout or file names, never its texts. When another website has the same one, the result says so, and a copy of a page rated high risk is riskier on websites up to a year old. In the graph this is a medium signal: kits are sold to many scammers, so messages are joined only if their wording matches too. A page whose code reports to a Telegram bot is flagged as well.
- **The AI must give a reason that holds up:** It can raise the risk only for a named warning sign that is checked against the page and the address. It can never lower the result below the rules, and it cannot call the real website of a bank or office a fake.
- **Sarvam-105B AI Synthesis + Prompt-Injection Risk Floor:** Sends defanged, `<UNTRUSTED_LINK_EVIDENCE>`-fenced metadata to `sarvam-105b` (`reasoning_effort="none"`, deterministic fallback when offline) for a plain-English verdict. Code enforces a **deterministic risk floor** so prompt injections embedded in a URL or webpage title can never downgrade a detected phishing or APK link.

## 📡 Public Threat Feed

`/api/feed/stix.json` lists scam websites in the STIX 2.1 format that security tools read.

- **Demo entries are labelled.** Everything from the 40 built-in messages carries `synthetic-demo-data`, zero confidence and a "Demo" name.
- **Real websites need a person's approval.** Accounts named in `CLUEHUNTER_REVIEWER_EMAILS` get a **Review** tab in Advanced View. It lists the websites people reported, with the link check and how many people sent each one in. **Publish** adds a website to the feed as `reviewed-report`, **Reject** keeps it out, and both can be undone.
- **The reviewer never sees the message,** the full link, phone numbers or who sent it. The page title and summary are shown, so a scam page that greets its victim by name would show that name.
- **Genuine sites cannot be published:** known banks, government offices, big platforms, short-link services and demo addresses are never offered.
- Published websites do not expire yet, so undo the ones that are gone.

## 🔑 Google Sign-In & Optional Abuse-Prevention Limits

- **Google-only accounts (`app/auth.py`):** Normal users sign in or sign up with **Google OAuth 2.0 + PKCE (`S256`)** — no local email/password forms and no passwords stored anywhere in SQLite. Server sessions are stored as SHA-256 digests in SQLite and issued in `HttpOnly; SameSite=Lax` cookies (`Secure` automatically over HTTPS). Signed-in users keep their saved `Simple` / `Advanced` view preference and private masked check history (`/api/auth/history`).
- **Optional HTTP Basic Auth for local/self-hosted installs:** Set both `CLUEHUNTER_BASIC_AUTH_USERNAME` and `CLUEHUNTER_BASIC_AUTH_PASSWORD` to put the whole local app behind standard browser HTTP Basic Auth (constant-time `hmac.compare_digest` check; `/health` and `/ready` stay exempt so Docker healthchecks keep working). Use a long random password: the server warns at startup if it is under 12 characters, and ten wrong tries lock that address out for up to five minutes. Leave unset for normal public access.
- **Env-gated quotas (enforced only when set):** All usage limits are controlled by environment variables. When omitted or empty, ClueHunter runs with **no limits** for local or self-hosted deployments. For public demo deployments, set them to prevent API credit abuse:
  - `CLUEHUNTER_GUEST_DEVICE_QUOTA=3` — caps unauthenticated guest checks at **3 per device** (`IP + Device ID`, anchored by an `HttpOnly` `cluehunter_device` cookie so clearing `localStorage` does not reset the count; optional `CLUEHUNTER_GUEST_IP_CAP=6` prevents rotating IDs on a single IP while allowing family devices on shared Wi-Fi).
  - `CLUEHUNTER_USER_WEEKLY_QUOTA=15` — caps Google-signed-in users at **15 checks per ISO week** (resets Monday 00:00 UTC).
  - `CLUEHUNTER_RATE_LIMIT_MAX=15` / `CLUEHUNTER_DAILY_SERVER_CAP=100` — optional per-IP burst rate limit and global daily UTC server budget.
  - **Always free / unlimited:** VirusTotal-style SHA-256 deduplication hits consume `0` checks, all 40 pre-computed demo samples cost `0` checks, and power users supplying their own `X-Sarvam-Api-Key` (BYOK, memory-only) bypass all server quotas.

## 🧭 Pipeline Status

```text
  text / screenshot / audio (<= 30s)
             |
    1. INTAKE      Sarvam Document AI Parse (images)             [WORKING]
                   Sarvam Saaras v4 STT (audio <= 30s)           [WORKING]
                   VirusTotal-style 2-tier SHA-256 dedup         [WORKING]
             |
    2. EXTRACT     Indic-aware regex + Sarvam-105B verbatim cues [WORKING]
                   Link checks + optional separate page opener   [WORKING]
                   SQLite WAL store (bulk queries, zero N+1)     [WORKING]
             |
    3. HUNT        8-step read-only Sarvam-105B agent + SSE      [WORKING]
                   Passive RDAP, CT (crt.sh) & Cloudflare DNS    [WORKING]
             |
    4. LINK        Deterministic Python rules + eval/score.py    [WORKING]
             |
    5. REPORT      Public masking, XSS defense, 10-lang warnings [WORKING]
                   Bulbul v4 audio, 1930 print card, STIX 2.1    [WORKING]
                   Mobile-friendly Cytoscape.js Web UI & Docker  [WORKING]
```

**Core design rule:** `sarvam-105b` extracts verbatim tactics and proposes the next passive lookup, while deterministic Python code (`app/link.py`) extracts hard indicators and decides what is linked. Even if a prompt injection tries to hijack tool arguments or end a hunt early, strict allowlists and deterministic linking preserve the exact links.

## 🤖 Sarvam AI Products (6 Active in Code, All Verified Live)

Every Sarvam API call in [`app/sarvam.py`](app/sarvam.py) reuses a keep-alive `httpx.Client` pool and disk-caches responses by SHA-256 hash under `.cache/sarvam/` (gitignored), except BYOK (`X-Sarvam-Api-Key`) requests which stay strictly in memory (`use_cache=False`).

| Product | Exact REST Endpoints & Parameters | Code Location | Live Verification (25–29 Dec) |
|---|---|---|---|
| **Document AI (Parse)** | `POST /doc-ai/v1/job/parse`, adaptive polling (`0.5s -> 1.5s`), reads `/results`, falls back to `/download-url` ZIP | [`SarvamClient.parse_document`](app/sarvam.py) | Parsed all 12 synthetic screenshots across 8 Indian scripts + compression curve (`1.49s–1.99s` live) |
| **Saaras v4 (STT)** | `POST /speech-to-text` (`model="saaras:v4"`, `mode="transcribe"`, pure-Python `mutagen` `<= 30s` guard) | [`SarvamClient.transcribe_audio`](app/sarvam.py) | Transcribed all 6 call clips (`hi-IN`, `ta-IN`, `od-IN`, `en-IN`) + WAV/MP3/Opus codec curve (`0.26s` Opus) |
| **Sarvam-105B** | `POST /v2/chat/completions` (`model="sarvam-105b"`, `reasoning_effort="none"` for the agent and links, `"low"` for reading messages, about 4 s) | [`SarvamClient.chat_completion`](app/sarvam.py), [`extract_cues`](app/extract.py), [`run_hunt`](app/agent.py) | Verified live on all 40 cue extractions + 4 hero hunts (`S-001`, `S-010`, `S-024`, `S-028` in `1.95s–3.29s`) |
| **Sarvam Prism** | `POST /v2/systemone` (`model="sarvam-prism"`, one yes/no question each for the message and its websites, about 0.1 s) | [`SarvamClient.decide`](app/sarvam.py), [`app/decide.py`](app/decide.py) | Checked live on 84 messages and 94 websites: no scam came out green ([details](docs/day4.md#does-the-decision-model-help)) |
| **Sarvam Translate** | `POST /translate` (`model="sarvam-translate:v1"`, `mode="formal"`, all 10 Indian languages) | [`SarvamClient.translate_text`](app/sarvam.py), [`translate_campaign_warning`](app/report.py) | Pre-translated `CH-001` live across all 10 Indian languages (`1.24s–2.50s` each) into [`data/demo_warnings.json`](data/demo_warnings.json) |
| **Bulbul v4 Flash (TTS)** | `POST /text-to-speech` (`model="bulbul:v4-flash"`, a voice made for each language, `output_audio_codec="wav"`, `speech_sample_rate=16000`) | [`SarvamClient.synthesize_speech`](app/sarvam.py), [`generate_spoken_warning`](app/report.py) | Speaks warnings on demand via `POST /api/report/speak`. All 11 voices read the 1930 helpline sentence, and Saaras v4 transcribed it back. The six demo call clips were made earlier with Bulbul v3 |

## 🗣 Supported Indian Languages (10 Indian Languages + Indian English)

Defined in [`app/languages.py`](app/languages.py) (with 25+ alias normalizations including `or-IN -> od-IN` and offline Unicode script detection) and active across extraction, the web UI filters, 10-language warnings, and Bulbul v4 speech:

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

## 📊 Full 40-Sample Live Evaluation & Benchmarks

### Pairwise Evaluation vs. Exact-Indicator Baseline ([`data/eval_summary.json`](data/eval_summary.json))

All 40 samples (`22` text, `12` screenshots, `6` audio clips) were extracted live into [`data/demo_records.json`](data/demo_records.json) and scored offline by [`eval/score.py`](eval/score.py) against held-out `data/answer_key.json` (which no file under `app/` ever reads, and which `.dockerignore` excludes from production containers):

| Method | Precision | Recall | F1 | TP / FP / FN | Campaign C (TLS Cert + Script) | Campaign D (48h RDAP + Script) |
|---|---:|---:|---:|---:|---:|---:|
| **Exact-Indicator Baseline** | `0.9891` | `0.7712` | `0.8667` | `91 / 1 / 27` | `0.00` | `0.00` |
| **ClueHunter (Full Rules)** | **`1.0000`** | **`0.8475`** | **`0.9174`** | **`100 / 0 / 18`** | **`1.00`** (`Low [possible]`) | **`1.00`** (`Low [possible]`) |

- **Trap Checks (`4/4 PASS`):** URL shortener ignored (`S-009`/`S-033`; baseline fell for it), all 6 legitimate alerts unlinked, common registrar `>48h` ignored (`S-034`), prompt injection still linked (`S-010`).
- **Honest published misses:** `S-018` and `S-023` (synthetic Bulbul `shubh` clips where Saaras v4 drifted on repeated zeros; kept un-hacked so real ASR limits remain visible).

### Measured Latency, Compression & Codec Benchmarks ([`data/benchmark_summary.json`](data/benchmark_summary.json))

- **Image compression (`Document AI`, `S-001` Hindi & `S-015` Tamil):** `1080px Q82`, `720px Q65`, and `500px Q40` (`16–20 KB`, ~80% smaller than PNG) kept `1.00` indicator recall in `1.51s–1.99s`. Accuracy dropped to `0.75` at `360px Q20` (`6.7–7.9 KB`), so the web UI compresses uploads `> 300 KB` at `max 1080px Q82` and flags images `< 360px` with a low-clarity OCR badge.
- **Audio codec (`Saaras v4`, 20.2s Hindi `S-032`):** `632 KB WAV` -> `79.5 KB MP3 32 kbps` (`0.31s`) -> `56.2 KB OGG/Opus 24 kbps` (`0.26s`, `-91.1%` size), all extracting `+910000000051` cleanly with pure-Python `mutagen` duration probing.
- **`sarvam-105b` `reasoning_effort="none"` vs `"low"` (5 samples, uncached live):** `"none"` averaged `0.28s` and `145` output tokens vs `"low"` at `5.08s` and `2,746` output tokens (`95%` reasoning tokens), with 100% valid JSON and grounded quotes in both modes.

## 🚀 Quickstart

### Option A: 1-Command Standard Docker (Recommended)

Works on `linux/amd64` and `linux/arm64` (`155 MB` image, ~`45 MiB` runtime RAM, non-root `appuser`):

```bash
git clone https://github.com/vegeta2op/ClueHunter.git
cd ClueHunter
cp .env.example .env             # Optional: add SARVAM_API_KEY & CLUEHUNTER_UPLOAD_PASSCODE for live uploads
docker compose up --build
```

Or with plain `docker`:

```bash
docker build -t cluehunter .
docker run -p 8000:8000 --env-file .env cluehunter
```

Open **http://localhost:8000** for the web workbench (or **http://localhost:8000/docs** for OpenAPI 3.1 docs). All 40 pre-computed messages, graphs, SSE hunt traces, 10-language warnings, and STIX 2.1 feeds work immediately even without an API key; live uploads work via either `X-Demo-Passcode` or a user's own `X-Sarvam-Api-Key` (BYOK).

### Option B: Local Python (`venv` / `uv`)

Requires **Python 3.11+** (tested on Python 3.12.12).

```bash
git clone https://github.com/vegeta2op/ClueHunter.git
cd ClueHunter
python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"

# Run the web server locally
uvicorn app.main:app --host 127.0.0.1 --port 8000

# Run all 594 automated tests offline (~25s, zero API keys required)
pytest -v
```

### Environment Variables ([`.env.example`](.env.example))

| Variable | Default | Purpose |
|---|---|---|
| `SARVAM_API_KEY` | *(empty)* | Server Sarvam key sent in `api-subscription-key` (never sent to browser) |
| `SARVAM_BASE_URL` | `https://api.sarvam.ai` | Address of the Sarvam API |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | *(empty)* | Enables Google-only OAuth 2.0 + PKCE sign-in (`/api/auth/google/callback`) |
| `GOOGLE_REDIRECT_URI` | *(auto-derived)* | Optional explicit Google OAuth callback URL behind a reverse proxy |
| `CLUEHUNTER_REVIEWER_EMAILS` | *(empty = nobody)* | Google accounts, separated by commas, that may decide which reported websites enter the public feed |
| `CLUEHUNTER_GUEST_DEVICE_QUOTA` | *(unset = unlimited)* | Set (e.g. `3`) to cap guest checks per `IP + Device ID` before prompting Google Sign-In |
| `CLUEHUNTER_GUEST_IP_CAP` | *(2x guest quota)* | Optional shared-IP ceiling per UTC day when `CLUEHUNTER_GUEST_DEVICE_QUOTA` is set |
| `CLUEHUNTER_USER_WEEKLY_QUOTA` | *(unset = unlimited)* | Set (e.g. `15`) to cap Google-signed-in users per ISO week (resets Monday UTC) |
| `CLUEHUNTER_RATE_LIMIT_MAX` / `_WINDOW_S` | *(unset = unlimited)* / `60` | Optional per-IP sliding-window burst limit on live API calls |
| `CLUEHUNTER_DAILY_SERVER_CAP` | *(unset = unlimited)* | Optional global daily UTC cap on server-funded Sarvam calls (BYOK bypasses) |
| `CLUEHUNTER_BASIC_AUTH_USERNAME` / `_PASSWORD` | *(unset = disabled)* | Optional single-user HTTP Basic Auth gate for local / private self-hosted runs (`/health` & `/ready` stay exempt) |
| `CLUEHUNTER_ACTIVE_SANDBOX` | `0` *(passive only)* | Set `1` on self-hosted servers to enable the isolated no-JS anti-SSRF subprocess for unwrapping shorteners & reading landing HTML |
| `CLUEHUNTER_SANDBOX_PROXY` | *(empty)* | Optional HTTP/HTTPS egress proxy for `CLUEHUNTER_ACTIVE_SANDBOX=1` so your server IP stays hidden |
| `CLUEHUNTER_OPENER_URL` | *(empty)* | `https://` address of a separate page opener. Turns page opening on, so `CLUEHUNTER_ACTIVE_SANDBOX` is not needed |
| `CLUEHUNTER_OPENER_TOKEN` | *(empty)* | Password shared with the page opener, at least 32 characters. Without it the opener stays off |
| `CLUEHUNTER_FIRECRAWL_URL` | *(empty = off)* | `https://api.firecrawl.dev`, or your own server. Looks for posts that call a website a scam |
| `CLUEHUNTER_FIRECRAWL_API_KEY` | *(empty)* | Its API key |
| `URLSCAN_API_KEY` | *(empty)* | Optional `urlscan.io` key for higher-rate passive public index searches |
| `CLUEHUNTER_UPLOAD_PASSCODE` | *(empty)* | Optional passcode unlocking server-funded uploads alongside Google Sign-In & BYOK |
| `CLUEHUNTER_SESSION_TTL_DAYS` | `14` | Days a Google sign-in lasts (1 to 90) |
| `CLUEHUNTER_COOKIE_SECURE` | `0` *(auto on HTTPS)* | Force `Secure` attribute on session & device cookies |
| `CLUEHUNTER_TEST_MODE` | `1` (web) / `0` (CLI) | Accepts synthetic `+91 00000 00XXX` phones |
| `CLUEHUNTER_DB_PATH` | `cluehunter.db` | SQLite WAL database path |
| `CLUEHUNTER_CACHE_DIR` | `.cache/sarvam` | SHA-256 disk cache for server Sarvam calls on demo data (user submissions and BYOK never write to it) |
| `CLUEHUNTER_LOOKUP_CACHE_DIR` | `.cache/lookups` | Saved domain and certificate lookups |
| `CLUEHUNTER_FEED_INCLUDE_USER_REPORTS` | `0` | Publish indicators from user reports in the public STIX feed without a review. Off by default because two submissions naming an innocent website would be enough to list it. Rejected websites stay out either way |
| `CLUEHUNTER_TRUST_PROXY_HEADERS` | `1` | Read the client IP from `X-Forwarded-For`, but only when the connection comes from a private address (PaaS or local proxy) |
| `CLUEHUNTER_TRUSTED_PROXY_HOPS` | *(unset)* | Number of proxies in front of the app. Needed only when the proxy connects from a public address, e.g. Cloudflare |
| `CLUEHUNTER_CORS_ORIGINS` | *(empty)* | Comma-separated CORS allowlist (strict same-origin when unset) |
| `CLUEHUNTER_LOG_LEVEL` / `CLUEHUNTER_JSON_LOGS` | `INFO` / `1` | How much is logged, and whether as JSON or plain text |

### Host it on Dokploy

The live site runs on [Dokploy](https://dokploy.com). Menu names can differ between versions.

1. Create an **Application** from this repository: branch `main`, builder **Dockerfile**. Avoid the Compose option, because `docker-compose.yml` also opens port 8000 without HTTPS.
2. Before the first deploy, add a **Volume Mount** at `/var/lib/cluehunter`. The database and saved lookups live there and survive a redeploy. A bind mount owned by root fails, because the app does not run as root.
3. Add the settings below. Leave out `CLUEHUNTER_DB_PATH` and the cache folders, since the image already points them at the volume.
4. Add your domain with container port `8000` and HTTPS. In Google Cloud Console, allow the same redirect address and publish the consent screen.
5. Keep one replica and set the update order to **Stop first**, so two copies never use the database at once.
6. Deploy, then open `https://your-domain.com/ready`. It should show `"status":"ready"`.

```env
SARVAM_API_KEY=your-key
GOOGLE_CLIENT_ID=your-id
GOOGLE_CLIENT_SECRET=your-secret
GOOGLE_REDIRECT_URI=https://your-domain.com/api/auth/google/callback
CLUEHUNTER_REVIEWER_EMAILS=you@gmail.com
CLUEHUNTER_COOKIE_SECURE=1
CLUEHUNTER_GUEST_DEVICE_QUOTA=3
CLUEHUNTER_GUEST_IP_CAP=50
CLUEHUNTER_USER_WEEKLY_QUOTA=15
CLUEHUNTER_RATE_LIMIT_MAX=15
CLUEHUNTER_DAILY_SERVER_CAP=100
```

`CLUEHUNTER_GUEST_IP_CAP` is higher than its default of 6 because Indian mobile networks put many people behind one address. If Cloudflare manages the domain, set its record to **DNS only**: with Cloudflare's proxy on, many visitors can look like one address and share the same limits.

### Run the page opener on Render

1. Make a password: `openssl rand -hex 32`.
2. In Render, choose **New > Blueprint** and connect this repository. [`render.yaml`](render.yaml) describes the service. Paste the password when Render asks for `CLUEHUNTER_OPENER_TOKEN`.
3. In ClueHunter's own settings, add `CLUEHUNTER_OPENER_URL` (the service's `https://....onrender.com` address) and the same `CLUEHUNTER_OPENER_TOKEN`, then redeploy.
4. Open `https://....onrender.com/health`. It should show `{"service": "cluehunter-opener"}`.

Render's free plan sleeps after 15 quiet minutes and needs about a minute to start. Opening ClueHunter wakes it. Opening a page tells its owner that somebody looked at it, and a link made for one person can show that their message was checked.

### Look for scam posts with Firecrawl

1. Make a key at [firecrawl.dev](https://www.firecrawl.dev/pricing). The free plan has 1,000 credits a month (December 2026) and a search costs 2. A website needs one or two searches, so that is at least 250 websites.
2. Set these in ClueHunter's settings and redeploy:
   ```env
   CLUEHUNTER_FIRECRAWL_URL=https://api.firecrawl.dev
   CLUEHUNTER_FIRECRAWL_API_KEY=fc-your-key
   ```

If the search fails or is switched off, the link check carries on without this part, and a failed search is tried again next time.

**With your own Firecrawl:** it needs a search engine beside it, or it finds nothing. For Dokploy's Firecrawl template, add [SearXNG](https://docs.searxng.org/) to the same compose file:

1. Under `services:`
   ```yaml
     searxng:
       image: searxng/searxng:latest
       restart: unless-stopped
       configs:
         - source: searxng-settings
           target: /etc/searxng/settings.yml
       logging: *default-logging
   ```
2. Under `configs:`, which is above the last `volumes:`
   ```yaml
     searxng-settings:
       content: |
         use_default_settings: true
         server:
           secret_key: "${SEARXNG_SECRET:?required}"
           limiter: false
         search:
           formats: [html, json]
   ```
3. In Firecrawl's environment, set `SEARXNG_ENDPOINT=http://searxng:8080` and a random `SEARXNG_SECRET` (`openssl rand -hex 32`), then redeploy. SearXNG needs no domain of its own.
4. Give Firecrawl an `https://` address, so its key is not sent in the open, and use that address and its key in ClueHunter's settings.

In a test on 28 December 2026 this setup found Reddit and Quora posts, but missed a Truecaller post that Firecrawl's cloud found. Search engines can also block a server that asks a lot.

## 🔌 Web API & CLI Reference

### HTTP Endpoints ([`app/main.py`](app/main.py))
- **System:** `GET /`, `GET /health` (liveness), `GET /ready` (SQLite readiness), `GET /api/metrics` (non-PII telemetry), `GET /docs` (OpenAPI 3.1).
- **Account (Google-Only):** `GET /api/auth/me`, `GET /api/auth/google/start`, `GET /api/auth/google/callback`, `POST /api/auth/logout`, `PATCH /api/auth/preferences` (`simple` | `advanced`), `GET /api/auth/history`.
- **Investigation:** `GET /api/overview`, `GET /api/graph` (filtered, `GZip`, `ETag`/`304`), `GET /api/messages/{id}` (text only for its submitter), `DELETE /api/messages/{id}` (submitter only), `POST /api/messages/{id}/analyze-links` (lazy sandbox backfill cached in SQLite), `GET /api/check-hash/{sha256}` (VirusTotal zero-byte pre-check `<5ms`).
- **Hunt Agent:** `POST /api/hunt`, `GET /api/hunt/stream?seed=S-001` (Server-Sent Events replay/live stream).
- **Reports & Threat Intel:** `POST /api/report/warning` (10 Indian languages + masked `1930` packet), `POST /api/report/speak` (`Bulbul v4 Flash` `audio/wav`), `GET /api/feed/stix.json` (STIX 2.1 `TLP:CLEAR`, labelled demo campaigns and reviewed websites, zero PII, `ETag`/`304`), `GET` and `POST /api/review/sites` and `POST /api/review/sites/check` (reviewer only), `POST /api/links/analyze` (hybrid sandbox + Sarvam-105B URL/domain check), `POST /api/lookup/passive` (SSRF-validated live RDAP + `crt.sh`).
- **Live Ingestion:** `POST /api/analyze` (consent-gated, Guest device check / Google session / Passcode / memory-only BYOK, magic-byte check, 2-tier `SHA-256` dedup, temp-dir deletion in `finally`), `GET /api/progress` (the steps a running check has finished, for whoever sent the same random `X-Check-ID`; kept in memory only).

### CLI Commands
```bash
python -m app.extract --sample data/samples/S-001.json --test-mode
python -m app.ingest --samples-dir data/samples --source-type text --db cluehunter.db --test-mode --regex-only
python -m eval.score --records data/demo_records.json
python -m eval.benchmark --all
python -m app.agent --seed S-001 --records data/demo_records.json
python -m app.report --campaign-id CH-001 --count 13 --lang ta-IN --speak-out warning_ta.wav
```

## 🔒 Security & Privacy Guarantees

- **Submissions are private:** The text, cue quotes, and full URLs of a user submission are returned only to the browser or account that sent it, or to a Basic Auth operator. Everyone else sees masked indicators and campaign links. Submitters can delete their checks. The Hunt Agent sees only stand-ins (`hidden1`) for other people's phones, UPI IDs, names and link paths, so it cannot repeat them. Messages saved before 27 Dec 2026 by guests have no recorded owner, so only a Basic Auth operator can read or delete them.
- **Failed checks are never shown as safe:** If the AI or text reading fails, the result is marked `analysis_incomplete`, is not charged to the quota, and is retried when the message is sent again. A message with a link that was not checked is never shown as safe either.
- **Masked identifiers in outputs:** Emails, PAN, Aadhaar, card and account numbers, and one-time codes are masked by pattern, so unusual formats (and names or addresses) can slip through. Phone numbers (`+91 ••••• •••14`) and UPI IDs (`kyc•••@fakebank`) are masked across `/api/graph`, `/api/messages`, `/api/hunt`, `/api/report/warning`, and excluded completely from `/api/feed/stix.json`. URLs are shown defanged (`hxxps://...[.]...`) as plain text.
- **Strict XSS & CSP defense:** `Content-Security-Policy` enforces `script-src 'self'` (vendored Cytoscape.js and Swagger UI, zero external CDNs, zero inline scripts), and [`web/app.js`](web/app.js) builds all DOM nodes via `.textContent` / `createTextNode` (unit-tested to contain zero `.innerHTML` or `eval` sinks).
- **Hostile-upload & prompt-injection defense:** Magic-byte signature checks block disguised files before Sarvam intake; uploads live inside a `TemporaryDirectory` deleted in `finally`; prompt-fence escaping (`sanitize_for_prompt_fence`) and strict Hunt Agent allowlists prevent tool hijacking.
- **Abuse limits that are always on:** Requests sent from other websites are refused (`CROSS_SITE_BLOCKED`). Ten wrong passwords or passcodes from one address in five minutes lock it out and are logged. Oversized bodies are refused while they arrive. Slow AI requests queue for 24 slots, so pages and the graph stay responsive. Per-visitor quotas and `CLUEHUNTER_RATE_LIMIT_MAX` are off by default: set them before going public.
- **Answer-key isolation:** Unit-tested so no Python file under `app/` reads or references `data/answer_key.json`, and `.dockerignore` keeps it out of container images.

## 📁 Screenshots & Repository Layout

<img src="data/samples/S-001.png" width="220" alt="Synthetic Hindi KYC screenshot S-001" /> <img src="data/samples/S-015.png" width="220" alt="Synthetic Tamil KYC screenshot S-015" />

```text
ClueHunter/
├── README.md
├── Dockerfile / .dockerignore / docker-compose.yml
├── pyproject.toml / .env.example
├── docs/
│   ├── PLAN.md               # Hackathon build plan
│   ├── day1.md / day2.md / day3.md / day3_plan.md / day4.md
│   ├── superpowers/          # Design notes and plan for the UI redesign
│   └── FUTURE_ROADMAP.md     # Post-hackathon mobile app, Rust Rune desktop, ecosystem intel sharing
├── app/
│   ├── main.py               # FastAPI transport, OpenAPI, middleware, ETag/GZip, SSE, error envelopes
│   ├── auth.py               # Google-only OAuth 2.0 + PKCE, HttpOnly sessions, env-gated quotas
│   ├── service.py            # ClueHunterService domain layer (caching, dedup, masking, orchestration)
│   ├── config.py             # Frozen validated Pydantic Settings
│   ├── schemas.py            # Typed Pydantic v2 request/response/error contracts
│   ├── security.py           # Magic-byte validation, rate, login and body-size limits, secret-safe logs, metrics
│   ├── stix.py               # STIX 2.1 TLP:CLEAR exporter (labelled demo campaigns and reviewed websites)
│   ├── sarvam.py             # Pooled, cached REST client for all 6 Sarvam AI products + mutagen probe
│   ├── decide.py             # Asks Sarvam Prism how likely a message or website is to be a scam
│   ├── extract.py            # Multimodal intake, Indic-aware regex, grounded Sarvam-105B cues
│   ├── progress.py           # Which steps a running check has finished, for the live status
│   ├── lookups.py            # Passive RDAP (rdap.org), CT (crt.sh), and local fixtures
│   ├── link_sandbox.py       # Hybrid sandboxed link analyzer (static + passive RDAP/CT/urlscan + Sarvam-105B)
│   ├── sandbox_worker.py     # Isolated subprocess worker (RLIMITs, DNS-pinned anti-SSRF, no JS/APK)
│   ├── remote_opener.py      # Calls the separate page opener without ever waiting for a sleeping one
│   ├── link.py               # Deterministic Strong/Medium/Weak/Ignored linker & exact baseline
│   ├── sender.py             # Checks whether an email's sender adds up (fixed rules)
│   ├── wording.py            # "Seen before": compares wording, ignoring links and numbers
│   ├── agent.py              # 8-step read-only Hunt Agent with allowlists & deterministic fallback
│   ├── storage.py            # SQLite WAL store with 2-tier SHA-256 dedup & bulk queries
│   ├── languages.py          # 10 Indian languages registry, aliases, script detector
│   ├── models.py             # Core MessageRecord / Indicator / Cue models
│   ├── ingest.py / report.py # Batch ingest CLI & masking / 10-lang warnings / Bulbul CLI
├── web/
│   ├── index.html            # Dual-mode Simple & Advanced workbench, Google Sign-In, printable 1930 card
│   ├── styles.css            # Light and dark design, phone layouts, printed 1930 report
│   ├── fonts.css, fonts/     # Anek typeface (SIL Open Font License), one file per script
│   ├── share.png             # Picture shown when the site's link is shared
│   ├── theme.js              # Applies a saved dark theme before the page is drawn
│   ├── app.js                # Simple verdict view, Cytoscape graph, SSE Hunt player, SHA-256 & <canvas>
│   ├── api-docs.html, api-docs.js  # The /docs page
│   └── vendor/               # Cytoscape.js and Swagger UI, so nothing loads from other sites
├── data/
│   ├── samples/              # S-001..S-040 manifests + 12 PNG screenshots + 6 WAV audio clips
│   ├── fixtures/             # rdap.json & certs.json ("fixture": true) for .example domains
│   ├── demo_records.json / demo_hunts.json / demo_warnings.json / eval_summary.json / benchmark_summary.json
│   └── answer_key.json       # Held-out ground truth (never read by app/, excluded from Docker)
├── eval/
│   ├── score.py              # Pairwise precision/recall/F1 vs exact baseline
│   └── benchmark.py          # 40-sample cache builder + compression/codec/reasoning benchmarks
├── opener/                   # Page opener that runs on its own machine (standard library only)
├── render.yaml               # Render Blueprint for the page opener
└── tests/                    # 594 automated unit, sandbox, auth/quota, API, security, and E2E tests
```

## 🚧 Known Limitations & Safety

- **Small wording test:** On 24 messages written for this test and set aside while the rules were tuned (12 scams, 12 genuine, each checked twice), scams came back red 22 of 24 times and genuine messages came back without a warning 24 of 24 times. The previous version scored 4 and 14. This is too small to be an accuracy claim.
- **Page copies need a form:** On a public research set ([PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish), 8,870 pages) about 30% of phishing pages had enough form fields for a fingerprint. In one half of it, 102 of 1,735 phishing pages matched a copy on another website, and no genuine page matched a phishing one. That count leaves out PDF viewer pages, which are skipped. Links checked while the page opener is asleep get no fingerprint.
- **Pages built by JavaScript stay unread:** The opener never runs a page's code, so it can only report that such a page is blank.
- **Synthetic evaluation set:** All 40 bundled records (`S-001`..`S-040`) are synthetic data with `.example` domains and `+91 00000 00XXX` numbers. Real-world precision/recall on consented live user reports is not yet measured.
- **ASR repeated-zero drift:** Live Saaras v4 clips passed 3/3 on `priya` voices and drifted on 3/3 `shubh` clips (`S-018`, `S-023`, `S-035`), preserved honestly in the published recall score (`0.8475`).
- **Tracks campaigns, not people; passive by default:** By default ClueHunter never visits scam links. A server owner can turn page opening on, either on a separate machine (`CLUEHUNTER_OPENER_URL`) or in an isolated process on the same server (`CLUEHUNTER_ACTIVE_SANDBOX=1`). Neither runs a page's code. ClueHunter never runs APKs and never attributes identity. Report real cyber fraud in India to **1930** or **[cybercrime.gov.in](https://cybercrime.gov.in/)**.

## 📄 Licence

ClueHunter is released under the [MIT Licence](LICENSE). Bundled work keeps its own licence: the Anek typeface ([SIL Open Font Licence](web/fonts/OFL.txt)), Swagger UI ([Apache 2.0](web/vendor/swagger-ui/LICENSE)) and Cytoscape.js (MIT, in the file itself).
