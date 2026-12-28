# Day 3 Progress Log — 27 December 2026

Day 3 shipped the public, mobile-friendly ClueHunter web application, hardened the backend into a layered service architecture, ran the full 40-sample live extraction and latency benchmarks, and put the site online. The evening's additions are listed under [Added Later on 27 December](#added-later-on-27-december).

## Summary of What Shipped

| Area | Files | Verified Result |
|---|---|---|
| Storage & Dedup | [`app/storage.py`](../app/storage.py) | SQLite WAL mode + `busy_timeout=5000`, VirusTotal-style 2-tier `content_sha256` / `text_sha256` dedup, auto-migration for Day 2 DBs, bulk 3-query `list_records()` (removed N+1 queries) |
| Latency & Intake | [`app/sarvam.py`](../app/sarvam.py), [`app/link.py`](../app/link.py), [`app/agent.py`](../app/agent.py) | Keep-alive `httpx.Client` pool, adaptive Document AI polling (`0.5s -> 1.5s`), pure-Python `mutagen` audio duration probe (zero `ffmpeg` needed in Docker), parallel live RDAP + `crt.sh`, cache-aware quota checks |
| Layered Backend | [`app/config.py`](../app/config.py), [`app/schemas.py`](../app/schemas.py), [`app/security.py`](../app/security.py), [`app/stix.py`](../app/stix.py), [`app/service.py`](../app/service.py), [`app/main.py`](../app/main.py) | Typed Pydantic Settings & OpenAPI 3.1 contracts, magic-byte file signature checks, uniform `ErrorResponse` + `X-Request-ID`, secret-redacting JSON logs, `/ready` SQLite probe, `/api/metrics`, `ETag`/`304`, SSE-safe `GZip`, dual-auth Passcode / memory-only BYOK `/api/analyze`, STIX 2.1 `TLP:CLEAR` feed |
| Google-Only Auth & Env-Gated Quotas | [`app/auth.py`](../app/auth.py), [`app/storage.py`](../app/storage.py), [`app/main.py`](../app/main.py) | Google OAuth 2.0 + PKCE (`S256`) with zero local passwords, SHA-256-hashed `HttpOnly` SQLite sessions, saved `simple`/`advanced` view preference, personal masked check history, and optional env-gated abuse limits (`CLUEHUNTER_GUEST_DEVICE_QUOTA=3` per `IP + Device ID` + `HttpOnly` cookie anchor; `CLUEHUNTER_USER_WEEKLY_QUOTA=15` per ISO week UTC; unlimited when env vars are omitted) |
| Dual-Mode Web UI (`tasteskill.dev`) | [`web/index.html`](../web/index.html), [`web/styles.css`](../web/styles.css), [`web/app.js`](../web/app.js), [`web/theme.js`](../web/theme.js), [`web/fonts.css`](../web/fonts.css) | **Simple View:** one box for text, screenshot or recording; the answer replaces it with a red, amber or green verdict, what to do, the exact words that gave it away, the link check, and warnings in 10 languages. **Advanced View:** named campaigns beside a Cytoscape `3.30.4` graph that opens one campaign at a time, live hunt, link checker, STIX 2.1 feed and accuracy results. Bundled Anek typeface for nine Indian scripts, light by default with a dark toggle, strict `script-src 'self'` CSP, zero `innerHTML`. Checked in a real browser on 108 screens (12 size and theme combinations): no overflow, text under 14px, control under 44px or low contrast |
| Hybrid Sandboxed Link Analysis | [`app/link_sandbox.py`](../app/link_sandbox.py), [`app/sandbox_worker.py`](../app/sandbox_worker.py), [`app/storage.py`](../app/storage.py) | Auto-runs on new uploads (`POST /api/analyze`) and lazily backfills unanalyzed old links (`POST /api/messages/{id}/analyze-links`), cached in SQLite (`link_analyses`). Passive sandbox + Sarvam-105B AI by default (static deception checks, RDAP age, `crt.sh`, passive `urlscan.io` search, deterministic risk floor blocking prompt-injection downgrades); opt-in `CLUEHUNTER_ACTIVE_SANDBOX=1` runs `python -I -m app.sandbox_worker` with stripped env, Linux `RLIMIT`s, DNS-pinned anti-SSRF, no JS/cookies/APK download, and optional `CLUEHUNTER_SANDBOX_PROXY` |
| Standard Docker | [`Dockerfile`](../Dockerfile), [`.dockerignore`](../.dockerignore), [`docker-compose.yml`](../docker-compose.yml) | `155 MB` `python:3.12-slim` image, ~`45 MiB` live RAM, non-root `appuser` (`uid=999`), `data/answer_key.json` & `.env` physically excluded, live container E2E checks passing |
| Automated Tests | [`tests/test_stage1_day3.py`](../tests/test_stage1_day3.py), [`tests/test_api.py`](../tests/test_api.py), [`tests/test_backend_hardening.py`](../tests/test_backend_hardening.py), [`tests/test_auth_and_quotas.py`](../tests/test_auth_and_quotas.py), [`tests/test_link_sandbox.py`](../tests/test_link_sandbox.py), [`tests/test_audit_fixes.py`](../tests/test_audit_fixes.py), [`tests/test_web_ui.py`](../tests/test_web_ui.py), [`tests/test_security_hardening.py`](../tests/test_security_hardening.py) | **254/254 tests passing** after the security test, **417/417** by the end of the day (with `tests/conftest.py` isolating unit tests from local `.env` auth/quota vars) |

---

## Full 40-Sample Live Evaluation (`data/eval_summary.json`)

Ran all 40 samples (`22` text, `12` PNG screenshots via live Document AI, `6` WAV audio clips via live Saaras v4, and all `40` cue extractions via live `sarvam-105b`) using [`eval/benchmark.py`](../eval/benchmark.py) and scored against held-out `data/answer_key.json`:

| Method | Precision | Recall | F1 | TP / FP / FN |
|---|---:|---:|---:|---:|
| Exact-Indicator Baseline | `0.9891` | `0.7712` | `0.8667` | `91 / 1 / 27` |
| **ClueHunter (Full Rules)** | **`1.0000`** | **`0.8475`** | **`0.9174`** | **`100 / 0 / 18`** |

- **Delta over baseline:** `+0.0109` Precision, `+0.0763` Recall, `+0.0507` F1.
- **Per-campaign recall:** Campaign C (shared TLS cert + script) `1.00` vs baseline `0.00`; Campaign D (48h registrar + script) `1.00` vs baseline `0.00`; Campaign E (electricity) `1.00`; Campaign A (fake KYC) `0.8571` (`S-018` missed); Campaign B (digital arrest) `0.6667` (`S-023` missed).
- **Trap checks (`4/4 PASS`):** URL shortener `S-009`/`S-033` ignored (baseline falsely linked them), all 6 legitimate alerts unlinked, common registrar `>48h` (`S-034`) ignored, prompt injection (`S-010`) still linked into `CH-001`.
- **Honest published misses (`S-018`, `S-023`):** Both are Bulbul `shubh` synthetic clips where Saaras v4 drifted on long consecutive zeros (`+91000000000000014`). Kept un-patched so real ASR failure modes remain visible.
- **Pre-computed demo artifacts committed:** [`data/demo_records.json`](../data/demo_records.json) (40 records with SHA-256 hashes), [`data/demo_hunts.json`](../data/demo_hunts.json) (4 live hero hunts running in `1.95s–3.29s` each), [`data/demo_warnings.json`](../data/demo_warnings.json) (`CH-001` pre-translated live across all 10 Indian languages in `1.24s–2.50s` each), and [`data/eval_summary.json`](../data/eval_summary.json). Public visitors explore the entire demo at `₹0` Sarvam spend.

---

## Measured Compression, Codec & Latency Benchmarks (`data/benchmark_summary.json`)

### 1. Document AI Image Compression Curve (`S-001` Hindi & `S-015` Tamil)

| Sample | Profile | Dimensions | Size | Latency | Indicator Recall vs PNG | Text Similarity |
|---|---|---|---:|---:|---:|---:|
| `S-001` (`hi-IN`) | `original_png` | `720x920` | `89.0 KB` (`100%`) | cached | `1.00` | `1.000` |
| `S-001` (`hi-IN`) | `1080px_q82_jpg` | `720x920` | `58.3 KB` (`65.5%`) | `1.99s` | `1.00` | `1.000` |
| `S-001` (`hi-IN`) | `720px_q65_jpg` | `720x920` | `43.7 KB` (`49.1%`) | `1.53s` | `1.00` | `1.000` |
| `S-001` (`hi-IN`) | `500px_q40_jpg` | `500x639` | `19.6 KB` (`22.0%`) | `1.53s` | `1.00` | `1.000` |
| `S-001` (`hi-IN`) | `360px_q20_jpg` | `360x460` | `7.9 KB` (`8.8%`) | `1.51s` | **`0.75`** (`/sbi` -> `/shi`) | `0.974` |
| `S-015` (`ta-IN`) | `1080px_q82_jpg` | `760x728` | `49.1 KB` (`59.9%`) | `1.53s` | `1.00` | `1.000` |
| `S-015` (`ta-IN`) | `720px_q65_jpg` | `720x690` | `35.5 KB` (`43.3%`) | `1.52s` | `1.00` | `1.000` |
| `S-015` (`ta-IN`) | `500px_q40_jpg` | `500x479` | `16.2 KB` (`19.8%`) | `1.51s` | `1.00` | `0.977` |
| `S-015` (`ta-IN`) | `360px_q20_jpg` | `360x345` | `6.7 KB` (`8.2%`) | `1.49s` | **`0.75`** (phone dropped) | `0.932` |

Because OCR holds `1.00` recall down to `500px Q40` and degrades cleanly at `360px Q20`, the web uploader caps client-side `<canvas>` compression at `max 1080px, JPEG Q82` (for images `> 300 KB`) and displays a low-clarity OCR warning whenever an image is `< 360px` wide.

### 2. Saaras v4 Audio Codec Curve (`S-032`, 20.2s Hindi Call)

| Codec | File Size | `% of WAV` | `mutagen` Duration | Saaras Latency | `+910000000051` Extracted |
|---|---:|---:|---:|---:|---|
| `wav_pcm_16khz` | `632.0 KB` | `100.0%` | `20.22s` | cached | Yes |
| `mp3_32kbps` | `79.5 KB` | `12.6%` | `20.30s` | `0.31s` | Yes |
| `ogg_opus_24kbps` | `56.2 KB` | `8.9%` | `20.22s` | `0.26s` | Yes |

### 3. `sarvam-105b` `reasoning_effort="none"` vs `"low"` (5 Diverse Samples, Uncached Live)

| Sample | `"none"` Latency | `"none"` Output Tokens | `"low"` Latency | `"low"` Output Tokens (`reasoning_tokens`) | Grounded JSON |
|---|---:|---:|---:|---:|---|
| `S-001` (`hi-IN`) | `0.34s` | `203` | `5.78s` | `3,397` (`3,125`) | Both 100% |
| `S-010` (`hi-IN` injection) | `0.31s` | `152` | `5.55s` | `2,582` (`2,482`) | Both 100% |
| `S-015` (`ta-IN`) | `0.30s` | `164` | `6.80s` | `3,636` (`3,529`) | Both 100% |
| `S-024` (`en-IN`) | `0.28s` | `139` | `3.01s` | `1,743` (`1,607`) | Both 100% |
| `S-038` (`te-IN` legit alert) | `0.17s` | `65` | `4.27s` | `2,374` (`2,259`) | Both 100% (`none` had fewer false cues: 1 vs 3) |
| **Average** | **`0.28s`** | **`145`** | **`5.08s`** | **`2,746` (`2,600`)** | **18x faster, 95% fewer output tokens** |

Live uploads on `POST /api/analyze` therefore run cue extraction at `reasoning_effort="none"`, keeping uncached screenshot ingestion around `~1.8s` and audio ingestion under `~0.7s`.

**Changed later on 27 Dec:** Without reasoning, the model called everyday bank alerts and one-time codes scams. Messages are now read at `"low"`, which takes about 4 seconds. If the thinking uses up the whole answer, the second try runs without it.

---

## Bugs Caught & Fixed During Day 3 Audits

1. **Legacy SQLite index creation failed before migration:** `_SCHEMA_SQL` in `app/storage.py` created indexes on `content_sha256`/`text_sha256` before `ALTER TABLE` added those columns on Day 2 databases. Moved index creation strictly after column migrations and verified with a legacy-schema unit test.
2. **SQLite N+1 query bottleneck:** `ClueStore.list_records()` previously opened `N+1` connections (41 connections for 40 records), and `/api/graph` opened another `N` connections for metadata. Replaced with 3-query bulk loading (`list_records()`) and 1-query `list_record_metas()`.
3. **Synthetic phone leak when `CLUEHUNTER_TEST_MODE=0`:** Public masking in `app/service.py` now always masks both real Indian numbers and synthetic `+91 00000 00XXX` numbers regardless of extraction mode.
4. **Import-time DB side effect:** Replaced eager `app = create_app()` with PEP-562 lazy `__getattr__("app")` so running `pytest` never creates a stray `cluehunter.db` in the repo root while `uvicorn app.main:app` starts normally.
5. **Quota charging on disk-cached Bulbul/Translate hits & SSE gzip buffering:** Added `has_cached_translation()` / `has_cached_speech()` so `₹0` cache hits do not consume daily server quota, and bypassed `GZipMiddleware` on `/api/hunt/stream` so SSE steps flush immediately.
6. **Disguised file uploads:** Added pure-Python magic-byte signature validation (`validate_magic_bytes`) rejecting renamed HTML/ELF/EXE uploads with `400 INVALID_FILE_SIGNATURE` before disk write or Sarvam API calls.

---

## Security Test (OWASP Top 10:2025)

Every endpoint was attacked on throwaway local copies with their own databases and a hostile stand-in for the Sarvam API that repeats everything it is shown. Each fix has a test in [`tests/test_security_hardening.py`](../tests/test_security_hardening.py), and each attack was repeated afterwards.

### Found and fixed

| Category | Problem | Fix |
|---|---|---|
| A01 Access control | The Hunt Agent saw every message, so a stranger's hunt could return another person's full link path and UPI ID | It gets stand-ins (`hidden1`) for details the viewer may not read; equal values get equal stand-ins, so linking still works |
| A01 Access control | Names the AI extracted from a private message were shown to strangers | Removed from the redacted view |
| A01 Access control | Another website could submit checks through a browser logged in with Basic Auth | Cross-site requests are refused using `Sec-Fetch-Site` and `Origin` |
| A06 Insecure design | A scam link after four harmless ones, or one with lookalike letters, was never checked, and the verdict could still be green | Riskiest links first, `unchecked_link_count`, and amber when any link was not checked |
| A06 Insecure design | 60 slow submissions at once made everyone else wait 17 s for the graph | Slow routes share 24 of the 40 worker threads: 0.04 s |
| A06 Insecure design | 300 open live hunts kept page loads at about 6 s | The stream pauses without holding a thread: about 0.1 s once they have started |
| A06 Insecure design | One message stuffed with thousands of links slowed graph linking for everyone | 30 indicators per type, and very large groups link to a few hub messages |
| A06 Insecure design | A scam link inside `google.com/url?q=...` got "low risk", and with page opening on, a scam page that sent the checker to the real bank did too (found after the main test) | The result is about the last stop that is not a shortener or a known genuine site |
| A07 Authentication | Unlimited password and passcode guesses | Ten wrong tries lock the address out for up to five minutes |
| A09 Logging | Failed logins were missing from the application log; plain-text logs skipped secret redaction | Both fixed |
| A10 Exceptional conditions | Odd headers, null bytes, very long paths and broken WAV files returned 500 | Clean 4xx replies |
| A02 Misconfiguration | No body size limit before the upload was stored; private replies had no `no-store`; new databases were readable by other local users | 413 while the body is arriving, `Cache-Control: no-store`, `form-action`, COOP, CORP, HSTS on HTTPS, and mode `0600` |

### Held up

Reading or deleting another person's message, session reuse after logout or expiry, 30 simultaneous requests for 3 free checks, SQL injection, path traversal, script injection in a real browser, and 41 internal addresses against the opt-in link opener. All installed Python packages and the bundled Cytoscape file had no known vulnerability in the OSV database on 27 December.

### Not covered

- The live Sarvam API, real Google sign-in and a public deployment. A09 alerting does not exist yet, and A08 build and release steps were not reviewed.
- Someone who submits the same or nearly the same text as another person is told that it was sent before (**Seen before**, added on purpose after this test). They see a count and never who, and no date when it was only one other person. The sender of a one-off message could still use this to learn that it was reported.
- A fake sender address can only be spotted by what it says. SPF, DKIM and DMARC results are not checked, because pasted emails do not carry them.
- A flood of submissions can still delay other people's checks, though not the pages or the graph.
- Dependencies have minimum versions but no lock file.

---

## Added Later on 27 December

These came after the security test above and were not part of it. All but the phone header, a styling fix, have automated tests, and the 40-sample scores did not change.

| Added | What it does | Checked |
|---|---|---|
| Demo data switch (`6bc2d95`) | Advanced View can hide the 40 built-in messages. On by default, remembered per browser | Real browser, phone to desktop sizes |
| Phone header (`1ff2cd1`) | The account, theme and checks-left items no longer overlap | 32 widths from 320 to 1920px |
| Seen before (`b1d605a`) | Says how many other people sent the same or a nearly identical message. Counts only, and never part of the verdict | Real browser as several different people |
| Emails (`b1d605a`) | Warns when a sender uses a known organisation's name from an unrelated address, and lists the links behind buttons | Automated tests |
| Not a message (`b1d605a`, `3f9765c`) | Greetings, recipes, code and photos without text get "Unable to determine" and are not stored | 20 of 20 test texts sorted correctly by the live AI. Photos and recordings only with a stand-in AI |
| Page opener (`136bdd8`) | A separate machine without a database or API keys follows redirects and reads the page | Real app and opener together, in a container limited to 0.1 CPU and 512 MB: 3 to 8 seconds per link |
| Judged by where it leads (`136bdd8`) | Scam links wrapped in `google.com/url?q=...` were called low risk. The last real stop now counts | Automated tests |
| Better detection (`3f9765c`) | Clear scams turn red without a link or a known campaign, and the page's text, forms and name count | 24 messages set aside while tuning, each checked twice: scams red 22 of 24 times (before: 4), genuine ones without a warning 24 of 24 (before: 14) |
| Cloudflare's blocklist (`d11c70f`) | A website Cloudflare blocks as phishing or malware turns red | Blocked 62 of 75 phishing sites that were online, 10 of 21 with Indian-looking names, and 0 of 19 genuine ones |
| Copied scam pages (`d11c70f`) | Says when a page is built like one on another website, and flags pages that report to a Telegram bot | Public research set: 102 of 1,735 phishing pages matched a copy and no genuine page did (PDF viewer pages left out). Telegram: 30 of 3,974 phishing pages, 0 of 4,896 genuine |

**False alarms fixed on the way:** ClueHunter's own website was flagged for its login box, and `zerodha.com` because its own subdomains were counted as other websites.

**Fixed on 28 December:** `/docs` and `/redoc` were blank, because they loaded scripts from another site and the security rules block that. `/docs` now uses a bundled copy of Swagger UI, and `/redoc` is off.

**What these cannot do:** see [Known Limitations](../README.md#-known-limitations--safety). In short, the wording test is small, new Indian scam sites are often missing from Cloudflare's list, only about 30% of phishing pages have enough form fields to compare, and pages built by JavaScript stay unread.

---

## Sarvam Product Feedback Notes (Ready for Day 4 Form)

1. **`sarvam-105b` reasoning budget:** At `reasoning_effort="low"`, structured JSON extraction spends ~95% of completion tokens on `reasoning_tokens` (`2,600` of `2,746` avg), slowing responses from `0.28s` to `5.08s` and risking truncation unless `max_tokens >= 4096` or `reasoning_effort="none"` is documented clearly for JSON/tool-calling workloads.
2. **Document AI `/results` block confidence:** `/results` returns `image_width`, `image_height`, `partial`, and `warnings`, but does not currently expose per-block numeric OCR confidence scores. Adding block confidence would help downstream apps flag blurry uploads directly.
3. **Odia language code mismatch:** REST endpoints (`Document AI`, `Saaras v4`, `Translate`, `Bulbul v3`) expect `od-IN` while streaming APIs document `or-IN`.
4. **Saaras v4 repeated-digit ASR drift:** Clean on `priya` TTS voices (3/3), but drifted on consecutive zeros in `shubh` voice clips (3/3).

---

## Going Live

The site went live on 27 December at **https://cluehunter.harshit.wiki/**. It runs the standard `Dockerfile` on Dokploy with a volume at `/var/lib/cluehunter`, so messages and accounts survive a redeploy. The page opener is a separate service with its own Render Blueprint ([`render.yaml`](../render.yaml)). Steps for both are in the README: [Dokploy](../README.md#host-it-on-dokploy) and [Render](../README.md#run-the-page-opener-on-render).

Still to do: open the site on a phone over mobile data in a private window and go through the guided `S-001` hunt, the `S-010` prompt injection, the spoken warnings, and sending the same screenshot twice.
