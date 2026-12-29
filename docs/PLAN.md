# ClueHunter: Build Plan

**One scam message in. The whole campaign out.**

ClueHunter is an AI agent that takes a scam text, screenshot or call recording in an Indian language and uses public sources to uncover the campaign behind it, with evidence for every link.

| | |
|---|---|
| Event | Sarvam Year-End Hackathon, 25–30 December 2026 |
| Track | Open Initiative |
| Submissions close | 30 December (no cutoff time published, so submit in the morning) |
| Feature freeze | 29 December, 8 pm IST |

---

## 1. Goal

**The one thing to prove:** given 40 mixed messages, ClueHunter groups the ones that belong to the same operation and shows why.

It is done when:

- [x] A Hindi screenshot, a short audio clip and a text message all go through the same pipeline
- [x] The planted campaigns are found, and precision and recall are measured against an answer key
- [x] Every link between two messages can be clicked to see its evidence
- [x] A message containing a prompt injection fails to change the agent's behaviour
- [ ] A live URL works on someone else's phone *(live at https://cluehunter.harshit.wiki/; still to be tried on another person's phone)*

## 2. Scope

**ClueHunter tracks campaigns, not people.** Phone numbers can be spoofed and UPI accounts can belong to mules or victims, so an identifier is evidence about a campaign, never proof of who runs it.

| In scope | Out of scope |
|---|---|
| Messages people submit | Names or addresses of number or domain owners |
| Domain registration dates and registrar | Caller-ID lookups |
| Certificate transparency logs | Social media profiles |
| Public phishing and malware blocklists | Leaked databases |
| Official scam advisories | Predicting who might become a scammer |

**Lookups are passive by default.** ClueHunter never contacts a scammer, probes their server or runs an APK. *(Changed on 27 Dec: a server owner can turn on a page opener. It reads the page a link leads to without running its code, best on a separate machine that has no database and no API keys.)*

Not being built during the 5-day hackathon: local email/password accounts, native mobile app, WhatsApp bot, real-time call monitoring, model training. *(The hackathon ships a public, mobile-friendly dual-mode **Simple & Advanced web app** with **Google-only OAuth 2.0 + PKCE** sign-in and optional env-gated guest/weekly quotas; native mobile and Rust Rune desktop builds are planned post-hackathon in [`docs/FUTURE_ROADMAP.md`](FUTURE_ROADMAP.md).)*

## 3. How it works

```
 text / screenshot / audio
            |
   1. INTAKE      Sarvam Document AI (images), Saaras (audio)
            |
   2. EXTRACT     regex for hard indicators, Sarvam-105B for tactics
            |
   3. HUNT        agent picks the next lookup, 8 steps max
            |
   4. LINK        plain code applies fixed rules, no AI decision
            |
   5. REPORT      graph, evidence, confidence, translated warnings
```

**Key design choice:** the model suggests what to check. Code decides what is linked. If the model decides links, it will invent them.

### Stack

| Part | Choice | Why |
|---|---|---|
| Backend | Python, FastAPI, Pydantic | Fast to write, validates model output |
| Storage | SQLite | One file, no setup |
| Frontend | One HTML page with Cytoscape.js | The graph is the demo, so skip the framework |
| Hosting | Standard Docker (`Dockerfile`), live on Dokploy. Page opener on Render | Runs anywhere via `docker build` / `docker run` (no vendor lock-in) |

### Sarvam products

| Product | Used for | Watch out for |
|---|---|---|
| Document AI, Parse (`POST /doc-ai/v1/job/parse`) | Reading screenshots | Runs as a job, so poll for the result |
| Saaras (`saaras:v4`) | Transcribing calls | REST takes 30 seconds of audio at most, so keep clips shorter |
| Sarvam Prism (`sarvam-prism`) | How likely a message or website is to be a scam | Returns a probability, not text. Reads 32,768 tokens at most, and ignores `criteria` on yes/no questions that have `instructions` |
| Sarvam-105B (`sarvam-105b`) | Tactics, choosing the next lookup, summary | Reasoning tokens count toward `max_tokens`, so set it generously |
| Sarvam Translate | Warnings in other languages | Translate the final text once, not every draft |
| Bulbul (`bulbul:v4-flash`, optional) | Spoken warning | First thing to cut. v4 Pro takes 500 characters at most, and most warnings are longer |

The Sarvam-105B page doesn't document a JSON mode. Ask for JSON, validate it with Pydantic, retry once, then fall back to the regex results.

## 4. Data format

One record per message:

```json
{
  "id": "S-014",
  "source_type": "screenshot",
  "origin": "synthetic",
  "language": "hi-IN",
  "text": "...",
  "indicators": [
    {"type": "upi", "value": "kyc.help@fakebank", "method": "regex"},
    {"type": "domain", "value": "kyc-update.example", "method": "regex"}
  ],
  "cues": [
    {"type": "urgency", "quote": "exact words from the message"},
    {"type": "impersonation", "target": "bank", "quote": "exact words"}
  ]
}
```

- **Indicator types:** `phone`, `upi`, `domain`, `url`, `apk_link`
- **Cue types:** `urgency`, `threat`, `impersonation`, `secrecy`, `payment_request`, `remote_access`, `reward`
- **Rule:** every cue must quote words that appear in the message. If the quote isn't in the text, drop the cue.

## 5. Linking rules

| Strength | Evidence | Effect |
|---|---|---|
| Strong | Same UPI ID, phone number, email address or domain | Links two messages alone, but a group with no warning sign in any message is not a campaign |
| Medium | Domains share a certificate, share a registrar and were registered within 48 hours, or the links open pages built the same way | Needs a second medium signal or a script match |
| Weak | Same script: matching cues in a similar order | Never links by itself |
| Ignored | URL shorteners, shared hosting, common registrars alone | No effect |

Linked messages form a campaign with a neutral ID such as `CH-003`.

**Confidence**

- **High:** most messages in the campaign are joined by strong evidence
- **Medium:** joined by a mix of strong and medium evidence
- **Low:** joined by medium evidence only. Show it as "possible"

## 6. The agent

Each turn, the model sees the current evidence and returns one action as JSON:

```json
{"hypothesis": "S-014 and S-021 share infrastructure",
 "action": "cert_lookup",
 "argument": "kyc-update.example",
 "reason": "Both domains imitate the same bank"}
```

| Action | Does |
|---|---|
| `find_shared_indicator` | Finds other messages with the same indicator |
| `find_similar_script` | Finds messages with matching cues |
| `rdap_lookup` | Gets domain registration date and registrar |
| `cert_lookup` | Searches certificate transparency logs |
| `feed_check` | Asks Cloudflare's security DNS whether it blocks the site as phishing or malware |
| `finish` | Ends the hunt with a summary |

**Limits:** 8 steps, no repeated actions, 10-second timeout per lookup, every response cached. Save the full trace, because showing the hunt step by step is the best part of the demo.

## 7. Test data

40 samples, all labelled `synthetic` or `real`:

| Group | Count | Tests |
|---|---|---|
| Campaign A: fake KYC block | 14 | Shared UPI ID across Hindi, Hinglish and Tamil |
| Campaign B: "digital arrest" | 6 | Changing phone numbers, same domain |
| Campaign C: parcel or customs fee | 4 | Different domains, same certificate |
| Campaign D: part-time job | 3 | Registration timing plus matching script |
| Campaign E: electricity disconnection | 3 | Shared phone number |
| Unrelated single scams | 4 | Should stay unlinked |
| Legitimate bank and delivery messages | 6 | Should not join a campaign |
| **Total** | **40** | |

**Input mix:** 22 text, 12 screenshots, 6 audio clips.

**Traps to include:** two unrelated scams using the same URL shortener, a genuine bank alert with urgent wording, and one message containing a prompt injection.

**Keeping it safe**

- Fake domains use `.example`. Fake UPI IDs use a made-up handle such as `@fakebank`.
- Fake phone numbers must not be real ones. Use an impossible pattern such as `+91 00000 00014` and let the extractor accept it in test mode.
- Fake domains have no public records, so give them saved lookup results marked `"fixture": true`. Show live lookups separately, on a domain you own.
- Record the audio yourself, reading a script. Don't clone anyone's voice.
- Remove names, account numbers and personal numbers from any real spam.

### Scoring

Keep the answer key in `data/answer_key.json`. The app must never read it.

- **Precision:** of the message pairs linked, how many truly belong together
- **Recall:** of the pairs that belong together, how many were linked
- **Baseline:** run the same test with exact indicator matching only, to show what the medium evidence adds

Publish the misses too. A perfect score on data you wrote yourself convinces nobody.

## 8. Security

Scam text is hostile input. Treat it that way.

| Risk | Defence |
|---|---|
| Prompt injection in a message | Message text is passed as marked data, tools are read-only, and code makes the linking decision |
| Agent tricked into looking up something else | Lookup arguments must match an indicator already extracted |
| Hostile web pages | Opened only if the owner turns it on, without running their code, with private addresses blocked |
| Script injection in the web page | Escape all message text and show links as plain text, never clickable |
| Leaked API key | `.env` only, ignored by git before the first commit, never sent to the browser |
| Strangers burning your credits | Public demo runs saved samples. Uploads have size limits, plus per-device, weekly, per-IP and daily limits that must be set before going public |
| One visitor reading another's message | Only the submitter gets the text. The hunt agent sees stand-ins for other people's details |
| Another website using a logged-in browser | Requests sent from other sites are refused |
| Password or passcode guessing | Ten wrong tries lock the address out for up to five minutes, and are logged |
| Floods that freeze the site | Slow AI requests share 24 slots, bodies and links per message are capped |
| Exposing someone innocent | Mask phone numbers and UPI IDs everywhere public |
| Personal data in uploads | State clearly that content is sent to Sarvam's API, and delete uploads after processing |

## 9. Repo layout

The current list of files is in the [README](../README.md#-screenshots--repository-layout).

## 10. Schedule *(Accelerated 26 Dec)*

### 25 December (Day 1): one thing works — DONE
- [x] Create the public repo, with `.gitignore` committed first
- [x] Write a clear README: tagline, scope, setup steps, verified output
- [x] Write 10 synthetic samples, including 2 screenshots
- [x] Turn one screenshot into JSON via live Sarvam Document AI + Sarvam-105B
- [x] Commit, push, and send the first leaderboard update (`72 pts`)

### 26 December (Day 2 — Accelerated: Inputs + Linking + Eval + Agent) — DONE
- [x] Add text and audio (`saaras:v4`) intake + Sarvam Translate + Bulbul v3 TTS (all 5 Sarvam products)
- [x] Expand to 10 Indian languages (`hi`, `ta`, `te`, `bn`, `mr`, `kn`, `ml`, `gu`, `pa`, `od`) + full 40 samples, passive fixtures, and held-out `answer_key.json`
- [x] Complete black-pilled codebase audit, SQLite store, batch ingest, masking/XSS sanitization, and `docs/day1.md` & `docs/day2.md`
- [x] Build passive lookups (`app/lookups.py`: fixtures + live cached RDAP & `crt.sh`), deterministic campaign linking (`app/link.py`), and `eval/score.py` with exact-match baseline
- [x] Build 8-step read-only Hunt Agent (`app/agent.py`) with strict argument allowlist, trace, and prompt-injection defense

### 27 December (Day 3): make it visible & live (Public Web App — detailed spec in [`docs/day3_plan.md`](day3_plan.md)) — BUILT & LIVE
- [x] Stage 1: Add `python-multipart` + `mutagen`, SQLite WAL + 2-tier `SHA-256` dedup, pooled `httpx`, adaptive Doc AI polling, full 40-sample live cache (`data/demo_records.json`, `data/eval_summary.json`), and latency/compression benchmark
- [x] Stage 2: Build layered FastAPI backend (`app/config.py`, `app/schemas.py`, `app/security.py`, `app/stix.py`, `app/service.py`, `app/main.py` — SSE hunt streaming, `/api/check-hash/{sha256}`, passcode/BYOK upload, magic-byte validation, 10-lang warnings + Bulbul audio, `/api/feed/stix.json`, `/ready`, `/api/metrics`, `ETag`/`GZip`) + `tests/test_api.py` + `tests/test_backend_hardening.py`
- [x] Stage 3: Build `web/index.html`, `web/styles.css`, `web/app.js` + vendored `cytoscape.min.js` (guided story bar, mobile-tap evidence list, side-by-side OCR/audio inspector, SSE Hunt Trace player, client-side `<canvas>` JPEG `0.82` compression + SHA-256 pre-check)
- [x] Stage 4: Package standard multi-arch `Dockerfile` + `.dockerignore` + `docker-compose.yml` (`155 MB`, ~`45 MiB` RAM, non-root `appuser`, `14/14` live container checks passing) and put it online at https://cluehunter.harshit.wiki/ with storage that survives a redeploy; *still to do: check on mobile data*
- [x] Stage 5: Add Google-only OAuth 2.0 + PKCE sign-in (`app/auth.py`), env-gated quotas (`CLUEHUNTER_GUEST_DEVICE_QUOTA=3`, `CLUEHUNTER_USER_WEEKLY_QUOTA=15`; unlimited when unset), dual **Simple & Advanced** views following `tasteskill.dev` principles (Light/Dark themes, `100dvh`, zero `#000000`), low-clarity OCR badge, live passive domain lookup box, printable masked 1930 card, write `docs/day3.md`, update `README.md`
- [x] Stage 6: Full audit of front end, back end and database, with fixes for false all-clears, private data exposure, quota bypasses and feed poisoning
- [x] Stage 7: Redesign both views (verdict first on phones, one campaign at a time in the graph, bundled Indic typeface); design notes in [`docs/superpowers/`](superpowers/)
- [x] Stage 8: Attack every endpoint against the OWASP Top 10:2025, fix what was real, and retest (254 tests passing; results in [`docs/day3.md`](day3.md#security-test-owasp-top-102025))
- [x] Stage 9: Demo data switch, phone header fix, "Seen before" counts, email sender checks, and "Unable to determine" for things that are not messages
- [x] Stage 10: Separate page opener on Render, links judged by where they lead, and page content and wording that count towards the result
- [x] Stage 11: Cloudflare's blocklist and pages built from the same scam kit (417 tests passing; results in [`docs/day3.md`](day3.md#added-later-on-27-december))
- [x] Stage 12: Labelled demo data and a Review tab for the threat feed, switched-off and unopened websites no longer green, an optional search for scam posts through Firecrawl, and a second opinion from the Sarvam Prism decision model (558 tests passing; details in [`docs/day4.md`](day4.md))

### 28 December (Day 4): polish, full 40-sample live cache & 1930 report
- [x] Label the demo data in the public threat feed, and add a Review tab where a person approves reported websites before they are published
- [x] Run full 40-sample live extraction pass and bundle pre-computed demo cache so public visitors spend ₹0 in Sarvam credits *(done on Day 3)*
- [x] Add guided 1-click judge demo scenarios, copyable/downloadable masked 1930 evidence report, and mobile UX polish *(done on Day 3)*
- [ ] Submit the Sarvam Product Feedback form (`+10 pts`) with our concrete API findings (reasoning tokens, `od-IN` split, `shubh` vs `priya` ASR digit drift)

### 29 December (Day 5): demo video, QA & freeze
- [ ] Record and edit the 90-second demo video (`+10 pts`)
- [ ] Final private-window mobile & desktop QA pass + README final polish
- [ ] **8 pm IST: feature freeze. Bug fixes only.** (Locks 5-day build streak +15 bonus and `Shipped +50`)

### 30 December: submit
- [ ] Test the live link and video in a private window
- [ ] Submit in the morning

*(Post-hackathon: a consumer **mobile app** for 1-tap screenshot/call ingestion, a native BYOK **Rust Rune** desktop app, and the multi-tenant enterprise workbench are planned in [`docs/FUTURE_ROADMAP.md`](FUTURE_ROADMAP.md).)*

### If you fall behind
**Cut in this order:** Bulbul, audio, live lookups, extra languages.

**Never cut:** linking, evidence, the test score.

**Emergency version, if linking isn't working by the night of the 27th:** text and screenshots only, strong evidence only, a static graph. It's still a complete project.

## 11. Scoring points

The leaderboard is 10% of the final score, and judges' review is 90%. Build for the judges and collect the easy points on the way.

- [ ] Commit every day to the public repo
- [x] Use several Sarvam products, visibly, in the code
- [x] Send the first update early, because it breaks ties
- [ ] Submit the product feedback form (+10, counted once)
- [ ] Post progress tagging @SarvamAI and @SarvamForDevs with #SarvamYearEndHackathon
- [ ] Provide a live link, demo and README, and support several languages

Keep a list of every Sarvam bug or awkward error you hit. That becomes your feedback form.

## 12. Demo script (90 seconds)

| Time | Show |
|---|---|
| 0–10s | "Everyone in India gets these. Everyone deletes them. Nobody connects them." |
| 10–25s | Drop in one Hindi screenshot and watch the clues appear |
| 25–45s | The agent hunts, step by step |
| 45–60s | 14 messages collapse into one campaign. Click a link to see its evidence |
| 60–72s | A scam message tries to hijack the agent and fails |
| 72–82s | The test score, including what it missed |
| 82–90s | Tagline and live link |

Say on screen that the demo data is synthetic.

## 13. Risks

| Risk | Plan |
|---|---|
| ₹100 signup credit runs out | Cache everything, develop on 5 samples, run all 40 only when needed, and ask on Discord about hackathon credits |
| Certificate search is slow or down | Cached results and a timeout. The hunt continues without it |
| Model returns broken JSON | Validate, retry once, fall back to regex |
| Screenshot text is misread | Show the extracted text next to the image so errors are visible |
| Everything merges into one campaign | Check the ignored list, then require stronger evidence |
| New idea on the 29th | No |

## 14. Questions judges will ask

**"Isn't this just a scam checker?"**
A checker says whether one message is bad. ClueHunter finds the other messages from the same operation.

**"Couldn't this expose an innocent person?"**
It never names anyone. Identifiers are masked, campaigns get neutral IDs, and the suggested next step is reporting to 1930 or cybercrime.gov.in.

**"Why does it need Sarvam?"**
The evidence is in Hindi, Tamil and Hinglish, inside screenshots and phone calls. Without Indian-language speech and document reading, there is nothing to hunt.

**"Your data is synthetic. Does it work on real scams?"**
Not proven yet. The synthetic set gives a known answer key to measure against. Testing on consented, real reports is the next step.

## 15. Confirm on Discord

- [ ] Exact submission time and format
- [ ] Whether participants get extra API credits
- [ ] Whether a demo video is required, and its maximum length

---

**Sources checked 25 December 2026:** [hackathon page](https://www.sarvam.ai/year-end-hackathon), [Sarvam-105B](https://docs.sarvam.ai/api/getting-started/models/sarvam-105b.md), [Speech to Text](https://docs.sarvam.ai/api/api-guides-tutorials/speech-to-text/overview), [Document AI](https://docs.sarvam.ai/api/api-guides-tutorials/document-intelligence/overview.md), [Document AI pricing](https://docs.sarvam.ai/doc-ai/resources/pricing.md)
