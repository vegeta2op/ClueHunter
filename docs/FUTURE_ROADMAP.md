# ClueHunter: Future & Enterprise Roadmap

This document outlines how ClueHunter evolves **after the Sarvam Year-End Hackathon (25–30 December 2026)** across three clear user surfaces—while the hackathon ships a **public, mobile-friendly web app** so anyone can try it immediately:

1. **Consumer Mobile App (Android & iOS):** 1-tap share-sheet ingestion, instant campaign lookup, and 10-language family warnings for everyday Indian citizens.
2. **Native BYOK Desktop App (Rust Rune):** local-first investigation app where researchers, journalists, and cyber volunteers bring their own `SARVAM_API_KEY`.
3. **Enterprise Fraud-Ops Workbench:** multi-tenant isolation, RBAC, and passive feeds for banks, UPI PSPs, telecom risk teams, and state cyber cells (1930 / I4C).

> **Scope boundary:** Nothing in this document is claimed as shipped in the hackathon build. The 5-day hackathon scope remains strictly defined in [`docs/PLAN.md`](PLAN.md) (no local password accounts, multi-tenant auth, or live customer integrations before the 29 December 8 pm IST freeze).

## Why Move Beyond a Single-Instance Demo

Fraud operations in India run across languages, channels, and institutions: the same fake-KYC or digital-arrest campaign hits customers of multiple banks in Hindi, Tamil, Telugu, and Hinglish within hours. A single-page demo proves the core extraction, hunt loop, and deterministic linking engine, whereas enterprise fraud-ops teams need tenant isolation, role-based access, analyst triage controls, auditability, and automated reporting.

## 1. Multi-Tenant Architecture (`tenant_id` Isolation)

Real institutional adopters (banks, NBFCs, PSPs, cyber cells) cannot commingle customer-submitted scam screenshots or call recordings.

- **Strict tenant partitioning:** Every core table (`messages`, `indicators`, `cues`, `campaigns`, `hunt_traces`, `lookup_cache`, `audit_logs`) is scoped by `tenant_id` and enforced at the database layer via PostgreSQL Row-Level Security (RLS), paired with tenant-prefixed encrypted object storage for temporary media.
- **Per-tenant configuration:** Each tenant manages its own official brand allowlist (legitimate bank domains, official toll-free numbers, approved SMS sender headers), custom linking thresholds, retention windows, Sarvam API budget caps, and warning templates.
- **Opt-in federated campaign intelligence (privacy-preserving):** Raw victim messages, screenshots, and audio never leave the originating tenant boundary. Tenants can optionally publish *anonymized campaign signatures* (normalized phishing domains, TLS certificate fingerprints, salted hashes of mule UPI IDs/phones, tactic sequences) to a shared consortium index so Bank B is warned when a campaign first observed at Bank A begins rotating onto Bank B's brand.

## 2. Enterprise Analyst UI (Fraud-Ops Workbench)

Evolving the Day-5 single-file Cytoscape.js graph (`web/index.html`) into a full investigation console:

- **Triage & Case Queue:** Incoming reports organized by status (`New`, `Investigating`, `Confirmed Campaign`, `Escalated`, `False Positive`), severity, confidence (`High`, `Medium`, `Low`), and primary language.
- **Multi-Modal Evidence Workspace:** Synchronized side-by-side inspection of the original screenshot or audio waveform, Sarvam Document AI / Saaras transcript, verbatim cue highlights in the original Indian script, and click-to-inspect edge provenance.
- **Campaign Timeline & Pivot View:** Chronological view showing when an operation rotates phone numbers, registers lookalike domains within 48 hours, swaps mule UPI handles, or expands into new regional languages.
- **Graph Filtering & Search:** Filter large campaign graphs by date range, language, indicator type (`upi`, `phone`, `domain`, `apk_link`), confidence tier, or tenant workspace; pin/collapse clusters and export subgraphs.
- **Actionable Exports:**
  - Structured threat-intel bundles (**JSON / STIX 2.1**) for SIEM/SOAR and takedown partners.
  - Print/PDF case dossiers with masked evidence tables ready for **1930 / cybercrime.gov.in / RBI / CERT-In** escalation.
  - Multi-language customer warning cards (powered by **Sarvam Translate** + optional **Bulbul TTS** audio clips) across 10+ Indian languages for fraud awareness teams.

## 3. User Controls, Governance & RBAC

Scam reports contain sensitive victim and mule data, so enterprise controls focus on least privilege and human oversight:

- **Role-Based Access Control (RBAC):**
  - `Viewer` — read-only access to masked campaigns, graphs, and translated warnings.
  - `Analyst` — submit/triage messages, run passive hunts, approve or dismiss `Low`-confidence ("possible") medium-signal links, export masked advisories.
  - `Lead Investigator` — unmask full phone numbers / UPI handles with a mandatory justification code (every unmask event is written to an append-only audit log), merge/split cases, and approve external escalations.
  - `Tenant Admin` — manage SSO/OIDC (SAML 2.0 / OAuth2), API keys, brand allowlists, data retention TTLs, and Sarvam API quota limits.
  - `Auditor` — read-only access to immutable audit logs, agent hunt traces, and linking rule versions.
- **Human-in-the-Loop Rule Controls:**
  - Deterministic linking stays the core guarantee (the LLM still never invents links), while analysts gain versioned controls to tune medium-signal rules, manage URL-shortener/shared-hosting ignore lists, and add institution-specific benign-alert filters.
- **Privacy & Compliance Controls:**
  - Configurable auto-purge of raw screenshots and call recordings immediately after extraction (or on a short compliance TTL).
  - Explicit consent notice before sending media to external inference APIs, plus support for dedicated/VPC-hosted Sarvam deployments where regulated banks require strict data residency.

## 4. Production Platform & Passive Integrations

| Layer | Hackathon MVP (`docs/PLAN.md`) | Enterprise Target |
|---|---|---|
| **Storage** | Single SQLite file + local `.cache/sarvam/` | PostgreSQL (RLS + `pgvector`) + Redis cache + encrypted object store |
| **Execution** | Synchronous FastAPI + CLI | Async worker queue for high-volume Document AI / Saaras batch jobs |
| **Passive Lookups** | Cached RDAP + CT logs + Cloudflare's blocklist + optional search for scam posts (Firecrawl) | Continuous passive watchers for RDAP, CT logs, CERT-In, Chakshu, OpenPhish/PhishTank |
| **Ingestion** | Preloaded samples + passcode-gated upload | Customer-support webhooks (Zendesk/Freshdesk), fraud-desk Slack/Teams intake, consented WhatsApp Business reporting |
| **Observability** | Saved JSON hunt traces | OpenTelemetry tracing, per-tenant Sarvam token/cost metering, precision/recall drift dashboards on verified analyst feedback |

All integrations preserve ClueHunter's non-negotiable safety boundary: **passive lookups by default** (scam pages are opened only by an isolated opener that runs no page code; never probe servers or run APKs) and **campaigns, not individuals** (identifiers remain campaign evidence, never attribution of a person).

## 5. Native BYOK Desktop Builds (Rune)

In addition to a hosted web app, ClueHunter is well-suited to a **Bring-Your-Own-Key (BYOK) native desktop build** powered by **Rune** (Anomaly's Rust GPU-rendered UI framework built on `wgpu`, `Taffy`, `AccessKit`, and `Parley`/`HarfRust`) so individual researchers, journalists, and small cyber-helpdesk teams can run investigations completely locally without hosting infrastructure or sharing API keys.

### Why Rune Fits ClueHunter
- **Zero browser/Electron bloat:** Compiles to a lightweight native binary for Linux, macOS, and Windows without shipping Chromium.
- **Native Indic script shaping on GPU:** Rune renders text via `Parley` + `HarfRust`, giving crisp shaping for Devanagari, Tamil, Telugu, Bengali, Kannada, Malayalam, Gujarati, Gurmukhi, and Odia quotes alongside screenshots.
- **Headless visual verification:** Rune apps can run headless to drive inputs, inspect the element tree, and render PNG snapshots—matching ClueHunter's automated test culture.

### Local-First Desktop Architecture

```text
  Rune Desktop UI (Rust / wgpu / Parley+HarfRust)
       |  (HTTP over 127.0.0.1 — never exposed to LAN)
  Local ClueHunter Engine (bundled Python FastAPI sidecar or native Rust client)
       ├── OS Keyring (macOS Keychain / Windows Credential Manager / Linux Secret Service) -> SARVAM_API_KEY
       ├── Local SQLite DB (user's machine only)
       ├── Local SHA-256 disk cache (.cache/sarvam + .cache/lookups)
       └── Outbound HTTPS ONLY to api.sarvam.ai, rdap.org, and crt.sh
```

### Desktop User Flow & Safety Controls
1. **First-run BYOK onboarding:** Prompt user to paste their own `SARVAM_API_KEY` (validated via a lightweight test call, stored strictly in the OS keychain—never plaintext `.env` or uploaded to any third-party backend).
2. **Drag-and-drop local intake:** Drop WhatsApp/SMS screenshots, text files, or `<= 30s` call recordings straight into the window; raw media stays on local disk and is only sent to Sarvam APIs after an explicit consent toggle.
3. **Interactive campaign graph & evidence inspector:** Native pan/zoom graph view, click-to-inspect edge provenance, step-by-step 8-step Hunt Trace replay, 10-language Sarvam Translate warnings, and local Bulbul v3 audio playback.
4. **Offline-first cache & export:** Re-opening past investigations hits local SQLite and SHA-256 caches (zero repeat Sarvam spend); one-click export of masked 1930 / `cybercrime.gov.in` evidence packets.
5. **Release packaging:** Cross-platform installers (`.AppImage`/`.deb` on Linux, `.dmg` on macOS, `.msi` on Windows) built cleanly once the core HTTP API contract (`app/main.py`) freezes.

## 6. Consumer Mobile App (Android & iOS — Everyday User Ingestion)

For normal Indian users, scams arrive directly on the phone (WhatsApp screenshots, SMS alerts, spam call recordings). A browser upload form works for trying the public demo today, whereas a dedicated mobile app removes friction completely for everyday citizens and families.

### Core Mobile Experience
- **1-Tap Share-Sheet Ingestion (Zero Folder Hunting):** Take a screenshot of a suspicious WhatsApp or SMS message → tap Android/iOS **Share → ClueHunter** (or share a short `<= 30s` recorded scam clip) to ingest directly into ClueHunter's API without leaving the messaging app.
- **Instant Campaign Check ("Is This Part of a Known Wave?"):** Immediately shows whether the message matches an active campaign (`CH-001`, …), how many languages/reports it spans, its `High`/`Medium`/`Low` confidence, and click-to-inspect passive evidence—never naming or blaming any individual.
- **1-Tap Family Warning Share (10 Indian Languages + Audio):** Generate a concise warning card via **Sarvam Translate** and an optional spoken voice note via **Bulbul v3** in a parent's or grandparent's preferred Indian language, ready to forward straight to family WhatsApp groups.
- **1-Tap Cybercrime Escalation:** Copy a pre-formatted, masked incident summary (with defanged links and campaign ID) and launch **Call 1930** or **`cybercrime.gov.in`** directly from the campaign card.
- **Privacy & Trust Controls Built In:**
  - Explicit consent prompt before any screenshot or audio leaves the phone for Sarvam OCR/ASR.
  - On-device crop/redact step (optional quick blur for personal account numbers or victim names before upload).
  - Immediate media deletion after extraction (raw screenshots/audio are never published publicly).
  - Supports both a rate-limited **free public backend** and a **BYOK `SARVAM_API_KEY` mode** (stored in Android Keystore / iOS Keychain) for power users.

### Implementation Path
- **Phase A (Hackathon — 27 Dec):** Responsive mobile-friendly public **Web App** (`web/index.html`) so anyone can open the live URL on their phone over mobile data and try ClueHunter right away.
- **Phase B (Post-Hackathon Mobile Build):** Shared **Rust Rune** mobile target (Rune targets iOS and Android alongside desktop with GPU-accelerated `Parley`/`HarfRust` Indic text rendering) paired with native Android `ACTION_SEND` Intent / iOS Share Extension bridges talking to the exact same ClueHunter JSON API (`app/main.py`).

## 7. Ecosystem Threat-Intel Sharing (Google, Microsoft, Telecoms & Messaging Apps)

Uncovering a campaign only helps at population scale when its verified indicators flow into the spam filters, browsers, and telecom networks that everyday users already rely on. ClueHunter's deterministic, evidence-backed campaign model maps directly onto standard industry sharing mechanisms without leaking victim PII or accusing individuals:

- **Standardized Threat-Intel Feeds (`STIX 2.1` / `TAXII 2.1` & `MISP`):**
  - Export verified campaigns (`CH-xxx`) as structured STIX 2.1 bundles (`Campaign`, `Indicator` for phishing domains, `.apk` URLs, and TLS certificate fingerprints, `Attack Pattern` for tactic sequences) tagged with confidence (`High` / `Medium` / `Low`) and TLP sharing levels (`TLP:CLEAR` vs `TLP:AMBER`), consumable by **Google Threat Intelligence**, **Microsoft Sentinel / Defender TI**, bank SOCs, and **CERT-In**.
  - Raw victim screenshots, audio, and unmasked personal PII are never emitted in shared feeds.
- **Upstream Anti-Phishing Clearinghouses (Google Safe Browsing, Microsoft SmartScreen & Registrars):**
  - Submit high-confidence phishing domains and `.apk` URLs to vetted clearinghouses (**APWG eCrime Exchange (eCX)**, **OpenPhish**, **PhishTank**, **VirusTotal**) and **Microsoft Security Intelligence / MISA**, which propagate warnings into **Chrome, Gmail, Android Messages, Google Play Protect, Outlook, and Edge SmartScreen**.
  - Share passive RDAP + TLS certificate cluster evidence (e.g., domains registered within 48 hours on one SAN certificate) with registrars and abuse desks to support bulk takedowns.
- **India-Specific Telecom & Cyber Channels:**
  - **DoT Chakshu (`sancharsaathi.gov.in`) & TRAI DLT Scrubbing:** Share clustered scam SMS templates and spoofed sender headers so telecom operators (Jio, Airtel, Vi, BSNL) can filter templates network-wide.
  - **I4C / 1930 (`cybercrime.gov.in`) & NPCI Fraud Monitoring:** Share neutral campaign clusters and authorized-escalation packages to speed up mule-account flagging.
- **Privacy-Preserving Signals for Messaging Apps:**
  - **Hash-Prefix Lookups (k-anonymity):** Publish SHA-256 hash prefixes of confirmed phishing URLs/domains so messaging clients (like on-device SMS/chat spam filters) check links locally without uploading private message text.
  - **Multilingual Tactic / Script Fingerprints:** Share structural cue signatures (`impersonation(bank) -> urgency -> payment_request -> secrecy`) so spam classifiers flag newly rotated regional variants (Hindi → Tamil → Telugu → Bengali) before new domains appear on blocklists.
- **Anti-Poisoning & Quality Controls:**
  - **Confidence gating:** Only `High`-confidence deterministic links (never LLM guesses, never `Low` "possible" clusters) are eligible for automated blocklist feeds; `Low`-confidence clusters stay advisory/analyst-review only.
  - **Allowlists & TTL expiry:** URL shorteners (`bit.ly`, etc.) and verified official bank/government domains are never exported as block indicators; phone and UPI indicators carry short automatic TTLs because phone numbers get recycled and mule accounts get frozen.

## 8. Clean Handoff From the Hackathon MVP

To avoid over-engineering during the 5-day hackathon while keeping the mobile, Rust Rune desktop, ecosystem-sharing, and enterprise paths clean:
- **Separate policy from storage:** `app/extract.py`, `app/link.py`, `app/agent.py`, `app/lookups.py`, and `app/report.py` operate on plain Pydantic models rather than coupling directly to SQLite or HTTP request objects.
- **Stable JSON API contract:** Building `app/main.py` with clean JSON endpoints (`/api/samples`, `/api/campaigns`, `/api/hunt`, `/api/analyze`, `/api/report`, and an optional read-only `/api/feed/stix.json` export) lets tomorrow's public web UI, a post-hackathon consumer mobile app, a local Rust Rune desktop client, and downstream threat-intel consumers all share the exact same backend without rewriting core logic.
- **Deterministic core:** Keeping linking rules in pure Python (`app/link.py`) means multi-tenant rule versioning, replay audits, confidence-gated STIX feeds, and analyst overrides layer cleanly on top later.
- **Built-in masking & audit traces:** Full agent hunt traces and masked public reporting are already part of the hackathon MVP, forming the exact foundation needed for public mobile warnings, local BYOK exports, and enterprise compliance logs.
