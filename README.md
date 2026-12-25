# ClueHunter

**One scam message in. The whole campaign out.**

ClueHunter is an AI agent built for the **Sarvam Year-End Hackathon (25–30 December 2026, Open Initiative)**. Given a scam text, screenshot, or call recording in an Indian language, it extracts indicators and social-engineering tactics, passively correlates public infrastructure signals, and maps the underlying campaign with inspectable evidence for every link.

## Scope & Safety

- **Tracks campaigns, not people.** Phone numbers can be spoofed and UPI handles can belong to mules or victims. ClueHunter assigns neutral campaign IDs (`CH-001`, …) and masks identifiers publicly.
- **Passive lookups only.** ClueHunter never visits scam links, probes servers, runs APKs, or contacts suspected scammers.
- **Code decides links, not the LLM.** `sarvam-105b` extracts tactics and proposes the next lookup step, while deterministic Python rules decide whether two messages belong to the same campaign.
- **Synthetic test fixtures.** All sample domains use `.example`, fake UPI handles use `@fakebank` / `@fakepay`, and synthetic test phone numbers use impossible `+91 00000 000xx` ranges.

## Planned Architecture

```text
 text / screenshot / audio
            |
   1. INTAKE      Sarvam Document AI Parse (images), Saaras v4 (audio)
            |
   2. EXTRACT     Regex for hard indicators + Sarvam-105B for quoted tactic cues
            |
   3. HUNT        Read-only agent loop (8 steps max, cached lookups)
            |
   4. LINK        Deterministic rule engine (strong / medium / weak / ignored)
            |
   5. REPORT      Cytoscape.js evidence graph, masked identifiers, Sarvam Translate warnings
```

See [PLAN.md](PLAN.md) for the full architecture, linking rules, dataset design, and daily schedule.

## Quickstart (Day 1: Screenshot to JSON)

Requires Python 3.12+ (recommended via `uv`).

```bash
# 1. Create virtualenv and install dependencies
uv venv --python 3.12
uv pip install -e ".[dev]"

# 2. Configure your Sarvam API key (gitignored)
cp .env.example .env
# Edit .env and set SARVAM_API_KEY=...

# 3. Turn a Hindi scam screenshot into a validated ClueHunter JSON record
.venv/bin/python -m app.extract \
  --image data/samples/S-001.png \
  --id S-001 \
  --language hi-IN \
  --test-mode
```

Add `--regex-only` to run extraction without calling `sarvam-105b` (still uses Sarvam Document AI for images, or skips API calls altogether when passing `--text` / `--sample`). Every Sarvam response is cached locally in `.cache/sarvam/` by content hash so repeated runs do not re-spend API credits.

## Run Tests

```bash
.venv/bin/pytest
```
