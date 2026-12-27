# UI revamp design

Date: 2026-12-27. Approved in conversation. Feature freeze: 29 Dec 2026, 8 pm IST.

## Why

The current UI "isn't so perfect". Main audience is taken to be the hackathon judges, with ordinary people on phones
as the users described to them. Measured problems:

- After a check on a 390x844 phone, the verdict starts at 939px and the page does not scroll to it.
- "Linked scam campaign" does not say that the message is a scam.
- The official reporting site is shown as `cybercrime[.]gov[.]in`, like a scam link.
- Advanced View: 105 of 118 visible text items are under 13px, 32 badges, and the largest campaign is a tangle of lines.
- Geist is named in the CSS but never shipped, so every device shows a different heading font.

## Goals

- **Simple View:** one large box to paste or drop anything. The result replaces it: verdict, what to do, the exact
  words that gave it away, matches, then the message itself.
- **Advanced View:** campaigns listed by name beside the graph; one campaign's links at a time; evidence next to it;
  plain labels instead of badges.
- **Look:** one bundled font family that covers Indian scripts; four text sizes, nothing under 13px; 44px controls;
  red, amber and green only for verdicts. Light by default, dark as a toggle.

## Non-goals

No back-end behaviour, API or database changes, except correcting the reporting-site text. No feature removed.
No front-end framework or build step.

## Anti-goals

- An unfinished or failed check must never look safe (amber, never green).
- Private submissions stay private; nothing new is shown to other visitors.
- No invented claims: precision stays labelled as measured on synthetic messages.

## Constraints

Strict CSP (no inline script or style, no external hosts), no `innerHTML`, existing element IDs and tests keep working,
keyboard and screen-reader access, printable 1930 card.

## Approaches considered

1. **Rebuild layout and styles in place, keep the API code (chosen).** Fixes the structural problems, and the tested
   request, privacy and state handling is kept.
2. Restyle only. Quicker, but the verdict stays off-screen on phones and Advanced View stays crowded.
3. Rewrite in a framework. Cleaner code later, but too risky two days before the freeze.

## Left to the builder

Exact colours, spacing, icon choices, copy details, and how the graph lays out one campaign.
