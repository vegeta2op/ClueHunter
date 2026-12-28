# Day 4 Progress Log — 28 December 2026

| Change | Why | Checked |
|---|---|---|
| README, plan and Day 3 log brought up to date, with live links and icons | They still said the site was not online | Every link inside the docs |
| `/docs` works again and `/redoc` is off (`1d3bbcd`) | Both were blank: they loaded scripts from another site, which the security rules block. Swagger UI is now bundled | Real browser, and on the live site |
| Demo data in the [threat feed](../README.md#-public-threat-feed) is labelled | The feed called made-up `.example` websites phishing sites with 85% confidence, and nothing said they were demo data | Automated tests |
| **Review** tab in Advanced View | Real reports stayed out of the feed because nobody reviewed them. Now a named reviewer publishes or rejects each reported website | Automated tests, and every button in a real browser at 320 to 1280px, light and dark, with made-up reports |

**431 automated tests** pass, and the 40-sample scores did not change.

## What the Review tab does not do yet

- Published websites never expire, although many scam websites are gone within days.
- The owner of a wrongly listed website has no contact address to ask for removal.
- Websites on platforms such as Google Forms or Telegram cannot be listed, because the feed names whole websites.
- Two browsers used by one person who is not signed in still count as two people.

## Still to do

- Try the live site on another person's phone over mobile data.
- Send the Sarvam Product Feedback form and record the 90-second video.
- Feature freeze: 29 December, 8 pm IST.
