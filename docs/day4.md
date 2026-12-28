# Day 4 Progress Log — 28 December 2026

| Change | Why | Checked |
|---|---|---|
| README, plan and Day 3 log brought up to date, with live links and icons | They still said the site was not online | Every link inside the docs |
| `/docs` works again and `/redoc` is off (`1d3bbcd`) | Both were blank: they loaded scripts from another site, which the security rules block. Swagger UI is now bundled | Real browser, and on the live site |
| Demo data in the [threat feed](../README.md#-public-threat-feed) is labelled | The feed called made-up `.example` websites phishing sites with 85% confidence, and nothing said they were demo data | Automated tests |
| **Review** tab in Advanced View | Real reports stayed out of the feed because nobody reviewed them. Now a named reviewer publishes or rejects each reported website | Automated tests, and every button in a real browser at 320 to 1280px, light and dark, with made-up reports |
| Links to websites that are switched off, or that we could not open, are no longer green | A real scam link came back as "No scam signs found". Its page had not loaded, and the domain record already said the seller had switched the name off | Automated tests, and the same message in a real browser with the live domain record |
| Domain records are asked for a second time | `rdap.org` sometimes hangs, and the website's age and status then went missing without a word | Automated tests, and nine live lookups in a row |
| Optional search for scam posts through Firecrawl ([setup](../README.md#look-for-scam-posts-with-firecrawl)) | People on Truecaller had already asked about that link | Automated tests, and live searches with a self-hosted Firecrawl. It found nothing until SearXNG was added. Then it found Reddit and Quora posts, but not the Truecaller one, which only Firecrawl's cloud found |
| Trustpilot counts as a place where people warn each other, but only a website's own review page | Its reviews call one reported app "totally fake". Its lists of companies quote complaints about others: a "SCAM" review of another company turned up in a search for `namecheap.com` | Automated tests, and real search results for one reported and two genuine websites |

**480 automated tests** pass, and the 40-sample scores did not change.

Scam posts are only looked for on websites up to a year old, or of unknown age. Some posts are questions or even adverts, so the result links to them and lets people judge.

## What the Review tab does not do yet

- Published websites never expire, although many scam websites are gone within days.
- The owner of a wrongly listed website has no contact address to ask for removal.
- Saved results do not pick up new posts until the link rules change.
- Websites on platforms such as Google Forms or Telegram cannot be listed, because the feed names whole websites.
- Two browsers used by one person who is not signed in still count as two people.

## Still to do

- Try the live site on another person's phone over mobile data.
- Send the Sarvam Product Feedback form and record the 90-second video.
- Feature freeze: 29 December, 8 pm IST.
