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
| Pushy wording no longer counts against a link to an old website | A genuine invite to Meta's Muse was shown as "This looks suspicious". Its wording had been counted twice, once against the message and once against the link | Automated tests, and the same message in a real browser with the real AI |
| Sarvam Prism, a decision model, judges every new message | Some clear scams, such as "I sent you money by mistake, enter your PIN", were only amber | Automated tests, and the comparison below |
| Young websites are researched: open the page, search the web for the address and for the name on the page, then let Prism judge all of it | Without this, 27 of the 48 genuine websites in our test came out amber or red | Automated tests, the comparison below, and this project's own website. Firecrawl itself was down that evening, so the searches were not tried on the live site |
| The locked-down page opener for self-hosted servers may use 512 MiB instead of 256 | Loading any page needed about 270 MiB on one computer, so every page failed without a word. The live site uses the opener on Render and was not affected | Automated test, and a real page |
| The real website of a bank, office or well-known company is never called a fake of itself | The AI called the real SBI and HDFC login pages phishing, and the result was red. It compared the name "State Bank of India" with the address `onlinesbi` | Automated tests, and 40 real Indian websites with the real AI: 39 came out with no known risk. Federal Bank's website sent us to a bot check instead of its page, so it was amber |
| A company's own link into its app, such as `i.airtel.in`, counts as the company's website | Airtel's links open its app through a link service, so there is no page to read, and the result said "suspicious redirect" | Automated tests, including links that try to abuse this, and the real Airtel messages below |

**558 automated tests** pass, and the 40-sample scores did not change.

### Does the decision model help?

We wrote 84 messages and 94 websites for this test, scams and genuine ones, in English, Hindi, Hinglish, Marathi and Tamil. No website was opened for it: each is a made-up page with a made-up age and search results. Every line uses the real Sarvam models.

| Messages, judged by their wording | Scams: red | amber | green | Genuine: green | amber | red |
|---|---|---|---|---|---|---|
| Without Prism | 35 | 7 | 0 | 34 | 7 | 1 |
| With Prism | 42 | 0 | 0 | 38 | 3 | 1 |

| Websites | Scams: red | amber | green | Genuine: green | amber | red |
|---|---|---|---|---|---|---|
| Without Prism and research | 43 | 2 | 1 | 21 | 23 | 4 |
| With both | 46 | 0 | 0 | 35 | 12 | 1 |

- **What it still gets wrong:** a genuine repair worker or courier who asks for a code at the door looks like a scam to it (red and amber). Five of the twelve amber websites are at most 45 days old, which always gets a warning. Three are older (a hospital, a school and a charity) where Prism was unsure. We keep that warning, because an old website may have been hacked. The red one is a new shop that takes cards on its first page.
- **Tricks:** four of the websites and three of the messages told the AI that they were genuine. All were still caught.
- **Real messages:** we then ran the finished code once on 100 random texts from the public [SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection), without changing anything afterwards. Of 60 genuine texts, 53 came out green, 3 amber and 1 red, and 3 got "can't say" because they were not something to check. Of 40 spam texts, 30 came out red, 7 amber and 3 green. Those 3 were adverts, for lingerie, a cinema and ringtones. The texts are old, in English and mostly not from India, and their links were not opened or looked up.
- **Real Indian messages:** we also used the public [India Spam SMS collection](https://github.com/junioralive/india-spam-sms-classification) and two scam texts quoted by the Times of India. All 18 scams came out red, and so did 8 scams we wrote that include a link to the real bank or company. Of 60 personal texts, none came out red, 1 amber and the rest green or "can't say". All 5 official safety warnings were green. This is where we found the SBI and HDFC mistake.
- **Adverts are the weak spot:** of 60 genuine adverts from Airtel, Vi and shops, 14 came out green, 32 amber and 14 red. Most of their links are years old and no longer open, so we cannot see where they lead. Later we taught the app that Airtel's own links open Airtel's app. Of 40 random Airtel messages from the same collection, 30 then came out green, 3 amber and 7 red. The 16 real scams with fixed labels stayed red, and so did 11 scams we wrote around a real bank or Airtel link.
- **Limits of the test:** we wrote the examples in the two tables ourselves and adjusted the questions and limits while testing, so they look better than real use. The chat model also answers differently from run to run.
- **For the Sarvam feedback form:** Prism ignores `criteria` on a yes/no question that also has `instructions`, although the documentation says it is used. Swapping the two definitions changed nothing. Writing them into `instructions` did.
- **Clef:** Sarvam also offers this decision model. It costs five times as much and raised more false alarms on our first 16 genuine messages (5 against 3).

Scam posts are only looked for on websites up to a year old, or of unknown age. Some posts are questions or even adverts, so the result links to them and lets people judge.

## What the Review tab does not do yet

- Published websites never expire, although many scam websites are gone within days.
- The owner of a wrongly listed website has no contact address to ask for removal.
- Saved results do not pick up new posts until the link rules change.
- Websites on platforms such as Google Forms or Telegram cannot be listed, because the feed names whole websites.
- Two browsers used by one person who is not signed in still count as two people.

## A real scam that came back green

A real "boss needs gift cards" chat was missed on 29 December. We ran the same picture ten times: 7 runs found no warning signs, 1 found weak ones and 2 were red. The causes, and what changed:

| Cause | Change |
|---|---|
| The AI's instructions never mentioned gift cards, a fake boss or a polite opening | They do now, and the AI names the trick from a list of 19 |
| Prism said 56 to 84%, and everything between 10 and 90% was ignored | From 50% the result is never green |
| Document AI described the thumbs-up button in Hindi, so an English chat was labelled Hindi | Its descriptions of icons and photos are left out, unless they hold a number, an address or a website |
| Only websites were looked up online, never the kind of scam | The result links to news about the same trick |

The same picture then came back red in 3 of 3 full runs. On messages we wrote, checked with the finished code and the real models:

| Messages | Scams: red | amber | green | Genuine: green | amber | red |
|---|---|---|---|---|---|---|
| Used while changing the instructions (11 scams, 12 genuine) | 10 | 1 | 0 | 12 | 0 | 0 |
| Kept aside (10 scams, 12 genuine) | 10 | 0 | 0 | 12 | 0 | 0 |
| Written last (5 scams, 10 genuine) | 4 | 1 | 0 | 10 | 0 | 0 |

- **Before the last fixes:** one of the 12 genuine messages kept aside came out amber ("I'm in a conference call, can you please send the client deck to Rahul?"), and one of the last 10 did in one of two runs. We fixed both, so the table looks a little better than a first try.
- **Real personal texts:** 32 random ones from the two public collections above all stayed green.
- **Real adverts:** of 40 from the Indian collection, judged by wording alone, red went from 8 to 4, amber from 12 to 18 and green from 20 to 18. They remain the weak spot.
- **Limits:** we wrote these messages ourselves, the sets are small, and the chat model still answers differently from run to run.

## Showing what happens during a check

A check takes about 10 to 20 seconds, and the page used to show one line of text that changed on a timer. Now it lists the real steps, each with the tool that does it:

1. Reading the picture, recording or message, with the words appearing as soon as they are read.
2. Finding phone numbers, payment IDs and links.
3. Checking the wording for scam tricks.
4. Checking where the links lead, only if there are any.
5. Comparing with known scams and deciding.

- **Nothing is made up:** a step is ticked only when the server says it is finished, and there is no percentage, because nobody knows how long the AI will take. While the AI reads the wording, the page shows the questions it has been told to ask. It does not report on them one by one.
- **Ticks are never green**, so a finished step is not mistaken for "safe".
- **Private:** the browser picks a random number for each check, and only that number opens its progress. Identifiers in the text are masked, and it is all forgotten when the check ends.
- **Afterwards** the result keeps the list under "How we checked this".
- **Limit:** progress is kept in the memory of one server process. With several, checks would still work but the steps could stand still.

## Still to do

- Try the live site on another person's phone over mobile data.
- Send the Sarvam Product Feedback form and record the 90-second video.
- Feature freeze: 29 December, 8 pm IST.
