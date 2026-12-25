# Unfold

Email header analyzer that shows you where each finding comes from.

**[Open Unfold](https://unfold-email.vercel.app)**

![Unfold with a phishing sample: the raw headers on the left with dmarc=fail and spf=softfail highlighted, the verdict and findings on the right](docs/screenshot.png)

Paste the raw headers of a message, or open an `.eml` file. Unfold gives a verdict and keeps the raw text on screen with every finding highlighted at its source. Select a finding and its lines light up. Select a highlight and its finding lights up. You get the answer and learn to read headers at the same time.

## What it checks

| Area | Checks |
|---|---|
| Authentication | SPF, DKIM and DMARC results, DKIM signatures, DMARC policy `p=none` |
| Sender | Reply-To or Return-Path on another domain, display names that contain a different address |
| Recipients | Delivery by Bcc, forward or mailing list, hidden recipients |
| Route | Every server in order, the wait at each stop, delays over an hour, clock skew |
| Links | Links to an IP address, link text that names a different domain, short links, punycode domains |
| Attachments | Double extensions such as `invoice.pdf.html`, HTML, script and disk-image files, archives and macro documents |
| Microsoft 365 | Threat category (`CAT`), filter verdict (`SFV`), safety tips (`SFTY`), bulk complaint level (`BCL`), composite authentication (`compauth`) with its reason code, DMARC action |
| Spam | `X-Spam-Flag` and `X-Spam-Status` from the receiving server |

## How to use it

1. Copy the raw headers from your mail app:
   - **Gmail:** open the message, choose More, then Show original, then Copy to clipboard.
   - **Outlook for Windows:** open the message, choose File, then Properties, and copy the Internet headers box.
   - **Outlook on the web:** open the message, choose More actions, then View, then View message details.
   - **Apple Mail:** open the message, choose View, then Message, then Raw Source.
   - **Thunderbird:** open the message and press `Ctrl+U` (`Cmd+U` on Mac).
2. Paste into Unfold, or drag an `.eml` file onto the source panel.
3. Read the verdict, then select any finding to see the lines behind it. Select a stop in the delivery route to see its `Received` header.
4. Select any header line in the source to see what that header means, with its fields decoded where it helps (`Received`, `Authentication-Results`, `DKIM-Signature`, `X-Forefront-Antispam-Report` and others). In the source, the up and down arrow keys step from header to header.

Three fictional samples are built in: **Safe**, **Phishing**, and **Microsoft 365**, a phishing message caught by Microsoft's filters.

## Privacy

Unfold runs in your browser. Nothing you paste leaves the page.

- No server code, no analytics and no third-party requests. Fonts are self-hosted.
- The Content-Security-Policy in `vercel.json` sets `connect-src 'none'`, so the browser blocks any network call the page might try to make.
- The only thing stored is your time zone choice, in `localStorage`.

## Run it locally

You need Node.js 18 or newer. There are no dependencies to install.

```bash
npm run dev     # serves the site at http://localhost:3000
npm test        # runs the parser tests
```

The page uses ES modules, so opening `index.html` straight from disk will not work. Use `npm run dev` or the Live Server extension in VS Code.

## Project layout

```
index.html              page markup and meta tags
src/parser.js           header, MIME and check logic, with no DOM (tested in Node)
src/app.js              rendering, the annotated source and events
src/microsoft.js        Microsoft 365 filtering codes and checks
src/glossary.js         plain-English notes and decoders for each header
src/samples.js          the three fictional sample messages
src/styles.css          styles
tests/                  node:test suite and .eml fixtures
fonts/                  IBM Plex Sans and Mono (SIL Open Font License, see fonts/OFL.txt)
favicon.svg             icon, plus PNG versions for older browsers and iOS
og.png                  1200 x 630 link preview image
docs/screenshot.png     the screenshot in this README
vercel.json             security headers
.vercelignore           keeps tests, docs and notes off the live site
CLAUDE.md               project rules for Claude Code
CHANGELOG.md            release history
context/                architecture, design system and product brief
```

There is no build step. Vercel serves the folder as a static site.

## Deploy your own

1. Fork or push this repository to GitHub.
2. In Vercel, choose **Add New**, then **Project**, and import the repository.
3. Set Framework Preset to **Other** and leave the build command and output directory empty.
4. Choose **Deploy**.

If you deploy under another domain, change the `og:url` and `og:image` addresses in `index.html`.

## Limits

- Unfold reads headers only. It does not look up IP or domain reputation.
- Any header can be forged, except the ones your own mail server adds at the top, such as the first `Received` line and `Authentication-Results`. Unfold trusts the topmost `Authentication-Results` for that reason.
- Outlook `.msg` files are not supported. Save the message as `.eml` or copy the headers as text.
- Microsoft documents only part of its codes. Unfold explains the documented `CAT`, `SFV`, `SFTY`, `IPV`, `DIR` and `compauth` values and shows the rest as raw text. Microsoft also says `SCL` does not decide the action in cloud mailboxes, so Unfold shows it for reference only.
- Domain comparison uses a short list of two-part suffixes (`co.id`, `co.uk`, `com.au` and similar), not the full Public Suffix List.

## Credits

Built by [Yoga Rizky Alkautsar](https://yogarizky-portfolio.vercel.app). Typeset in [IBM Plex](https://github.com/IBM/plex).
