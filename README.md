# Unfold

Email header analyzer. Long headers arrive folded across many lines; Unfold opens them up and tells you what they mean.

Paste the raw headers from a message (Gmail's **Show original**, Outlook's **Internet headers**) or open an `.eml` file. The raw text stays on screen with every finding highlighted where it comes from. Select a finding and its lines light up in the source; select a highlight and its finding lights up in the report.

The report shows:

- a verdict with the reasons behind it, each linked to its source lines
- SPF, DKIM and DMARC results, plus the DKIM signatures
- every server the message passed through, with the wait at each stop (select a stop to see its Received header)
- the real From, Reply-To, Return-Path and delivery address, including Bcc and mailing-list delivery
- each link and attachment, flagged for common phishing tricks (IP-address links, link text that names another domain, short links, punycode, double file extensions, HTML or executable attachments)

Everything runs in the browser. The page makes no network requests after it loads, and the Content-Security-Policy in `vercel.json` blocks them.

## Run it locally

You need Node.js 18 or newer.

```bash
npm run dev     # serves the site at http://localhost:3000
npm test        # runs the parser tests
```

The page uses ES modules, so opening `index.html` straight from disk will not work. Use `npm run dev` or the Live Server extension in VS Code.

## Project layout

```
index.html            page markup
src/parser.js         header, MIME and check logic (no DOM, tested in Node)
src/app.js            rendering and events
src/samples.js        two fictional sample messages
src/styles.css        styles
fonts/                IBM Plex Sans and Mono, self-hosted (SIL Open Font License, see fonts/OFL.txt)
tests/                node:test suite and .eml fixtures
vercel.json           security headers for Vercel
```

There is no build step. Vercel serves the folder as a static site.

## Deploy to Vercel

1. Push this folder to a GitHub repository.
2. In Vercel, choose **Add New**, then **Project**, and import the repository.
3. Leave Framework Preset as **Other**, with no build command and no output directory.
4. Choose **Deploy**.

## Limits

- It reads headers only. It does not look up IP or domain reputation.
- Any header can be forged, except the ones your own mail server adds at the top, such as the first `Received` line and `Authentication-Results`. Unfold trusts the topmost `Authentication-Results` for that reason.
- Outlook `.msg` files are not supported. Save as `.eml` or copy the headers as text.
- Domain comparison uses a short list of two-part suffixes (`co.id`, `co.uk`, `com.au` and similar), not the full Public Suffix List.
