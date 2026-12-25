# Product brief

## Problem

Raw email headers decide whether a message is genuine, but they are hard to read. Header analyzers give a verdict without showing which line caused it, so you cannot check the tool or learn from it. Most of them also send your headers to a server.

## Users

- **IT support and admins** checking a suspicious message a colleague forwarded, often from Microsoft 365 or Google Workspace.
- **People learning email security** who want to understand SPF, DKIM, DMARC and routing from real headers.
- **Portfolio visitors** seeing what the author builds.

## Goals

1. A verdict a non-expert can act on within seconds of pasting.
2. Every finding traceable to the exact header line it came from.
3. Plain-English explanations for each header.
4. Nothing leaves the browser, and the CSP proves it.
5. Works on a phone.

## Non-goals

- **No analytics or tracking**, including privacy-friendly ones. They break goal 4.
- **No IP or domain reputation lookups.** They need a server or a third-party API. If ever added, it is an opt-in button that names what is sent and where.
- **No accounts, history or saved messages.** Only the time zone choice is stored, in `localStorage`.
- **No full email client.** Unfold reads headers and summarizes content. It does not render HTML bodies.
- **No `.msg` parsing** for now. Users can save as `.eml`.

## Success criteria

- The three samples and real messages from Gmail, Outlook.com and Microsoft 365 parse without wrong findings.
- Every finding with a source has a working highlight. Tests enforce this.
- No console errors and no horizontal scroll at 390 px and 1366 px.
- Text contrast at 4.5:1 or above.

## Scope today

See `CHANGELOG.md` for what has shipped. Version 1.2 covers authentication, sender and recipient checks, the delivery route, links, attachments, Microsoft 365 filtering and the header explainer.

## Open questions

- Which real-world header formats still parse wrong? Needs a set of anonymized fixtures from Gmail, Outlook.com, Microsoft 365, Yahoo and forwarded mail.
- Does a 15 MB `.eml` freeze the page? If so, move parsing to a Web Worker.
