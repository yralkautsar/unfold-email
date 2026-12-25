# Architecture

Unfold is one HTML page and five ES modules. There is no server, build step or dependency. Everything happens in the browser tab, and the CSP blocks network calls after load.

## Modules

| File | Job | DOM? |
|---|---|---|
| `src/parser.js` | Splits headers from body, unfolds headers, decodes MIME, parses `Received` and `Authentication-Results`, runs the checks, returns the model | No |
| `src/microsoft.js` | Microsoft 365 code tables (CAT, SFV, SFTY, DIR, compauth reasons), `parseMicrosoft()`, `microsoftChecks()` | No |
| `src/glossary.js` | `explain(name)` notes for each header, `decode(header, ctx)` rows for key headers | No |
| `src/samples.js` | The three fictional sample messages | No |
| `src/app.js` | Rendering, the annotated source, selection, find, modes, events | Yes |
| `src/styles.css` | All styles. No inline styles anywhere (CSP) | |

The import direction is one way: `app.js` imports the other four, `parser.js` and `glossary.js` import `microsoft.js`, and nothing imports `app.js`.

## Data flow

```
pasted text or .eml
  -> analyze(text, toDoc)          parser.js
       split head and body at the first blank line
       parseHeaders()              unfold lines, keep start/end line numbers
       parseHop() per Received     reversed, so hops[0] is closest to the sender
       parseAuth() on the topmost Authentication-Results
       parseMicrosoft()            microsoft.js
       walkMime()                  text, html and attachments
       collectLinks()              with flags
       runChecks()                 findings with refs, sorted bad, warn, ok, info
       verdict()
  -> model
  -> app.js: buildTargets() turns refs into line numbers and marks, then render()
```

`toDoc` is `DOMParser` in the browser. Node tests pass nothing, and the parser falls back to a regex for `<a href>` and tag stripping.

## Data model

`analyze()` returns `{ status: 'empty' }`, `{ status: 'unreadable' }`, or a model with `status: 'ok'`:

```js
{
  status: 'ok',
  lineOffset,   // lines skipped before the first header (Gmail's summary table, for example)
  bodyLine,     // first body line, 0-based, counted in the pasted text
  headers: [{ name, value, start, end }],   // value unfolded; start and end are 0-based line numbers
  indexOf(name), indexesOf(name),           // header lookups by name, case-insensitive
  from, replyTo: { raw, email, name },
  returnPath, to: [], cc: [], recipients: [],   // recipients from Delivered-To, X-Original-To and Received "for"
  hops: [{ from, by, with, for, ip, time, header }],   // oldest first; header = index into headers
  authIndex, spfIndex,                      // header indexes the auth results came from
  spf, dkim, dmarc: { result, domain, mailFrom, headerFrom, policy, action, reason, ip },
  dkimAll: [],  signatures: [{ domain, selector }],
  compauth: { result, reason } | null,
  microsoft: { cat, sfv, scl, bcl, sfty, dir, ipv, cip, ctry, helo, ptr, lang, srv, authAs, reportIndex, antispamIndex } | null,
  attachments: [{ name, type, size, inline }],
  links: [{ href, text, host, flags: [[level, note]] }],
  subject, date, messageId, mailer, language, list, spamFlag, preview,
  checks: [{ level, title, detail, refs }],   // level: 'bad' | 'warn' | 'ok' | 'info'
  verdict: { level, label },
}
```

Times are epoch milliseconds in UTC. `app.js` formats them in the zone the user picked.

## Refs: how a finding points at its line

A ref is one of:

- `{ header: i, text }`: header `i`, and the substring to mark inside it. Without `text`, the header name is marked.
- `{ body: true, text, fallback }`: the first body line that contains `text`, then `fallback`.

`locate(ref)` in `app.js` turns a ref into `rows` (line numbers to tint) and `marks` (character ranges to highlight). If `text` wraps across folded lines, the whole header is tinted and its name is marked.

## Selection

One selection at a time, stored as a key:

| Key | Source | Highlights |
|---|---|---|
| `c3` | finding 3 | its refs |
| `s1` | route stop 1 | its `Received` header, plus `Date` for the origin |
| `h7` | header 7, chosen by click or arrow key | that header's lines |

`applySelection()` sets `aria-pressed`, tints the rows, outlines the marks and updates the explainer from the target's first header. Escape clears it.

## Modes

- **Edit:** the textarea. The report updates as you type.
- **Read:** the annotated source. Pasting, opening a file and loading a sample switch to read. "Edit text" goes back.

Base64 runs of 8 lines or more fold behind a button. Selecting a line inside a fold opens it.

## Adding a check

1. Read what you need in `analyze()`, or in `parseMicrosoft()` for Microsoft headers, and put it on the model.
2. In `runChecks()` (or `microsoftChecks()`), call `add(level, title, detail, refs)`. Build refs with `at(headerIndex, 'exact text in the header')`. The text must appear in the raw header, so the mark lands.
3. Add a test that asserts the title, and that each ref's text sits inside its header's lines. The "every finding points back at its source" test shows the pattern.
4. If the check reads a new header, add a note for it in `glossary.js`.

## Decisions

| Decision | Why |
|---|---|
| No server, no network after load | Headers carry addresses, IPs and internal hostnames. The privacy promise has to hold, and the CSP is what proves it. |
| Plain ES modules, no build | Small codebase. Anyone can read and deploy it. Vercel serves the folder as is. |
| Trust the topmost `Authentication-Results` | The receiving provider writes it. Lower ones can be forged by any server on the way. |
| Microsoft SCL is reference only | Microsoft documents that SCL does not decide the action in cloud mailboxes. CAT and SFV do. |
| Line numbers count from the pasted text | They match what the user sees in the source panel, including any text above the headers. |
| Heuristic unfolding when no line is indented | Some copy paths strip the leading whitespace that marks folded lines. |

## Known limits

- Domain comparison uses a short list of two-part suffixes, not the Public Suffix List.
- `.msg` files are not parsed.
- Very large `.eml` files are parsed on the main thread. Not yet tested above a few MB.
