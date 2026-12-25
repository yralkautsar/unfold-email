# Unfold

Email header analyzer. A static site with no build step and no dependencies, deployed on Vercel at https://unfold-email.vercel.app.

@context/PRD.md
@context/ARCHITECTURE.md
@context/DESIGN.md

## Commands

```bash
npm run dev     # http://localhost:3000 (ES modules need a server; file:// will not work)
npm test        # node:test suite in tests/parser.test.js
```

## Hard rules

1. **No network requests.** No fetch, no analytics, no CDN, no third-party fonts or scripts. The CSP in `vercel.json` and in the `<meta>` tag of `index.html` sets `connect-src 'none'`. If a change needs the network, stop and ask.
2. **Escape everything from the pasted text.** It is untrusted. Build HTML only through `esc()` in `src/app.js`, or set `textContent`. HTML parts of a message go through `DOMParser` only to read links and text, never into the page.
3. **`src/parser.js`, `src/microsoft.js` and `src/glossary.js` stay pure.** No `document`, `window` or DOM types. They run in Node tests. DOM work lives in `src/app.js`.
4. **Every finding carries `refs`** pointing at its source lines. A new check without refs is incomplete. See "Adding a check" in `context/ARCHITECTURE.md`.
5. **Every new check gets a test** in `tests/parser.test.js`, with a fixture in `tests/fixtures/` when the existing ones do not cover it.
6. **Fixtures and samples are fictional.** Use the `.example` TLD and documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). Never commit a real person's email, address or IP.
7. **No inline styles or scripts.** The CSP has no `'unsafe-inline'`. Put CSS in `src/styles.css` and JS in modules.
8. **Claims about Microsoft, Google or a standard need a source.** Put the link in a code comment next to the mapping, as `src/microsoft.js` does.

## Copy

- Interface text is English, sentence case, plain verbs.
- No em dashes. No "simply", "just", "seamless", "please". No exclamation marks.
- Errors say what happened and what to do next.

## When you change something

- Run `npm test`. All tests pass before you commit.
- Check the page at 390 px and 1366 px wide: no horizontal scroll, no console errors.
- New colour pairs: check contrast is at least 4.5:1 and add them to `context/DESIGN.md`.
- Add an entry to `CHANGELOG.md` under a new version or `[Unreleased]`, and bump `version` in `package.json` on release.
- Update `README.md` when a user-facing feature changes, and `context/` when a module boundary, the data model or a design rule changes.

## Do not

- Add a framework, bundler or package dependency without asking.
- Add a dark mode, theme switch or new accent colour. See `context/DESIGN.md`.
- Add reputation lookups or anything else that sends message data off the page. See non-goals in `context/PRD.md`.
