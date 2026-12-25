# Changelog

All notable changes to Unfold. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/).

## [1.2.1] - 2026-12-25

### Added
- `CLAUDE.md` with the project rules for Claude Code.
- `context/ARCHITECTURE.md`, `context/DESIGN.md` and `context/PRD.md`.
- This changelog.
- `.vercelignore`, so tests, fixtures, docs and project notes are no longer served on the live site.

## [1.2.0] - 2026-12-16

### Added
- Microsoft 365 filtering: Unfold reads `X-Forefront-Antispam-Report` (CAT, SFV, SCL, SFTY, DIR, CIP, CTRY, PTR, HELO), `X-Microsoft-Antispam` (BCL) and `compauth` in `Authentication-Results`, with the meaning of each documented reason code.
- Findings for Microsoft threat categories, skipped spam filtering, safety tips, BCL of 7 or more, DMARC actions and composite authentication.
- A "Microsoft 365 filtering" section in the report, shown only when those headers exist.
- Header explainer: select any header line in the source to see what the header means and, for key headers, its fields decoded.
- Up and down arrow keys in the source step from header to header.
- A third fictional sample, Microsoft 365.

### Changed
- Sample buttons sit in their own "Try a sample" row.
- The filter verdict is no longer reported twice when a threat category already explains it.

### Fixed
- The sender IP is read from Microsoft's `from host (IP)` format and from IPv6 addresses in parentheses.

## [1.1.0] - 2026-12-16

### Added
- Favicon in SVG, with 32 px and Apple touch icon fallbacks.
- Open Graph and Twitter card tags with a 1200 x 630 preview image.
- README with a screenshot, a table of checks, copy steps for five mail apps and a privacy section.

## [1.0.0] - 2026-12-16

First public release at https://unfold-email.vercel.app.

### Added
- Verdict with findings for SPF, DKIM, DMARC, Reply-To and Return-Path domains, display-name impersonation, Bcc and list delivery, spam flags, risky links and risky attachments.
- Annotated source: the raw text stays on screen, each finding is highlighted at its source, and selecting a finding or a highlight lights up the other.
- Delivery route with the wait between servers. Selecting a stop highlights its `Received` header.
- Find in source, and folding of long base64 runs.
- Postmark verdict with the send date, airmail strip, and one unfold animation that respects reduced motion.
- Time zone picker, Copy summary, `.eml` open and drop, and two fictional samples.
- Content-Security-Policy with `connect-src 'none'` and self-hosted IBM Plex fonts, so the page makes no network requests after it loads.
- Node test suite for the parser.

### Changed
- Renamed from "Email header reader" to Unfold, described as an email header analyzer.
- Compact top bar. The paste hint moved into the source panel.

[1.2.1]: https://github.com/yralkautsar/unfold-email/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/yralkautsar/unfold-email/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/yralkautsar/unfold-email/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/yralkautsar/unfold-email/releases/tag/v1.0.0
