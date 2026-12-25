# Design

## Direction

Mostly white and clean. The tool reads like a careful technical document, not a dashboard. The raw source stays on screen and every finding points at its line: that link is the product, and the layout serves it.

One bold element per screen. On the report that is the verdict with its postmark. In the source it is the highlights. Everything else stays quiet.

## Colour

Colour carries meaning. Green, amber and red appear only for check results. Blue marks the route and the current selection.

| Token | Hex | Use | Contrast |
|---|---|---|---|
| `--paper` | `#ffffff` | Page background | |
| `--wash` | `#f6f7f9` | Textarea, explainer, hover | |
| `--rule` | `#e3e6eb` | Dividers and borders | |
| `--ink` | `#15181d` | Body text | 17.79:1 on paper |
| `--muted` | `#59606c` | Secondary text | 6.34:1 on paper, 5.91:1 on wash |
| `--route` | `#1f5eff` | Route line, focus ring, selection bar | Not for small text |
| `--route-ink` | `#1749d6` | Blue text on tints | 6.22:1 on route-tint |
| `--route-tint` | `#eaf0ff` | Selected rows and findings | |
| `--ok` | `#0b7a43` | Pass text | 5.41:1 on paper |
| `--warn` | `#8a5600` | Warning text | 6.16:1 on paper, 5.48:1 on warn-tint |
| `--warn-mark` | `#f2a900` | Warning dots and underlines only | Not for text |
| `--bad` | `#c8261b` | Fail text and marks | 5.60:1 on paper, 4.63:1 on bad-tint |
| `--airmail-red` | `#d6342c` | Airmail strip only | |
| Line numbers | `#6b717d` | Source gutter | 4.90:1 on paper |

Rule: every text pair stays at 4.5:1 or above. Check new pairs with `scripts/contrast-check.py` from the slop-coding skill, or any WCAG checker, and add them here.

## Type

- **IBM Plex Sans** (400, 600, 700) for the interface.
- **IBM Plex Mono** (400) only for machine text: the source, header names and values, IPs, line references.
- Both self-hosted in `fonts/`. No Google Fonts link (CSP).
- Sizes: wordmark 26 px, verdict 34 to 48 px, section titles 20 to 24 px, body 16 px, secondary 14 to 15 px, source 12.5 px. Nothing below 12.5 px, except the small date text inside the postmark.
- Sentence case everywhere. No all-caps labels.

## Layout

- Top bar about 75 px high: wordmark and tagline stacked on the left, privacy line and time zone on the right.
- Two panes from 960 px: source on the left (sticky, full height), report on the right (scrolls).
- Under 960 px: verdict, findings, source, then details.
- Content width up to 1480 px, gutter `max(20px, 4vw)`.

## Signature elements

| Element | Rule |
|---|---|
| Annotated source | Red mark for bad, amber for warn, green for ok, dotted blue underline for info. Selected rows get the route tint and a blue gutter bar. |
| Delivery route | 6 px vertical line. Blue under 5 minutes, amber 5 to 60, red over an hour. |
| Postmark | Double ring with the send date, rotated -8 degrees, in the verdict colour. Shown only when a message is read. |
| Airmail strip | 7 px diagonal red and blue stripe at the very top. Nowhere else. |

## Motion

One animation: the report unfolds from its top edge (520 ms) when a new message is read. Nothing else moves on its own. `prefers-reduced-motion` turns all motion off.

## Components and states

- Buttons: 44 px high, 1 px ink border, 8 px radius. Small buttons 36 px. `strong` is ink-filled and used once per view.
- Findings and route stops are `<button>` with `aria-pressed`. Selected: route tint, plus a 3 px left bar on findings.
- Focus: 3 px route-blue outline, 2 px offset, on everything focusable.
- Empty state explains what the tool does and where to copy headers from. Errors say what to do next.

## Don't

- No dark mode or theme switch.
- No new accent colours, gradients (other than the airmail strip), drop shadows on cards, or glassmorphism.
- No icons from an icon font or CDN.
- No more than one animation.
- No decoration that carries no information.
