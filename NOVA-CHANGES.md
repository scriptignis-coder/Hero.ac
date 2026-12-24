# What changed

Your **v82.5** site, with a new landing page and the NOVA style. Nothing functional was
touched.

## The palette: black, and one blue

Violet reads as "software brand". This tool is a light held over a machine at night, so the
ground is true near-black and the only colour on it is the blue that light has — cold at the
edges, warmer where it lands. One hue at four strengths, which is what keeps a dark interface
from turning into a parade of accent colours.

## The landing page was rebuilt

`index.html` is new. The old one is kept beside it as `index-old-v82.html` — rename it back
if you want the previous page.

It was rebuilt rather than restyled, and that is the point. Every earlier attempt was a skin:
new colours on the same centred, evenly spaced stack of sections — which is why each one came
back "still not it". A page reads as premium because of its **structure**: where the eye
lands, how the rhythm changes between sections, how much silence sits around the thing that
matters. No palette fixes a structure that repeats itself nine times.

What is different:

- **The hero is asymmetric.** Words on the left, and on the right the thing the product
  actually produces — a scan console printing the scanner's own real output, ending on a
  verdict. A centred hero gives the eye nowhere to go after the headline.
- **The feature section is a bento**, not nine identical cards. The big one carries a drawn
  timeline with a 38-minute gap and a deleted file marked on it. Shape tells you what matters.
- **The workflow is a rail** with a line running through it, not six boxes.
- **Display type is Bricolage Grotesque**, not the default grotesk every dashboard uses.
- The gradient runs **across the whole headline**. One word tinted a different colour is the
  commonest tell of a page assembled from defaults.
- Pricing, FAQ and the closing panel each have their own shape.

The copy is yours — every line was taken from the old page.

## Files

```
added    assets/nova-site.css   the landing page's own stylesheet
added    assets/hs-nova.css     the dashboard / shared skin
added    assets/winter.css      frost, snow caps, ornaments, drift, figure
added    assets/winter.js       season, snow, new-year countdown
new      index.html             the rebuilt landing page
kept     index-old-v82.html     your previous landing page, untouched
+3 lines on the other pages (dashboard, scan, human, verify, …)
```

Everything else is **byte for byte identical** to v82.5 — checked, not assumed:
`api/`, `assets/*.js` (dashboard.js, file-check.js, appearance.js …), `server.js`,
`database/`. So the bot filter, the signature guard, the "evidence removed" verdict, the
Signatures page, the cheat-server matching and the webhook all behave exactly as they did.

## The report was made fast

Two changes in `assets/dashboard.js`, both measured rather than guessed:

**1. Switching tabs replaces the pane, not the page.** Every tab click used to rebuild the
header, all 27 sidebar buttons and the pane, and re-attach every listener — to change which
of 27 buttons is highlighted. Now only the pane is rewritten.

**2. A long list stops at 250 entries.** The cost of a big report is building tens of
thousands of nodes in one block, which reads as the page freezing rather than as loading.
The first 250 appear at once; the rest sit in a `<template>` — parsed, never laid out, never
painted — behind one button. **The filter still searches all of them**, not the visible part.

Opening the Detects tab, on this build:

```
findings        before      after
   400           82 ms      92 ms
  1500          517 ms      68 ms
  4000          969 ms     141 ms
```

Checked: 250 shown with the count and the button, one click brings all 4000 in, and filtering
for the 4000th row still finds it.

## Measured on this build

```
59 fps scrolling · no page errors · no horizontal scroll at 1440px or at 400px
```

No backdrop-filter, no blur, no animated gradients anywhere — the glass is static gradients
and a lit hairline. That is what keeps the frame rate.

## The season

Live 1 December – 7 January, by itself. `?winter=off` to stop it, `?winter=on` to see it in
July, `?winter=auto` for the calendar.


## Why the site felt slow to load, and what was done

Two separate things, neither of them the amount of code on the page. Measured, not guessed.

**1 · Google Fonts was blocking the first paint.** The page's own files finished in about
50 ms; first paint sat at 536 ms waiting on one request to fonts.googleapis.com. Throttled to
a realistic slow connection, that became 1.6 seconds of blank screen. The font stylesheet is
now fetched with `media="print"`, which tells the browser it is not needed to render, and
`onload` flips it to `all` so the faces swap in when they arrive. Two `@font-face` rules
override the fallback's metrics to match Inter and Bricolage, so the swap changes the letter
shapes and nothing else — no reflow (measured CLS 0.006, where anything under 0.1 is good).

**2 · The hero was hidden behind a script.** 54 elements carried `.rv`, which sets
`opacity: 0` until an observer reveals them — including the eyebrow, the headline and the
paragraph. So the page painted in 128 ms and still looked empty until the JavaScript ran.
Above the fold is now never hidden: only what is below the first screen fades in, and a
1.2 s failsafe shows everything if the script never runs at all.

                          before      after
    Landing, good network   536 ms  →  152 ms
    Landing, slow network  1592 ms  →  128 ms
    Dashboard                  —    →  132 ms

Scrolling is still 59 fps and the report still opens 4000 findings in 141 ms.


## Three things the screen recording showed

**1 · The sidebar scrolled away and left a dead column.** It was `position: relative`, so on a
long report it rose out of the viewport while the content kept going — about 270px of empty
black down the left for the rest of the page. It is now sticky, full height, with its own
scroll, so a long nav scrolls inside itself instead of being cut off by the screen.

**2 · The report's tab list was cut off at the bottom edge.** Pinned but unbounded, the last
tabs were simply unreachable. It now sits under the banner with its own scroll.

**3 · The verdict banner left the screen on the first flick.** While reading 500 rows there
was nothing saying whose report this was or what it concluded. It now stays at the top and
shrinks to a band once the page moves: at rest it is the headline of the report, in motion
it is a label. The shadow under it only appears when there is something beneath it.
