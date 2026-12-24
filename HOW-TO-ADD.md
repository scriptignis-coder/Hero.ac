# NOVA + Frost

Two things, three files. **Nothing of yours is replaced.** These load last and override what
came before, so every fix and feature you built this year stays exactly where it is. Delete
the lines and the old look returns.

| File | What it is |
|---|---|
| `hs-nova.css` | the new style — background, nav, headlines, cards, buttons, sidebar, tabs |
| `winter.css` | the seasonal layer: frost, snow caps, ornaments, drift, figure |
| `winter.js` | decides the season, draws the snow, counts down to the new year |

## Install

Copy the three files into `assets/`.

In **`index.html`** and **`dashboard.html`**, as the **last** stylesheets in `<head>` — the
order matters, nova must come after winter:

```html
<link rel="stylesheet" href="/assets/winter.css?v=1">
<link rel="stylesheet" href="/assets/hs-nova.css?v=1">
```

and before `</body>`:

```html
<script src="/assets/winter.js?v=1" defer></script>
```

Do the same in `scan.html` and any other page.

## NOVA

Near-black with violet depth, a floating nav that sits off the top edge, headlines that carry
a gradient across the whole line, panels that read as glass, pill tabs in the sidebar and in
the report.

**The glass is not backdrop-filter.** Real glass makes the browser re-read and re-blur
everything behind the panel on every frame of every scroll — that is what took this site to
27 fps once already. The look here is a bright inner hairline plus a surface a shade lighter
at the top: two static gradients, painted once.

Measured, scrolling the landing page:

```
before   59 fps
after    59 fps
```

## Frost

Live from **1 December to 7 January**, every year, by itself. Outside those dates the script
does nothing at all. A seasonal theme is put up by someone who is excited about it and taken
down by nobody — this one needs no remembering.

Ornaments, drift and the figure appear only on a page with a hero. The dashboard gets the
frost and the snow and nothing that would get in the way of someone reading a report.

| URL | What it does |
|---|---|
| `?winter=on` | on, whatever the date |
| `?winter=off` | off until you say otherwise |
| `?winter=auto` | back to the calendar |

## One thing to know

If an operator has chosen their own accent colour in **Profile → Appearance**, that choice
still wins on the dashboard — it is written inline, which outranks any stylesheet. That is
deliberate: a colour somebody picked on purpose should not be overruled by a skin. Nova's own
violet is used directly everywhere it matters, so the new look holds either way.
