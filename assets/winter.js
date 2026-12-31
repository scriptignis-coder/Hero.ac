/* ═══════════════════════════════════════════════════════════════════════════════════════
 * HeRo Shield — Frost. Decides the season, draws the snow, counts down to the new year.
 *
 * Three jobs, and the first one matters most: KNOWING WHEN TO STOP. A seasonal theme is
 * put up by someone who is excited about it and taken down by nobody, so a site wearing
 * snow in April is the normal outcome rather than the unlucky one. This turns itself on on
 * 1 December and off on 7 January, every year, with no one remembering anything.
 *
 * Override, for testing or for turning it off early:
 *     ?winter=on | ?winter=off | ?winter=auto      (remembered afterwards)
 * ═══════════════════════════════════════════════════════════════════════════════════════ */
(function () {
  'use strict';

  const KEY = 'hs-winter';

  /* ── when ──────────────────────────────────────────────────────────────────────────── */
  function inSeason(d = new Date()) {
    const m = d.getMonth(), day = d.getDate();
    return (m === 11) || (m === 0 && day <= 7);       // 1 Dec – 7 Jan
  }

  let mode = 'auto';
  try {
    const q = new URLSearchParams(location.search).get('winter');
    if (q === 'on' || q === 'off' || q === 'auto') { mode = q; localStorage.setItem(KEY, q); }
    else mode = localStorage.getItem(KEY) || 'auto';
  } catch { /* storage blocked: auto is the right default anyway */ }

  const on = mode === 'on' || (mode !== 'off' && inSeason());
  if (!on) return;
  document.documentElement.setAttribute('data-season', 'winter');

  const reduced = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  const start = () => { if (!reduced) snow(); newYear(); decorate(); };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();

  /* ── the snow ──────────────────────────────────────────────────────────────────────── */
  /*
   * Drawn on one fixed canvas rather than as DOM elements, for a reason worth writing down:
   * a hundred moving divs make the browser lay out and paint the PAGE on every frame, which
   * is exactly how a site ends up at 27 fps while scrolling. A canvas on its own layer is
   * redrawn without the page being touched at all.
   *
   * It also stops completely when the tab is hidden. Snow nobody is looking at still costs
   * a laptop battery.
   */
  function snow() {
    const c = document.createElement('canvas');
    c.id = 'hs-snow';
    c.setAttribute('aria-hidden', 'true');
    document.body.appendChild(c);
    const ctx = c.getContext('2d', { alpha: true });

    let w = 0, h = 0, flakes = [], raf = 0, last = 0;

    // How much the snow may cost, found out on this computer rather than guessed.
    //   0  as designed
    //   1  the computer is slow: 30 drawings a second, and none while the page is moving
    //   2  still slow: no snow. Reading the page matters more than the weather.
    // Without a graphics card every drawing of a full-screen canvas is paid by the processor:
    // measured there, scrolling went from 60 to 22 frames a second because of the snow alone.
    let level = 0;
    try { level = Number(sessionStorage.getItem('hs-snow-level')) || 0; } catch { /* starts at 0 */ }
    let seen = 0, spent = 0;
    const calm = () => document.documentElement.classList.toggle('hs-calm', level > 0);
    function judge(ms) {
      if (ms > 250) return;                             // the tab was away, not slow
      seen++; spent += ms;
      if (seen < 40) return;
      const mean = spent / seen; seen = 0; spent = 0;
      if (mean < (level ? 28 : 21.5)) return;
      level++; calm();
      try { sessionStorage.setItem('hs-snow-level', level); } catch { /* found out again on the next page */ }
      if (level > 1) { stop(); c.remove(); }
    }
    calm();
    if (level > 1) { c.remove(); return; }

    // The canvas is kept at CSS pixels - device ratio 1 - on purpose, and it was measured.
    //
    // At the screen's real ratio the page scrolled at 54 fps against a 59 fps baseline: a
    // retina canvas means four times the pixels cleared and filled every frame, and all of
    // that was spent on soft white dots about two pixels across. Nobody has ever looked
    // closely at a snowflake on a website. At ratio 1 the cost disappears and the snow is
    // indistinguishable. Measure before trading frames for sharpness.
    // On very wide screens it is smaller still and stretched: the flakes are soft anyway.
    const DPR = () => Math.min(1, 1600 / innerWidth);

    // One sprite, drawn once, stamped for every flake. drawImage of a small bitmap is far
    // cheaper than building and filling a path per flake per frame, and the soft edge is
    // better looking than a hard-edged arc.
    const sprite = document.createElement('canvas');
    (function () {
      const S = 16, g = sprite.getContext('2d');
      sprite.width = sprite.height = S;
      const rg = g.createRadialGradient(S / 2, S / 2, 0, S / 2, S / 2, S / 2);
      rg.addColorStop(0, 'rgba(240,248,255,1)');
      rg.addColorStop(0.55, 'rgba(226,240,255,.55)');
      rg.addColorStop(1, 'rgba(226,240,255,0)');
      g.fillStyle = rg;
      g.fillRect(0, 0, S, S);
    })();

    function size() {
      const r = DPR();
      w = innerWidth; h = innerHeight;
      c.width = Math.floor(w * r); c.height = Math.floor(h * r);
      ctx.setTransform(r, 0, 0, r, 0, 0);
      // Density by area, so a phone does not get a blizzard and a monitor a drizzle.
      const n = Math.round(Math.min(130, Math.max(34, (w * h) / 17000)));
      flakes = Array.from({ length: n }, () => born(Math.random() * h));
    }

    const born = (y) => ({
      x: Math.random() * w,
      y,
      // Depth: a small, slow, faint flake reads as far away, a larger quick one as close.
      // One random number drives size, speed and opacity together, which is what makes it
      // look like depth rather than like noise.
      z: Math.random(),
      drift: Math.random() * Math.PI * 2,
      spin: 0.4 + Math.random() * 0.9,
    });

    function frame(t) {
      raf = requestAnimationFrame(frame);
      if (tick) judge(t - tick);
      tick = t;
      if (!raf || t - last < (level ? 31 : 14)) return;   // a 144 Hz screen gets no extra work
      const dt = Math.min(64, t - last || 16) / 16;   // a long pause must not teleport the snow
      last = t;
      ctx.clearRect(0, 0, w, h);
      for (const f of flakes) {
        const near = 0.35 + f.z * 0.65;
        f.y += (0.22 + f.z * 0.85) * dt;
        f.drift += 0.012 * f.spin * dt;
        f.x += Math.sin(f.drift) * 0.42 * near * dt;
        if (f.y - 4 > h) { Object.assign(f, born(-6)); f.x = Math.random() * w; }
        const r2 = (1.8 + f.z * 5.2);
        ctx.globalAlpha = 0.3 + f.z * 0.62;
        ctx.drawImage(sprite, f.x - r2 / 2, f.y - r2 / 2, r2, r2);
      }
      ctx.globalAlpha = 1;
    }

    let tick = 0;
    const play = () => { if (!raf && level < 2) { last = 0; tick = 0; raf = requestAnimationFrame(frame); } };
    const stop = () => { if (raf) { cancelAnimationFrame(raf); raf = 0; } };

    size();
    play();
    addEventListener('resize', () => { stop(); size(); play(); }, { passive: true });
    document.addEventListener('visibilitychange', () => (document.hidden ? stop() : play()));

    // On a slow computer the snow steps aside while the page moves and comes back after.
    let back = 0;
    addEventListener('scroll', () => {
      if (level !== 1) return;
      if (raf) { stop(); c.classList.add('away'); }
      clearTimeout(back);
      back = setTimeout(() => { c.classList.remove('away'); if (!document.hidden) play(); }, 260);
    }, { passive: true, capture: true });
  }

  /* ── the new year ──────────────────────────────────────────────────────────────────── */
  /*
   * A countdown is worth putting on a page only while it is still counting. This one shows
   * the time left, switches to a greeting for the first day of the year, and after that
   * removes itself rather than sitting there as a stale ornament.
   */
  function newYear() {
    const host = document.querySelector('.hero .status') || document.querySelector('.hero .cta');
    if (!host) return;

    const now = new Date();
    const year = now.getMonth() === 11 ? now.getFullYear() + 1 : now.getFullYear();
    const target = new Date(year, 0, 1, 0, 0, 0, 0);
    const justPassed = now.getMonth() === 0 && now.getDate() === 1;

    if (!justPassed && target - now <= 0) return;

    const el = document.createElement('div');
    // Deliberately NOT given the site's `rv` reveal class. That class starts an element at
    // opacity 0 and waits for the scroll observer to add `in` - and the observer only ever
    // looks at the elements present when the page loaded, so anything added afterwards stays
    // invisible for good. A clock also has no business fading in: it is live from the moment
    // it exists.
    el.className = 'hs-ny';
    host.insertAdjacentElement('afterend', el);

    const two = (n) => String(n).padStart(2, '0');

    function tick() {
      const left = target - Date.now();
      if (justPassed || left <= 0) {
        el.innerHTML = `<span class="hs-ny-mark"></span><span>Happy New Year — <b>${target.getFullYear()}</b>. Same job, cleaner reports.</span>`;
        return;                                       // no timer: nothing left to count
      }
      const s = Math.floor(left / 1000);
      const d = Math.floor(s / 86400), hh = Math.floor(s / 3600) % 24,
            mm = Math.floor(s / 60) % 60, ss = s % 60;
      el.innerHTML = `<span class="hs-ny-mark"></span><span>New Year <b>${target.getFullYear()}</b> in ` +
        `<span class="hs-ny-time">${d > 0 ? d + 'd ' : ''}${two(hh)}:${two(mm)}:${two(ss)}</span></span>`;
      setTimeout(tick, 1000 - (Date.now() % 1000));   // re-aligned each time, so it never drifts
    }
    tick();
  }

  /* ── the decoration ────────────────────────────────────────────────────────────────── */
  /*
   * Built here rather than written into the HTML, for the reason the whole layer exists: the
   * site's own files are never touched, so the theme can be dropped in and taken out without
   * anyone editing markup and without a leftover snowman in February.
   *
   * None of it appears on a page with no hero — the dashboard gets the cold light, the frost
   * and the snow, and nothing that would get in the way of someone reading a report.
   */
  function decorate() {
    const hero = document.querySelector('.hero');
    if (!hero) return;
    if (getComputedStyle(hero).position === 'static') hero.style.position = 'relative';

    hero.appendChild(drift());
    if (innerWidth > 1100) hero.appendChild(figure());
    if (innerWidth > 760) hero.appendChild(ornaments());
    // Nothing sways where nobody can see it.
    if ('IntersectionObserver' in window)
      new IntersectionObserver((e) => hero.classList.toggle('hs-away', !e[e.length - 1].isIntersecting)).observe(hero);
  }

  /** A lens on a thread: the product's own shape, hung up for the season. */
  function ornaments() {
    const row = document.createElement('div');
    row.className = 'hs-orn-row';
    row.setAttribute('aria-hidden', 'true');

    // Blues from the brand, with two warm ones so the row is not a monotone stripe.
    const colours = ['#4d9fff', '#8fe3ff', '#a8d6ff', '#ffd27a', '#dcefff', '#ff9ea8', '#3d86ff', '#8fe3ff', '#a8d6ff'];
    // Spread across the width, each nudged off its slot so the row never looks measured out.
    const n = innerWidth > 1300 ? 9 : 6;
    for (let k = 0; k < n; k++) {
      const c = colours[k % colours.length];
      const left = (k + 0.5) * (100 / n) + (Math.random() * 7 - 3.5);
      // Short enough that the longest thread still stops above the first line of content —
      // an ornament hanging across the headline reads as a mistake.
      const len = 34 + Math.round(Math.random() * 62);
      const r = 11 + Math.round(Math.random() * 5);

      const o = document.createElement('div');
      o.className = 'hs-orn';
      o.style.left = left.toFixed(2) + '%';
      o.style.setProperty('--len', len + 'px');
      o.style.setProperty('--sway', (4.6 + Math.random() * 2.8).toFixed(2) + 's');
      o.style.setProperty('--delay', (-Math.random() * 4).toFixed(2) + 's');
      o.innerHTML =
        `<i></i>` +
        `<svg width="${r * 2 + 6}" height="${r * 2 + 8}" viewBox="0 0 ${r * 2 + 6} ${r * 2 + 8}" fill="none">` +
          `<rect x="${r - 1}" y="0" width="4" height="6" rx="1.4" fill="#cfe2ff" opacity=".75"/>` +
          `<circle cx="${r + 3}" cy="${r + 7}" r="${r}" fill="${c}" opacity=".16"/>` +
          `<circle cx="${r + 3}" cy="${r + 7}" r="${r}" stroke="${c}" stroke-width="2" opacity=".95"/>` +
          // the glint: one short arc, the light a glass lens catches on its upper left
          `<path d="M${r + 3 - r * 0.62} ${r + 7 - r * 0.42} A ${r * 0.78} ${r * 0.78} 0 0 1 ${r + 3 - r * 0.1} ${r + 7 - r * 0.76}" ` +
            `stroke="#ffffff" stroke-width="1.6" stroke-linecap="round" opacity=".85"/>` +
          `<circle cx="${r + 3}" cy="${r + 7}" r="${(r * 0.3).toFixed(1)}" fill="${c}" opacity=".5"/>` +
        `</svg>`;
      row.appendChild(o);
    }
    return row;
  }

  /** The snow the hero stands in. Static: a floor does not need to move. */
  function drift() {
    const d = document.createElement('div');
    d.className = 'hs-drift';
    d.setAttribute('aria-hidden', 'true');
    d.innerHTML =
      `<svg viewBox="0 0 1440 120" preserveAspectRatio="none" fill="none">` +
        `<path d="M0 96 C 150 72, 250 104, 395 88 S 640 58, 780 86 S 1040 110, 1180 82 S 1360 62, 1440 90 L1440 120 L0 120 Z" fill="#dfeaff" opacity=".10"/>` +
        `<path d="M0 108 C 180 88, 300 116, 470 102 S 720 80, 880 104 S 1150 122, 1290 100 S 1400 88, 1440 104 L1440 120 L0 120 Z" fill="#eef5ff" opacity=".16"/>` +
      `</svg>`;
    return d;
  }

  /**
   * The figure, and the tracks behind it.
   *
   * It is drawn rather than fetched: an image would be one more request, one more thing to
   * host, and it could not take its colours from the theme. The tracks are the point — the
   * same "something passed here" mark the section labels carry, said once at full size, in
   * the hero of a product whose whole job is reading what was left behind.
   */
  function figure() {
    const f = document.createElement('div');
    f.className = 'hs-figure';
    f.setAttribute('aria-hidden', 'true');
    f.innerHTML =
      `<svg viewBox="0 0 190 150" fill="none">` +
        // tracks leading in from the left, fading with distance
        `<g fill="#eef5ff">` +
          `<ellipse cx="6"  cy="140" rx="5" ry="2.6" opacity=".10"/>` +
          `<ellipse cx="22" cy="134" rx="5" ry="2.6" opacity=".14"/>` +
          `<ellipse cx="38" cy="141" rx="5" ry="2.6" opacity=".19"/>` +
          `<ellipse cx="54" cy="135" rx="5" ry="2.6" opacity=".25"/>` +
        `</g>` +
        // body
        `<circle cx="120" cy="120" r="26" fill="#eef5ff" opacity=".93"/>` +
        `<circle cx="120" cy="84"  r="19" fill="#f4f9ff" opacity=".95"/>` +
        `<circle cx="120" cy="56"  r="14" fill="#f8fbff" opacity=".97"/>` +
        // a scarf in the brand blue, because it should look like it belongs to this site
        `<path d="M107 66 q13 7 26 0 l2 6 q-15 8 -30 0 z" fill="#4d9fff"/>` +
        `<path d="M133 70 q7 9 3 20 l-7 -2 q4 -9 -1 -16 z" fill="#4d9fff" opacity=".9"/>` +
        // face
        `<circle cx="115" cy="54" r="1.9" fill="#0a1020"/><circle cx="125" cy="54" r="1.9" fill="#0a1020"/>` +
        `<path d="M120 57 l9 3 -9 3 z" fill="#ffb25c"/>` +
        // arms
        `<path d="M101 84 l-18 -11 m-0 0 l-7 -5 m7 5 l1 -8" stroke="#c8d6ea" stroke-width="2.4" stroke-linecap="round" opacity=".8"/>` +
        `<path d="M139 84 l18 -11 m0 0 l7 -5 m-7 5 l-1 -8" stroke="#c8d6ea" stroke-width="2.4" stroke-linecap="round" opacity=".8"/>` +
        // three buttons, same rhythm as the kicker's three dashes
        `<circle cx="120" cy="110" r="2" fill="#0a1020" opacity=".45"/>` +
        `<circle cx="120" cy="119" r="2" fill="#0a1020" opacity=".45"/>` +
        `<circle cx="120" cy="128" r="2" fill="#0a1020" opacity=".45"/>` +
      `</svg>`;
    return f;
  }

})();


/* Marks the body once the page has moved, so a sticky header can raise a shadow only when
   there is something underneath it. Passive, and it writes the class only when it changes. */
(function () {
  var on = false;
  addEventListener('scroll', function () {
    var now = (scrollY || document.documentElement.scrollTop) > 4;
    if (now !== on) { on = now; document.body.classList.toggle('scrolled', on); }
  }, { passive: true });
})();
