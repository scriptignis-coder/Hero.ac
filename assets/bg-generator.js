/* HeRo Shield - animated background and banner generator.
 *
 * Draws the operator's name as a short looping animation and encodes it as a GIF, all in the
 * browser. The scanner window plays GIFs and shows a still for everything else.
 *
 *   HSBG.designs                          [{ id, name, note }]
 *   HSBG.sizes                            { scanner: {w,h}, banner: {w,h} }
 *   HSBG.LOOP                             length of the loop in seconds
 *   HSBG.draw(ctx, opts, t)               one frame, t in [0,1); opts { name, sub, color, design, size }
 *   HSBG.ready(design)                    Promise: the fonts this design needs are loaded
 *   HSBG.gif(opts, onProgress)            Promise<data:image/gif;base64,...>
 *
 * Every painter must give the same picture at t = 0 and t = 1, or the loop jumps.
 */
(function (w) {
  'use strict';

  const TAU = Math.PI * 2, LOOP = 4, FRAMES = 80;
  // v45: the GIF is drawn at twice the size, so it stays sharp when Windows zooms the scanner (125%, 150%, 4K)
  const SCALE = 2;
  const sizes = { scanner: { w: 500, h: 300 }, banner: { w: 680, h: 240 } };

  // ── fonts ────────────────────────────────────────────────────────────────────────────
  if (!document.querySelector('link[data-hsbg]')) {
    const l = document.createElement('link');
    l.rel = 'stylesheet'; l.dataset.hsbg = '1';
    l.href = 'https://fonts.googleapis.com/css2?family=Mr+Dafoe&family=Sora:wght@400;800&display=swap';
    document.head.appendChild(l);
  }
  const BOLD = (s) => `800 ${s}px Sora, "Segoe UI", system-ui, sans-serif`;
  const HAND = (s) => `400 ${s}px "Mr Dafoe", "Segoe Script", cursive`;
  const ready = (design) => Promise.race([
    Promise.all([document.fonts.load(BOLD(40)), document.fonts.load('400 12px Sora'), design === 'signature' ? document.fonts.load(HAND(40)) : 0]).catch(() => 0),
    new Promise((r) => setTimeout(r, 4000)),               // no font server: the fallback is used
  ]);

  // ── small tools ──────────────────────────────────────────────────────────────────────
  function rgb(hex) {
    const h = String(hex || '#3b82f6').replace('#', '');
    const n = parseInt(h.length === 3 ? h.split('').map((c) => c + c).join('') : h, 16) || 0;
    return { r: (n >> 16) & 255, g: (n >> 8) & 255, b: n & 255 };
  }
  const mix = (c, a) => `rgba(${c.r},${c.g},${c.b},${a})`;
  const toward = (c, to, k) => ({ r: Math.round(c.r + (to.r - c.r) * k), g: Math.round(c.g + (to.g - c.g) * k), b: Math.round(c.b + (to.b - c.b) * k) });
  const WHITE = { r: 255, g: 255, b: 255 }, BLACK = { r: 3, g: 4, b: 8 };
  const light = (c, k) => toward(c, WHITE, k), dark = (c, k) => toward(c, BLACK, k);
  const clamp = (v, a, b) => (v < a ? a : v > b ? b : v);
  /** 0 before a, 1 after b, a soft curve between. */
  const ramp = (t, a, b) => { const k = clamp((t - a) / (b - a), 0, 1); return k * k * (3 - 2 * k); };
  const out = (k) => 1 - Math.pow(1 - k, 3);
  /** In by `a`, held, out by the end: what most designs do with the name. */
  const stay = (t, a0, a1, b0, b1) => ramp(t, a0, a1) * (1 - ramp(t, b0, b1));
  function seeded(n) { let s = n * 7919 + 17; return () => { s = (s * 16807) % 2147483647; return s / 2147483647; }; }
  const cache = new Map();
  function once(key, make) {
    if (!cache.has(key)) { if (cache.size > 60) cache.delete(cache.keys().next().value); cache.set(key, make()); }
    return cache.get(key);
  }
  function sheet(W, H, paint) { const c = document.createElement('canvas'); c.width = W; c.height = H; paint(c.getContext('2d', { willReadFrequently: true })); return c; }

  function glow(x, cx, cy, r, c, a, ry) {
    x.save(); x.translate(cx, cy); x.scale(1, (ry || r) / r);
    const g = x.createRadialGradient(0, 0, 0, 0, 0, r);
    g.addColorStop(0, mix(c, a)); g.addColorStop(0.5, mix(c, a * 0.32)); g.addColorStop(1, mix(c, 0));
    x.fillStyle = g; x.fillRect(-r, -r, r * 2, r * 2); x.restore();
  }

  /** The ground every design stands on: black, with the accent as light coming from below. */
  function ground(x, S, o, extra) {
    const key = ['g', o.design, o.color, S.W, S.H].join();
    x.drawImage(once(key, () => sheet(S.W, S.H, (g) => {
      const l = g.createLinearGradient(0, 0, 0, S.H);
      l.addColorStop(0, '#030408'); l.addColorStop(1, mix(dark(S.c, 0.86), 1));
      g.fillStyle = l; g.fillRect(0, 0, S.W, S.H);
      if (extra) extra(g);
    })), 0, 0);
  }

  /** Largest size at which the name fits. */
  function fit(x, name, font, max, width, track) {
    let s = max;
    for (; s > 14; s -= 1) { x.font = font(s); x.letterSpacing = (track || 0) * s + 'px'; if (x.measureText(name).width <= width) break; }
    return s;
  }
  /** Sets the font once and hands back the measures. */
  function lay(x, S, font, max, track) {
    const key = ['f', S.name, max, track, S.W, font(1)].join();
    const size = once(key + document.fonts.check(font(20)), () => fit(x, S.name, font, max, S.W - 72, track));
    x.font = font(size); x.letterSpacing = (track || 0) * size + 'px'; x.textAlign = 'center'; x.textBaseline = 'middle';
    S.track = (track || 0) * size + 'px';
    return { size, wide: x.measureText(S.name).width };
  }

  /** The line under the name. */
  function under(x, S, y, a, c) {
    if (!S.sub || a <= 0) return;
    x.save(); x.globalAlpha = a; x.font = '400 13px Sora, "Segoe UI", system-ui, sans-serif'; x.letterSpacing = '0.4px';
    x.textAlign = 'center'; x.textBaseline = 'middle'; x.fillStyle = mix(c || light(S.c, 0.62), 0.95);
    x.fillText(S.sub, S.cx, y); x.restore();
  }
  function star(x, cx, cy, r, c, a) {
    if (a <= 0) return;
    x.save(); x.translate(cx, cy); x.globalAlpha = a; x.fillStyle = mix(c, 1); x.beginPath();
    for (let i = 0; i < 8; i++) { const q = i * TAU / 8, k = i % 2 ? r * 0.16 : r; x.lineTo(Math.cos(q) * k, Math.sin(q) * k); }
    x.fill(); x.restore();
  }

  const designs = [
    { id: 'lens', name: 'Magnifier', note: 'Your name comes up under the glass' },
    { id: 'steel', name: 'Steel', note: 'Solid letters, light running over them' },
    { id: 'neon', name: 'Neon', note: 'Drawn in light over a wet floor' },
    { id: 'signature', name: 'Signature', note: 'Signed by hand' },
    { id: 'ice', name: 'Snow night', note: 'Snow falling and settling on the name' },
    { id: 'newyear', name: 'New Year', note: 'Gold letters and fireworks' },
    { id: 'dust', name: 'Particles', note: 'Hundreds of dots form the name' },
    { id: 'sweep', name: 'Disk sweep', note: 'A scan crossing every block of the disk' },
  ];

  const painters = {
    // The brand's own instrument. Letters wait in the dark, the glass crosses them, and what it
    // has passed stays lit.
    lens(x, S, o, t) {
      const { W, H, c, cx, cy } = S;
      ground(x, S, o, (g) => {
        glow(g, W / 2, H * 1.12, W * 0.62, c, 0.55, H * 0.6);
        g.strokeStyle = mix(light(c, 0.3), 0.05); g.lineWidth = 1;
        for (let i = 0.5; i < W; i += 25) { g.beginPath(); g.moveTo(i, 0); g.lineTo(i, H); g.stroke(); }
        for (let i = 0.5; i < H; i += 25) { g.beginPath(); g.moveTo(0, i); g.lineTo(W, i); g.stroke(); }
      });
      const f = lay(x, S, BOLD, 74, -0.045), R = Math.max(44, f.size * 0.86);
      const k = clamp(t / 0.5, 0, 1), go = k * k * (3 - 2 * k), fade = 1 - ramp(t, 0.88, 0.985);
      const from = cx - f.wide / 2 - R * 1.7, to = cx + f.wide / 2 + R * 2.4;
      const lx = from + (to - from) * go, ly = cy + Math.sin(go * TAU) * 7;

      x.fillStyle = mix(light(c, 0.2), 0.10); x.fillText(S.name, cx, cy);
      x.globalAlpha = 0.24; x.drawImage(edge(x, S, cy, 1.6, light(c, 0.45)), 0, 0); x.globalAlpha = 1;
      // behind the glass: lit
      x.save(); x.globalAlpha = fade; x.beginPath(); x.rect(0, 0, lx, H); x.clip();
      x.shadowColor = mix(c, 0.9); x.shadowBlur = 26; x.fillStyle = '#fff'; x.fillText(S.name, cx, cy);
      x.shadowBlur = 0; x.fillStyle = tall(x, cy, f.size, '#ffffff', mix(light(c, 0.55), 1)); x.fillText(S.name, cx, cy); x.restore();

      if (t < 0.56) {
        const a = ramp(t, 0, 0.05) * (1 - ramp(t, 0.47, 0.55));
        x.save(); x.globalAlpha = a; x.beginPath(); x.arc(lx, ly, R, 0, TAU); x.save(); x.clip();
        x.fillStyle = mix(dark(c, 0.8), 1); x.fillRect(lx - R, ly - R, R * 2, R * 2); glow(x, lx, ly, R * 1.25, c, 0.6);
        x.translate(lx, ly); x.scale(1.34, 1.34); x.translate(-lx, -ly);
        x.fillStyle = '#fff'; x.fillText(S.name, cx, cy); x.restore();
        const m = x.createLinearGradient(lx - R, ly - R, lx + R, ly + R);
        m.addColorStop(0, '#fff'); m.addColorStop(0.35, mix(light(c, 0.25), 1)); m.addColorStop(0.6, '#e8eefc'); m.addColorStop(1, mix(dark(c, 0.35), 1));
        x.lineCap = 'round'; x.strokeStyle = m; x.lineWidth = 9;
        const q = Math.PI * 0.25, hx = Math.cos(q), hy = Math.sin(q);
        x.beginPath(); x.moveTo(lx + hx * (R + 5), ly + hy * (R + 5)); x.lineTo(lx + hx * (R + 40), ly + hy * (R + 40)); x.stroke();
        x.lineWidth = 5; x.shadowColor = mix(c, 0.8); x.shadowBlur = 14; x.beginPath(); x.arc(lx, ly, R, 0, TAU); x.stroke();
        x.shadowBlur = 0; x.strokeStyle = 'rgba(255,255,255,.55)'; x.lineWidth = 3; x.beginPath(); x.arc(lx, ly, R - 9, Math.PI * 1.08, Math.PI * 1.42); x.stroke();
        x.restore();
      }
      const p = ramp(t, 0.5, 0.56) * (1 - ramp(t, 0.6, 0.7));
      star(x, cx + f.wide / 2 - 4, cy - f.size * 0.36, 20 * p, WHITE, p);
      under(x, S, cy + f.size * 0.62 + 14, stay(t, 0.46, 0.56, 0.88, 0.97));
    },

    // Letters with real depth: the sides are the same word drawn again and again, one pixel lower.
    steel(x, S, o, t) {
      const { W, H, c, cx, cy } = S;
      ground(x, S, o, (g) => { glow(g, W / 2, cy + 20, W * 0.55, c, 0.38, H * 0.62); });
      const f = lay(x, S, BOLD, 80, -0.05), a = out(clamp(t / 0.16, 0, 1)), gone = ramp(t, 0.9, 0.99);
      const depth = 9, yy = cy + (1 - a) * 26;
      x.save(); x.globalAlpha = a * (1 - gone);
      x.save(); x.shadowColor = mix(c, 0.75); x.shadowBlur = 40; x.shadowOffsetY = 14; x.fillStyle = mix(dark(c, 0.6), 1); x.fillText(S.name, cx, yy + depth); x.restore();
      for (let i = depth; i > 0; i--) { x.fillStyle = mix(dark(c, 0.35 + i / depth * 0.45), 1); x.fillText(S.name, cx, yy + i); }
      const g = x.createLinearGradient(0, yy - f.size * 0.42, 0, yy + f.size * 0.4);
      g.addColorStop(0, '#ffffff'); g.addColorStop(0.44, mix(light(c, 0.72), 1)); g.addColorStop(0.5, mix(light(c, 0.12), 1)); g.addColorStop(0.62, mix(light(c, 0.35), 1)); g.addColorStop(1, '#f4f8ff');
      x.fillStyle = g; x.fillText(S.name, cx, yy);
      if (a > 0.999) { x.globalAlpha = 0.75 * (1 - gone); x.drawImage(edge(x, S, cy, 1.3, WHITE), 0, 0); x.globalAlpha = 1 - gone; }
      // the light: only ever seen on the letters
      const ls = S.track, L = once(['steel', S.name, W, H, f.size, x.font].join(), () => sheet(W, H, (q) => { q.font = x.font; q.letterSpacing = ls; q.textAlign = 'center'; q.textBaseline = 'middle'; q.fillStyle = '#fff'; q.fillText(S.name, cx, cy); }));
      for (const [s0, s1] of [[0.18, 0.44], [0.56, 0.84]]) {
        const k = clamp((t - s0) / (s1 - s0), 0, 1); if (k <= 0 || k >= 1) continue;
        const px = cx - f.wide / 2 - 60 + (f.wide + 120) * k;
        const b = sheetTmp(W, H); b.globalCompositeOperation = 'source-over'; b.clearRect(0, 0, W, H); b.drawImage(L, 0, 0); b.globalCompositeOperation = 'source-in';
        const s = b.createLinearGradient(px - 34, 0, px + 34, 22); s.addColorStop(0, 'rgba(255,255,255,0)'); s.addColorStop(0.5, 'rgba(255,255,255,1)'); s.addColorStop(1, 'rgba(255,255,255,0)');
        b.fillStyle = s; b.fillRect(0, 0, W, H); x.drawImage(b.canvas, 0, 0);
        star(x, clamp(px, cx - f.wide / 2, cx + f.wide / 2), yy - f.size * 0.35, 17 * Math.sin(k * Math.PI), WHITE, Math.sin(k * Math.PI));
      }
      x.restore();
      under(x, S, cy + f.size * 0.6 + 24, stay(t, 0.14, 0.26, 0.9, 0.98));
    },

    // A tube being switched on: outline first, two flickers, then full light and its reflection.
    neon(x, S, o, t) {
      const { W, H, c, cx } = S, cy = S.cy - 4, floor = Math.min(H - 62, cy + 62);
      ground(x, S, o, (g) => {
        const l = g.createLinearGradient(0, floor, 0, H); l.addColorStop(0, mix(dark(c, 0.62), 1)); l.addColorStop(1, '#020306');
        g.fillStyle = l; g.fillRect(0, floor, W, H - floor); g.fillStyle = mix(light(c, 0.3), 0.35); g.fillRect(0, floor, W, 1);
      });
      const f = lay(x, S, BOLD, 70, -0.02);
      const draw0 = clamp(t / 0.34, 0, 1), flick = t < 0.34 ? 0 : t < 0.36 ? 0.9 : t < 0.385 ? 0.15 : t < 0.4 ? 0.8 : t < 0.425 ? 0.25 : 1;
      const off = 1 - ramp(t, 0.93, 0.985), on = flick * off;
      const tube = (g) => {
        g.lineJoin = 'round'; g.lineCap = 'round';
        const len = f.size * 5.4;
        if (draw0 < 1) {
          g.setLineDash([len * draw0, len]); g.globalAlpha = 0.9; g.strokeStyle = mix(light(c, 0.35), 1); g.lineWidth = 3.4; g.strokeText(S.name, cx, cy); g.setLineDash([]);
          g.globalAlpha = 1; g.globalCompositeOperation = 'destination-out'; g.fillText(S.name, cx, cy); g.globalCompositeOperation = 'source-over'; return;
        }
        g.globalAlpha = 0.8 * off; g.drawImage(edge(x, S, cy, 3.4, light(c, 0.35)), 0, 0);
        if (on > 0.01) {
          g.globalAlpha = on; g.shadowColor = mix(c, 1); g.shadowBlur = 30; const e = edge(x, S, cy, 6.5, c); g.drawImage(e, 0, 0); g.drawImage(e, 0, 0);
          g.shadowBlur = 0; g.globalAlpha = on * 0.2; g.fillStyle = mix(light(c, 0.3), 1); g.fillText(S.name, cx, cy);
          g.globalAlpha = on; g.shadowBlur = 6; g.drawImage(edge(x, S, cy, 3.2, WHITE), 0, 0); g.shadowBlur = 0;
        }
      };
      glow(x, cx, cy, W * 0.5, c, 0.34 * on, 120);
      const b = sheetTmp(W, H); b.clearRect(0, 0, W, H); b.save(); b.globalCompositeOperation = 'source-over'; b.font = x.font; b.letterSpacing = S.track; b.textAlign = 'center'; b.textBaseline = 'middle'; tube(b); b.restore();
      x.drawImage(b.canvas, 0, 0);
      x.save(); x.beginPath(); x.rect(0, floor + 1, W, H); x.clip(); x.translate(0, floor * 2); x.scale(1, -1); x.globalAlpha = 0.34; x.filter = 'blur(2.2px)'; x.drawImage(b.canvas, 0, 0); x.restore();
      under(x, S, floor + 26, on, light(c, 0.75));
    },

    // The name written by hand: revealed along the direction of writing, with a light at the pen.
    signature(x, S, o, t) {
      const { W, H, c, cx, cy } = S;
      ground(x, S, o, (g) => { glow(g, W * 0.5, H * 0.45, W * 0.55, c, 0.3, H * 0.7); });
      const f = lay(x, S, HAND, 118, 0), k = clamp(t / 0.42, 0, 1), go = 0.5 - Math.cos(k * Math.PI) / 2, fade = 1 - ramp(t, 0.9, 0.99);
      const x0 = cx - f.wide / 2 - 14, x1 = cx + f.wide / 2 + 22, px = x0 + (x1 - x0) * go;
      const b = sheetTmp(W, H); b.clearRect(0, 0, W, H); b.save(); b.globalCompositeOperation = 'source-over';
      b.font = x.font; b.letterSpacing = '0px'; b.textAlign = 'center'; b.textBaseline = 'middle';
      b.shadowColor = mix(c, 1); b.shadowBlur = 20; b.fillStyle = '#fff'; b.fillText(S.name, cx, cy); b.shadowBlur = 0;
      b.fillStyle = tall(b, cy, f.size, '#ffffff', mix(light(c, 0.5), 1)); b.fillText(S.name, cx, cy);
      if (k < 1) { b.globalCompositeOperation = 'destination-in'; const m = b.createLinearGradient(px - 26, 0, px + 6, 12); m.addColorStop(0, '#000'); m.addColorStop(1, 'rgba(0,0,0,0)'); b.fillStyle = m; b.fillRect(0, 0, W, H); }
      b.restore(); x.globalAlpha = fade; x.drawImage(b.canvas, 0, 0);
      const u = ramp(t, 0.42, 0.56), uy = cy + f.size * 0.42;
      if (u > 0) {                                                  // the line under a signature
        x.save(); x.lineCap = 'round'; x.shadowColor = mix(c, 1); x.shadowBlur = 14; x.strokeStyle = mix(light(c, 0.55), 1);
        const n = 60, last = Math.round(n * u);
        for (let i = 0; i < last; i++) { const p = i / n, q = (i + 1) / n; x.lineWidth = 0.8 + Math.sin(p * Math.PI) * 3.4; x.beginPath(); x.moveTo(x0 + 24 + (x1 - x0 - 60) * p, uy - Math.sin(p * 2.6) * 8 + 6); x.lineTo(x0 + 24 + (x1 - x0 - 60) * q, uy - Math.sin(q * 2.6) * 8 + 6); x.stroke(); }
        x.restore();
      }
      if (k > 0 && k < 1) { const y = cy + Math.sin(go * f.size * 0.42) * f.size * 0.2; glow(x, px, y, 46, light(c, 0.6), 0.9); star(x, px, y, 13, WHITE, 1); }
      x.globalAlpha = 1;
      under(x, S, uy + 30, stay(t, 0.5, 0.62, 0.9, 0.98));
    },

    // Winter. The snow on the letters is the letters themselves, moved up and cut by the word.
    ice(x, S, o, t) {
      const { W, H, c, cx, cy } = S;
      ground(x, S, o, (g) => {
        glow(g, W * 0.82, H * 0.2, 130, light(c, 0.55), 0.32); g.fillStyle = mix(light(c, 0.86), 0.95); g.beginPath(); g.arc(W * 0.86, H * 0.17, 15, 0, TAU); g.fill();
        const hill = (y, amp, w1, ph, col) => { g.fillStyle = col; g.beginPath(); g.moveTo(0, H); for (let i = 0; i <= W; i += 4) g.lineTo(i, y + Math.sin(i / w1 + ph) * amp + Math.sin(i / w1 * 2.3 + ph) * amp * 0.4); g.lineTo(W, H); g.fill(); };
        hill(H - 58, 13, 90, 1, mix(dark(c, 0.66), 1)); 
        const r = seeded(4); g.fillStyle = mix(dark(c, 0.86), 1);
        for (let i = 0; i < 30; i++) { const px = i * W / 29 + r() * 9, h = 16 + r() * 24, by = H - 34 + r() * 8; for (let k = 0; k < 3; k++) { g.beginPath(); g.moveTo(px, by - h + k * h * 0.24); g.lineTo(px - h * (0.16 + k * 0.08), by - h * 0.5 + k * h * 0.26); g.lineTo(px + h * (0.16 + k * 0.08), by - h * 0.5 + k * h * 0.26); g.fill(); } }
        hill(H - 24, 7, 120, 3, mix(light(c, 0.8), 1)); hill(H - 14, 5, 80, 0, '#ffffff');
      });
      const f = lay(x, S, BOLD, 74, -0.04), a = stay(t, 0.0, 0.1, 0.92, 0.995), y = cy + 4;
      const snow = ramp(t, 0.12, 0.62) * (1 - ramp(t, 0.92, 0.995));
      x.save(); x.globalAlpha = a; x.shadowColor = mix(c, 0.95); x.shadowBlur = 28; x.fillStyle = mix(c, 1); x.fillText(S.name, cx, y); x.shadowBlur = 0;
      const g = x.createLinearGradient(0, y - f.size * 0.4, 0, y + f.size * 0.4); g.addColorStop(0, mix(light(c, 0.82), 1)); g.addColorStop(1, mix(light(c, 0.08), 1)); x.fillStyle = g; x.fillText(S.name, cx, y);
      if (snow > 0.02) x.drawImage(cap(x, S, f, y, Math.max(1, Math.round(snow * 7))), 0, 0);
      x.restore();
      const r = seeded(9);
      for (let i = 0; i < 90; i++) {
        const near = r(), px = r() * W, sp = 1 + Math.floor(near * 2.4), ph = r(), q = (ph + t * sp) % 1, sz = 0.6 + near * 1.7;
        x.fillStyle = `rgba(255,255,255,${0.25 + near * 0.6})`; x.beginPath(); x.arc((px + Math.sin((q + ph) * TAU) * 9 + W) % W, q * (H + 12) - 6, sz, 0, TAU); x.fill();
      }
      under(x, S, y + f.size * 0.6 + 12, a, light(c, 0.8));
    },

    newyear(x, S, o, t) {
      const { W, H, c, cx, cy } = S, gold = { r: 255, g: 201, b: 92 };
      ground(x, S, o, (g) => {
        glow(g, W / 2, H * 1.1, W * 0.7, gold, 0.24, H * 0.5); const r = seeded(21); g.fillStyle = '#04050a';
        for (let i = 0; i < W;) { const w0 = 12 + r() * 26, h = 14 + r() * 40; g.fillStyle = '#05060c'; g.fillRect(i, H - h, w0, h); g.fillStyle = mix(gold, 0.55); for (let a = i + 3; a < i + w0 - 3; a += 5) for (let b = H - h + 5; b < H - 3; b += 7) if (r() < 0.3) g.fillRect(a, b, 1.6, 2.2); i += w0 + 1; }
      });
      x.save(); x.globalCompositeOperation = 'lighter';
      const shots = [[0.18, 0.26, 0.02, 74, c], [0.83, 0.22, 0.17, 84, gold], [0.5, 0.15, 0.34, 66, light(c, 0.35)], [0.14, 0.42, 0.5, 60, gold], [0.88, 0.45, 0.63, 66, c]];
      shots.forEach(([sx, sy, s, R, col], n) => {
        const X = sx * W, Y = sy * H, up = clamp((t - s + 0.02) / 0.09, 0, 1), k = clamp((t - s - 0.07) / 0.3, 0, 1), r = seeded(n + 40);
        if (up > 0 && up < 1) { const y = H - (H - Y) * out(up); x.strokeStyle = mix(col, 0.8); x.lineWidth = 1.6; x.beginPath(); x.moveTo(X, y); x.lineTo(X, y + 20 * (1 - up) + 4); x.stroke(); }
        if (k <= 0 || k >= 1) return;
        glow(x, X, Y, R * 1.1, col, 0.6 * (1 - k)); x.lineCap = 'round';
        for (let i = 0; i < 70; i++) {
          const q = i / 70 * TAU + r() * 0.1, v = R * [1, 0.72, 0.42][i % 3] * (0.88 + r() * 0.2), d = out(k) * v, e = out(Math.max(0, k - 0.13)) * v, dy = k * k * 24, al = Math.pow(1 - k, 0.75);
          x.strokeStyle = mix(i % 4 ? light(col, 0.12) : WHITE, al); x.lineWidth = 2; x.beginPath(); x.moveTo(X + Math.cos(q) * e, Y + Math.sin(q) * e + dy * 0.8); x.lineTo(X + Math.cos(q) * d, Y + Math.sin(q) * d + dy); x.stroke();
        }
      });
      x.restore();
      const f = lay(x, S, BOLD, 74, -0.04), a = stay(t, 0.02, 0.14, 0.93, 0.995), z = 0.94 + 0.06 * out(clamp((t - 0.02) / 0.16, 0, 1));
      x.save(); x.globalAlpha = a; x.translate(cx, cy); x.scale(z, z); x.shadowColor = 'rgba(255,170,40,.7)'; x.shadowBlur = 30; x.fillStyle = '#7a4a08'; x.fillText(S.name, 0, 4); x.shadowBlur = 0;
      for (let i = 4; i > 0; i--) { x.fillStyle = `rgb(${110 + i * 4},${66 + i * 3},14)`; x.fillText(S.name, 0, i); }
      const g = x.createLinearGradient(0, -f.size * 0.4, 0, f.size * 0.38); g.addColorStop(0, '#fff8dc'); g.addColorStop(0.45, '#ffd566'); g.addColorStop(0.53, '#c98a1c'); g.addColorStop(1, '#ffe9a8'); x.fillStyle = g; x.fillText(S.name, 0, 0); x.restore();
      const r = seeded(77); for (let i = 0; i < 7; i++) { const p = (t * 2 + i / 7) % 1, q = Math.sin(p * Math.PI); star(x, cx + (r() - 0.5) * f.wide, cy + (r() - 0.5) * f.size * 0.7, 9 * q, WHITE, q * a); }
      under(x, S, cy + f.size * 0.6 + 14, a, { r: 255, g: 233, b: 178 });
    },

    // The dots are placed on the letters' own pixels, so any name in any alphabet works.
    dust(x, S, o, t) {
      const { W, H, c, cx, cy } = S;
      ground(x, S, o, (g) => { glow(g, W / 2, cy, W * 0.5, c, 0.26, H * 0.55); });
      const f = lay(x, S, BOLD, 78, -0.04), font = x.font, ls = S.track;
      const pts = once(['dust', S.name, W, H, f.size, font].join(), () => {
        const m = sheet(W, H, (g) => { g.font = font; g.letterSpacing = ls; g.textAlign = 'center'; g.textBaseline = 'middle'; g.fillStyle = '#fff'; g.fillText(S.name, cx, cy); });
        const d = m.getContext('2d').getImageData(0, 0, W, H).data, all = [], r = seeded(3);
        for (let y = 0; y < H; y += 2) for (let q = 0; q < W; q += 2) if (d[(y * W + q) * 4 + 3] > 130) all.push([q, y]);
        while (all.length > 2600) all.splice(Math.floor(r() * all.length), 1);
        return all.map(([px, y]) => ({ x: px, y, a: r() * TAU, d: 60 + r() * 230, z: r(), w: r() }));
      });
      x.fillStyle = '#fff';
      for (const p of pts) {
        const lag = (p.x / W) * 0.12 + p.w * 0.05, k = out(clamp((t - lag) / 0.3, 0, 1)), g = ramp(t, 0.8 + lag * 0.5, 0.97 + p.w * 0.03);
        const far = (1 - k) * p.d + g * p.d * 0.55, q = p.a + (1 - k) * 2.2 - g * 1.4, al = k * (1 - g);
        if (al < 0.02) continue;
        x.fillStyle = mix(light(c, 0.15 + p.z * 0.85), al); const s = 1.3 + p.z * 0.9;
        x.fillRect(p.x + Math.cos(q) * far, p.y + Math.sin(q) * far * 0.6, s, s);
      }
      const solid = stay(t, 0.4, 0.52, 0.76, 0.84);
      if (solid > 0) { x.save(); x.globalAlpha = solid; x.shadowColor = mix(c, 0.9); x.shadowBlur = 24; x.fillStyle = tall(x, cy, f.size, '#ffffff', mix(light(c, 0.55), 1)); x.fillText(S.name, cx, cy); x.restore(); }
      under(x, S, cy + f.size * 0.62 + 14, stay(t, 0.42, 0.54, 0.8, 0.9));
    },

    // A disk as a map of blocks. The scan crosses it; a few blocks answer in red.
    sweep(x, S, o, t) {
      const { W, H, c, cx, cy } = S, B = 20, red = { r: 255, g: 70, b: 92 };
      ground(x, S, o);
      const r = seeded(12), k = clamp(t / 0.62, 0, 1), px = -90 + (W + 260) * k, fade = 1 - ramp(t, 0.9, 0.99);
      for (let i = 0; i * B < W; i++) for (let j = 0; j * B < H; j++) {
        const v = r(), bad = r() < 0.03, X = i * B, Y = j * B, d = px - X - Math.abs(Y - cy) * 0.35;
        const hit = d > 0 ? Math.exp(-d / 46) : 0, edge = clamp(Math.abs(Y - cy) / (H * 0.5), 0, 1);
        const a = (0.035 + v * 0.05) + hit * 0.7 * (0.45 + v * 0.55), keep = bad && d > 0 ? 0.75 * fade * (0.4 + edge * 0.6) : 0;
        x.fillStyle = keep > a ? mix(red, keep) : mix(hit > 0.5 ? light(c, (hit - 0.5) * 1.2) : c, a);
        x.fillRect(X + 1.5, Y + 1.5, B - 3, B - 3);
      }
      const v = once(['swv', W, H, cy].join(), () => sheet(W, H, (g) => glow(g, cx, cy, W * 0.52, BLACK, 0.98, 92)));
      x.globalAlpha = 0.9; x.drawImage(v, 0, 0); x.drawImage(v, 0, 0); x.globalAlpha = 1;
      const f = lay(x, S, BOLD, 72, -0.045);
      x.save(); x.beginPath(); x.rect(0, 0, px - 10, H); x.clip(); x.globalAlpha = fade;
      x.shadowColor = mix(c, 1); x.shadowBlur = 24; x.fillStyle = tall(x, cy, f.size, '#ffffff', mix(light(c, 0.6), 1)); x.fillText(S.name, cx, cy); x.restore();
      under(x, S, cy + f.size * 0.62 + 12, stay(t, 0.5, 0.62, 0.9, 0.98));
    },
  };

  function tall(x, cy, size, a, b) { const g = x.createLinearGradient(0, cy - size * 0.36, 0, cy + size * 0.42); g.addColorStop(0, a); g.addColorStop(0.35, a); g.addColorStop(1, b); return g; }

  /** Only the outside line of the word. Letters built from overlapping parts show their seams otherwise. */
  function edge(x, S, y, wide, col) {
    const font = x.font, ls = S.track;
    return once(['edge', S.name, S.W, S.H, y, wide, font, ls, mix(col, 1)].join(), () => sheet(S.W, S.H, (g) => {
      g.font = font; g.letterSpacing = ls; g.textAlign = 'center'; g.textBaseline = 'middle'; g.lineJoin = 'round'; g.strokeStyle = mix(col, 1); g.lineWidth = wide; g.strokeText(S.name, S.cx, y);
      g.globalCompositeOperation = 'destination-out'; g.fillText(S.name, S.cx, y);
    }));
  }

  let tmp = null;
  function sheetTmp(W, H) {
    if (!tmp || tmp.canvas.width !== W || tmp.canvas.height !== H) { const c = document.createElement('canvas'); c.width = W; c.height = H; tmp = c.getContext('2d'); }
    return tmp;
  }

  /** Snow lying on the letters: every top edge of the word gets up to `h` pixels of it. */
  function cap(x, S, f, y, h) {
    const font = x.font, ls = S.track;
    return once(['cap', S.name, S.W, S.H, f.size, y, h, font].join(), () => sheet(S.W, S.H, (g) => {
      const m = sheet(S.W, S.H, (q) => { q.font = font; q.letterSpacing = ls; q.textAlign = 'center'; q.textBaseline = 'middle'; q.fillStyle = '#fff'; q.fillText(S.name, S.cx, y); });
      const d = m.getContext('2d').getImageData(0, 0, S.W, S.H).data, top = new Array(S.W).fill(-1);
      for (let i = 0; i < S.W; i++) for (let j = 0; j < S.H; j++) if (d[(j * S.W + i) * 4 + 3] > 120) { top[i] = j; break; }
      const joined = (a, b) => top[a] >= 0 && top[b] >= 0 && Math.abs(top[a] - top[b]) < 3;
      g.fillStyle = '#fff';
      for (let i = 1; i < S.W - 1; i++) {
        if (top[i] < 0) continue;
        let l = 0, r = 0; while (l < 9 && joined(i - l, i - l - 1)) l++; while (r < 9 && joined(i + r, i + r + 1)) r++;
        const slope = Math.abs((top[Math.min(S.W - 1, i + r)] - top[Math.max(0, i - l)]) / Math.max(1, l + r));
        const n = h * Math.sqrt(Math.min(l, r) / 9) * (0.85 + 0.15 * Math.sin(i * 0.4)) * Math.max(0, 1 - slope * 0.7);
        if (n > 0.4) g.fillRect(i, top[i] - n, 1.2, n + 1.6 + h * 0.12);
      }
    }));
  }

  function draw(x, o, t) {
    const sz = sizes[o.size] || sizes.scanner, W = sz.w, H = sz.h;
    const name = (o.name || '').trim() || 'Your name';
    // In the scanner the lower half belongs to the progress bar, so the name stands above it.
    const S = { W, H, c: rgb(o.color), cx: W / 2, cy: o.size === 'banner' ? H * 0.45 : H * 0.37, name, sub: (o.sub || '').trim() };
    x.save(); x.setTransform(x.canvas.width / W, 0, 0, x.canvas.height / H, 0, 0);
    (painters[o.design] || painters.lens)(x, S, o, ((t % 1) + 1) % 1); x.restore();
  }

  // ── the GIF ──────────────────────────────────────────────────────────────────────────
  function Out() { this.a = new Uint8Array(1 << 20); this.n = 0; }
  Out.prototype.u8 = function (v) { if (this.n === this.a.length) { const b = new Uint8Array(this.n * 2); b.set(this.a); this.a = b; } this.a[this.n++] = v; return this; };
  Out.prototype.u16 = function (v) { return this.u8(v & 255).u8((v >> 8) & 255); };
  Out.prototype.str = function (s) { for (let i = 0; i < s.length; i++) this.u8(s.charCodeAt(i)); return this; };

  /**
   * 255 colours for the whole film, by median cut: the box with the widest spread of colours is
   * split until there are enough. Keeping only the most frequent colours, as before, gave all of
   * them to the dark ground and none to the letters.
   */
  function palette(counts) {
    let boxes = [[...counts.entries()].map(([k, n]) => [(k >> 10) & 31, (k >> 5) & 31, k & 31, Math.sqrt(n)])];
    const spread = (b) => { const lo = [31, 31, 31], hi = [0, 0, 0]; let n = 0; for (const p of b) { n += p[3]; for (let i = 0; i < 3; i++) { if (p[i] < lo[i]) lo[i] = p[i]; if (p[i] > hi[i]) hi[i] = p[i]; } } const s = hi.map((v, i) => v - lo[i]), ax = s.indexOf(Math.max(...s)); return { ax, score: s[ax] * Math.pow(n, 0.35), wide: s[ax] }; };
    let info = boxes.map(spread);
    while (boxes.length < 255) {
      let at = -1; for (let i = 0; i < boxes.length; i++) if (info[i].wide > 0 && (at < 0 || info[i].score > info[at].score)) at = i;
      if (at < 0) break;
      const b = boxes[at].sort((p, q) => p[info[at].ax] - q[info[at].ax]); let half = b.reduce((s, p) => s + p[3], 0) / 2, i = 0;
      while (i < b.length - 1 && (half -= b[i][3]) > 0) i++;
      const cut = clamp(i, 1, b.length - 1), l = b.slice(0, cut), r = b.slice(cut);
      boxes[at] = l; info[at] = spread(l); boxes.push(r); info.push(spread(r));
    }
    return boxes.map((b) => { let n = 0; const s = [0, 0, 0]; for (const p of b) { n += p[3]; for (let i = 0; i < 3; i++) s[i] += p[i] * p[3]; } return s.map((v) => { const q = v / n; return Math.round((q * 255) / 31); }); });
  }

  /** LZW, written straight into 255-byte blocks. */
  function lzw(o, idx) {
    const clear = 256, end = 257, tab = lzw.t || (lzw.t = new Int32Array(1 << 20)); let size = 9, next = 258, acc = 0, bits = 0, cur = idx[0];
    const block = new Uint8Array(255); let bn = 0;
    const flush = () => { if (!bn) return; o.u8(bn); for (let i = 0; i < bn; i++) o.u8(block[i]); bn = 0; };
    const emit = (code) => { acc |= code << bits; bits += size; while (bits >= 8) { block[bn++] = acc & 255; if (bn === 255) flush(); acc >>>= 8; bits -= 8; } };
    o.u8(8); tab.fill(0); emit(clear);
    for (let i = 1; i < idx.length; i++) {
      const k = idx[i], key = (cur << 8) | k, hit = tab[key];
      if (hit) { cur = hit; continue; }
      emit(cur);
      if (next < 4096) { tab[key] = next++; if (next - 1 === (1 << size) && size < 12) size++; } else { emit(clear); tab.fill(0); size = 9; next = 258; }
      cur = k;
    }
    emit(cur); emit(end); if (bits > 0) { block[bn++] = acc & 255; if (bn === 255) flush(); } flush(); o.u8(0);
  }

  const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5].map((v) => (v / 15 - 0.5) * 6);   // v45: softer grain

  /**
   * @param {{name,sub,color,design,size,frames,fps}} o
   * @param {(p:number)=>void} [onProgress] 0..1
   */
  async function gif(o, onProgress) {
    await ready(o.design);
    const sz = sizes[o.size] || sizes.scanner, sc = clamp(Number(o.scale) || SCALE, 1, 3), W = Math.round(sz.w * sc), H = Math.round(sz.h * sc), n = clamp(o.frames || FRAMES, 2, 120), delay = Math.max(2, Math.round((LOOP * 100) / n));
    const cv = document.createElement('canvas'); cv.width = W; cv.height = H;
    const x = cv.getContext('2d', { willReadFrequently: true }), tell = (p) => onProgress && onProgress(p), rest = () => new Promise((r) => setTimeout(r, 0));
    const shot = (i) => { draw(x, o, i / n); return x.getImageData(0, 0, W, H).data; };
    // first pass: the colours; second pass: the pictures. Drawing twice needs no room for 80 frames.
    const counts = new Map();
    for (let i = 0; i < n; i += 3) { const d = shot(i); for (let p = 0; p < d.length; p += 4 * (sc > 1 ? 3 : 2)) { const k = ((d[p] >> 3) << 10) | ((d[p + 1] >> 3) << 5) | (d[p + 2] >> 3); counts.set(k, (counts.get(k) || 0) + 1); } tell((i / n) * 0.3); await rest(); }
    const pal = palette(counts), near = new Int16Array(32768).fill(-1), CLEAR = 255;
    const find = (r, g, b) => { const k = ((r >> 3) << 10) | ((g >> 3) << 5) | (b >> 3); let at = near[k]; if (at >= 0) return at; let bd = 1e9; const R = (r & 248) + 4, G = (g & 248) + 4, B = (b & 248) + 4; for (let i = 0; i < pal.length; i++) { const p = pal[i], q = (p[0] - R) * (p[0] - R) * 2 + (p[1] - G) * (p[1] - G) * 4 + (p[2] - B) * (p[2] - B) * 1.5; if (q < bd) { bd = q; at = i; } } near[k] = at; return at; };

    const g = new Out(); g.str('GIF89a').u16(W).u16(H).u8(0xF7).u8(0).u8(0);
    for (let i = 0; i < 256; i++) { const p = pal[i] || [0, 0, 0]; g.u8(p[0]).u8(p[1]).u8(p[2]); }
    g.u8(0x21).u8(0xFF).u8(11).str('NETSCAPE2.0').u8(3).u8(1).u16(0).u8(0);
    const seen = new Uint8Array(W * H).fill(CLEAR), idx = new Uint8Array(W * H);
    for (let i = 0; i < n; i++) {
      const d = shot(i); let any = false;
      for (let y = 0, p = 0, q = 0; y < H; y++) for (let a = 0; a < W; a++, p++, q += 4) {
        const e = BAYER[((y & 3) << 2) | (a & 3)], v = find(clamp(d[q] + e, 0, 255) | 0, clamp(d[q + 1] + e, 0, 255) | 0, clamp(d[q + 2] + e, 0, 255) | 0);
        // only what changed is written; the rest shows the frame before it
        if (v === seen[p]) idx[p] = CLEAR; else { idx[p] = seen[p] = v; any = true; }
      }
      g.u8(0x21).u8(0xF9).u8(4).u8(0x05).u16(delay).u8(CLEAR).u8(0).u8(0x2C).u16(0).u16(0).u16(W).u16(H).u8(0); lzw(g, idx);
      tell(0.3 + (i / n) * 0.68); await rest();
    }
    g.u8(0x3B);
    const url = await new Promise((r) => { const f = new FileReader(); f.onload = () => r(f.result); f.readAsDataURL(new Blob([g.a.subarray(0, g.n)], { type: 'image/gif' })); });
    tell(1); return url;
  }

  w.HSBG = { designs, sizes, draw, gif, ready, LOOP, W: 500, H: 300 };
})(window);
