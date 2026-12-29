/* HeRo Shield FX v38 - background, snow, cursor sparkle and card light.
 * One file for the home page and the dashboard pages.
 *   <script src="/assets/hs-fx.js?v=41" data-lights="1" defer></script>
 * data-lights="1" adds the string lights and the ornaments (December to 7 January only). */
(function () {
  'use strict';
  if (window.__hsfx) return; window.__hsfx = 1;
  const me = document.currentScript || document.querySelector('script[src*="hs-fx.js"]');
  const RM = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const now = new Date(), M = now.getMonth(), D = now.getDate();
  const season = M === 11 || (M === 0 && D <= 7);
  const fine = matchMedia('(hover: hover) and (pointer: fine)').matches;
  const dpr = Math.min(2, window.devicePixelRatio || 1);
  let MX = -9999, MY = -9999;   /* mouse, in canvas pixels */

  const css = `
  .hsfx-bg{position:fixed;inset:0;z-index:-1;pointer-events:none;overflow:hidden}
  .hsfx-bg .g{position:absolute;inset:0;background-image:linear-gradient(rgba(255,255,255,.022) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.022) 1px,transparent 1px);background-size:64px 64px;-webkit-mask-image:radial-gradient(ellipse at 50% 0%,#000 25%,transparent 75%);mask-image:radial-gradient(ellipse at 50% 0%,#000 25%,transparent 75%)}
  .hsfx-bg .o{position:absolute;border-radius:50%;filter:blur(90px)}
  .hsfx-bg .o1{width:44vw;height:44vw;left:-12vw;top:-16vw;background:radial-gradient(circle,rgba(76,141,255,.16),transparent 70%);animation:hsfxD1 28s ease-in-out infinite}
  .hsfx-bg .o2{width:38vw;height:38vw;right:-12vw;top:30vh;background:radial-gradient(circle,rgba(220,226,240,.06),transparent 70%);animation:hsfxD2 34s ease-in-out infinite}
  .hsfx-bg canvas{position:absolute;inset:0;width:100%;height:100%}
  @keyframes hsfxD1{50%{transform:translate(9vw,7vh) scale(1.15)}}
  @keyframes hsfxD2{50%{transform:translate(-8vw,9vh) scale(.9)}}
  .hsfx-cur{position:fixed;inset:0;width:100%;height:100%;z-index:9998;pointer-events:none}
  .hsfx-lights{position:fixed;left:0;right:0;top:0;height:44px;z-index:35;pointer-events:none}
  .hsfx-lights svg{width:100%;height:100%;display:block}
  .hsfx-lights circle{animation:hsfxTw 2.8s ease-in-out infinite}
  @keyframes hsfxTw{0%,100%{opacity:1}42%{opacity:.35}70%{opacity:.9}}
  .hsfx-orns{position:absolute;left:0;right:0;top:0;height:0;z-index:3;pointer-events:none}
  .hsfx-orn{position:absolute;top:0;display:flex;flex-direction:column;align-items:center;transform-origin:50% 0;animation:hsfxSw var(--t,5s) ease-in-out infinite}
  .hsfx-orn i{width:1px;background:linear-gradient(rgba(255,255,255,.04),rgba(255,255,255,.32))}
  .hsfx-orn b{position:relative;width:var(--s,20px);height:var(--s,20px);border-radius:50%;background:radial-gradient(circle at 32% 28%,rgba(255,255,255,.95) 0 8%,var(--c) 30%,color-mix(in srgb,var(--c) 55%,#000) 100%);box-shadow:0 0 16px color-mix(in srgb,var(--c) 55%,transparent),inset -3px -4px 7px rgba(0,0,0,.35)}
  .hsfx-orn b:before{content:"";position:absolute;left:50%;top:-5px;width:7px;height:6px;margin-left:-3.5px;border-radius:2px;background:linear-gradient(#eef0f3,#8a8f99)}
  @keyframes hsfxSw{0%,100%{transform:rotate(-4deg)}50%{transform:rotate(4deg)}}
  .hsfx-spot{--mx:50%;--my:50%}
  .hsfx-l{position:absolute;inset:0;border-radius:inherit;pointer-events:none;opacity:0;transition:opacity .25s;background:radial-gradient(420px circle at var(--mx) var(--my),rgba(130,170,255,.09),transparent 45%)}
  .hsfx-spot:hover>.hsfx-l{opacity:1}
  @media (prefers-reduced-motion: reduce){.hsfx-bg .o,.hsfx-orn,.hsfx-lights circle{animation:none!important}}`;
  const st = document.createElement('style'); st.textContent = css; document.head.appendChild(st);

  function ready(f) { document.readyState === 'loading' ? document.addEventListener('DOMContentLoaded', f) : f(); }
  ready(init);

  function init() {
    /* background layer */
    const bg = document.createElement('div'); bg.className = 'hsfx-bg'; bg.setAttribute('aria-hidden', 'true');
    bg.innerHTML = '<div class="g"></div><div class="o o1"></div><div class="o o2"></div><canvas></canvas>';
    document.body.prepend(bg);
    const cv = bg.querySelector('canvas'), cx = cv.getContext('2d');
    let W, H, P = [], S = [], shoot = null;
    function size() {
      W = cv.width = innerWidth * dpr; H = cv.height = innerHeight * dpr;
      const n = Math.round(innerWidth * innerHeight / 15000);
      P = Array.from({ length: n }, () => ({ x: Math.random() * W, y: Math.random() * H, vx: (Math.random() - .5) * .16 * dpr, vy: (Math.random() - .5) * .16 * dpr, r: (Math.random() * 1.1 + .3) * dpr, a: Math.random() * .55 + .2, t: Math.random() * 6 }));
      const m = Math.round(innerWidth * innerHeight / 9000);
      S = Array.from({ length: m }, () => flake(true));
    }
    function flake(any) {
      const big = Math.random() < .14;
      return { x: Math.random() * W, y: any ? Math.random() * H : -20 * dpr, r: (big ? 7 + Math.random() * 9 : .8 + Math.random() * 1.8) * dpr, big,
        vy: (big ? .18 + Math.random() * .25 : .35 + Math.random() * .6) * dpr, ph: Math.random() * 6.3, sw: .3 + Math.random() * .6, a: big ? .035 + Math.random() * .05 : .25 + Math.random() * .45 };
    }
    size(); addEventListener('resize', size);
    const LINK = 120 * dpr;
    function frame(ts) {
      cx.clearRect(0, 0, W, H);
      for (const p of P) { if (!RM) { p.x += p.vx; p.y += p.vy; } if (p.x < 0) p.x = W; if (p.x > W) p.x = 0; if (p.y < 0) p.y = H; if (p.y > H) p.y = 0; }
      cx.lineWidth = .6 * dpr;
      for (let i = 0; i < P.length; i++) for (let j = i + 1; j < P.length; j++) {
        const a = P[i], b = P[j], dx = a.x - b.x, dy = a.y - b.y, q = dx * dx + dy * dy;
        if (q < LINK * LINK) { cx.strokeStyle = `rgba(185,198,225,${.10 * (1 - Math.sqrt(q) / LINK)})`; cx.beginPath(); cx.moveTo(a.x, a.y); cx.lineTo(b.x, b.y); cx.stroke(); }
      }
      if (MX > -9000) { const ML = 170 * dpr; cx.lineWidth = .8 * dpr;
        for (const p of P) { const dx = p.x - MX, dy = p.y - MY, q = dx * dx + dy * dy; if (q < ML * ML) { const k = 1 - Math.sqrt(q) / ML; cx.strokeStyle = `rgba(150,188,255,${.38 * k})`; cx.beginPath(); cx.moveTo(MX, MY); cx.lineTo(p.x, p.y); cx.stroke(); if (!RM) { p.x += dx * -.0025 * k; p.y += dy * -.0025 * k; } } } }
      for (const p of P) { cx.fillStyle = `rgba(255,255,255,${p.a * (.55 + .45 * Math.sin(ts / 900 + p.t))})`; cx.beginPath(); cx.arc(p.x, p.y, p.r, 0, 7); cx.fill(); }
      /* snow: soft bokeh + small flakes */
      for (let i = 0; i < S.length; i++) {
        const f = S[i];
        if (!RM) { f.y += f.vy; f.ph += .01; f.x += Math.sin(f.ph) * f.sw * .4 * dpr; }
        if (f.y - f.r > H) S[i] = flake(false);
        if (f.big) { const g = cx.createRadialGradient(f.x, f.y, 0, f.x, f.y, f.r); g.addColorStop(0, `rgba(255,255,255,${f.a})`); g.addColorStop(1, 'rgba(255,255,255,0)'); cx.fillStyle = g; }
        else cx.fillStyle = `rgba(255,255,255,${f.a})`;
        cx.beginPath(); cx.arc(f.x, f.y, f.r, 0, 7); cx.fill();
      }
      if (!RM) {
        if (!shoot && Math.random() < .0035) shoot = { x: Math.random() * W * .7 + W * .25, y: Math.random() * H * .3, l: 0 };
        if (shoot) {
          shoot.l++; const k = shoot.l / 55, sx = shoot.x - shoot.l * 9 * dpr, sy = shoot.y + shoot.l * 3.4 * dpr;
          const g = cx.createLinearGradient(sx, sy, sx + 130 * dpr, sy - 49 * dpr); g.addColorStop(0, `rgba(255,255,255,${.85 * (1 - k)})`); g.addColorStop(1, 'rgba(255,255,255,0)');
          cx.strokeStyle = g; cx.lineWidth = 1.3 * dpr; cx.beginPath(); cx.moveTo(sx, sy); cx.lineTo(sx + 130 * dpr, sy - 49 * dpr); cx.stroke();
          if (shoot.l > 55) shoot = null;
        }
      }
      requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);

    /* cursor: a soft blue light, a ring of sparkles, lines to the nearby stars, a burst on click */
    if (fine && !RM) {
      const cc = document.createElement('canvas'); cc.className = 'hsfx-cur'; cc.setAttribute('aria-hidden', 'true'); document.body.appendChild(cc);
      const c2 = cc.getContext('2d'); let CW, CH, dots = [], lx = 0, ly = 0, hx = -999, hy = -999, glow = 0, run = false, lastMove = 0;
      const sz = () => { CW = cc.width = innerWidth * dpr; CH = cc.height = innerHeight * dpr; }; sz(); addEventListener('resize', sz);
      const spark = (x, y, a, sp, r, life, kind) => dots.push({ x, y, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp, life, r, kind, blue: Math.random() < .4, rot: Math.random() * 6.3 });
      const wake = () => { if (!run) { run = true; requestAnimationFrame(cur); } };
      addEventListener('pointermove', e => {
        MX = e.clientX * dpr; MY = e.clientY * dpr; lastMove = performance.now();
        if (hx < -900) { hx = MX; hy = MY; }
        const d = Math.hypot(MX - lx, MY - ly); wake(); if (d < 5 * dpr) return; lx = MX; ly = MY;
        const n = Math.min(6, 2 + (d / (12 * dpr) | 0));
        for (let i = 0; i < n; i++) { const a = Math.random() * 6.283, r0 = (20 + Math.random() * 10) * dpr; spark(MX + Math.cos(a) * r0, MY + Math.sin(a) * r0, a, .6 * dpr, (1 + Math.random() * 1.4) * dpr, 1, 'dot'); }
        if (Math.random() < .18) { const a = Math.random() * 6.283, r0 = (14 + Math.random() * 18) * dpr; spark(MX + Math.cos(a) * r0, MY + Math.sin(a) * r0, a, .25 * dpr, (4 + Math.random() * 3) * dpr, 1, 'star'); }
        if (dots.length > 260) dots.splice(0, dots.length - 260);
      }, { passive: true });
      addEventListener('pointerdown', e => {
        const x = e.clientX * dpr, y = e.clientY * dpr;
        for (let i = 0; i < 22; i++) { const a = i / 22 * 6.283 + Math.random() * .2; spark(x, y, a, (2.2 + Math.random() * 1.6) * dpr, (1.2 + Math.random() * 1.3) * dpr, 1, 'dot'); }
        for (let i = 0; i < 4; i++) { const a = Math.random() * 6.283; spark(x, y, a, (1 + Math.random()) * dpr, (5 + Math.random() * 3) * dpr, 1, 'star'); }
        dots.push({ x, y, ring: 1, r: 6 * dpr, life: 1 }); wake();
      }, { passive: true });
      addEventListener('mouseout', e => { if (!e.relatedTarget) { MX = MY = -9999; } });
      function star4(x, y, r, rot) {
        c2.save(); c2.translate(x, y); c2.rotate(rot); c2.beginPath();
        for (let k = 0; k < 4; k++) { c2.rotate(Math.PI / 2); c2.moveTo(0, 0); c2.quadraticCurveTo(r * .12, -r * .12, 0, -r); c2.quadraticCurveTo(-r * .12, -r * .12, 0, 0); }
        c2.fill(); c2.restore();
      }
      function cur(ts) {
        c2.clearRect(0, 0, CW, CH);
        const idle = ts - lastMove, on = MX > -9000 && idle < 1400;
        glow += ((on ? 1 : 0) - glow) * .08;
        hx += (MX - hx) * .18; hy += (MY - hy) * .18;
        if (glow > .01 && MX > -9000) {
          const R = 110 * dpr, g = c2.createRadialGradient(hx, hy, 0, hx, hy, R);
          g.addColorStop(0, `rgba(90,150,255,${.16 * glow})`); g.addColorStop(.45, `rgba(76,141,255,${.06 * glow})`); g.addColorStop(1, 'rgba(76,141,255,0)');
          c2.fillStyle = g; c2.beginPath(); c2.arc(hx, hy, R, 0, 7); c2.fill();
          c2.strokeStyle = `rgba(200,220,255,${.22 * glow})`; c2.lineWidth = 1 * dpr; c2.beginPath(); c2.arc(hx, hy, 16 * dpr, 0, 7); c2.stroke();
        }
        for (const p of dots) {
          if (p.ring) { p.r += 3.2 * dpr; p.life -= .035; if (p.life > 0) { c2.strokeStyle = `rgba(169,198,255,${p.life * .7})`; c2.lineWidth = 1.4 * dpr; c2.beginPath(); c2.arc(p.x, p.y, p.r, 0, 7); c2.stroke(); } continue; }
          p.x += p.vx; p.y += p.vy; p.vx *= .955; p.vy *= .955; p.life -= p.kind === 'star' ? .016 : .02; p.rot += .05;
          if (p.life <= 0) continue;
          c2.fillStyle = p.blue ? `rgba(150,188,255,${p.life})` : `rgba(255,255,255,${p.life * .95})`;
          if (p.kind === 'star') star4(p.x, p.y, p.r * (.6 + .4 * p.life), p.rot);
          else { c2.beginPath(); c2.arc(p.x, p.y, p.r, 0, 7); c2.fill(); }
        }
        dots = dots.filter(p => p.life > 0);
        if (dots.length || glow > .01) requestAnimationFrame(cur); else { run = false; c2.clearRect(0, 0, CW, CH); }
      }
    }

    /* card light that follows the mouse */
    if (fine) {
      const SEL = '.glass,.card,.panel,.workspace-card,.workspace-section,.tile,.plan,.kpi,.stat';
      document.addEventListener('pointermove', e => {
        const el = e.target.closest && e.target.closest(SEL); if (!el) return;
        if (!el.classList.contains('hsfx-spot')) { if (getComputedStyle(el).position === 'static') el.style.position = 'relative'; el.classList.add('hsfx-spot'); const l = document.createElement('span'); l.className = 'hsfx-l'; l.setAttribute('aria-hidden', 'true'); el.appendChild(l); }
        const r = el.getBoundingClientRect(); el.style.setProperty('--mx', (e.clientX - r.left) + 'px'); el.style.setProperty('--my', (e.clientY - r.top) + 'px');
      }, { passive: true });
    }

    /* lights + ornaments */
    if (season && me && me.dataset.lights === '1') {
      const L = document.createElement('div'); L.className = 'hsfx-lights'; L.setAttribute('aria-hidden', 'true'); document.body.appendChild(L);
      const drawLights = () => {
        const w = innerWidth, n = Math.max(12, Math.round(w / 48)), cols = ['#ffe6a0', '#fff4d6', '#ffd47a', '#ffffff', '#cfe0ff'];
        let p = 'M0 4', b = '';
        for (let i = 1; i <= n; i++) { const x = i * w / n, xm = x - w / n / 2; p += ` Q${xm} 22 ${x} 4`; const c = cols[i % 5]; b += `<circle cx="${xm}" cy="14" r="3" fill="${c}" style="animation-delay:${(i * .41) % 2.8}s;filter:drop-shadow(0 0 5px ${c})"/>`; }
        L.innerHTML = `<svg viewBox="0 0 ${w} 44" preserveAspectRatio="none"><path d="${p}" fill="none" stroke="rgba(255,255,255,.2)" stroke-width="1"/>${b}</svg>`;
      };
      drawLights(); addEventListener('resize', drawLights);
      const host = document.querySelector('[data-orns]') || document.body;
      const O = document.createElement('div'); O.className = 'hsfx-orns'; O.setAttribute('aria-hidden', 'true'); host.prepend(O);
      const oc = ['#e5484d', '#e2468f', '#f5a524', '#e8c547', '#3d7bff', '#6fb3ff', '#2fbf8f', '#9b7bff', '#d9dce2', '#ff8a3d'];
      const many = innerWidth > 760 ? 24 : 10;
      for (let i = 0; i < many; i++) {
        const x = (i + .5) / many * 100 + (Math.random() - .5) * 2.4;
        if (innerWidth > 760 && x > 33 && x < 67 && i % 2) continue;      /* keep the nav area lighter */
        const o = document.createElement('div'); o.className = 'hsfx-orn';
        const h = 20 + Math.random() * 110, s = 14 + Math.random() * 12;
        o.style.cssText = `left:${x}%;--t:${4 + Math.random() * 3}s;animation-delay:${-Math.random() * 5}s`;
        o.innerHTML = `<i style="height:${h}px"></i><b style="--c:${oc[i % oc.length]};--s:${s}px"></b>`; O.appendChild(o);
      }
    }
  }
})();
