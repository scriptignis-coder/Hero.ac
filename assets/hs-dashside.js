/* HeRo Shield v43 - the dashboard menu in the same shape as Scan history:
 * "Scanner & Screenshare" on top, and "Full dashboard" holding every other tab. It opens when the
 * mouse is on it, stays open while you are in one of its tabs, and stays open once you used it
 * until you press "Full dashboard" again. The real buttons are moved, not copied, so dashboard.js
 * still shows, hides and highlights them as before. */
(function () {
  'use strict';
  const KEY = 'hs_fd_open';
  const ready = (f) => (document.readyState === 'loading' ? document.addEventListener('DOMContentLoaded', f) : f());
  ready(() => {
    const side = document.querySelector('aside.side');
    if (!side || side.dataset.fd) return; side.dataset.fd = '1';
    const kids = [...side.children];
    const labels = kids.filter((k) => k.classList.contains('side-label'));
    const startAt = labels[1];                       // "Help": everything from here goes inside
    const user = side.querySelector('.side-user');
    if (!startAt) return;
    const moved = kids.slice(kids.indexOf(startAt), user ? kids.indexOf(user) : kids.length);

    const box = document.createElement('div'); box.className = 'ds-fd';
    box.innerHTML = '<button type="button" class="side-link ds-fd-btn" aria-expanded="false">' +
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="4" width="7" height="7" rx="1.5"/><rect x="13" y="4" width="7" height="7" rx="1.5"/><rect x="4" y="13" width="7" height="7" rx="1.5"/><rect x="13" y="13" width="7" height="7" rx="1.5"/></svg>' +
      '<span>Full dashboard</span><i><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="m9 6 6 6-6 6"/></svg></i></button>' +
      '<div class="ds-more"><div></div></div>';
    const inner = box.querySelector('.ds-more > div'), btn = box.querySelector('.ds-fd-btn');
    side.insertBefore(box, user || null);
    moved.forEach((n) => inner.appendChild(n));

    let pinned = false, tm;
    try { pinned = localStorage.getItem(KEY) === '1'; } catch { }
    const activeInside = () => !!inner.querySelector('.side-link.active');
    const set = (o) => { clearTimeout(tm); box.classList.toggle('open', o); box.classList.toggle('pinned', pinned || activeInside()); btn.setAttribute('aria-expanded', o); };
    const keep = () => pinned || activeInside();
    const pin = (v) => { pinned = v; try { localStorage.setItem(KEY, v ? '1' : '0'); } catch { } set(v || activeInside()); };

    box.classList.add('no-anim'); set(keep());
    requestAnimationFrame(() => requestAnimationFrame(() => box.classList.remove('no-anim')));

    if (matchMedia('(hover: hover) and (pointer: fine)').matches) {
      box.addEventListener('mouseenter', () => set(true));
      box.addEventListener('mouseleave', () => { if (!keep()) tm = setTimeout(() => set(false), 260); });
    }
    box.addEventListener('focusin', () => set(true));
    box.addEventListener('focusout', (e) => { if (!keep() && !box.contains(e.relatedTarget)) set(false); });
    btn.addEventListener('click', (e) => { e.stopPropagation(); pin(!pinned); });
    inner.addEventListener('click', (e) => { if (e.target.closest('.side-link')) pin(true); });
    // a tab in "Scanner & Screenshare" closes "Full dashboard"
    side.addEventListener('click', (e) => { const l = e.target.closest('.side-link'); if (l && !box.contains(l)) pin(false); });

    // dashboard.js marks the open tab with .active: follow it
    new MutationObserver(() => { if (activeInside()) set(true); else if (!box.matches(':hover')) set(pinned); })
      .observe(inner, { subtree: true, attributes: true, attributeFilter: ['class'] });
  });
})();
