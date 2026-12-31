/* HeRo Shield v37 - shared helpers for the scan history and report pages. */
(() => {
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  async function api(path, opts = {}) {
    const r = await fetch(path, {
      method: opts.method || 'GET',
      headers: opts.body ? { 'Content-Type': 'application/json' } : undefined,
      body: opts.body ? JSON.stringify(opts.body) : undefined,
      credentials: 'same-origin',
    });
    if (r.status === 401) { location.href = '/dashboard.html#profile'; throw new Error('Not logged in'); }
    let data = null;
    try { data = await r.json(); } catch { }
    if (!r.ok) throw new Error((data && (data.error || data.message)) || ('HTTP ' + r.status));
    return data;
  }

  const I = {
    list: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg>',
    dl: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12m0 0-5-5m5 5 5-5M4 21h16"/></svg>',
    sig: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/></svg>',
    img: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="m3 16 5-5 5 5 3-3 5 5"/></svg>',
    hook: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"/></svg>',
    team: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.8-3.5 3.4-5.5 6.5-5.5s5.7 2 6.5 5.5M16 4.5a3.5 3.5 0 0 1 0 7M18.5 14.8c1.6.8 2.6 2.6 3 5.2"/></svg>',
    key: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="8" cy="15" r="4"/><path d="m11 12 9-9m-3 3 3 3"/></svg>',
    back: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 18 9 12l6-6"/></svg>',
    copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>',
    plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>',
  };

  Object.assign(I, {
    book: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><path d="M5 4h11a3 3 0 0 1 3 3v13H8a3 3 0 0 1-3-3z"/><path d="M5 17a3 3 0 0 1 3-3h11"/></svg>',
    doc: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4M9 12h6M9 16h6"/></svg>',
    user: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.8-3.5 3.4-5.5 6.5-5.5s5.7 2 6.5 5.5M16 4.5a3.5 3.5 0 0 1 0 7M18.5 14.8c1.6.8 2.6 2.6 3 5.2"/></svg>',
    pin: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="8" r="4"/><path d="M12 12v9"/></svg>',
    search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="6"/><path d="m20 20-4.5-4.5"/></svg>',
    grid: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="4" width="7" height="7" rx="1.5"/><rect x="13" y="4" width="7" height="7" rx="1.5"/><rect x="4" y="13" width="7" height="7" rx="1.5"/><rect x="13" y="13" width="7" height="7" rx="1.5"/></svg>',
    chev: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="m9 6 6 6-6 6"/></svg>',
  });

  // v39 - the same menu as the full dashboard. The first group is always there; "Full dashboard"
  // opens the rest when the mouse is on it, and closes again when the mouse leaves.
  function sidebar(active) {
    const L = (href, ic, label, key, perm) => `<a href="${href}" class="${key === active ? 'on' : ''}"${perm ? ` data-perm="${perm}" hidden` : ''}>${I[ic]}<span>${label}</span></a>`;
    const side = document.getElementById('side');
    side.innerHTML = `
      <a class="hs-brand" href="/"><img src="/assets/hero-icon.png" alt=""><span><b>HeRo</b> Shield</span></a>
      <h6>Scanner &amp; Screenshare</h6>
      ${L('/scans.html', 'pin', 'Scan history', 'scans')}
      ${L('/dashboard.html#scanner', 'dl', 'Download scanner', 'scanner')}
      ${L('/dashboard.html#scannergui', 'img', 'Scanner GUI', 'scannergui')}
      <a href="/downloads/HeRo-Desk.exe" download title="Screenshare app for PC checks: same .exe for the player and the staff">${I.dl}<span>HeRo Desk</span><em class="hs-new">NEW</em></a>
      ${L('/dashboard.html#filecheck', 'search', 'File Check', 'filecheck')}
      ${L('/dashboard.html#signatures', 'doc', 'My Strings', 'signatures')}
      <div class="hs-fd" id="hs-fd">
        <button type="button" class="hs-fd-btn" aria-expanded="false" aria-controls="hs-more">${I.grid}<span>Full dashboard</span>${I.chev}</button>
        <div class="hs-more" id="hs-more"><div>
          <h6>Help</h6>
          ${L('/dashboard.html#tutorial', 'book', 'Tutorial')}
          ${L('/dashboard.html#changelogs', 'doc', 'Changelogs')}
          ${L('/dashboard.html#troubleshooting', 'book', 'Troubleshooting')}
          <h6>Scanner workspace</h6>
          ${L('/dashboard.html#profile', 'user', 'My Profile')}
          ${L('/dashboard.html#subscription', 'key', 'My License')}
          ${L('/dashboard.html#webhooks', 'hook', 'Webhooks')}
          ${L('/dashboard.html#scanactivity', 'pin', 'Scan Activity')}
          ${L('/dashboard.html#ranking', 'user', 'Leaderboard')}
          <h6 data-perm="admin" hidden>Account</h6>
          ${L('/dashboard.html#rolemanager', 'key', 'Permission Manager', '', 'admin')}
          ${L('/dashboard.html#access', 'key', 'Access', '', 'admin')}
          ${L('/dashboard.html#partners', 'user', 'Partners', '', 'admin')}
          ${L('/dashboard.html#teamdirectory', 'user', 'Team Directory', '', 'admin')}
        </div></div>
      </div>`;
    const fd = side.querySelector('#hs-fd'), btn = fd.querySelector('button');
    // v42 - once you open a tab from "Full dashboard" it stays open, here and on the next page,
    // until you press "Full dashboard" again. Hovering still opens it for a look.
    const KEY = 'hs_fd_open';
    let pinned = false, tm;
    try { pinned = localStorage.getItem(KEY) === '1'; } catch { }
    const set = (o) => { clearTimeout(tm); fd.classList.toggle('open', o); fd.classList.toggle('pinned', pinned); btn.setAttribute('aria-expanded', o); };
    const pin = (v) => { pinned = v; try { localStorage.setItem(KEY, v ? '1' : '0'); } catch { } set(v); };
    if (pinned) { fd.classList.add('no-anim'); set(true); requestAnimationFrame(() => requestAnimationFrame(() => fd.classList.remove('no-anim'))); }
    if (matchMedia('(hover: hover) and (pointer: fine)').matches) {
      fd.addEventListener('mouseenter', () => set(true));
      fd.addEventListener('mouseleave', () => { if (!pinned) tm = setTimeout(() => set(false), 260); });
      fd.addEventListener('focusin', () => set(true));
      fd.addEventListener('focusout', (e) => { if (!pinned && !fd.contains(e.relatedTarget)) set(false); });
    }
    btn.addEventListener('click', () => pin(!pinned));
    fd.querySelectorAll('.hs-more a').forEach((a) => a.addEventListener('click', () => pin(true)));
    // a link in "Scanner & Screenshare" closes "Full dashboard"
    side.querySelectorAll(':scope > a:not(.hs-brand)').forEach((a) => a.addEventListener('click', () => pin(false)));
    // admin-only links appear for admins
    fetch('/api/me', { credentials: 'same-origin' }).then((r) => (r.ok ? r.json() : null)).then((me) => {
      const acc = (me && me.access) || {};
      side.querySelectorAll('[data-perm]').forEach((el) => { el.hidden = !acc[el.dataset.perm]; });
    }).catch(() => { });
  }

  // Discord faces and names, asked for in one request and kept for the visit
  const faces = {};
  async function profiles(ids) {
    const need = [...new Set(ids.filter((x) => /^\d{17,20}$/.test(String(x)) && !(x in faces)))].slice(0, 25);
    if (need.length) {
      need.forEach((id) => { faces[id] = null; });
      try {
        const r = await api('/api/discord-profiles?ids=' + need.join(','));
        Object.assign(faces, r.profiles || {});
      } catch { }
    }
    return faces;
  }

  function toast(text) {
    const t = document.createElement('div');
    t.className = 'toast'; t.textContent = text; t.setAttribute('role', 'status');
    document.body.append(t); setTimeout(() => t.remove(), 2200);
  }
  // v41 - copy without the browser's "Copy this" box: the old way first (it works in every browser
  // while the click is still fresh), then the clipboard API.
  async function copy(text, label) {
    let ok = false;
    try {
      const ta = document.createElement('textarea');
      ta.value = text; ta.setAttribute('readonly', ''); ta.style.cssText = 'position:fixed;top:-1000px;left:0;opacity:0';
      document.body.appendChild(ta); ta.focus(); ta.select(); ta.setSelectionRange(0, text.length);
      ok = document.execCommand('copy'); ta.remove();
    } catch { }
    if (!ok && navigator.clipboard) { try { await navigator.clipboard.writeText(text); ok = true; } catch { } }
    toast(ok ? (label || 'Text') + ' copied ✓' : 'Copy did not work - select the text and press Ctrl+C');
  }

  const ago = (t) => {
    if (!t) return '—';
    const s = Math.max(0, (Date.now() - new Date(t).getTime()) / 1000);
    if (s < 45) return 'just now';
    if (s < 3600) return Math.round(s / 60) + 'm ago';
    if (s < 86400) return Math.round(s / 3600) + 'h ago';
    return Math.round(s / 86400) + 'd ago';
  };
  const dur = (sec) => {
    sec = Math.round(Number(sec) || 0);
    if (!sec) return '—';
    return sec < 60 ? sec + 's' : Math.floor(sec / 60) + 'm ' + String(sec % 60).padStart(2, '0') + 's';
  };
  const GAMES = { fivem: 'FiveM', redm: 'RedM', minecraft: 'Minecraft', roblox: 'Roblox', robrun: 'Rob Run', cs2: 'CS2', rust: 'Rust', wardogs: 'Wardogs', rematch: 'Rematch', freefire: 'Free Fire' };

  window.HS = { esc, api, I, sidebar, profiles, faces, toast, copy, ago, dur, GAMES };
})();
