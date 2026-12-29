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

  function sidebar(active) {
    const L = (href, ic, label, key) => `<a href="${href}" class="${key === active ? 'on' : ''}">${I[ic]}${label}</a>`;
    document.getElementById('side').innerHTML = `
      <a class="hs-brand" href="/dashboard.html#profile"><img src="/assets/hero-icon.png" alt="">HeRo Shield</a>
      <h6>Scanner</h6>
      ${L('/scans.html', 'list', 'Scan history', 'scans')}
      ${L('/dashboard.html#scanner', 'dl', 'Download scanner')}
      ${L('/dashboard.html#signatures', 'sig', 'Signatures')}
      ${L('/dashboard.html#scannergui', 'img', 'Scanner look')}
      <h6>Workspace</h6>
      ${L('/dashboard.html#webhooks', 'hook', 'Webhooks')}
      ${L('/dashboard.html#staff', 'team', 'Staff team')}
      ${L('/dashboard.html#subscription', 'key', 'My license')}
      <h6>More</h6>
      ${L('/dashboard.html#profile', 'back', 'Full dashboard')}`;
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
  async function copy(text, label) {
    try { await navigator.clipboard.writeText(text); toast((label || 'Copied') + ' ✓'); }
    catch { window.prompt('Copy this:', text); }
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
  const GAMES = { fivem: 'FiveM', redm: 'RedM', minecraft: 'Minecraft', roblox: 'Roblox' };

  window.HS = { esc, api, I, sidebar, profiles, faces, toast, copy, ago, dur, GAMES };
})();
