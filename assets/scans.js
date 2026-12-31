/* HeRo Shield v37 - Scan history.
 * Every PIN on one list: waiting, running (live bar from the scanner's pulse), done.
 * Finished scans show the player's Discord face and name. */
(() => {
  const { esc, api, I, sidebar, profiles, faces, copy, toast, ago, dur, GAMES } = window.HS;
  sidebar('scans');
  const main = document.getElementById('main');
  const S = { resp: null, filter: 'all', q: '', page: 0, per: 10, game: 'fivem', modal: false, newest: null };

  const FILTERS = [
    ['all', 'All', ''], ['cheating', 'Cheating', 'red'], ['suspicious', 'Warning', 'amber'],
    ['clean', 'Clean', 'green'], ['running', 'Running', 'blue'], ['waiting', 'Waiting', 'grey'],
  ];

  // what a PIN is doing now
  function stateOf(p) {
    if (p.used) return ['cheating', 'suspicious', 'clean'].includes(String(p.result)) ? p.result : 'clean';
    const beat = p.beat_at ? Date.now() - new Date(p.beat_at).getTime() : Infinity;
    if (beat < 60000) return 'running';
    if (p.started_at && beat !== Infinity) return 'stopped';
    return 'waiting';
  }
  const LABEL = { cheating: 'CHEATING', suspicious: 'WARNING', clean: 'CLEAN', running: 'SCANNING', waiting: 'WAITING', stopped: 'STOPPED' };
  const COLOR = { cheating: 'var(--red)', suspicious: 'var(--amber)', clean: 'var(--green)', running: 'var(--blue)', waiting: '#5d6880', stopped: '#5d6880' };
  const sumOf = (p) => p.summary || { discord: p.did || null, dur: Number(p.dur) || 0 };

  function who(p) {
    const s = sumOf(p), f = s.discord && faces[s.discord];
    const name = (f && (f.display || f.username)) || p.player || s.steam || (p.used ? 'Unknown player' : 'Not scanned yet');
    const src = f ? 'Discord' : s.steam ? 'Steam' : GAMES[p.game] || 'FiveM';
    const av = f && f.avatar ? `<img src="${esc(f.avatar)}" alt="" loading="lazy">` : esc((name || '?').trim().charAt(0).toUpperCase() || '?');
    return `<div class="sh-who"><span class="av">${av}</span><span><b>${esc(name)}</b><small>${esc(src)}${p.player && f && p.player.toLowerCase() !== String(name).toLowerCase() ? ' · ' + esc(p.player) : ''}</small></span></div>`;
  }

  function indications(p, st) {
    if (st === 'running') {
      const pct = Math.max(2, Math.min(99, Number(p.progress) || 2));
      return `<div class="prog"><i style="width:${pct}%"></i></div><div class="step-t">${esc(p.step || 'Starting scan…')} · ${pct}%</div>`;
    }
    if (!p.used) return '<span style="color:var(--dim);font-size:12px">—</span>';
    const s = sumOf(p);
    const high = Number(s.high) || 0, det = Number(s.det) || 0, warn = Number(s.warn) || 0;
    const tot = high + (det - high) + warn;
    if (!p.summary) return `<div class="ind"><i style="width:100%;background:${COLOR[st]}"></i></div>`;
    if (!tot) return `<div class="ind"><i style="width:100%;background:var(--green)"></i></div><div class="ind-n">Nothing found</div>`;
    const w = (n) => (n / tot * 100).toFixed(1) + '%';
    return `<div class="ind"><i style="width:${w(high)};background:var(--red)"></i><i style="width:${w(det - high)};background:#ff7a59"></i><i style="width:${w(warn)};background:var(--amber)"></i></div>
      <div class="ind-n">${det} detection${det === 1 ? '' : 's'} · ${warn} warning${warn === 1 ? '' : 's'}</div>`;
  }

  function timeCell(p, st, avg) {
    if (st !== 'running') return `<span class="sh-time">${esc(ago(p.used ? (p.finished_at || p.created_at) : p.created_at))}</span>`;
    const el = (Date.now() - new Date(p.started_at || p.created_at).getTime()) / 1000;
    const pct = Number(p.progress) || 0;
    let left = '';
    if (pct > 4) left = '~' + dur(Math.max(5, el * (100 - pct) / pct)) + ' left';
    else if (avg) left = '~' + dur(Math.max(5, avg - el)) + ' left';
    return `<div class="ring"><svg viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="9" stroke="rgba(120,160,255,.18)" stroke-width="3"/><path d="M12 3a9 9 0 0 1 9 9" stroke="#7fb0ff" stroke-width="3" stroke-linecap="round"/></svg>
      <div><span>${dur(el)}</span><em>${esc(left || 'running')}</em></div></div>`;
  }

  function stats(pins) {
    const done = pins.filter((p) => p.used);
    const week = done.filter((p) => Date.now() - new Date(p.finished_at || p.created_at).getTime() < 7 * 864e5).length;
    const cheat = done.filter((p) => p.result === 'cheating').length;
    const durs = done.map((p) => Number(sumOf(p).dur) || 0).filter((x) => x > 0);
    const avg = durs.length ? durs.reduce((a, b) => a + b, 0) / durs.length : 0;
    let streak = 0; for (const p of done) { if (p.result === 'clean') streak++; else break; }
    return { week, rate: done.length ? (cheat / done.length * 100) : 0, cheat, done: done.length, avg, n: durs.length, streak };
  }

  function pinPanel(pins) {
    const p = (S.newest && pins.find((x) => x.pin === S.newest && !x.used)) || pins.find((x) => stateOf(x) === 'waiting');
    if (!p) return `<div class="card side-card"><h3>Your PIN</h3><p style="color:var(--mut);margin:0 0 12px;font-size:13px">No PIN is waiting. Start a scan to get a PIN and a link for the player.</p>
      <button class="btn primary" data-new style="width:100%;justify-content:center">${I.plus}New scan</button></div>`;
    const link = location.origin + '/dl/' + p.pin;
    return `<div class="card side-card"><h3><span>${esc(GAMES[p.game] || 'FiveM')} · your PIN</span><span class="live">● WAITING</span></h3>
      ${p.player ? `<div style="color:var(--mut);font-size:12.5px;margin-top:-6px;margin-bottom:6px">For ${esc(p.player)}</div>` : ''}
      <div class="pinboxes">${[...p.pin].map((c) => `<span>${esc(c)}</span>`).join('')}</div>
      <button class="btn primary" data-copy="${esc(p.pin)}" data-what="PIN" style="width:100%;justify-content:center">${I.copy}Copy PIN</button>
      <div class="lbl">Link for the player</div>
      <button type="button" class="linkbox lb2" data-copy="${esc(link)}" data-what="Link" title="Copy the link"><span>${esc(link)}</span><em>${I.copy}Copy</em></button>
      <button type="button" class="btn lbcopy" data-copy="${esc(link)}" data-what="Link" style="width:100%;justify-content:center;margin-top:8px">${I.copy}Copy link</button>
      <p style="color:var(--dim);font-size:11.5px;margin:8px 0 0">The link opens a page that explains the check, then downloads the scanner.</p></div>`;
  }

  function render() {
    const resp = S.resp; if (!resp) return;
    const pins = resp.pins || [];
    const st = stats(pins);
    const counts = {}; pins.forEach((p) => { const s = stateOf(p); counts[s] = (counts[s] || 0) + 1; });
    counts.all = pins.length;
    let rows = pins.filter((p) => S.filter === 'all' || stateOf(p) === S.filter || (S.filter === 'waiting' && stateOf(p) === 'stopped'));
    if (S.q) {
      const q = S.q.toLowerCase();
      rows = rows.filter((p) => {
        const s = sumOf(p), f = s.discord && faces[s.discord];
        return [p.pin, p.player, s.steam, f && f.display, f && f.username, s.discord].some((x) => x && String(x).toLowerCase().includes(q));
      });
    }
    const pages = Math.max(1, Math.ceil(rows.length / S.per));
    S.page = Math.min(S.page, pages - 1);
    const slice = rows.slice(S.page * S.per, S.page * S.per + S.per);
    const focus = document.activeElement && document.activeElement.id;

    main.innerHTML = `
      <div class="hs-head"><div><h1>Scan history</h1><p>${pins.length} scan${pins.length === 1 ? '' : 's'} · every PC check you started</p></div>
        <button class="btn primary" data-new>${I.plus}New scan</button></div>
      <div class="sh-grid">
        <div>
          <div class="sh-tools">
            <div class="chips" role="tablist">${FILTERS.map(([k, l, c]) => `<button class="chip ${S.filter === k ? 'on' : ''}" data-filter="${k}" role="tab" aria-selected="${S.filter === k}">${c ? `<span class="dot ${c}"></span>` : ''}${l} <b>${counts[k] || 0}</b></button>`).join('')}</div>
            <div class="chips"><select class="input" id="per" aria-label="Rows per page">${[10, 25, 50].map((n) => `<option value="${n}" ${S.per === n ? 'selected' : ''}>${n} rows</option>`).join('')}</select>
              <input class="input" id="q" placeholder="Search name or PIN…" value="${esc(S.q)}" aria-label="Search"></div>
          </div>
          <div class="card">
            ${slice.length ? `<div class="sh-wrap"><table class="sh-table"><thead><tr><th>PIN</th><th>Player</th><th>Game</th><th>Verdict</th><th>Indications</th><th>Time</th><th></th></tr></thead><tbody>
              ${slice.map((p) => { const s = stateOf(p); return `<tr data-open="${p.used ? esc(p.pin) : ''}" tabindex="${p.used ? 0 : -1}">
                <td><span class="sh-pin" style="--c:${COLOR[s]}">${esc(p.pin)}</span></td>
                <td>${who(p)}</td>
                <td>${gameCell(p)}</td>
                <td><span class="verdict v-${s}">${LABEL[s]}</span>${p.self_scan ? '<div style="font-size:10.5px;color:var(--dim)">own PC</div>' : ''}</td>
                <td>${indications(p, s)}</td>
                <td>${timeCell(p, s, st.avg)}</td>
                <td><div class="row-act">${p.used ? `<a class="btn ghost" href="/report.html?pin=${encodeURIComponent(p.pin)}">Open</a>`
                  : `<button class="btn ghost" data-copy="${esc(location.origin + '/dl/' + p.pin)}" data-what="Link">Link</button>
                     ${s !== 'running' ? `<button class="btn ghost danger" data-del="${esc(p.id)}" data-pin="${esc(p.pin)}" aria-label="Delete PIN ${esc(p.pin)}">Delete</button>` : ''}`}</div></td>
              </tr>`; }).join('')}
            </tbody></table></div>
            <div class="sh-foot"><span>Showing ${rows.length ? S.page * S.per + 1 : 0}–${Math.min(rows.length, (S.page + 1) * S.per)} of ${rows.length}</span>
              <div class="pager"><button data-pg="-1" ${S.page === 0 ? 'disabled' : ''} aria-label="Previous page">‹</button>
                ${Array.from({ length: Math.min(pages, 7) }, (_, i) => `<button class="${i === S.page ? 'on' : ''}" data-pgn="${i}">${i + 1}</button>`).join('')}
                <button data-pg="1" ${S.page >= pages - 1 ? 'disabled' : ''} aria-label="Next page">›</button></div></div>`
            : `<div class="empty"><b>${pins.length ? 'Nothing matches this filter' : 'No scans yet'}</b>${pins.length ? 'Pick another filter or clear the search.' : 'Press New scan to get a PIN and a link for the player.'}</div>`}
          </div>
        </div>
        <aside>
          ${pinPanel(pins)}
          <div class="card side-card"><h3>Quick stats</h3>
            <div class="stat"><span>Scans this week</span><b>${st.week}</b></div>
            <div class="stat"><span>Detection rate<small>${st.cheat} cheating of ${st.done}</small></span><b style="color:${st.rate ? 'var(--red)' : 'inherit'}">${st.rate.toFixed(1)}%</b></div>
            <div class="stat"><span>Average scan time<small>over ${st.n} scan${st.n === 1 ? '' : 's'}</small></span><b>${dur(st.avg)}</b></div>
            <div class="stat"><span>Clean streak<small>clean scans in a row</small></span><b style="color:var(--green)">${st.streak}</b></div>
          </div>
        </aside>
      </div>
      ${S.modal ? modalHtml(resp) : ''}`;
    if (focus === 'q') { const q = document.getElementById('q'); q.focus(); q.setSelectionRange(q.value.length, q.value.length); }
  }

  // the game the check was made for, with its logo
  // games that have a logo / cover picture in /assets/games; the others get a coloured badge with their initials
  const HAS_LOGO = { fivem: 1, redm: 1, minecraft: 1, roblox: 1, robrun: 1, cs2: 1, rust: 1, wardogs: 1, rematch: 1, freefire: 1 };
  const GAME_TINT = { robrun: '#3b7dd8', cs2: '#e8a23a', rust: '#cd412b', wardogs: '#7a8c5a', rematch: '#3fb7ff', freefire: '#ff7a1a' };
  const initials = (n) => n.split(/\s+/).map((w) => w[0]).join('').slice(0, 2).toUpperCase() || n.slice(0, 2).toUpperCase();
  function gameBadge(k) {
    return HAS_LOGO[k] ? `<img src="/assets/games/${k}.png" alt="" width="26" height="26" loading="lazy">`
      : `<i class="sh-gi" style="--gt:${GAME_TINT[k] || '#4c8dff'}">${esc(k === 'cs2' ? 'CS' : initials(GAMES[k]))}</i>`;
  }
  function gameCell(p) {
    const k = GAMES[p.game] ? p.game : 'fivem';
    return `<span class="sh-game" title="${esc(GAMES[k])}">${gameBadge(k)}<span>${esc(GAMES[k])}</span></span>`;
  }

  function modalHtml(resp) {
    const lic = (resp.licenses || []).filter((l) => !l.revoked_at);
    return `<div class="modal-bg" data-close><div class="card modal" role="dialog" aria-modal="true" aria-labelledby="mt">
      <h2 id="mt">New scan</h2><p>You get a PIN and a link to send to the player.</p>
      ${lic.length ? '' : '<div class="err">No active licence on this account. Activate your key in My license first.</div>'}
      <label>Game</label><div class="games">${Object.entries(GAMES).map(([k, n]) => `<button type="button" class="gtile g-${k} ${S.game === k ? 'on' : ''}" data-game="${k}" aria-pressed="${S.game === k}"><span>${esc(n)}</span></button>`).join('')}</div>
      ${lic.length > 1 ? `<label for="lic">Licence</label><select class="input" id="lic">${lic.map((l) => `<option value="${esc(l.id)}">${esc(l.label || 'Scanner')}</option>`).join('')}</select>` : ''}
      <label for="pl">Player name (optional)</label><input class="input" id="pl" maxlength="80" placeholder="e.g. the in-game name">
      <div class="err" id="merr" hidden></div>
      <div class="modal-foot"><button class="btn ghost" data-close-btn>Cancel</button><button class="btn primary" data-create ${lic.length ? '' : 'disabled'}>Create PIN</button></div>
    </div></div>`;
  }

  async function load() {
    try {
      S.resp = await api('/api/pins');
    } catch (e) {
      if (!S.resp) main.innerHTML = `<div class="card empty"><b>Could not load your scans</b>${esc(e.message)}<div style="margin-top:14px"><button class="btn" data-retry>Retry</button></div></div>`;
      return;
    }
    const ids = (S.resp.pins || []).filter((p) => p.used).map((p) => sumOf(p).discord).filter(Boolean);
    if (ids.length) profiles(ids).then(() => { if (!S.modal) render(); });
    if (!S.modal) render();
  }
  function schedule() {
    const busy = (S.resp?.pins || []).some((p) => ['running', 'waiting'].includes(stateOf(p)));
    setTimeout(async () => { if (!document.hidden) await load(); schedule(); }, busy ? 5000 : 20000);
  }

  main.addEventListener('click', async (e) => {
    const t = e.target.closest('button,a,tr,[data-close]');
    if (!t) return;
    if (t.matches('[data-close]') && e.target !== t) return;
    if (t.dataset.retry !== undefined) return load();
    if (t.dataset.filter) { S.filter = t.dataset.filter; S.page = 0; return render(); }
    if (t.dataset.pg) { S.page += Number(t.dataset.pg); return render(); }
    if (t.dataset.pgn) { S.page = Number(t.dataset.pgn); return render(); }
    if (t.dataset.copy) { e.stopPropagation(); return copy(t.dataset.copy, t.dataset.what); }
    if (t.dataset.new !== undefined) { S.modal = true; render(); setTimeout(() => document.getElementById('pl')?.focus(), 30); return; }
    if (t.dataset.close !== undefined || t.dataset.closeBtn !== undefined) { S.modal = false; return render(); }
    if (t.dataset.game) { S.game = t.dataset.game; document.querySelectorAll('[data-game]').forEach((b) => { b.classList.toggle('on', b === t); b.setAttribute('aria-pressed', b === t); }); return; }
    if (t.dataset.create !== undefined) {
      const lic = (S.resp.licenses || []).filter((l) => !l.revoked_at);
      const license_id = document.getElementById('lic')?.value || lic[0]?.id;
      const player = document.getElementById('pl')?.value.trim() || '';
      t.disabled = true; t.textContent = 'Creating…';
      try {
        const { pin } = await api('/api/pins', { method: 'POST', body: { license_id, player, game: S.game } });
        S.newest = pin.pin; S.modal = false; S.filter = 'all'; S.page = 0;
        await load(); copy(location.origin + '/dl/' + pin.pin, 'PIN ' + pin.pin + ' created, link copied');
      } catch (err) {
        const m = document.getElementById('merr'); m.hidden = false; m.textContent = err.message;
        t.disabled = false; t.textContent = 'Create PIN';
      }
      return;
    }
    if (t.dataset.del) {
      e.stopPropagation();
      if (t.dataset.sure !== '1') { t.dataset.sure = '1'; t.textContent = 'Sure?'; setTimeout(() => { if (t.isConnected) { t.dataset.sure = ''; t.textContent = 'Delete'; } }, 2500); return; }
      try { await api('/api/pins?id=' + encodeURIComponent(t.dataset.del), { method: 'DELETE' }); toast('PIN ' + t.dataset.pin + ' deleted'); await load(); }
      catch (err) { toast(err.message); }
      return;
    }
    if (t.tagName === 'TR' && t.dataset.open) location.href = '/report.html?pin=' + encodeURIComponent(t.dataset.open);
  });
  main.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target.tagName === 'TR' && e.target.dataset.open) location.href = '/report.html?pin=' + encodeURIComponent(e.target.dataset.open);
    if (e.key === 'Escape' && S.modal) { S.modal = false; render(); }
    if (e.key === 'Enter' && e.target.id === 'pl') document.querySelector('[data-create]')?.click();
  });
  main.addEventListener('input', (e) => { if (e.target.id === 'q') { S.q = e.target.value; S.page = 0; render(); } });
  main.addEventListener('change', (e) => { if (e.target.id === 'per') { S.per = Number(e.target.value); S.page = 0; render(); } });

  load().then(schedule);
})();
