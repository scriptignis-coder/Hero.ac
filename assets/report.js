(() => {
  const qs = new URLSearchParams(location.search);
  const pinParam = String(qs.get('pin') || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');

  const VERDICTS = [
    { key: 'clean', label: 'Clean', result: 'clean' },
    { key: 'suspected', label: 'Suspected', result: 'suspicious' },
    { key: 'cheater', label: 'Cheater', result: 'cheating' },
  ];

  const S = {
    row: null,
    report: null,
    tab: 'overview',
    saving: false,
    statusText: '',
    statusErr: false,
  };

  const arr = (v) => (Array.isArray(v) ? v : []);
  const esc = (v) => String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');

  function normalizeVerdict(v) {
    const s = String(v || '').trim().toLowerCase();
    if (s === 'clean') return 'clean';
    if (s === 'suspected' || s === 'suspicious') return 'suspected';
    if (s === 'cheater' || s === 'cheating') return 'cheater';
    return '';
  }

  function manualVerdictOf(row, report) {
    return normalizeVerdict(
      row?.manual_verdict ?? report?.manual_verdict ?? report?.ManualVerdict ?? ''
    );
  }

  function autoVerdictOf(row, report) {
    return normalizeVerdict(
      row?.auto_verdict ?? report?.auto_verdict ?? row?.result ?? report?.Verdict ?? 'clean'
    ) || 'clean';
  }

  function effectiveResult(row, report) {
    const manual = manualVerdictOf(row, report);
    if (manual) {
      return VERDICTS.find((v) => v.key === manual)?.result || manual;
    }
    return String(row?.result || report?.Verdict || autoVerdictOf(row, report) || 'clean').toLowerCase();
  }

  async function api(url, opts = {}) {
    const helper = window.hsApi || window.api;
    if (typeof helper === 'function') {
      return helper(url, opts);
    }
    const res = await fetch(url, {
      credentials: 'include',
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data?.error || data?.message || `HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function table(title, rows, cols) {
    if (!rows.length) return '';
    const head = cols.map(([label]) => `<th>${esc(label)}</th>`).join('');
    const body = rows.map((item) => {
      const cells = cols.map(([, fnOrKey, cls]) => {
        const val = typeof fnOrKey === 'function' ? fnOrKey(item) : item?.[fnOrKey];
        return `<td class="${esc(cls || '')}">${esc(val ?? '—')}</td>`;
      }).join('');
      return `<tr>${cells}</tr>`;
    }).join('');
    return `
      <div class="rp-card">
        <h3>${esc(title)}</h3>
        <div class="rp-table-wrap">
          <table class="rp-table">
            <thead><tr>${head}</tr></thead>
            <tbody>${body}</tbody>
          </table>
        </div>
      </div>`;
  }

  function verdictBar(row, report) {
    const autoV = autoVerdictOf(row, report);
    const manualV = manualVerdictOf(row, report);
    const btns = VERDICTS.map((v) => {
      const active = manualV === v.key ? ' is-active' : '';
      return `<button type="button" class="rp-verdict-btn${active}" data-verdict="${v.key}" ${S.saving ? 'disabled' : ''}>${esc(v.label)}</button>`;
    }).join('');

    const resetBtn = manualV
      ? `<button type="button" class="rp-verdict-btn rp-verdict-reset" data-verdict="" ${S.saving ? 'disabled' : ''}>Reset</button>`
      : '';

    const statusCls = S.statusErr ? ' is-err' : '';
    return `
      <div class="rp-verdict">
        <span class="rp-verdict-auto">Auto verdict (${esc(autoV.toUpperCase())})</span>
        <div class="rp-verdict-actions">
          ${btns}
          ${resetBtn}
        </div>
        <span id="verdictStatus" class="rp-verdict-status${statusCls}">${esc(S.statusText)}</span>
      </div>`;
  }

  function overview(r) {
    const counts = r?.Counts || r?.counts || {};
    const stats = [
      ['Cheating', counts.Cheating ?? counts.cheating ?? 0],
      ['Detections', counts.Detections ?? counts.detections ?? 0],
      ['Warnings', counts.Warnings ?? counts.warnings ?? 0],
      ['Sources read', counts.SourcesRead ?? counts.sourcesRead ?? 0],
    ];
    return `
      <div class="rp-grid">
        ${stats.map(([k, v]) => `<div class="rp-stat"><b>${esc(v)}</b><span>${esc(k)}</span></div>`).join('')}
      </div>`;
  }

  function history(r) {
    const h = r?.PcHistory || {};
    const b = r?.BanHistory || {};
    const curVerdict = manualVerdictOf(S.row, r) || effectiveResult(S.row, r) || 'clean';
    const curPin = String(S.row?.pin || '').toUpperCase();

    const scans = arr(h.scans).map((x) => {
      const samePin = x?.pin && curPin && String(x.pin).toUpperCase() === curPin;
      return {
        ...x,
        verdict: samePin ? curVerdict : (x?.manual_verdict || x?.result || x?.verdict || 'clean'),
      };
    });

    const bans = arr(b.bans);
    if (!scans.length && !bans.length) {
      return '<div class="empty"><b>First time seen</b>This PC and these accounts have no earlier scans or bans on HeRo Shield.</div>';
    }

    return (
      table('Earlier scans of this PC', scans, [
        ['When', (x) => String(x?.at || '').slice(0, 16).replace('T', ' '), 'mono'],
        ['Server', 'server'],
        ['Verdict', 'verdict'],
        ['Matched by', (x) => arr(x?.matchedBy).join(', ')],
      ]) +
      table('Bans of these accounts', bans, [
        ['When', (x) => String(x?.at || '').slice(0, 10), 'mono'],
        ['Server', 'server'],
        ['Reason', 'reason'],
        ['Active', (x) => (x?.active ? 'yes' : 'lifted')],
      ])
    );
  }

  function discordTab(r) {
    const list = arr(r?.CheatServers);
    if (!list.length) {
      return '<div class="empty"><b>No cheat servers</b>No matching cheat servers were flagged in this scan.</div>';
    }
    return table('Cheat servers', list, [
      ['Server', (x) => x?.name || x?.server || x?.id || '—'],
      ['Reason', (x) => x?.reason || x?.tag || 'Matched'],
    ]);
  }

  function rawTab(r) {
    return `<pre class="rp-raw">${esc(JSON.stringify(r || {}, null, 2))}</pre>`;
  }

  async function saveVerdict(nextKey) {
    const pin = String(S.row?.pin || pinParam || '').trim().toUpperCase();
    if (!pin || S.saving) return;

    const normalized = nextKey ? normalizeVerdict(nextKey) : null;
    S.saving = true;
    S.statusErr = false;
    S.statusText = 'Saving...';
    render();

    try {
      const data = await api('/api/pins', {
        method: 'POST',
        body: JSON.stringify({ pin, manual_verdict: normalized }),
      });

      const updated = data?.pin || {};
      S.row = {
        ...(S.row || {}),
        pin,
        manual_verdict: updated.manual_verdict ?? normalized,
        auto_verdict: updated.auto_verdict ?? S.row?.auto_verdict ?? S.row?.result,
        result: updated.result ?? S.row?.result,
      };
      if (S.report && typeof S.report === 'object') {
        S.report.manual_verdict = S.row.manual_verdict;
        S.report.Verdict = S.row.result;
      }

      S.statusErr = false;
      S.statusText = 'Saved';
    } catch (err) {
      S.statusErr = true;
      S.statusText = err?.message || 'Not found';
    } finally {
      S.saving = false;
      render();
    }
  }

  function render() {
    const root = document.getElementById('reportRoot') || document.querySelector('[data-report-root]') || document.body;
    if (!S.row) {
      root.innerHTML = `<div class="empty"><b>Loading report…</b>PIN ${esc(pinParam || '—')}</div>`;
      return;
    }

    const r = S.report || {};
    const eff = effectiveResult(S.row, r).toUpperCase();
    const player = S.row.player || r.PlayerName || r.DiscordUser || S.row.pin;

    const tabBody =
      S.tab === 'history' ? history(r) :
      S.tab === 'discord' ? discordTab(r) :
      S.tab === 'raw' ? rawTab(r) :
      overview(r);

    root.innerHTML = `
      <section class="rp-shell" data-result="${esc(eff.toLowerCase())}">
        <header class="rp-head">
          <div>
            <div class="rp-verdict-label">${esc(eff)}</div>
            <div class="rp-sub">${esc(player)} · PIN <span class="mono">${esc(S.row.pin)}</span></div>
          </div>
          ${verdictBar(S.row, r)}
        </header>
        <nav class="rp-tabs">
          <button type="button" class="rp-tab${S.tab === 'overview' ? ' is-active' : ''}" data-tab="overview">Overview</button>
          <button type="button" class="rp-tab${S.tab === 'history' ? ' is-active' : ''}" data-tab="history">Player history</button>
          <button type="button" class="rp-tab${S.tab === 'discord' ? ' is-active' : ''}" data-tab="discord">Discord</button>
          <button type="button" class="rp-tab${S.tab === 'raw' ? ' is-active' : ''}" data-tab="raw">Raw JSON</button>
        </nav>
        <main class="rp-body">${tabBody}</main>
      </section>`;

    root.querySelectorAll('[data-verdict]').forEach((btn) => {
      btn.addEventListener('click', () => saveVerdict(btn.getAttribute('data-verdict') || ''));
    });

    root.querySelectorAll('[data-tab]').forEach((btn) => {
      btn.addEventListener('click', () => {
        S.tab = btn.getAttribute('data-tab') || 'overview';
        render();
      });
    });
  }

  async function init() {
    if (!pinParam) {
      render();
      return;
    }
    try {
      const data = await api(`/api/pins?pin=${encodeURIComponent(pinParam)}`);
      S.row = data?.pin || null;
      S.report = (S.row?.report && typeof S.row.report === 'object') ? S.row.report : {};
    } catch (err) {
      S.row = { pin: pinParam, result: 'clean' };
      S.report = {};
      S.statusErr = true;
      S.statusText = err?.message || 'Failed to load report';
    }
    render();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
