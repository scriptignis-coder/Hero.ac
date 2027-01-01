/* HeRo Shield v37 - Scan report.
- The verdict and the facts first, then the findings, then one Evidence tab that holds every
- record the scanner read (BAM, Prefetch, AmCache, USB, file journal, service memory…). */
( () => {
    const {esc, api, I, sidebar, profiles, faces, copy, ago, dur, GAMES} = window.HS;
    sidebar('scans');
    const main = document.getElementById('main');
    const PIN = (new URLSearchParams(location.search).get('pin') || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    const METHODS = ['Running now', 'Prefetch', 'BAM', 'Game file', 'Service', 'On disk', 'Recycle bin', 'FiveM plugin', 'Startup', 'Scheduled task', 'Event log', 'Recent file', 'Network', 'Kernel driver', 'AmCache', 'ShimCache', 'Hidden stream', 'File journal', 'Inside FiveM', 'Service memory', 'Hardware', 'USB drive', 'Jump list', 'Macro'];
    const S = {
        row: null,
        r: null,
        tab: 'overview',
        open: -1,
        src: 'all',
        q: '',
        limit: 60
    };
    const arr = (v) => (Array.isArray(v) ? v : []);
    // v46 - the Windows user name in a path is blurred on screen (it is often the player's real name).
    // The copy button next to a path still copies the full, real path.
    const USER_RE = /([A-Za-z]:\\(?:Users|Documents and Settings)\\)([^\\<>"]+)/gi;
    const blurUser = (escaped) => String(escaped).replace(USER_RE, (m, a, u) => /^(public|default|all users)$/i.test(u) ? m : `${a}<span class="pu" title="Hidden: the PC user name">${u}</span>`);
    const COPY_IC = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>';
    const pathHtml = (p, label) => `<div class="path"><span>${label ? esc(label) + ' ' : ''}${blurUser(esc(p))}</span><button type="button" class="cpy" data-copy="${esc(p)}" title="Copy the path" aria-label="Copy the path">${COPY_IC}</button></div>`;
    const sevOf = (d) => (d.Severity === 2 || d.Severity === 'High' ? 2 : d.Severity === 1 || d.Severity === 'Medium' ? 1 : 0);

    const TABS = [['overview', 'Overview', '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>'], ['evidence', 'Evidence', '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/></svg>'], ['accounts', 'Accounts', '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="8" r="4"/><path d="M4 21c1-4 4-6 8-6s7 2 8 6"/></svg>'], ['discord', 'Discord servers', '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><path d="M7 7c3-1.5 7-1.5 10 0l2 9c-2 2-4 2.5-5 2.5l-1-2m-2 0-1 2c-1 0-3-.5-5-2.5z"/><circle cx="9.5" cy="12" r="1"/><circle cx="14.5" cy="12" r="1"/></svg>'], ['game', 'Game files', '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 11h4M8 9v4M15 12h.01M18 10h.01"/><rect x="2" y="6" width="20" height="12" rx="4"/></svg>'], ['antivirus', 'Antivirus', '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><path d="M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6z"/><path d="M9 12l2 2 4-4"/></svg>'], ['system', 'System', '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>'], ['history', 'Player history', '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5M12 7v5l3 2"/></svg>'], ];

    // ── every record in one list ────────────────────────────────────────────────────────
    function evidenceRows(r) {
        const out = [];
        const add = (src, item, when, note, lvl, path) => out.push({
            src,
            item: String(item || ''),
            when: when || '',
            note: note || '',
            lvl: lvl || 0,
            path: path || ''
        });
        arr(r.ExecutedPrograms).forEach( (e) => add('Ran · ' + (e.Source || 'history'), e.Name, e.LastRun, e.Detail, e.Flagged ? 2 : 0, e.Path));
        [['BamHistory', 'BAM'], ['PcaHistory', 'PCA'], ['AmcacheHistory', 'AmCache'], ['DataUsageHistory', 'Data usage']].forEach( ([k,n]) => arr(r[k]).forEach( (e) => add(n, e.Name, e.LastRun, e.Detail, e.Flagged ? 2 : 0, e.Path)));
        arr(r.UsbStorage).forEach( (u) => add('USB', u.Name, u.LastConnected, [u.Kind, u.Present ? 'connected now' : 'not connected', u.Why].filter(Boolean).join(' · '), u.Level, u.Serial ? 'Serial ' + u.Serial : ''));
        arr(r.RemovedDrives).forEach( (d) => add('Removed drive', (d.Letter ? d.Letter + ': ' : '') + (d.Device || ''), d.LastConnected, `${d.Folders || 0} folders, ${d.Files || 0} files remembered`, arr(d.Hits).length ? 2 : 1, arr(d.Hits).slice(0, 3).join(', ')));
        arr(r.UsbDevices).forEach( (u) => add('USB device', u, '', '', 0));
        arr(r.Journal).forEach( (j) => add('File journal', j.OldName ? `${j.OldName} → ${j.Name}` : j.Name, j.When, [j.Action, j.Drive, j.Why].filter(Boolean).join(' · '), j.Level));
        arr(r.DeletedFiles).forEach( (d) => add('Deleted file', d.File, d.DeletedAt || d.When, [d.StillInBin ? 'still in recycle bin' : '', d.Why].filter(Boolean).join(' · '), d.Flag ? 2 : 0, d.Path));
        arr(r.MemoryTraces).forEach( (m) => add('Service memory · ' + (m.Source || ''), m.Name, m.When, [m.Exists ? 'file still there' : 'file gone', m.Why].filter(Boolean).join(' · '), m.Level, m.Path));
        arr(r.RecentFiles).forEach( (f) => add('Recent file', f.Name, f.When, f.Target, f.Flagged ? 2 : 0));
        arr(r.JumpLists).forEach( (j) => add('Jump list · ' + (j.Source || ''), j.Path, j.When, j.Why, j.Level));
        arr(r.Suspicious).forEach( (s) => add('Suspicious file', s.Path, '', s.Kind, 1));
        arr(r.Hardware).forEach( (h) => add('Hardware', h.Name, h.LastSeen, [h.Kind, h.Present ? 'connected' : '', h.Why].filter(Boolean).join(' · '), h.Level));
        arr(r.Macros).forEach( (m) => add('Macro · ' + (m.Tool || ''), m.Name, m.When, m.Why, m.Level, m.Path));
        arr(r.DnsHistory).forEach( (d) => d.Flagged && add('DNS', d.Name, d.LastRun, d.Detail, 2));
        return out;
    }

    function counts(r) {
        const dets = arr(r.Detections)
          , warns = arr(r.Warnings);
        return {
            high: dets.filter( (d) => sevOf(d) === 2).length,
            det: dets.length,
            warn: warns.length,
            sources: arr(r.ArtifactsCollected).length
        };
    }

    // The headline word for a finding. A real cheat brand (Neverlose, TZX) wins; otherwise the
    // TYPE of thing it is — Mod, Spoofer, Bypass, Injector, Hardware cheat, Menu — and only a
    // truly unnamed cheat falls back to "Cheat".
    function kindLabel(d) {
        if (/banned on|server ban/i.test(d.Signature || '')) return 'Server ban';
        if (d.CheatName) return d.CheatName;
        const t = ((d.Signature || '') + ' ' + arr(d.Features).join(' ') + ' ' + (d.Category || '')).toLowerCase();
        if (/spoof/.test(t)) return 'Spoofer';
        if (/bypass|cleaner|\bwipe|unban|evasion|trace cleaner|ban evasion/.test(t)) return 'Bypass';
        if (/dma|kmbox|hardware (cheat|aim)|arduino/.test(t)) return 'Hardware cheat';
        if (/boot-start|\bdriver\b|kernel/.test(t)) return 'Driver';
        if (/inject/.test(t)) return 'Injector';
        if (/mod ?menu|mod menu|\bmenu\b/.test(t)) return 'Mod menu';
        if (/no-?water|no-?bush|visibility|clear-?water|\bmod\b|\.rpf|\.asi/.test(t)) return 'Mod';
        if (/recoil|macro/.test(t)) return 'Macro';
        if (/executor|lua/.test(t)) return 'Executor';
        return 'Cheat';
    }

    function hwbanLine(b) {
        const bits = [];
        if (b.reason) bits.push(b.reason);
        if (b.player) bits.push('player ' + b.player);
        if (b.when) bits.push('banned ' + String(b.when).slice(0, 10));
        bits.push(b.matched + ' hardware IDs match');
        return bits.join(' · ');
    }

    function verdictOf(row, r) {
        const v = String(row.result || r.Verdict || '').toLowerCase();
        if (v.includes('cheat'))
            return {
                k: 'cheating',
                word: 'CHEATING DETECTED',
                c: 'var(--red)',
                glow: 'rgba(255,77,94,.22)',
                sub: 'A cheat was found on this PC. Open each finding to see the proof.'
            };
        if (v.includes('susp') || v.includes('warn'))
            return {
                k: 'suspicious',
                word: 'SUSPICIOUS ACTIVITY',
                c: 'var(--amber)',
                glow: 'rgba(245,165,36,.2)',
                sub: 'Some findings need a manual look. Check each one before you decide.'
            };
        return {
            k: 'clean',
            word: 'CLEAN',
            c: 'var(--green)',
            glow: 'rgba(46,204,143,.18)',
            sub: 'Nothing was found that points to cheating.'
        };
    }

    function ring(c, v) {
        const tot = c.det + c.warn
          , R = 62
          , L = 2 * Math.PI * R;
        const seg = (n, off, col) => n ? `<circle cx="75" cy="75" r="${R}" fill="none" stroke="${col}" stroke-width="10" stroke-linecap="round" stroke-dasharray="${(n / tot * L).toFixed(1)} ${L.toFixed(1)}" stroke-dashoffset="${(-off / tot * L).toFixed(1)}"/>` : '';
        return `<div class="bigring"><svg viewBox="0 0 150 150"><circle cx="75" cy="75" r="${R}" fill="none" stroke="rgba(120,160,255,.1)" stroke-width="10"/>
      ${tot ? seg(c.high, 0, 'var(--red)') + seg(c.det - c.high, c.high, '#ff7a59') + seg(c.warn, c.det, 'var(--amber)') : `<circle cx="75" cy="75" r="${R}" fill="none" stroke="var(--green)" stroke-width="10"/>`}</svg>
      <div><span><b style="color:${v.c}">${tot}</b><small>INDICATIONS</small></span></div></div>`;
    }

    function name(row, r) {
        const id = r.DiscordId || arr(r.DiscordAccountsSeen)[0]?.Id;
        const f = id && faces[id];
        return (f && (f.display || f.username)) || row.player || arr(r.SteamAccounts)[0] || 'Unknown player';
    }

    // ── tabs ───────────────────────────────────────────────────────────────────────────
    function overview(r) {
        const dets = arr(r.Detections).map( (d) => ({
            d,
            sev: sevOf(d),
            det: true
        }));
        const warns = arr(r.Warnings).map( (w) => ({
            d: w,
            sev: -1,
            det: false
        }));
        const items = [...dets.sort( (a, b) => b.sev - a.sev), ...warns];
        if (!items.length)
            return `<div class="empty"><b>No indications</b>The scan found no cheat and nothing that needs a second look.</div>`;
        return `<ul class="ilog">${items.map( (x, i) => {
            const d = x.d;
            const lv = x.det ? (x.sev === 2 ? ['red', 'CHEATING', '!'] : ['red', 'DETECTION', '!']) : ['amber', 'WARNING', '!'];
            const title = x.det ? (d.Signature || d.File || 'Finding') : (d.Title || 'Warning');
            // The cheat's real name, big. When the strings did not name one, show a plain "Cheat".
            const cheat = x.det ? kindLabel(d) : null;
            const tags = x.det ? [METHODS[d.Method] && `<span class="tag">${esc(METHODS[d.Method])}</span>`, d.Deleted && '<span class="tag">file deleted</span>', d.When && `<span class="tag">${esc(d.When)}</span>`, ...arr(d.Features).slice(0, 3).map( (f) => `<span class="tag">${esc(f)}</span>`)] : [d.Category && `<span class="tag">${esc(d.Category)}</span>`];
            const open = S.open === i;
            return `<li data-row="${i}" tabindex="0" aria-expanded="${open}"><span class="ic ${lv[0]}">${lv[2]}</span><div style="min-width:0;flex:1">
        <div class="lv" style="color:${lv[0] === 'red' ? 'var(--red)' : 'var(--amber)'}">${lv[1]}</div>${cheat ? `<div class="cname">${esc(cheat)}</div><div class="tt sub2">${esc(title)}</div>` : `<div class="tt">${esc(title)}</div>`}
        ${x.det && d.Path ? pathHtml(d.Path) : ''}
        <div class="meta">${tags.filter(Boolean).join('')}</div>
        ${open ? `<div class="more">${blurUser(esc(x.det ? (d.Explain || 'No more detail was recorded.') : (d.Detail || '')))}${!x.det ? related(d, r) : ''}
          ${x.det && d.Sha256 ? pathHtml(d.Sha256, 'SHA-256') : ''}</div>` : ''}
      </div></li>`;
        }
        ).join('')}</ul>`;
    }

    // v46 - a warning shows the records behind it (the scanner keeps the list, the title only counts)
    function related(w, r) {
        if (/scheduled task/i.test(w.Title || '')) {
            const t = arr(r.ScheduledTasks).filter( (x) => x.Suspicious);
            if (t.length)
                return `<div class="rel">${t.slice(0, 20).map( (x) => `<div class="relrow"><b>${esc(x.Name || 'Task')}</b>${x.LastRun ? ` <span class="tag">last run ${esc(x.LastRun)}</span>` : ''}${x.Command ? pathHtml(x.Command) : ''}</div>`).join('')}</div>`;
        }
        return '';
    }

    function evidence(r) {
        const all = evidenceRows(r);
        const srcName = (s) => s.split(' · ')[0];
        const groups = {};
        all.forEach( (x) => {
            const g = srcName(x.src);
            groups[g] = (groups[g] || 0) + 1;
        }
        );
        const flagged = all.filter( (x) => x.lvl >= 1).length;
        let rows = all;
        if (S.src === 'flagged')
            rows = rows.filter( (x) => x.lvl >= 1);
        else if (S.src !== 'all')
            rows = rows.filter( (x) => srcName(x.src) === S.src);
        if (S.q) {
            const q = S.q.toLowerCase();
            rows = rows.filter( (x) => (x.item + ' ' + x.path + ' ' + x.note + ' ' + x.src).toLowerCase().includes(q));
        }
        rows = [...rows].sort( (a, b) => b.lvl - a.lvl);
        const shown = rows.slice(0, S.limit);
        return `<div class="pane-sub"><button class="chip ${S.src === 'all' ? 'on' : ''}" data-src="all">Everything <b>${all.length}</b></button>
        <button class="chip ${S.src === 'flagged' ? 'on' : ''}" data-src="flagged"><span class="dot red"></span>Flagged <b>${flagged}</b></button>
        ${Object.entries(groups).sort( (a, b) => b[1] - a[1]).map( ([g,n]) => `<button class="chip ${S.src === g ? 'on' : ''}" data-src="${esc(g)}">${esc(g)} <b>${n}</b></button>`).join('')}
        <input class="input" id="eq" placeholder="Search file, path or source" value="${esc(S.q)}" style="margin-left:auto;min-width:220px" aria-label="Search evidence"></div>
      ${shown.length ? `<div style="overflow-x:auto"><table class="ev"><thead><tr><th>Source</th><th>Item</th><th>When</th><th>Note</th></tr></thead><tbody>
        ${shown.map( (x) => `<tr class="${x.lvl >= 2 ? 'bad' : x.lvl === 1 ? 'warn' : ''}"><td><span class="srcpill">${esc(x.src)}</span></td>
          <td><b style="font-weight:600">${blurUser(esc(x.item))}</b>${x.path && x.path !== x.item ? pathHtml(x.path) : ''}</td>
          <td class="mono" style="white-space:nowrap">${esc(x.when)}</td><td style="color:var(--mut)">${esc(x.note)}</td></tr>`).join('')}
      </tbody></table></div>
      ${rows.length > S.limit ? `<div style="padding:14px;text-align:center"><button class="btn" data-more>Show ${Math.min(200, rows.length - S.limit)} more (${rows.length - S.limit} left)</button></div>` : ''}` : '<div class="empty"><b>Nothing here</b>No records match.</div>'}`;
    }

    function accounts(r) {
        const ids = [...new Set([r.DiscordId, ...arr(r.DiscordAccountsSeen).map( (a) => a.Id)].filter(Boolean))];
        const seen = Object.fromEntries(arr(r.DiscordAccountsSeen).map( (a) => [a.Id, a]));
        const card = (img, title, sub) => `<div class="card"><span class="av">${img}</span><span style="min-width:0"><b>${title}</b><small>${sub}</small></span></div>`;
        const disc = ids.map( (id) => {
            const f = faces[id]
              , a = seen[id] || {};
            return card(f && f.avatar ? `<img src="${esc(f.avatar)}" alt="">` : 'D', esc((f && (f.display || f.username)) || 'Discord account'), `${f && f.username ? '@' + esc(f.username) + ' · ' : ''}${esc(id)}${id === r.DiscordId || a.Current ? ' · signed in' : ' · seen on this PC'}${f && f.found === false ? ' · deleted account' : ''}`);
        }
        );
        const other = [...arr(r.SteamAccounts).map( (s) => card('S', esc(s), 'Steam')), ...arr(r.EpicAccounts).map( (s) => card('E', esc(s), 'Epic Games')), ...arr(r.RockstarAccounts).map( (s) => card('R', esc(s), 'Rockstar'))];
        if (!disc.length && !other.length)
            return '<div class="empty"><b>No accounts found</b>The scanner found no Discord, Steam, Epic or Rockstar account on this PC.</div>';
        return `${disc.length ? `<div class="pane-sub" style="border:0;padding-bottom:0"><b style="font-size:13px">Discord accounts on this PC (${disc.length})</b></div><div class="acc">${disc.join('')}</div>` : ''}
      ${other.length ? `<div class="pane-sub" style="border:0;padding-bottom:0"><b style="font-size:13px">Game accounts</b></div><div class="acc">${other.join('')}</div>` : ''}`;
    }

    // v39 - only the cheat servers: on the cheat lists, or named like a cheat shop
    const CHEAT_RE = /\b(cheats?|cheating|hacks?|hacking|hacker|mod ?menus?|executors?|injectors?|spoofers?|hwid|aimbot|triggerbot|silent ?aim|bypass|undetected|eulen|red ?engine|skript|hx ?software|tz ?project|lumia|macho|susano|lynx ?menu|desudo|brutan|kiddions?|cherax|2take1|stand ?menu|ozark|phaze|gosth|keyser|nightfall|hammafia|lua ?(?:menu|executor)|fivem ?(?:menu|mods? ?menu))\b/i;
    const STATE = {
        now: ['In it now', 'red'],
        left: ['Left · opened it before', 'amber'],
        out: ['Left or never joined', 'amber'],
        opened: ['Opened in Discord', 'red'],
        trace: ['Trace on this PC', 'amber']
    };
    function cheatServers(r) {
        const tr = arr(r.DiscordTraces)
          , byId = new Map(tr.filter( (t) => t.GuildId).map( (t) => [String(t.GuildId), t]));
        if (Array.isArray(r.CheatServers))
            return r.CheatServers.map( (c) => ({
                ...c,
                t: byId.get(String(c.id)) || {}
            }));
        return tr.filter( (t) => CHEAT_RE.test(t.Name || '')).map( (t) => ({
            id: t.GuildId,
            name: t.Name,
            state: t.Opened ? 'opened' : 'trace',
            last: t.Opened || t.LastSeen,
            listed: false,
            t
        }));
    }
    function discord(r) {
        const list = cheatServers(r)
          , all = arr(r.DiscordTraces).length
          , idsSeen = arr(r.DiscordIdsSeen).length;
        const hidden = Math.max(0, all - list.filter( (c) => c.t && c.t.GuildId).length);
        const note = `<div class="pane-sub" style="color:var(--mut);font-size:12.5px">Only cheat servers are shown: servers on your cheat-server list or the built-in list, and servers with a cheat name. ${hidden ? hidden + ' other server' + (hidden > 1 ? 's' : '') + ' on this PC ' + (hidden > 1 ? 'are' : 'is') + ' not cheat-related and hidden.' : ''}</div>`;
        if (!list.length)
            return note + `<div class="empty"><b>No cheat server found</b>${all || idsSeen ? `${all ? all + ' servers from the Discord cache' : ''}${all && idsSeen ? ' and ' : ''}${idsSeen ? idsSeen + ' Discord IDs' : ''} were checked against the cheat-server lists. None matched.` : 'Discord may not be installed, or its cache was cleared.'}</div>`;
        return note + `<div style="overflow-x:auto"><table class="ev"><thead><tr><th>Server</th><th>Status</th><th>Why</th><th>Last seen</th></tr></thead><tbody>
      ${list.map( (c) => {
            const t = c.t || {}
              , st = STATE[c.state] || STATE.trace
              , nm = c.name || t.Name || (t.Invite ? 'discord.gg/' + t.Invite : 'Server ' + c.id);
            return `<tr><td><div style="display:flex;gap:10px;align-items:center"><span class="srv">${t.Icon && c.id ? `<img src="https://cdn.discordapp.com/icons/${esc(c.id)}/${esc(t.Icon)}.png?size=64" alt="" loading="lazy">` : esc(nm.charAt(0))}</span>
        <span><b style="font-weight:600">${esc(nm)}</b><div class="path">${esc(c.id || '')}${t.Invite ? ' · invite ' + esc(t.Invite) : ''}</div></span></div></td>
        <td><span class="stp ${st[1]}">${esc(st[0])}</span></td>
        <td style="color:var(--mut)">${c.listed ? 'On a cheat-server list' : 'Cheat name'}</td>
        <td class="mono">${esc(String(c.last || '').replace('T', ' ').slice(0, 16) || '—')}</td></tr>`;
        }
        ).join('')}
      </tbody></table></div>`;
    }

    function table(title, rows, cols) {
        if (!rows.length)
            return '';
        return `<div class="pane-sub" style="border:0;padding-bottom:0"><b style="font-size:13px">${esc(title)} (${rows.length})</b></div>
      <div style="overflow-x:auto"><table class="ev"><thead><tr>${cols.map( (c) => `<th>${esc(c[0])}</th>`).join('')}</tr></thead><tbody>
      ${rows.slice(0, 200).map( (x) => `<tr class="${(x.Suspicious || x.Level >= 2) ? 'bad' : x.Level === 1 ? 'warn' : ''}">${cols.map( (c) => `<td class="${c[2] || ''}">${esc(typeof c[1] === 'function' ? c[1](x) : x[c[1]])}</td>`).join('')}</tr>`).join('')}
      </tbody></table></div>`;
    }

    function game(r) {
        const html = table('Game files and plugins', [...arr(r.FiveM), ...arr(r.GameFiles)], [['Kind', 'Kind'], ['Name', 'Name'], ['Detail', (x) => x.Detail || x.Path || ''], ['When', 'When', 'mono']]) + table('Mods', arr(r.Mods), [['File', 'File'], ['Size', (x) => x.SizeMb != null ? Number(x.SizeMb).toFixed(1) + ' MB' : '', 'mono'], ['Path', 'Path', 'mono']]);
        return html || '<div class="empty"><b>No game files</b>Nothing was read from the game folder.</div>';
    }

    function system(r) {
        const html = table('Startup entries', arr(r.StartupEntries), [['Name', 'Name'], ['Command', 'Command', 'mono'], ['Where', 'Location']]) + table('Scheduled tasks', arr(r.ScheduledTasks), [['Name', 'Name'], ['Command', 'Command', 'mono'], ['Last run', 'LastRun', 'mono']]) + table('Drivers', arr(r.LoadedDrivers).filter( (d) => d.Suspicious || !d.Signed), [['Name', (d) => d.DisplayName || d.Name], ['Path', 'Path', 'mono'], ['Signed', (d) => (d.Signed ? 'yes' : 'no')]]) + table('Network connections', arr(r.NetworkConnections), [['Program', 'Process'], ['Remote', 'RemoteAddress', 'mono'], ['State', 'State']]) + table('Commands typed', arr(r.Commands), [['Command', 'Text', 'mono'], ['Where', 'Source']]) + table('Event log', arr(r.EventLogEntries), [['When', 'When', 'mono'], ['Event', (e) => (e.Source || '') + ' ' + (e.EventId || '')], ['Message', 'Message']]);
        return html || '<div class="empty"><b>Nothing to show</b></div>';
    }

    function history(r) {
        const h = r.PcHistory
          , b = r.BanHistory;
        const scans = arr(h && h.scans)
          , bans = arr(b && b.bans)
          , sb = arr(r.ServerBans).map( (x) => Object.assign({}, x, {
            Suspicious: !!x.ForCheating
        }));
        const fivemBans = table('Banned on FiveM servers (read from the FiveM logs on this PC)', sb, [['When', (x) => String(x.When || '').slice(0, 16).replace('T', ' '), 'mono'], ['Server', (x) => x.Server || 'unknown server'], ['Reason', 'Reason'], ['Anti-cheat', (x) => x.AntiCheat || ''], ['Ban ID', (x) => x.BanId || '', 'mono'], ['For cheating', (x) => (x.ForCheating ? 'yes' : 'no')], ['Address', (x) => x.Address || '', 'mono']]);
        if (!scans.length && !bans.length && !sb.length)
            return '<div class="empty"><b>First time seen</b>This PC and these accounts have no earlier scans or bans on HeRo Shield.</div>';
        return fivemBans + table('Earlier scans of this PC', scans, [['When', (x) => (x.at || '').slice(0, 16).replace('T', ' '), 'mono'], ['Server', 'server'], ['Verdict', 'verdict'], ['Matched by', (x) => arr(x.matchedBy).join(', ')]]) + table('Bans of these accounts', bans, [['When', (x) => (x.at || '').slice(0, 10), 'mono'], ['Server', 'server'], ['Reason', 'reason'], ['Active', (x) => (x.active ? 'yes' : 'lifted')]]);
    }

    function antivirus(r) {
        const f = arr(r.AvFlags);
        if (!f.length)
            return '<div class="empty"><b>Nothing flagged</b>The built-in engine flagged no files for manual review.</div>';
        return '<p style="color:var(--mut);font-size:13px;margin:0 0 12px">Files the built-in engine flagged as leads to review by hand \u2014 not confirmed cheats.</p>'
             + table('Flagged for manual review', f, [['File', 'File'], ['Reason', 'Reason'], ['When', 'When'], ['Path', (x) => x.Path || '', 'mono'], ['SHA-256', (x) => x.Sha256 || '', 'mono']]);
    }

    function tabCount(k, r) {
        if (k === 'overview')
            return arr(r.Detections).length + arr(r.Warnings).length;
        if (k === 'evidence')
            return evidenceRows(r).length;
        if (k === 'accounts')
            return new Set([r.DiscordId, ...arr(r.DiscordAccountsSeen).map( (a) => a.Id)].filter(Boolean)).size + arr(r.SteamAccounts).length + arr(r.EpicAccounts).length + arr(r.RockstarAccounts).length;
        if (k === 'discord')
            return cheatServers(r).length;
        if (k === 'game')
            return arr(r.FiveM).length + arr(r.GameFiles).length + arr(r.Mods).length;
        if (k === 'antivirus')
            return arr(r.AvFlags).length;
        if (k === 'history')
            return arr(r.PcHistory && r.PcHistory.scans).length + arr(r.BanHistory && r.BanHistory.bans).length + arr(r.ServerBans).length;
        return '';
    }

    function render() {
        const row = S.row
          , r = S.r
          , c = counts(r)
          , v = verdictOf(row, r)
          , sys = r.System || {};
        const done = row.finished_at || (r.StartedUtc && r.DurationSeconds ? new Date(new Date(r.StartedUtc).getTime() + r.DurationSeconds * 1000).toISOString() : row.created_at);
        const net = r.Net || {};
        const info = [['PIN', row.pin], ['Game', GAMES[row.game] || r.Game || 'FiveM'], ['Operating system', [sys.Os, sys.WinBuild].filter(Boolean).join(' · ')], ['Windows installed', sys.WindowsInstall], ['Country', net.country || net.Country || ''], ['Scan duration', dur(r.DurationSeconds)], [(GAMES[row.game] || 'Game') + ' last run', sys.FiveMLastLaunch], ['Secure Boot', sys.SecureBoot], ['Virtual machine', sys.IsVirtualMachine ? (sys.VmPlatform || 'yes') : 'no'], ['Scanner', r.ScannerVersion ? 'v' + r.ScannerVersion : ''], ['Completed', done ? new Date(done).toLocaleString() + ' (' + ago(done) + ')' : '']].filter( (x) => x[1] !== undefined && x[1] !== null && String(x[1]).trim() !== '');
        const tabHtml = {
            overview,
            evidence,
            accounts,
            discord,
            game,
            antivirus,
            system,
            history
        }[S.tab](r);
        const tabT = TABS.find( (t) => t[0] === S.tab)[1];
        main.innerHTML = `
      <div class="rp-top"><div><h1>Scan report<span>${esc(name(row, r))}</span></h1><p>${esc(r.VerdictReason || v.sub)}</p></div>
        <div class="chips"><span class="pinchip"><small>PIN</small>${esc(row.pin)}</span><a class="btn ghost" href="/scans.html">${I.back}Back</a></div></div>
      ${r.HwidBan ? `<div class="hwban"><div class="hwban-ic">⊘</div><div><b>This hardware is banned</b><span>${esc(hwbanLine(r.HwidBan))}</span></div></div>` : ''}
      <div class="rp-hero">
        <div class="card rp-verdict" style="--vc-glow:${v.glow}">${ring(c, v)}
          <div><p class="rp-vword" style="color:${v.c}">${v.word}</p><p class="rp-vsub">${esc(v.sub)}</p>
            <div class="rp-counts"><div><small><span class="dot red"></span>Cheating</small><b>${c.high}</b></div>
              <div><small><span class="dot" style="background:#ff7a59"></span>Detections</small><b>${c.det - c.high}</b></div>
              <div><small><span class="dot amber"></span>Warnings</small><b>${c.warn}</b></div>
              <div><small><span class="dot blue"></span>Sources read</small><b>${c.sources}</b></div></div>
            <div class="rp-ov"><span>Staff verdict</span>
              <button class="rp-ovb ok ${v.k === 'clean' ? 'on' : ''}" data-ov="clean">Clean</button>
              <button class="rp-ovb sus ${v.k === 'suspicious' ? 'on' : ''}" data-ov="suspicious">Suspected</button>
              <button class="rp-ovb bad ${v.k === 'cheating' ? 'on' : ''}" data-ov="cheating">Cheater</button></div>
            <div class="rp-ov rp-hw"><span>Hardware</span>
              <button class="rp-ovb ${r.HwidBan ? 'bad on' : 'hw'}" data-hwban>${r.HwidBan ? 'Hardware banned — lift' : 'Ban this hardware'}</button></div></div></div>
        <div class="card rp-info"><h3>Scan information</h3>${info.map( ([k,x]) => `<div class="kv"><span>${esc(k)}</span><b>${esc(x)}</b></div>`).join('')}</div>
      </div>
      <div class="rp-body">
        <nav class="card tabs" aria-label="Report sections">${TABS.map( ([k,l,ic]) => {
            const n = tabCount(k, r);
            return `<button class="tab ${S.tab === k ? 'on' : ''}" data-tab="${k}" aria-current="${S.tab === k}">${ic}${l}${n !== '' ? `<em>${n}</em>` : ''}</button>`;
        }
        ).join('')}</nav>
        <section class="card pane"><div class="pane-h"><h2>${esc(tabT)}</h2>
          ${S.tab === 'overview' ? '<span style="color:var(--dim);font-size:12px">Click a line to see the proof</span>' : ''}</div>${tabHtml}</section>
      </div>`;
        const eq = document.getElementById('eq');
        if (eq && S.focusQ) {
            eq.focus();
            eq.setSelectionRange(eq.value.length, eq.value.length);
        }
    }

    main.addEventListener('click', (e) => {
        const c = e.target.closest('[data-copy]');
        if (c) {
            e.stopPropagation();
            copy(c.dataset.copy, 'Path');
            return;
        }
        const ov = e.target.closest('[data-ov]');
        if (ov) {
            e.stopPropagation();
            if (ov.classList.contains('on') || ov.disabled) return;
            const want = ov.dataset.ov;
            main.querySelectorAll('[data-ov]').forEach((b) => b.disabled = true);
            api('/api/pins?pin=' + encodeURIComponent(S.row.pin), { method: 'PATCH', body: { verdict: want } })
              .then(() => { S.row.result = want; render(); })
              .catch((err) => { alert('Could not change the verdict: ' + err.message); render(); });
            return;
        }
        const hw = e.target.closest('[data-hwban]');
        if (hw) {
            e.stopPropagation();
            if (hw.disabled) return;
            hw.disabled = true;
            const banned = !!(S.r && S.r.HwidBan);
            if (banned) {
                api('/api/hwid-bans', { method: 'DELETE', body: { id: S.r.HwidBan.id } })
                  .then(() => { delete S.r.HwidBan; render(); })
                  .catch((err) => { alert('Could not lift the ban: ' + err.message); hw.disabled = false; });
            } else {
                api('/api/hwid-bans', { method: 'POST', body: { pin: S.row.pin, reason: 'Banned from scan report' } })
                  .then((res) => { S.r.HwidBan = { id: res.ban && res.ban.id, reason: 'Banned from scan report', when: new Date().toISOString(), player: (S.r.DiscordId || null), matched: 2 }; render(); })
                  .catch((err) => { alert('Could not ban: ' + err.message); hw.disabled = false; });
            }
            return;
        }
        const t = e.target.closest('[data-tab],[data-row],[data-src],[data-more]');
        if (!t)
            return;
        if (t.dataset.tab) {
            S.tab = t.dataset.tab;
            S.open = -1;
            S.limit = 60;
            S.focusQ = false;
            render();
            return;
        }
        if (t.dataset.row !== undefined) {
            const i = Number(t.dataset.row);
            S.open = S.open === i ? -1 : i;
            render();
            return;
        }
        if (t.dataset.src) {
            S.src = t.dataset.src;
            S.limit = 60;
            S.focusQ = false;
            render();
            return;
        }
        if (t.dataset.more !== undefined) {
            S.limit += 200;
            render();
        }
    }
    );
    main.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && e.target.dataset.row !== undefined)
            e.target.click();
    }
    );
    main.addEventListener('input', (e) => {
        if (e.target.id === 'eq') {
            S.q = e.target.value;
            S.limit = 60;
            S.focusQ = true;
            render();
        }
    }
    );

    (async () => {
        if (!PIN) {
            main.innerHTML = '<div class="card empty"><b>No PIN given</b><a class="btn" href="/scans.html" style="margin-top:12px">Back to scans</a></div>';
            return;
        }
        try {
            const {pin} = await api('/api/pins?pin=' + encodeURIComponent(PIN));
            if (!pin || !pin.report)
                throw new Error(pin && !pin.used ? 'This PIN has not been scanned yet.' : 'No report for this PIN.');
            S.row = pin;
            S.r = pin.report;
            document.title = 'Scan report ' + pin.pin + ' · HeRo Shield';
            render();
            const ids = [S.r.DiscordId, ...arr(S.r.DiscordAccountsSeen).map( (a) => a.Id)].filter(Boolean);
            if (ids.length) {
                await profiles(ids);
                render();
            }
        } catch (err) {
            main.innerHTML = `<div class="card empty"><b>Could not open this report</b>${esc(err.message)}<div style="margin-top:14px"><a class="btn" href="/scans.html">Back to scans</a></div></div>`;
        }
    }
    )();
}
)();
