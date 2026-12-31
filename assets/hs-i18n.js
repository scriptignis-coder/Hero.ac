/* HeRo Shield — site languages (v1).
   Translates the page text in place from HS_I18N_ROWS (hs-i18n-data.js) and adds a language
   button at the bottom left. Text that has no translation yet stays in English.
   The choice is kept in this browser; on a first visit the browser's language is used. */
(function () {
  'use strict';
  var LANGS = [
    ['en', 'English', 'EN'], ['fr', 'Français', 'FR'], ['ar', 'العربية', 'AR'],
    ['es', 'Español', 'ES'], ['pt', 'Português', 'PT'], ['de', 'Deutsch', 'DE']
  ];
  var IDX = { en: 0, fr: 1, ar: 2, es: 3, pt: 4, de: 5 };
  var KEY = 'hs-lang';
  var SKIP = { SCRIPT: 1, STYLE: 1, NOSCRIPT: 1, CODE: 1, PRE: 1, TEXTAREA: 1, SVG: 1, svg: 1, INPUT: 1, SELECT: 1 };
  var ATTRS = ['placeholder', 'title', 'aria-label'];

  function norm(s) { return String(s || '').replace(/\s+/g, ' ').trim(); }

  var MAP = Object.create(null);
  (window.HS_I18N_ROWS || []).forEach(function (r) { if (r && r[0]) MAP[norm(r[0])] = r; });

  var cur = 'en';
  var texts = new WeakMap();   // text node -> { orig, out }
  var attrs = new WeakMap();   // element -> { attr: { orig, out } }
  var rtlEls = new Set();
  var origTitle = document.title;

  function tr(orig) {
    var k = norm(orig);
    if (!k) return null;
    var row = MAP[k];
    if (!row) return null;
    var t = row[IDX[cur]];
    return t || row[0];
  }

  function wrap(orig, t) {
    var m = /^(\s*)[\s\S]*?(\s*)$/.exec(orig);
    return (m ? m[1] : '') + t + (m ? m[2] : '');
  }

  function doText(n) {
    var rec = texts.get(n);
    if (!rec || n.nodeValue !== rec.out) { rec = { orig: n.nodeValue, out: n.nodeValue }; texts.set(n, rec); }
    var t = cur === 'en' ? null : tr(rec.orig);
    var next = t == null ? rec.orig : wrap(rec.orig, t);
    if (n.nodeValue !== next) n.nodeValue = next;
    rec.out = next;
    if (cur === 'ar' && t != null) markRtl(n.parentElement);
  }

  function doAttrs(el) {
    for (var i = 0; i < ATTRS.length; i++) {
      var a = ATTRS[i];
      if (!el.hasAttribute(a)) continue;
      var all = attrs.get(el) || {};
      var v = el.getAttribute(a), rec = all[a];
      if (!rec || v !== rec.out) rec = { orig: v, out: v };
      var t = cur === 'en' ? null : tr(rec.orig);
      var next = t == null ? rec.orig : t;
      if (v !== next) el.setAttribute(a, next);
      rec.out = next; all[a] = rec; attrs.set(el, all);
    }
  }

  function markRtl(el) {
    if (!el || rtlEls.has(el) || el.hasAttribute('dir')) return;
    var d = getComputedStyle(el).display;
    if (d === 'flex' || d === 'inline-flex' || d === 'grid' || d === 'inline-grid') return;
    el.setAttribute('dir', 'rtl');
    rtlEls.add(el);
  }

  function walk(root) {
    if (!root) return;
    if (root.nodeType === 3) { if (!skipped(root.parentNode)) doText(root); return; }
    if (root.nodeType !== 1 || skipped(root)) return;
    doAttrs(root);
    var w = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
      acceptNode: function (n) {
        if (n.nodeType === 1) return SKIP[n.nodeName] || n.id === 'hs-lang' ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT;
        return /[A-Za-z]/.test(n.nodeValue) || texts.has(n) ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_SKIP;
      }
    });
    var n, list = [];
    while ((n = w.nextNode())) list.push(n);
    for (var i = 0; i < list.length; i++) { if (list[i].nodeType === 3) doText(list[i]); else doAttrs(list[i]); }
  }

  function skipped(el) {
    for (; el && el.nodeType === 1; el = el.parentNode) if (SKIP[el.nodeName] || el.id === 'hs-lang') return true;
    return false;
  }

  var busy = false;
  function apply(lang) {
    cur = IDX[lang] != null ? lang : 'en';
    busy = true;
    rtlEls.forEach(function (el) { el.removeAttribute('dir'); });
    rtlEls.clear();
    document.documentElement.setAttribute('lang', cur);
    document.documentElement.setAttribute('data-hs-lang', cur);
    walk(document.body);
    words();
    var tt = cur === 'en' ? null : tr(origTitle);
    document.title = tt == null ? origTitle : tt;
    busy = false;
    paint();
  }

  // Taglines whose words are split into animated spans: rebuild the spans from the translation.
  function words() {
    [].forEach.call(document.querySelectorAll('[data-i18n-words]'), function (el) {
      if (!el.hasAttribute('data-i18n-orig')) el.setAttribute('data-i18n-orig', norm(el.textContent));
      var orig = el.getAttribute('data-i18n-orig');
      var t = cur === 'en' ? null : tr(orig);
      var text = t == null ? orig : t;
      if (norm(el.textContent) === text) return;
      el.textContent = '';
      text.split(' ').forEach(function (w, i) {
        if (i) el.appendChild(document.createTextNode(' '));
        var sp = document.createElement('span');
        sp.className = 'w'; sp.style.animationDelay = (0.05 + i * 0.07) + 's'; sp.textContent = w;
        el.appendChild(sp);
      });
      el.setAttribute('dir', cur === 'ar' ? 'rtl' : 'ltr');
    });
  }

  // Pages that redraw parts (countdowns, giveaway, tool cards) are translated as they change.
  var mo = new MutationObserver(function (muts) {
    if (busy || cur === 'en') return;
    busy = true;
    for (var i = 0; i < muts.length; i++) {
      var m = muts[i];
      if (m.type === 'characterData') { if (!skipped(m.target.parentNode)) doText(m.target); }
      else if (m.type === 'attributes') { if (!skipped(m.target)) doAttrs(m.target); }
      else for (var j = 0; j < m.addedNodes.length; j++) walk(m.addedNodes[j]);
    }
    busy = false;
  });

  /* ---------- the language button ---------- */
  var box, btn, menu;
  function css() {
    var s = document.createElement('style');
    s.textContent =
      '#hs-lang{position:fixed;left:max(16px,env(safe-area-inset-left,0px));bottom:max(16px,env(safe-area-inset-bottom,0px));z-index:9990;font:600 13px/1 Inter,system-ui,-apple-system,"Segoe UI",Arial,sans-serif}' +
      '#hs-lang .hl-b{display:flex;align-items:center;gap:8px;height:38px;padding:0 13px;border-radius:999px;border:1px solid rgba(255,255,255,.16);background:rgba(12,12,14,.82);color:#f4f4f5;cursor:pointer;backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);box-shadow:0 8px 30px rgba(0,0,0,.45)}' +
      '#hs-lang .hl-b:hover{border-color:rgba(255,255,255,.35)}' +
      '#hs-lang .hl-b:focus-visible,#hs-lang .hl-m button:focus-visible{outline:2px solid #fff;outline-offset:2px}' +
      '#hs-lang .hl-b svg{width:16px;height:16px;opacity:.85}' +
      '#hs-lang .hl-m{position:absolute;left:0;bottom:46px;min-width:170px;padding:6px;border-radius:14px;border:1px solid rgba(255,255,255,.14);background:rgba(12,12,14,.96);box-shadow:0 18px 50px rgba(0,0,0,.6)}' +
      '#hs-lang .hl-m button{display:flex;width:100%;justify-content:space-between;align-items:center;gap:16px;padding:10px 11px;border:0;border-radius:9px;background:none;color:#d4d4d8;font:inherit;cursor:pointer;text-align:left}' +
      '#hs-lang .hl-m button:hover{background:rgba(255,255,255,.07);color:#fff}' +
      '#hs-lang .hl-m button[aria-checked="true"]{background:#fff;color:#0a0a0a}' +
      '#hs-lang .hl-m small{font-size:11px;opacity:.6;letter-spacing:.04em}' +
      '@media (max-width:520px){#hs-lang .hl-b span{display:none}}';
    document.head.appendChild(s);
  }
  function paint() {
    if (!btn) return;
    var L = LANGS[IDX[cur]];
    btn.querySelector('span').textContent = L[1];
    btn.setAttribute('aria-label', 'Language: ' + L[1]);
    btn.querySelector('b').textContent = L[2];
    if (menu) [].forEach.call(menu.children, function (b) { b.setAttribute('aria-checked', b.getAttribute('data-l') === cur ? 'true' : 'false'); });
  }
  function ui() {
    css();
    box = document.createElement('div');
    box.id = 'hs-lang';
    box.innerHTML =
      '<button type="button" class="hl-b" aria-haspopup="true" aria-expanded="false">' +
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9S9.5 5.7 12 3z"/></svg>' +
      '<b></b><span></span></button><div class="hl-m" role="menu" hidden></div>';
    btn = box.querySelector('.hl-b');
    menu = box.querySelector('.hl-m');
    LANGS.forEach(function (L) {
      var b = document.createElement('button');
      b.type = 'button'; b.setAttribute('role', 'menuitemradio'); b.setAttribute('data-l', L[0]);
      b.setAttribute('dir', L[0] === 'ar' ? 'rtl' : 'ltr');
      b.innerHTML = '<span></span><small>' + L[2] + '</small>';
      b.firstChild.textContent = L[1];
      b.onclick = function () { pick(L[0]); open(false); btn.focus(); };
      menu.appendChild(b);
    });
    btn.onclick = function (e) { e.stopPropagation(); open(menu.hidden); };
    document.addEventListener('click', function (e) { if (!box.contains(e.target)) open(false); });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape') open(false); });
    document.body.appendChild(box);
    paint();
  }
  function open(on) { menu.hidden = !on; btn.setAttribute('aria-expanded', on ? 'true' : 'false'); }
  function pick(l) { try { localStorage.setItem(KEY, l); } catch (e) {} apply(l); }

  function start() {
    var l = null;
    try { l = localStorage.getItem(KEY); } catch (e) {}
    var q = /[?&]lang=([a-z]{2})/.exec(location.search);
    if (q && IDX[q[1]] != null) l = q[1];
    if (!l) { var nav = String(navigator.language || 'en').slice(0, 2).toLowerCase(); l = IDX[nav] != null ? nav : 'en'; }
    ui();
    apply(l);
    mo.observe(document.body, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ATTRS });
  }
  window.HSLang = { set: pick, get: function () { return cur; } };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
