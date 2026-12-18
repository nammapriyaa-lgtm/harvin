'use strict';
const H = window.harvin;
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const el = (html) => { const t = document.createElement('template'); t.innerHTML = html.trim(); return t.content.firstElementChild; };
const safeImg = u => /^(https?:|data:image\/)/.test(u || '') ? u : '';

let state = { tabs: [], active: null };
let settings = {};
let bookmarks = [];
let currentPanel = null;
let overlayMode = null; // 'panel' | 'suggest' | null
let pendingOffer = null;

const ICON = {
  lock: '<svg viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>',
  warn: '<svg viewBox="0 0 24 24"><path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18v.01"/></svg>',
  info: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.01"/></svg>',
  x: '<svg viewBox="0 0 24 24"><path d="M6 6l12 12M18 6L6 18"/></svg>',
  search: '<svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/></svg>',
  star: '<svg viewBox="0 0 24 24"><path d="M12 3l2.8 5.8 6.2.9-4.5 4.4 1 6.3L12 17.5 6.5 20.4l1-6.3L3 9.7l6.2-.9z"/></svg>',
  clock: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
  bank: '<svg viewBox="0 0 24 24"><path d="M3 10l9-6 9 6M5 10v8m4.7-8v8m4.6-8v8M19 10v8M3 20h18"/></svg>',
  shield: '<svg viewBox="0 0 24 24"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/></svg>'
};

// ---------- layout sync ----------
const chromeEl = $('#chrome');
function syncLayout() {
  const h = document.body.classList.contains('fullscreen') ? 0 : chromeEl.getBoundingClientRect().height;
  H.send('ui:layout', h);
  $('#overlay').style.top = h + 'px';
}
new ResizeObserver(syncLayout).observe(chromeEl);

function toast(msg) { const t = $('#toast'); t.textContent = msg; t.hidden = false; clearTimeout(toast.t); toast.t = setTimeout(() => t.hidden = true, 2600); }

// ---------- tabs ----------
function renderTabs() {
  const wrap = $('#tabs');
  wrap.innerHTML = '';
  for (const t of state.tabs) {
    const node = el(`<div class="tab ${t.id === state.active ? 'active' : ''} ${t.banking ? 'banking' : t.incognito ? 'private' : ''}" role="tab" title="${esc(t.title)}">
      <span class="fav ${t.loading ? 'spin' : ''}">${!t.loading && safeImg(t.favicon) ? `<img src="${esc(t.favicon)}" alt="">` : ''}</span>
      ${t.banking ? '<span class="badge bank">BANK</span>' : t.incognito ? '<span class="badge">PRIVATE</span>' : ''}
      <span class="title">${esc(t.title)}</span>
      <button class="x" title="Close tab (Ctrl+W)">${ICON.x}</button></div>`);
    const img = node.querySelector('img'); if (img) img.onerror = () => img.remove();
    node.addEventListener('mousedown', e => { if (e.button === 1) { e.preventDefault(); H.send('ui:close-tab', t.id); } else if (e.button === 0 && !e.target.closest('.x')) H.send('ui:activate', t.id); });
    node.querySelector('.x').addEventListener('click', e => { e.stopPropagation(); H.send('ui:close-tab', t.id); });
    wrap.appendChild(node);
  }
}
function activeTab() { return state.tabs.find(t => t.id === state.active); }

function renderNav() {
  const t = activeTab(); if (!t) return;
  $('#btn-back').disabled = !t.canBack;
  $('#btn-fwd').disabled = !t.canForward;
  $('#btn-reload').classList.toggle('loading', t.loading);
  $('#btn-reload').title = t.loading ? 'Stop' : 'Reload (Ctrl+R)';
  const addr = $('#addr');
  if (document.activeElement !== addr) { addr.value = t.displayUrl; addr.placeholder = t.banking ? "Type your bank's address (e.g. sbi.bank.in)" : 'Search or type a web address'; }
  const sec = $('#sec'); sec.className = '';
  const u = t.url || '';
  if (t.banking && !u.startsWith('harvin:')) { sec.className = 'secure'; sec.innerHTML = ICON.bank + 'Secure Banking'; sec.title = 'Isolated Secure Banking session'; }
  else if (u.startsWith('https:')) { sec.className = 'secure'; sec.innerHTML = ICON.lock; sec.title = 'Connection is secure (HTTPS)'; }
  else if (u.startsWith('http:')) { sec.className = 'insecure'; sec.innerHTML = ICON.warn + 'Not secure'; sec.title = 'This connection is not encrypted'; }
  else if (u.startsWith('harvin:')) { sec.className = 'internal'; sec.innerHTML = t.banking ? ICON.bank + 'Secure Banking' : t.incognito ? ICON.shield + 'Private' : ICON.search; sec.title = 'Harvin'; }
  else { sec.innerHTML = ICON.info; sec.title = ''; }
  const sh = $('#shield'); $('#shield-n').textContent = t.blocked;
  sh.classList.toggle('off', !settings.blockTrackers);
  sh.title = settings.blockTrackers ? `${t.blocked} tracker(s) blocked on this page` : 'Tracker blocking is off';
  const star = $('#btn-star'); star.classList.toggle('on', t.bookmarked); star.hidden = !/^https?:/.test(u);
  $('#btn-key').hidden = !(t.pwCount === -1 || t.pwCount > 0);
  $('#btn-key').title = t.pwCount === -1 ? 'Unlock vault to fill password' : `Fill saved password (${t.pwCount})`;
  const z = $('#zoom-ind'); z.hidden = t.zoom === 100; z.textContent = t.zoom + '%';
  document.body.classList.toggle('banking', !!t.banking);
  const v = $('#verified');
  if (t.site && t.site.kind === 'bank') { v.hidden = false; v.className = 'ok'; v.innerHTML = ICON.bank + 'Verified: ' + esc(t.site.name); v.title = t.site.why + ' — ' + t.site.host; }
  else if (t.banking && t.site && t.site.kind === 'payment') { v.hidden = false; v.className = 'ok'; v.innerHTML = ICON.lock + 'Payment partner'; v.title = t.site.host; }
  else if (t.banking && t.site && t.site.kind !== 'bank') { v.hidden = false; v.className = 'bad'; v.innerHTML = ICON.warn + 'Not a verified bank'; v.title = t.site.host; }
  else v.hidden = true;
  renderBankBar(t);
}
let bankSuggest = null;
function renderBankBar(t) {
  const bar = $('#bankbar'), txt = $('#bankbar-text'), btns = $('#bankbar-btns');
  bar.className = 'infobar'; btns.innerHTML = '';
  if (t.banking && t.leftBank) {
    bar.classList.add('danger');
    txt.innerHTML = `<b>You have left your bank's website.</b> ${esc(t.site?.host || '')} is not a verified bank or payment site — do not enter passwords, card details or OTPs here.`;
    const b = el('<button class="btn">Back to safety</button>'); b.onclick = () => H.send('ui:back'); btns.appendChild(b);
    bar.hidden = false; return;
  }
  if (bankSuggest && bankSuggest.tabId === t.id && !t.banking) {
    bar.classList.add('good');
    txt.innerHTML = `This is the official <b>${esc(bankSuggest.name)}</b> website. For banking, open it in <b>Secure Banking mode</b> (isolated, screen-capture blocked, cleared when closed).`;
    const a = el('<button class="btn primary">Open in Secure Banking</button>'); a.onclick = () => { H.send('ui:new-banking-tab', bankSuggest.url); bankSuggest = null; renderNav(); };
    const n = el('<button class="btn ghost">Not now</button>'); n.onclick = () => { bankSuggest = null; renderNav(); };
    btns.append(a, n); bar.hidden = false; return;
  }
  bar.hidden = true;
}
H.on('main:bank-suggest', s => { bankSuggest = s; renderNav(); });
let updDismissed = false;
H.on('main:update', u => {
  const bar = $('#updbar'), txt = $('#updbar-text'), btns = $('#updbar-btns'); btns.innerHTML = ''; bar.className = 'infobar';
  if (currentPanel === 'about') showPanel('about');
  if (u.status === 'ready') {
    bar.classList.add('good'); txt.innerHTML = `<b>Security update ready</b> — Harvin ${esc(u.version)} has been downloaded. Restart to finish installing.`;
    const b = el('<button class="btn primary">Restart now</button>'); b.onclick = () => H.send('ui:install-update'); btns.appendChild(b); bar.hidden = false; return;
  }
  if (u.stale && !updDismissed) {
    bar.classList.add('danger'); txt.innerHTML = `<b>Harvin is out of date.</b> Your Chromium security engine is ${u.latest ? `${esc(u.current)} (latest ${esc(u.latest)})` : `${u.ageDays} days old`}. Install the latest Harvin build before internet banking.`;
    const b = el('<button class="btn">Details</button>'); b.onclick = () => showPanel('about');
    const d = el('<button class="btn ghost">Dismiss</button>'); d.onclick = () => { updDismissed = true; bar.hidden = true; syncLayout(); };
    btns.append(b, d); bar.hidden = false; return;
  }
  if (u.manual && u.status === 'manual') toast('Automatic updates are not set up for this copy — see About');
  bar.hidden = true;
});

H.on('main:tabs', s => { state = s; renderTabs(); renderNav(); });
H.on('main:settings', s => { settings = s; renderBookmarksBar(); renderNav(); if (currentPanel === 'settings' || currentPanel === 'privacy') showPanel(currentPanel); });
H.on('main:focus-address', () => { closeOverlay(); const a = $('#addr'); a.focus(); a.select(); });
H.on('main:open-panel', name => showPanel(name));
H.on('main:fullscreen', on => { document.body.classList.toggle('fullscreen', on); syncLayout(); });
H.on('main:snapshot', url => { $('#snapshot').style.backgroundImage = url ? `url("${url}")` : 'none'; });
H.on('main:bookmarks', b => { bookmarks = b; renderBookmarksBar(); });
H.on('main:vault-locked', () => { if (currentPanel === 'passwords') showPanel('passwords'); });

// ---------- nav buttons ----------
$('#btn-newtab').onclick = () => { H.send('ui:new-tab'); setTimeout(() => $('#addr').focus(), 50); };
$('#btn-back').onclick = () => H.send('ui:back');
$('#btn-fwd').onclick = () => H.send('ui:forward');
$('#btn-reload').onclick = () => H.send(activeTab()?.loading ? 'ui:stop' : 'ui:reload');
$('#btn-home').onclick = () => H.send('ui:home');
$('#btn-star').onclick = async () => { await H.invoke('ui:bookmark-toggle'); await refreshBookmarks(); toast(activeTab()?.bookmarked ? 'Bookmark removed' : 'Bookmarked'); };
$('#btn-pw').onclick = () => showPanel('passwords');
$('#btn-bank').onclick = () => H.send('ui:new-banking-tab');
$('#btn-dl').onclick = () => { $('#dl-dot').hidden = true; showPanel('downloads'); };
$('#btn-menu').onclick = (e) => { const r = e.currentTarget.getBoundingClientRect(); H.send('ui:app-menu', r.right - 240, r.bottom); };
$('#btn-key').onclick = () => fillPassword();
$('#tabstrip').addEventListener('dblclick', e => { if (e.target.id === 'tabstrip' || e.target.id === 'tabs') H.send('ui:new-tab'); });

// ---------- omnibox + suggestions ----------
const addr = $('#addr');
let sugItems = [], sugSel = -1;
addr.addEventListener('focus', () => setTimeout(() => addr.select(), 0));
addr.addEventListener('input', async () => {
  const q = addr.value.trim();
  if (!q) return hideSuggest();
  const items = await H.invoke('ui:suggest', q);
  sugItems = [{ search: true, title: q }, ...items];
  sugSel = -1; renderSuggest();
});
addr.addEventListener('keydown', e => {
  if (e.key === 'Enter') {
    const pick = sugSel >= 0 ? sugItems[sugSel] : null;
    const val = pick && !pick.search ? pick.url : addr.value;
    hideSuggest(); H.send('ui:navigate', val); addr.blur();
  } else if (e.key === 'Escape') { hideSuggest(); addr.value = activeTab()?.displayUrl || ''; H.send('ui:focus-page'); }
  else if (e.key === 'ArrowDown' && sugItems.length) { e.preventDefault(); sugSel = Math.min(sugItems.length - 1, sugSel + 1); renderSuggest(); }
  else if (e.key === 'ArrowUp' && sugItems.length) { e.preventDefault(); sugSel = Math.max(-1, sugSel - 1); renderSuggest(); }
});
addr.addEventListener('blur', () => setTimeout(() => { if (document.activeElement !== addr) { hideSuggest(); renderNav(); } }, 150));
function renderSuggest() {
  const box = $('#suggest');
  if (!sugItems.length) return hideSuggest();
  const r = $('#omnibox').getBoundingClientRect();
  Object.assign(box.style, { left: r.left + 'px', top: (r.bottom + 4) + 'px', width: r.width + 'px' });
  box.innerHTML = '';
  sugItems.forEach((s, i) => {
    const n = el(`<div class="sg ${i === sugSel ? 'sel' : ''}">${s.search ? ICON.search : (s.bookmark ? ICON.star : ICON.clock)}
      <span class="t">${esc(s.search ? s.title + ' — Search' : (s.title || s.url))}</span>${s.search ? '' : `<span class="u">${esc(s.url)}</span>`}</div>`);
    n.addEventListener('mousedown', e => { e.preventDefault(); hideSuggest(); H.send('ui:navigate', s.search ? s.title : s.url); addr.blur(); });
    box.appendChild(n);
  });
  box.hidden = false;
  if (overlayMode !== 'panel' && overlayMode !== 'suggest') { overlayMode = 'suggest'; $('#overlay').hidden = false; $('#overlay').classList.add('suggest'); $('#panel').hidden = true; $('#snapshot').style.filter = 'none'; $('#snapshot').style.transform = 'none'; H.send('ui:overlay', true); }
}
function hideSuggest() {
  sugItems = []; sugSel = -1; $('#suggest').hidden = true;
  if (overlayMode === 'suggest') { overlayMode = null; $('#overlay').hidden = true; $('#panel').hidden = false; $('#snapshot').style.filter = ''; $('#snapshot').style.transform = ''; H.send('ui:overlay', false); }
}

// ---------- bookmarks bar ----------
async function refreshBookmarks() { const s = await H.invoke('ui:get-state'); bookmarks = s.bookmarks; renderBookmarksBar(); }
function renderBookmarksBar() {
  const bar = $('#bmbar');
  bar.classList.toggle('hidden', !settings.showBookmarksBar);
  bar.innerHTML = '';
  if (!bookmarks.length) { bar.appendChild(el(`<span class="bm-empty">Bookmarks appear here — press ★ or Ctrl+D to bookmark a page.</span>`)); }
  for (const b of bookmarks.slice(0, 60)) {
    const n = el(`<button class="bm" title="${esc(b.title)}\n${esc(b.url)}">${safeImg(b.favicon) ? `<img src="${esc(b.favicon)}" alt="">` : '<i class="dot"></i>'}<span>${esc(b.title)}</span></button>`);
    const img = n.querySelector('img'); if (img) img.onerror = () => img.replaceWith(el('<i class="dot"></i>'));
    n.addEventListener('click', e => { if (e.ctrlKey) H.send('ui:new-tab', b.url); else H.send('ui:navigate', b.url); });
    n.addEventListener('auxclick', e => { if (e.button === 1) H.send('ui:new-tab', b.url); });
    bar.appendChild(n);
  }
  syncLayout();
}

// ---------- find in page ----------
H.on('main:find-open', () => { $('#findbar').hidden = false; const f = $('#find-input'); f.focus(); f.select(); if (f.value) H.send('ui:find', f.value, {}); });
H.on('main:find-result', r => { $('#find-count').textContent = r.total ? `${r.active}/${r.total}` : 'No results'; });
$('#find-input').addEventListener('input', e => { const v = e.target.value; if (!v) $('#find-count').textContent = ''; H.send('ui:find', v, {}); });
$('#find-input').addEventListener('keydown', e => { if (e.key === 'Enter') H.send('ui:find', e.target.value, { next: true, back: e.shiftKey }); if (e.key === 'Escape') closeFind(); });
$('#find-next').onclick = () => H.send('ui:find', $('#find-input').value, { next: true });
$('#find-prev').onclick = () => H.send('ui:find', $('#find-input').value, { next: true, back: true });
$('#find-close').onclick = closeFind;
function closeFind() { $('#findbar').hidden = true; $('#find-count').textContent = ''; H.send('ui:find-stop'); }

// ---------- downloads ----------
const dls = new Map();
H.on('main:download', d => { dls.set(d.id, d); if (d.state === 'progressing' && !dls.get(d.id)._seen) { dls.get(d.id)._seen = true; toast('Downloading ' + d.filename); } if (d.state === 'completed') { $('#dl-dot').hidden = false; toast('Download complete: ' + d.filename); } if (currentPanel === 'downloads') showPanel('downloads'); });

// ---------- password offer bar ----------
H.on('main:pw-offer', o => {
  pendingOffer = o;
  $('#pwbar-text').innerHTML = `Save login for <b>${esc(new URL(o.origin).host)}</b>?`;
  const u = $('#pwbar-user'); u.value = o.username || '';
  const mode = () => {
    const name = u.value.trim();
    const exists = o.known && o.known.includes(name);
    $('#pw-save').textContent = exists ? 'Update password' : 'Save';
    $('#pwbar-mode').textContent = exists ? `replaces the saved password for “${name || 'no username'}”`
      : (o.known && o.known.length ? `added as a new account (${o.known.length} already saved)` : 'encrypted with your master password');
  };
  u.oninput = mode; mode();
  $('#pwbar').hidden = false;
  if (!o.username) setTimeout(() => u.focus(), 50);
});
$('#pw-dismiss').onclick = async () => { if (pendingOffer) await H.invoke('ui:pw-offer-respond', pendingOffer.id, 'dismiss'); pendingOffer = null; $('#pwbar').hidden = true; };
$('#pw-never').onclick = async () => { if (pendingOffer) await H.invoke('ui:pw-offer-respond', pendingOffer.id, 'never'); pendingOffer = null; $('#pwbar').hidden = true; toast('Harvin will never offer to save passwords for this site'); };
$('#pw-save').onclick = async () => {
  if (!pendingOffer) return;
  const user = $('#pwbar-user').value;
  if (!user.trim() && !confirm('Save this login without a username?')) return;
  let r = await H.invoke('ui:pw-offer-respond', pendingOffer.id, 'save', user);
  if (!r.ok && r.needVault) {
    const ok = r.needVault === 'create' ? await createVaultModal() : await unlockModal();
    if (!ok) return;
    r = await H.invoke('ui:pw-offer-respond', pendingOffer.id, 'save', user);
  }
  $('#pwbar').hidden = true; pendingOffer = null;
  toast(r.ok ? 'Password saved securely' : 'Could not save password');
};
let unlockOffer = null;
H.on('main:pw-unlock-offer', o => {
  if (o.tabId !== state.active) return;
  unlockOffer = o;
  $('#unlockbar-text').innerHTML = `You have a saved login for <b>${esc(o.host)}</b>. Unlock your password vault to fill it automatically.`;
  $('#unlockbar').hidden = false;
});
$('#unlock-no').onclick = () => { unlockOffer = null; $('#unlockbar').hidden = true; };
$('#unlock-go').onclick = async () => { $('#unlockbar').hidden = true; if (await unlockModal()) toast('Vault unlocked — login filled'); unlockOffer = null; };
H.on('main:tabs', s => { if (unlockOffer && (s.active !== unlockOffer.tabId)) { unlockOffer = null; $('#unlockbar').hidden = true; } });
async function fillPassword() {
  let r = await H.invoke('ui:pw-fill');
  if (r.status === 'locked') { if (!await unlockModal()) return; r = await H.invoke('ui:pw-fill'); }
  if (r.status === 'none') toast('No saved passwords for this site');
  if (r.status === 'insecure') toast('Passwords are only filled on secure (HTTPS) pages');
  if (r.status === 'banking') toast('Password autofill is disabled in Secure Banking tabs — type your bank password yourself');
}

// ---------- modal ----------
function modal({ title, text, fields, okText = 'OK', onSubmit }) {
  return new Promise(resolve => {
    const m = $('#modal'); $('#modal-title').textContent = title; $('#modal-text').textContent = text || '';
    const box = $('#modal-fields'); box.innerHTML = ''; $('#modal-err').textContent = ''; $('#modal-ok').textContent = okText;
    fields.forEach(f => box.appendChild(el(`<input class="field" name="${f.name}" type="${f.type || 'text'}" placeholder="${esc(f.placeholder || '')}" ${f.value ? `value="${esc(f.value)}"` : ''}>`)));
    const wasOverlay = overlayMode;
    if (!wasOverlay) { $('#overlay').hidden = false; $('#panel').hidden = true; H.send('ui:overlay', true); overlayMode = 'modal'; }
    m.hidden = false; box.querySelector('input')?.focus();
    const done = (v) => {
      m.hidden = true; $('#modal-box').onsubmit = null; $('#modal-cancel').onclick = null;
      if (overlayMode === 'modal') { overlayMode = null; $('#overlay').hidden = true; $('#panel').hidden = false; H.send('ui:overlay', false); }
      resolve(v);
    };
    $('#modal-box').onsubmit = async (e) => {
      e.preventDefault();
      const vals = Object.fromEntries(fields.map(f => [f.name, box.querySelector(`[name=${f.name}]`).value]));
      $('#modal-ok').disabled = true; $('#modal-err').textContent = '';
      try { await onSubmit(vals); done(true); }
      catch (err) { $('#modal-err').textContent = String(err.message || err).replace(/^Error invoking remote method '[^']+': (Error: )?/, ''); }
      finally { $('#modal-ok').disabled = false; }
    };
    $('#modal-cancel').onclick = () => done(false);
    m.onkeydown = e => { if (e.key === 'Escape') done(false); };
  });
}
function unlockModal() {
  return modal({ title: 'Unlock password vault', text: 'Enter your Harvin master password.', okText: 'Unlock', fields: [{ name: 'pw', type: 'password', placeholder: 'Master password' }],
    onSubmit: v => H.invoke('ui:vault-unlock', v.pw) });
}
function createVaultModal() {
  return modal({ title: 'Create a master password', text: 'Your saved passwords are encrypted with AES-256 using this master password. It is never stored and cannot be recovered — remember it.', okText: 'Create vault',
    fields: [{ name: 'a', type: 'password', placeholder: 'Master password (min. 8 characters)' }, { name: 'b', type: 'password', placeholder: 'Confirm master password' }],
    onSubmit: v => { if (v.a !== v.b) throw new Error('Passwords do not match.'); return H.invoke('ui:vault-create', v.a); } });
}

// ---------- panels ----------
$$('#side button[data-panel]').forEach(b => b.onclick = () => showPanel(b.dataset.panel));
$('#panel-close').onclick = closeOverlay;
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && overlayMode === 'panel' && $('#modal').hidden) closeOverlay();
  if (e.key === 'Escape' && !$('#findbar').hidden && document.activeElement !== $('#find-input')) closeFind();
});
function closeOverlay() {
  if (overlayMode !== 'panel') return;
  overlayMode = null; currentPanel = null; $('#overlay').hidden = true; H.send('ui:overlay', false);
}
async function showPanel(name) {
  hideSuggest();
  if (overlayMode !== 'panel') { overlayMode = 'panel'; $('#overlay').hidden = false; $('#panel').hidden = false; H.send('ui:overlay', true); }
  currentPanel = name;
  $$('#side button[data-panel]').forEach(b => b.classList.toggle('active', b.dataset.panel === name));
  const c = $('#content'); c.scrollTop = 0;
  try { await PANELS[name](c); } catch (e) { c.innerHTML = `<p class="err">${esc(e.message)}</p>`; }
}
const fmtTime = t => new Date(t).toLocaleString();
const fmtBytes = n => !n ? '0 B' : n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : n < 1073741824 ? (n / 1048576).toFixed(1) + ' MB' : (n / 1073741824).toFixed(2) + ' GB';
const hostOf = u => { try { return new URL(u).host; } catch { return u; } };
const open = (url) => { closeOverlay(); H.send('ui:navigate', url); };

const PANELS = {
  async bookmarks(c) {
    c.innerHTML = `<h1>Bookmarks</h1><p class="sub">Saved pages. Shown on the bookmarks bar (toggle with Ctrl+Shift+B).</p>
      <div class="toolbar"><input class="search" id="bm-q" placeholder="Search bookmarks">
      <button class="btn" id="bm-add">Add bookmark</button><button class="btn" id="bm-import">Import from Chrome / Edge</button><button class="btn" id="bm-export">Export HTML</button></div>
      <div class="list" id="bm-list"></div>`;
    const draw = () => {
      const q = $('#bm-q').value.toLowerCase(); const list = $('#bm-list'); list.innerHTML = '';
      const items = bookmarks.filter(b => !q || b.title.toLowerCase().includes(q) || b.url.toLowerCase().includes(q));
      if (!items.length) list.innerHTML = '<div class="empty">No bookmarks yet.</div>';
      for (const b of items) {
        const n = el(`<div class="item">${safeImg(b.favicon) ? `<img src="${esc(b.favicon)}" alt="">` : '<i class="dot"></i>'}
          <div class="main"><div class="t"><a>${esc(b.title)}</a></div><div class="u">${esc(b.url)}</div></div>
          <span class="meta">${esc(b.folder || '')}</span>
          <button class="btn sm" data-a="up" title="Move up">↑</button><button class="btn sm" data-a="down" title="Move down">↓</button>
          <button class="btn sm" data-a="edit">Edit</button><button class="btn sm danger" data-a="del">Delete</button></div>`);
        n.querySelector('a').onclick = () => open(b.url);
        n.querySelector('[data-a=up]').onclick = async () => { bookmarks = await H.invoke('ui:bookmark-move', b.id, -1); renderBookmarksBar(); draw(); };
        n.querySelector('[data-a=down]').onclick = async () => { bookmarks = await H.invoke('ui:bookmark-move', b.id, 1); renderBookmarksBar(); draw(); };
        n.querySelector('[data-a=del]').onclick = async () => { bookmarks = await H.invoke('ui:bookmark-delete', b.id); renderBookmarksBar(); draw(); };
        n.querySelector('[data-a=edit]').onclick = async () => {
          await modal({ title: 'Edit bookmark', okText: 'Save', fields: [{ name: 'title', value: b.title, placeholder: 'Name' }, { name: 'url', value: b.url, placeholder: 'URL' }],
            onSubmit: async v => { bookmarks = await H.invoke('ui:bookmark-update', b.id, v); } });
          renderBookmarksBar(); draw();
        };
        list.appendChild(n);
      }
    };
    $('#bm-q').oninput = draw;
    $('#bm-add').onclick = async () => { await modal({ title: 'Add bookmark', okText: 'Add', fields: [{ name: 'title', placeholder: 'Name' }, { name: 'url', placeholder: 'https://example.com' }], onSubmit: async v => { bookmarks = await H.invoke('ui:bookmark-add', v); } }); renderBookmarksBar(); draw(); };
    $('#bm-import').onclick = async () => { const r = await H.invoke('ui:import-chrome'); await refreshBookmarks(); draw(); toast(r.sources ? `Imported ${r.added} bookmark(s)` : 'No Chrome/Edge/Brave bookmarks found on this PC'); };
    $('#bm-export').onclick = async () => { if (await H.invoke('ui:export-bookmarks')) toast('Bookmarks exported'); };
    draw();
  },

  async history(c) {
    c.innerHTML = `<h1>History</h1><p class="sub">Private tabs are never recorded.</p>
      <div class="toolbar"><input class="search" id="h-q" placeholder="Search history"><button class="btn danger" id="h-clear">Clear all history</button></div><div id="h-list"></div>`;
    const draw = async () => {
      const items = await H.invoke('ui:history-list', $('#h-q').value); const box = $('#h-list'); box.innerHTML = '';
      if (!items.length) { box.innerHTML = '<div class="list"><div class="empty">No history.</div></div>'; return; }
      let day = '', list;
      for (const h of items) {
        const d = new Date(h.time).toDateString();
        if (d !== day) { day = d; box.appendChild(el(`<div class="day">${esc(d)}</div>`)); list = el('<div class="list"></div>'); box.appendChild(list); }
        const n = el(`<div class="item"><span class="meta">${new Date(h.time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
          <div class="main"><div class="t"><a>${esc(h.title || h.url)}</a></div><div class="u">${esc(hostOf(h.url))}</div></div><button class="btn sm ghost" title="Remove">${ICON.x}</button></div>`);
        n.querySelector('a').onclick = () => open(h.url);
        n.querySelector('button').onclick = async () => { await H.invoke('ui:history-delete', h.id); n.remove(); };
        list.appendChild(n);
      }
    };
    let t; $('#h-q').oninput = () => { clearTimeout(t); t = setTimeout(draw, 150); };
    $('#h-clear').onclick = async () => { await H.invoke('ui:history-clear'); draw(); toast('History cleared'); };
    draw();
  },

  async downloads(c) {
    const items = await H.invoke('ui:downloads-list');
    c.innerHTML = `<h1>Downloads</h1><p class="sub">Executable and script files trigger a safety warning before they are saved.</p><div class="list" id="d-list"></div>`;
    const list = $('#d-list');
    if (!items.length) list.innerHTML = '<div class="empty">No downloads in this session.</div>';
    for (const d of items) {
      const pct = d.total ? Math.round(d.received / d.total * 100) : 0;
      const n = el(`<div class="item"><div class="main"><div class="t">${esc(d.filename)}</div>
        <div class="u">${esc(hostOf(d.url))} · ${d.state === 'progressing' ? `${fmtBytes(d.received)} of ${d.total ? fmtBytes(d.total) : '?'}` : d.state === 'completed' ? fmtBytes(d.received) : esc(d.state)}</div>
        ${d.state === 'progressing' || d.state === 'paused' ? `<div class="bar"><i style="width:${pct}%"></i></div>` : ''}</div>
        <span class="actions"></span></div>`);
      const act = n.querySelector('.actions');
      const add = (label, a) => { const b = el(`<button class="btn sm">${label}</button>`); b.onclick = async () => { await H.invoke('ui:download-action', d.id, a); showPanel('downloads'); }; act.appendChild(b); };
      if (d.state === 'completed') { add('Open', 'open'); add('Show in folder', 'show'); }
      if (d.state === 'progressing') { add('Pause', 'pause'); add('Cancel', 'cancel'); }
      if (d.state === 'paused') { add('Resume', 'resume'); add('Cancel', 'cancel'); }
      add('Remove', 'remove');
      list.appendChild(n);
    }
  },

  async passwords(c) {
    const st = await H.invoke('ui:vault-status');
    if (!st.exists) {
      c.innerHTML = `<h1>Password manager</h1><p class="sub">Optional. Harvin can remember sign-ins for you — only when you choose “Save”.</p>
        <div class="lockbox">${ICON.lock}<h2>Set up your encrypted vault</h2><p class="sub">Passwords are encrypted with AES-256-GCM using a key derived from your master password (scrypt)${st.dpapi ? ', then sealed again with your Windows account (DPAPI)' : ''}. The master password is never stored.</p>
        <button class="btn primary" id="v-create">Create master password</button></div>`;
      $('#v-create').onclick = async () => { if (await createVaultModal()) showPanel('passwords'); };
      return;
    }
    if (!st.unlocked) {
      c.innerHTML = `<h1>Password manager</h1><p class="sub">Your vault is locked.</p>
        <div class="lockbox">${ICON.lock}<h2>Vault locked</h2><p class="sub">It locks automatically after ${settings.autoLockMinutes || 0} minute(s) of inactivity and whenever Harvin closes.</p>
        <button class="btn primary" id="v-unlock">Unlock</button> <button class="btn danger ghost" id="v-reset">Forgot master password? Reset vault</button></div>`;
      $('#v-unlock').onclick = async () => { if (await unlockModal()) showPanel('passwords'); };
      $('#v-reset').onclick = async () => { if (await H.invoke('ui:vault-reset')) showPanel('passwords'); };
      return;
    }
    const items = await H.invoke('ui:vault-list');
    const never = await H.invoke('ui:never-save-list');
    c.innerHTML = `<h1>Password manager</h1><p class="sub">Vault unlocked · ${items.length} saved login(s) · encrypted AES-256-GCM${st.dpapi ? ' + Windows DPAPI' : ''}</p>
      <div class="toolbar"><input class="search" id="p-q" placeholder="Search passwords"><button class="btn" id="p-gen">Generate strong password</button><button class="btn" id="p-change">Change master password</button><button class="btn primary" id="p-lock">Lock now</button></div>
      <h3>Add a login manually</h3>
      <div class="grid2"><input class="field" id="p-site" placeholder="https://site.com"><input class="field" id="p-user" placeholder="Username / email"><input class="field" id="p-pass" type="password" placeholder="Password"><button class="btn" id="p-add">Add</button></div>
      <div class="list" id="p-list"></div>
      <h3>Never saved for</h3><div class="list" id="p-never"></div>`;
    const draw = () => {
      const q = $('#p-q').value.toLowerCase(); const list = $('#p-list'); list.innerHTML = '';
      const f = items.filter(i => !q || i.origin.toLowerCase().includes(q) || i.username.toLowerCase().includes(q));
      if (!f.length) list.innerHTML = '<div class="empty">No saved passwords. When you sign in to a site, Harvin will ask whether to save it.</div>';
      for (const i of f) {
        const n = el(`<div class="item"><i class="dot"></i><div class="main"><div class="t">${esc(hostOf(i.origin))}</div><div class="u">${esc(i.username || '(no username)')}</div></div>
          <span class="mono pw">••••••••••</span>
          <button class="btn sm" data-a="show">Show</button><button class="btn sm" data-a="edit">Edit</button><button class="btn sm" data-a="cu">Copy user</button><button class="btn sm" data-a="cp">Copy password</button><button class="btn sm danger" data-a="del">Delete</button></div>`);
        n.querySelector('[data-a=show]').onclick = async (e) => {
          const pw = n.querySelector('.pw');
          if (e.target.textContent === 'Show') { pw.textContent = await H.invoke('ui:vault-reveal', i.id); e.target.textContent = 'Hide'; setTimeout(() => { pw.textContent = '••••••••••'; e.target.textContent = 'Show'; }, 15000); }
          else { pw.textContent = '••••••••••'; e.target.textContent = 'Show'; }
        };
        n.querySelector('[data-a=cu]').onclick = async () => { await H.invoke('ui:vault-copy', i.id, 'username'); toast('Username copied'); };
        n.querySelector('[data-a=cp]').onclick = async () => { await H.invoke('ui:vault-copy', i.id, 'password'); toast('Password copied — clipboard clears in 30 s'); };
        n.querySelector('[data-a=del]').onclick = async () => { await H.invoke('ui:vault-delete', i.id); showPanel('passwords'); };
        n.querySelector('[data-a=edit]').onclick = async () => {
          const cur = await H.invoke('ui:vault-reveal', i.id);
          const ok = await modal({ title: 'Edit login — ' + hostOf(i.origin), okText: 'Save', fields: [{ name: 'u', value: i.username, placeholder: 'Username' }, { name: 'p', type: 'password', value: cur, placeholder: 'Password' }],
            onSubmit: v => H.invoke('ui:vault-update', i.id, { username: v.u, password: v.p }) });
          if (ok) { toast('Login updated'); showPanel('passwords'); }
        };
        list.appendChild(n);
      }
      const nv = $('#p-never'); nv.innerHTML = never.length ? '' : '<div class="empty">None</div>';
      never.forEach(o => { const n = el(`<div class="item"><div class="main"><div class="t">${esc(o)}</div></div><button class="btn sm">Remove</button></div>`); n.querySelector('button').onclick = async () => { await H.invoke('ui:never-save-remove', o); showPanel('passwords'); }; nv.appendChild(n); });
    };
    $('#p-q').oninput = draw;
    $('#p-lock').onclick = async () => { await H.invoke('ui:vault-lock'); showPanel('passwords'); };
    $('#p-gen').onclick = async () => { const pw = await H.invoke('ui:vault-generate', 20); $('#p-pass').type = 'text'; $('#p-pass').value = pw; toast('Strong password generated in the form below'); };
    $('#p-add').onclick = async () => {
      try { await H.invoke('ui:vault-add', { origin: $('#p-site').value, username: $('#p-user').value, password: $('#p-pass').value }); toast('Login saved'); showPanel('passwords'); }
      catch (e) { toast(String(e.message).replace(/^Error invoking remote method '[^']+': (Error: )?/, '')); }
    };
    $('#p-change').onclick = () => modal({ title: 'Change master password', okText: 'Change', fields: [{ name: 'o', type: 'password', placeholder: 'Current master password' }, { name: 'a', type: 'password', placeholder: 'New master password' }, { name: 'b', type: 'password', placeholder: 'Confirm new master password' }],
      onSubmit: async v => { if (v.a !== v.b) throw new Error('New passwords do not match.'); await H.invoke('ui:vault-change-master', v.o, v.a); toast('Master password changed'); } });
    draw();
  },

  async privacy(c) {
    const s = settings;
    const perms = await H.invoke('ui:permissions-list');
    c.innerHTML = `<h1>Privacy &amp; security</h1><p class="sub">Harvin's protections are on by default.</p>
      <div class="cards">
        <div class="card"><b>${ICON.lock} HTTPS-Only <span class="pill ${s.httpsOnly ? '' : 'off'}">${s.httpsOnly ? 'On' : 'Off'}</span></b><span>Every connection is upgraded to encrypted HTTPS; you are warned before any insecure fallback.</span></div>
        <div class="card"><b>${ICON.shield} Tracker &amp; ad blocking <span class="pill ${s.blockTrackers ? '' : 'off'}">${s.blockTrackers ? 'On' : 'Off'}</span></b><span>Built-in blocklist of analytics, ad networks, fingerprinting and malvertising domains.</span></div>
        <div class="card"><b>${ICON.shield} Third-party cookies blocked <span class="pill ${s.blockThirdPartyCookies ? '' : 'off'}">${s.blockThirdPartyCookies ? 'On' : 'Off'}</span></b><span>Cross-site cookies are stripped and cross-site referrers trimmed to the origin.</span></div>
        <div class="card"><b>${ICON.lock} Encrypted DNS <span class="pill">${s.strictSecureDns ? 'Strict' : 'Auto'}</span></b><span>DNS-over-HTTPS via Cloudflare &amp; Quad9 hides the sites you visit from your network.</span></div>
        <div class="card"><b>${ICON.lock} Sandboxed tabs <span class="pill">Always</span></b><span>Each site runs in an isolated, sandboxed Chromium process with site isolation.</span></div>
        <div class="card"><b>${ICON.lock} Locked-down permissions <span class="pill">Always</span></b><span>Camera, mic, location, notifications, USB etc. are denied unless you allow them per site.</span></div>
        <div class="card"><b>${ICON.lock} WebRTC IP-leak protection <span class="pill">Always</span></b><span>Your local network address is never exposed through WebRTC.</span></div>
        <div class="card"><b>${ICON.lock} Strict certificates <span class="pill">Always</span></b><span>Invalid or self-signed certificates are refused — there is no “proceed anyway”.</span></div>
        <div class="card"><b>${ICON.shield} Phishing protection <span class="pill ${s.phishingProtection ? '' : 'off'}">${s.phishingProtection ? 'On' : 'Off'}</span></b><span>Blocks known phishing &amp; malware sites and fake look-alike bank addresses${s.safeBrowsingKey ? ' + Google Safe Browsing' : ''}.</span></div>
        <div class="card"><b>${ICON.bank} Secure Banking mode <span class="pill">Ctrl+Shift+K</span></b><span>Isolated tab, verified-bank badge, screenshot/screen-share blocked, remote-control-app scam check, wiped on close.</span></div>
      </div>
      <h3>Phishing &amp; malware protection</h3><div class="list">
        ${toggle('phishingProtection', 'Block dangerous and deceptive sites', 'Public threat feeds (URLhaus, OpenPhish, Phishing Army) updated every 6 hours, plus fake-bank look-alike detection')}
        ${toggle('suggestBankingMode', 'Suggest Secure Banking mode on bank websites', 'Shows a prompt when you open a verified bank in a normal tab')}
        <div class="setting"><div class="main" style="flex:1"><b>Google Safe Browsing API key (optional)</b><span>Adds Google's phishing &amp; malware database — the same data Chrome uses. Get a free key in Google Cloud Console → enable “Safe Browsing API”. Page addresses are sent to Google for checking.</span></div><input class="field" style="width:280px" id="sb-key" type="password" placeholder="Paste API key" value="${esc(s.safeBrowsingKey)}"></div>
        <div class="setting"><div class="main" style="flex:1"><b>Threat database</b><span id="intel-st">Loading…</span></div><button class="btn" id="intel-go">Update now</button></div>
      </div>
      <h3>Protections</h3><div class="list">
        ${toggle('httpsOnly', 'HTTPS-Only mode', 'Upgrade all sites to HTTPS')}
        ${toggle('blockTrackers', 'Block trackers and ads', 'Use the built-in blocklist')}
        ${toggle('blockThirdPartyCookies', 'Block third-party cookies', 'Stop cross-site tracking cookies')}
        ${toggle('sendDoNotTrack', 'Send Do Not Track &amp; Global Privacy Control', 'Ask sites not to sell or share your data')}
        ${toggle('strictSecureDns', 'Strict encrypted DNS', 'Turn off if your network blocks DNS-over-HTTPS (restart Harvin to apply)')}
        ${toggle('warnDangerousDownloads', 'Warn before dangerous downloads', 'Executables, scripts, disk images')}
        ${toggle('clearOnExit', 'Clear cookies, cache and history on exit', 'Every session starts clean')}
      </div>
      <h3>Clear browsing data</h3>
      <div class="list"><div class="setting"><div class="main" style="flex:1"><label><input type="checkbox" id="c-h" checked> History</label> &nbsp; <label><input type="checkbox" id="c-c" checked> Cookies &amp; site data</label> &nbsp; <label><input type="checkbox" id="c-k" checked> Cached files</label> &nbsp; <label><input type="checkbox" id="c-p"> Site permissions</label></div><button class="btn danger" id="c-go">Clear data</button></div></div>
      <h3>Site permissions</h3><div class="list" id="perm-list"></div>`;
    bindToggles(c);
    $('#sb-key').onchange = e => H.invoke('ui:settings-set', { safeBrowsingKey: e.target.value.trim() });
    const intelTxt = i => i.updated ? `${(i.hosts || 0).toLocaleString()} dangerous domains + ${(i.urls || 0).toLocaleString()} phishing pages · updated ${fmtTime(i.updated)}` : 'Not downloaded yet (needs internet) — look-alike bank detection still works offline.';
    H.invoke('ui:intel-state').then(i => { $('#intel-st').textContent = intelTxt(i); });
    $('#intel-go').onclick = async () => { $('#intel-st').textContent = 'Updating…'; const r = await H.invoke('ui:intel-refresh'); const i = await H.invoke('ui:intel-state'); $('#intel-st').textContent = r.ok ? intelTxt(i) : 'Could not reach the threat feeds. Check your internet connection.'; };
    $('#c-go').onclick = async () => { await H.invoke('ui:clear-data', { history: $('#c-h').checked, cookies: $('#c-c').checked, cache: $('#c-k').checked, permissions: $('#c-p').checked }); toast('Browsing data cleared'); showPanel('privacy'); };
    const pl = $('#perm-list'); const origins = Object.keys(perms);
    if (!origins.length) pl.innerHTML = '<div class="empty">No saved site permissions.</div>';
    origins.forEach(o => { const n = el(`<div class="item"><div class="main"><div class="t">${esc(o)}</div><div class="u">${esc(Object.entries(perms[o]).map(([k, v]) => `${k}: ${v ? 'allowed' : 'blocked'}`).join(', '))}</div></div><button class="btn sm">Reset</button></div>`); n.querySelector('button').onclick = async () => { await H.invoke('ui:permission-revoke', o); showPanel('privacy'); }; pl.appendChild(n); });
  },

  async settings(c) {
    const st = await H.invoke('ui:get-state');
    c.innerHTML = `<h1>Settings</h1><p class="sub">General browser preferences.</p>
      <h3>Search &amp; start-up</h3><div class="list">
        <div class="setting"><div class="main" style="flex:1"><b>Search engine</b><span>Used in the address bar</span></div><select class="field" id="s-engine">${st.engines.map(e => `<option value="${e}" ${e === settings.searchEngine ? 'selected' : ''}>${e[0].toUpperCase() + e.slice(1)}</option>`).join('')}</select></div>
        <div class="setting"><div class="main" style="flex:1"><b>Home page</b><span>Opened by the Home button and new tabs</span></div><input class="field" style="width:300px" id="s-home" value="${esc(settings.homepage)}"></div>
      </div>
      <h3>Updates</h3><div class="list">${toggle('autoUpdate', 'Install security updates automatically', 'Checks every 4 hours; downloads in the background and installs on restart')}</div>
      <h3>Appearance</h3><div class="list">${toggle('showBookmarksBar', 'Show bookmarks bar', 'Ctrl+Shift+B')}</div>
      <h3>Passwords</h3><div class="list">
        ${toggle('offerToSavePasswords', 'Offer to save passwords', 'Ask after you sign in (you can always decline)')}
        ${toggle('autofillPasswords', 'Auto-fill saved logins', 'Fill username and password automatically when a login page opens (not in Private or Secure Banking tabs)')}
        <div class="setting"><div class="main" style="flex:1"><b>Auto-lock vault</b><span>Lock after this many minutes of inactivity (0 = only on exit)</span></div><input class="field" type="number" min="0" max="240" style="width:90px" id="s-lock" value="${settings.autoLockMinutes}"></div>
      </div>
      <h3>Keyboard shortcuts</h3><div class="list"><div class="setting"><div class="main mono" style="font-size:12px;line-height:1.9">
        Ctrl+T new tab · Ctrl+Shift+N private tab · Ctrl+Shift+K Secure Banking tab · Ctrl+W close tab · Ctrl+Shift+T reopen closed tab · Ctrl+Tab / Ctrl+1–9 switch tabs<br>
        Ctrl+L address bar · Ctrl+D bookmark · Ctrl+Shift+O bookmarks · Ctrl+H history · Ctrl+J downloads · Ctrl+F find<br>
        Ctrl+ +/−/0 zoom · Ctrl+P print · Ctrl+S save page · Ctrl+U view source · F5 reload · F11 full screen · F12 developer tools</div></div></div>`;
    bindToggles(c);
    $('#s-engine').onchange = e => H.invoke('ui:settings-set', { searchEngine: e.target.value });
    $('#s-home').onchange = e => H.invoke('ui:settings-set', { homepage: e.target.value.trim() || 'harvin://newtab/' });
    $('#s-lock').onchange = e => H.invoke('ui:settings-set', { autoLockMinutes: Math.max(0, Math.min(240, parseInt(e.target.value) || 0)) });
  },

  async about(c) {
    const st = await H.invoke('ui:get-state');
    const u = await H.invoke('ui:update-state');
    const statusText = { idle: 'Not checked yet', checking: 'Checking for updates…', latest: 'Harvin is up to date', downloading: `Downloading update ${esc(u.version || '')}…`, ready: `Update ${esc(u.version || '')} ready — restart to install`, error: 'Update check failed: ' + esc(u.error || ''), manual: 'Automatic updates are not set up for this copy' }[u.status] || esc(u.status);
    c.innerHTML = `<div class="lockbox" style="max-width:620px"><img src="logo.png" style="width:84px;height:84px" alt=""><h1>Harvin Browser</h1>
      <p class="sub">Version ${esc(st.version)} · Chromium ${esc(st.chrome)} · Electron ${esc(u.current)} · built ${u.ageDays} day(s) ago</p>
      <p>A security-first browser built on the same Chromium engine as Google Chrome.</p></div>
      <h3>Security updates</h3><div class="list">
        <div class="setting"><div class="main" style="flex:1"><b>${statusText}</b><span>${u.latest ? (u.behind ? `⚠ A newer Chromium security engine is available (${esc(u.latest)}).` : `✔ Your Chromium engine matches the latest stable release (${esc(u.latest)}).`) : 'Latest engine version unknown (offline).'}</span></div>
        ${u.status === 'ready' ? '<button class="btn primary" id="u-install">Restart &amp; install</button>' : '<button class="btn" id="u-check">Check now</button>'}</div>
        ${u.configured ? '' : `<div class="setting"><div class="main"><b>How to get automatic updates</b><span>This copy was built without an update server. Publish Harvin from your own GitHub repository using the included “build-and-release” workflow — it rebuilds Harvin every week on the newest Chromium and every installed copy then updates itself.</span></div></div>`}
      </div>`;
    const chk = $('#u-check'); if (chk) chk.onclick = () => { chk.textContent = 'Checking…'; H.send('ui:check-updates'); };
    const ins = $('#u-install'); if (ins) ins.onclick = () => H.send('ui:install-update');
  }
};
function toggle(key, title, desc) {
  return `<div class="setting"><div class="main" style="flex:1"><b>${title}</b><span>${desc}</span></div><label class="switch"><input type="checkbox" data-key="${key}" ${settings[key] ? 'checked' : ''}><i></i></label></div>`;
}
function bindToggles(c) { $$('input[data-key]', c).forEach(i => i.onchange = () => H.invoke('ui:settings-set', { [i.dataset.key]: i.checked })); }

// ---------- init ----------
(async () => {
  const s = await H.invoke('ui:get-state');
  settings = s.settings; bookmarks = s.bookmarks;
  renderBookmarksBar(); syncLayout();
})();
