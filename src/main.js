'use strict';
/*
 * Harvin Browser — main process
 * Chromium engine (via Electron) + hardened security defaults + encrypted password vault.
 */
const {
  app, BrowserWindow, WebContentsView, session, ipcMain, Menu, dialog, shell,
  clipboard, safeStorage, protocol, net, nativeImage
} = require('electron');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { pathToFileURL } = require('url');
const { isTracker } = require('./blocklist');
const intelMod = require('./security-intel');
const { execFile } = require('child_process');
let BUILD = { buildDate: Date.now(), electron: process.versions.electron };
try { BUILD = { ...BUILD, ...require('./build-info.json') }; } catch { }

app.setName('Harvin');
if (process.platform === 'win32') app.setAppUserModelId('com.harvin.browser');

// ---------- Chromium-level hardening switches ----------
app.commandLine.appendSwitch('disable-features', 'InterestFeedContentSuggestions,PrivacySandboxAdsAPIs,FledgeInterestGroups,BrowsingTopics,AttributionReportingCrossAppWeb');
app.commandLine.appendSwitch('enable-features', 'StrictOriginIsolation,PartitionedCookies,ThirdPartyStoragePartitioning');
app.commandLine.appendSwitch('force-webrtc-ip-handling-policy', 'default_public_interface_only');

protocol.registerSchemesAsPrivileged([
  { scheme: 'harvin', privileges: { standard: true, secure: true, supportFetchAPI: true } }
]);

if (!app.requestSingleInstanceLock()) { app.quit(); }

const ROOT = __dirname;
const UI_DIR = path.join(ROOT, 'ui');
const PAGES_DIR = path.join(ROOT, 'pages');
const CHROME_VER = process.versions.chrome.split('.')[0];
const UA = `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${CHROME_VER}.0.0.0 Safari/537.36`;

// ---------- Persistent store ----------
const DEFAULTS = {
  searchEngine: 'duckduckgo',
  homepage: 'harvin://newtab/',
  httpsOnly: true,
  blockTrackers: true,
  blockThirdPartyCookies: true,
  sendDoNotTrack: true,
  strictSecureDns: true,
  clearOnExit: false,
  offerToSavePasswords: true,
  autofillPasswords: true,
  autoLockMinutes: 10,
  showBookmarksBar: true,
  warnDangerousDownloads: true,
  phishingProtection: true,
  safeBrowsingKey: '',
  suggestBankingMode: true,
  autoUpdate: true
};
const SEARCH = {
  duckduckgo: 'https://duckduckgo.com/?q=%s',
  google: 'https://www.google.com/search?q=%s',
  bing: 'https://www.bing.com/search?q=%s',
  brave: 'https://search.brave.com/search?q=%s',
  startpage: 'https://www.startpage.com/do/search?q=%s'
};

let store = { settings: { ...DEFAULTS }, bookmarks: [], history: [], permissions: {}, neverSave: [] };
const dataFile = () => path.join(app.getPath('userData'), 'harvin-data.json');
function loadStore() {
  try {
    const j = JSON.parse(fs.readFileSync(dataFile(), 'utf8'));
    store = { ...store, ...j, settings: { ...DEFAULTS, ...(j.settings || {}) } };
  } catch { /* first run */ }
}
let saveTimer = null;
function saveStore() { clearTimeout(saveTimer); saveTimer = setTimeout(saveStoreNow, 400); }
function saveStoreNow() {
  try { atomicWrite(dataFile(), JSON.stringify(store)); } catch (e) { console.error('save failed', e); }
}
function atomicWrite(file, content) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, content, { mode: 0o600 });
  fs.renameSync(tmp, file);
}
const uid = () => crypto.randomBytes(8).toString('hex');

// ---------- Password vault (AES-256-GCM, scrypt KDF, + OS-level DPAPI wrap) ----------
const vaultFile = () => path.join(app.getPath('userData'), 'vault.dat');
const vault = { key: null, salt: null, entries: null, lockTimer: null, failures: 0, lockedUntil: 0 };

function kdf(pw, salt) {
  return new Promise((res, rej) =>
    crypto.scrypt(String(pw).normalize('NFKC'), salt, 32,
      { N: 1 << 17, r: 8, p: 1, maxmem: 512 * 1024 * 1024 }, (e, k) => (e ? rej(e) : res(k))));
}
function vaultExists() { return fs.existsSync(vaultFile()); }
function readVault() {
  const raw = fs.readFileSync(vaultFile());
  const txt = raw.toString('utf8');
  if (txt.startsWith('{')) return JSON.parse(txt);
  return JSON.parse(safeStorage.decryptString(raw));
}
function writeVault() {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', vault.key, iv);
  const data = Buffer.concat([c.update(JSON.stringify(vault.entries), 'utf8'), c.final()]);
  const obj = {
    v: 1, kdf: 'scrypt', N: 1 << 17, r: 8, p: 1,
    salt: vault.salt.toString('base64'), iv: iv.toString('base64'),
    tag: c.getAuthTag().toString('base64'), data: data.toString('base64')
  };
  const json = JSON.stringify(obj);
  const out = safeStorage.isEncryptionAvailable() ? safeStorage.encryptString(json) : Buffer.from(json);
  atomicWrite(vaultFile(), out);
}
function touchVault() {
  clearTimeout(vault.lockTimer);
  const mins = Number(store.settings.autoLockMinutes) || 0;
  if (mins > 0) vault.lockTimer = setTimeout(lockVault, mins * 60000);
}
function lockVault() {
  if (vault.key) vault.key.fill(0);
  vault.key = null; vault.entries = null;
  clearTimeout(vault.lockTimer);
  sendUI('main:vault-locked');
  refreshPwAvailability();
}
const vaultUnlocked = () => !!vault.key;
async function createVault(pw) {
  if (vaultExists()) throw new Error('A vault already exists.');
  if (!pw || pw.length < 8) throw new Error('Master password must be at least 8 characters.');
  vault.salt = crypto.randomBytes(16);
  vault.key = await kdf(pw, vault.salt);
  vault.entries = [];
  writeVault(); touchVault();
}
async function unlockVault(pw) {
  const now = Date.now();
  if (now < vault.lockedUntil) throw new Error(`Too many attempts. Wait ${Math.ceil((vault.lockedUntil - now) / 1000)}s.`);
  const obj = readVault();
  const salt = Buffer.from(obj.salt, 'base64');
  const key = await kdf(pw, salt);
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(obj.iv, 'base64'));
    d.setAuthTag(Buffer.from(obj.tag, 'base64'));
    const plain = Buffer.concat([d.update(Buffer.from(obj.data, 'base64')), d.final()]).toString('utf8');
    vault.entries = JSON.parse(plain); vault.key = key; vault.salt = salt; vault.failures = 0;
    touchVault(); refreshPwAvailability();
  } catch {
    key.fill(0);
    vault.failures++;
    if (vault.failures >= 3) vault.lockedUntil = Date.now() + Math.min(300, 2 ** vault.failures) * 1000;
    throw new Error('Wrong master password.');
  }
}

// ---------- Window / tabs ----------
let win = null;
let chromeHeight = 110;
let overlayOpen = false;
let htmlFullscreen = false;
const tabs = new Map();
let activeId = null;
const closedStack = [];
const downloads = new Map();
const httpAllow = new Set();
const pendingPw = new Map();
let privateSession = null;

const ui = () => (win && !win.isDestroyed() ? win.webContents : null);
function sendUI(ch, ...args) { const w = ui(); if (w) w.send(ch, ...args); }

function searchUrl(q) { return (SEARCH[store.settings.searchEngine] || SEARCH.duckduckgo).replace('%s', encodeURIComponent(q)); }
function toURL(text) {
  const t = String(text || '').trim();
  if (!t) return null;
  if (/^(https?|harvin|file):\/\//i.test(t) || /^about:blank$/i.test(t) || /^view-source:https?:/i.test(t)) return t;
  if (/^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(\/.*)?$/i.test(t)) return 'http://' + t;
  if (/^\d{1,3}(\.\d{1,3}){3}(:\d+)?(\/.*)?$/.test(t)) return 'http://' + t;
  if (!/\s/.test(t) && /^[^\s/]+\.[a-z]{2,}(:\d+)?([/?#].*)?$/i.test(t)) return 'https://' + t;
  return searchUrl(t);
}
function safeURL(u) { try { return new URL(u); } catch { return null; } }
function isLocalHost(h) { return h === 'localhost' || h === '127.0.0.1' || h === '[::1]' || h.endsWith('.localhost'); }
const MULTI = new Set(['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in', 'co.jp', 'ne.jp', 'or.jp', 'com.br', 'com.cn', 'co.nz', 'co.za', 'com.sg', 'com.mx', 'co.kr', 'com.tr', 'com.hk', 'github.io', 'blogspot.com']);
function siteOf(host) {
  if (!host) return '';
  const p = host.toLowerCase().split('.');
  if (p.length <= 2 || /^\d+$/.test(p[p.length - 1])) return host;
  const last2 = p.slice(-2).join('.');
  return MULTI.has(last2) ? p.slice(-3).join('.') : last2;
}

function tabState(t) {
  const wc = t.view.webContents;
  let url = wc.getURL() || t.pendingUrl || '';
  let displayUrl = url;
  if (url.startsWith('harvin://newtab')) displayUrl = '';
  if (url.startsWith('harvin://error') || url.startsWith('harvin://warning')) { const u = safeURL(url); displayUrl = (u && u.searchParams.get('url')) || ''; }
  if (url.startsWith('harvin://bank')) displayUrl = '';
  return {
    id: t.id, title: t.title || displayUrl || 'New Tab', url, displayUrl,
    favicon: t.favicon || '', loading: wc.isLoading(), incognito: t.incognito,
    canBack: wc.navigationHistory.canGoBack(), canForward: wc.navigationHistory.canGoForward(),
    blocked: t.blocked || 0, zoom: Math.round(wc.getZoomFactor() * 100),
    bookmarked: !!store.bookmarks.find(b => b.url === url),
    pwCount: t.pwCount ?? null, audible: wc.isCurrentlyAudible ? wc.isCurrentlyAudible() : false,
    banking: !!t.banking, site: t.site || null, leftBank: !!t.leftBank
  };
}
let tabsQueued = false;
function pushTabs() {
  if (tabsQueued) return;
  tabsQueued = true;
  setImmediate(() => {
    tabsQueued = false;
    sendUI('main:tabs', { active: activeId, tabs: [...tabs.values()].map(tabState) });
    const t = tabs.get(activeId);
    if (win && t) win.setTitle(`${tabState(t).title} - Harvin`);
  });
}

function layout() {
  if (!win) return;
  const [w, h] = win.getContentSize();
  for (const t of tabs.values()) {
    const show = t.id === activeId && !overlayOpen;
    t.view.setVisible(show);
    if (show) {
      t.view.setBounds(htmlFullscreen ? { x: 0, y: 0, width: w, height: h }
        : { x: 0, y: chromeHeight, width: w, height: Math.max(0, h - chromeHeight) });
    }
  }
}

function createTab(url, { incognito = false, background = false, openerIndex = null, banking = false } = {}) {
  let ses = incognito ? privateSession : session.defaultSession;
  if (banking) { ses = session.fromPartition('harvin-bank-' + uid()); hardenSession(ses, 'banking'); incognito = true; }
  const view = new WebContentsView({
    webPreferences: {
      session: ses,
      preload: path.join(ROOT, 'preload-tab.js'),
      contextIsolation: true, sandbox: true, nodeIntegration: false, webSecurity: true,
      allowRunningInsecureContent: false, experimentalFeatures: false,
      navigateOnDragDrop: false, spellcheck: true, safeDialogs: true,
      autoplayPolicy: 'document-user-activation-required', webviewTag: false, devTools: !banking
    }
  });
  const id = uid();
  const t = { id, view, incognito, banking, title: '', favicon: '', blocked: 0, pwCount: null, pendingUrl: url || (banking ? 'harvin://bank/' : store.settings.homepage) };
  tabs.set(id, t);
  view.setBackgroundColor('#ffffff');
  win.contentView.addChildView(view);
  wireTab(t);
  if (openerIndex !== null) {
    const arr = [...tabs.entries()]; const me = arr.pop();
    arr.splice(openerIndex + 1, 0, me); tabs.clear(); arr.forEach(([k, v]) => tabs.set(k, v));
  }
  view.webContents.loadURL(toURL(url) || t.pendingUrl).catch(() => {});
  if (banking) { bankingPreflight(t); if (!view.webContents.devToolsWebContents) view.webContents.on('devtools-opened', () => view.webContents.closeDevTools()); }
  if (!background || !activeId) activate(id); else { layout(); pushTabs(); }
  return t;
}

function activate(id) {
  if (!tabs.has(id)) return;
  activeId = id;
  try { win.setContentProtection(!!tabs.get(id).banking); } catch { }
  layout(); pushTabs();
  const t = tabs.get(id);
  if (!overlayOpen) t.view.webContents.focus();
}
function closeTab(id) {
  const t = tabs.get(id);
  if (!t) return;
  const order = [...tabs.keys()];
  const idx = order.indexOf(id);
  if (!t.incognito) {
    const u = t.view.webContents.getURL();
    if (u && !u.startsWith('harvin://')) closedStack.push(u);
  }
  win.contentView.removeChildView(t.view);
  const tses = t.view.webContents.session;
  try { t.view.webContents.close(); } catch { }
  if (t.banking) { tses.clearStorageData().catch(() => {}); tses.clearCache().catch(() => {}); tses.clearAuthCache?.().catch?.(() => {}); }
  tabs.delete(id);
  if (tabs.size === 0) { createTab(); return; }
  if (activeId === id) { const next = order[idx + 1] || order[idx - 1]; activate(next); }
  else pushTabs();
  if (![...tabs.values()].some(x => x.incognito && !x.banking) && privateSession) {
    privateSession.clearStorageData().catch(() => {}); privateSession.clearCache().catch(() => {});
  }
}

function addHistory(t) {
  if (t.incognito) return;
  const wc = t.view.webContents; const url = wc.getURL();
  if (!/^https?:/.test(url)) return;
  const last = store.history[0];
  if (last && last.url === url) { last.title = wc.getTitle(); last.time = Date.now(); }
  else store.history.unshift({ id: uid(), url, title: wc.getTitle(), time: Date.now() });
  if (store.history.length > 10000) store.history.length = 10000;
  saveStore();
}

function errorPage(url, code, desc, upgraded) {
  const q = new URLSearchParams({ url, code: String(code), desc: desc || '', http: upgraded ? '1' : '0' });
  return 'harvin://error/?' + q.toString();
}

function wireTab(t) {
  const wc = t.view.webContents;
  wc.setUserAgent(UA);
  wc.setWebRTCIPHandlingPolicy('default_public_interface_only');
  wc.on('page-title-updated', (e, title) => { t.title = title; pushTabs(); const h = store.history[0]; if (h && h.url === wc.getURL()) { h.title = title; saveStore(); } });
  wc.on('page-favicon-updated', (e, favs) => { t.favicon = favs[0] || ''; pushTabs(); });
  wc.on('did-start-loading', () => { pushTabs(); });
  wc.on('did-stop-loading', () => { pushTabs(); });
  wc.on('did-start-navigation', (d) => { if (d.isMainFrame && !d.isSameDocument) { t.blocked = 0; t.favicon = ''; t.pwCount = null; t.unlockOffered = false; } });
  wc.on('did-navigate', () => { addHistory(t); onSiteChange(t); pushTabs(); refreshPwAvailability(t); });
  wc.on('did-navigate-in-page', (e, url, isMain) => { if (isMain) { addHistory(t); pushTabs(); } });
  wc.on('audio-state-changed', () => pushTabs());
  wc.on('zoom-changed', (e, dir) => { zoom(dir === 'in' ? 1 : -1, t); });
  wc.on('did-fail-load', (e, code, desc, validatedURL, isMain) => {
    if (!isMain || code === -3 || validatedURL.startsWith('harvin://')) return;
    if (t.threatRedirect && Date.now() - t.threatRedirect < 3000) return;
    const u = safeURL(validatedURL);
    const upgraded = !!(u && u.protocol === 'https:' && t.upgradedFrom === u.host);
    wc.loadURL(errorPage(upgraded ? validatedURL.replace(/^https:/, 'http:') : validatedURL, code, desc, upgraded)).catch(() => {});
  });
  wc.on('render-process-gone', (e, d) => {
    if (d.reason !== 'clean-exit') wc.loadURL(errorPage(wc.getURL(), 'crashed', 'This page crashed (' + d.reason + ').', false)).catch(() => {});
  });
  wc.on('enter-html-full-screen', () => { htmlFullscreen = true; win.setFullScreen(true); sendUI('main:fullscreen', true); layout(); });
  wc.on('leave-html-full-screen', () => { htmlFullscreen = false; win.setFullScreen(false); sendUI('main:fullscreen', false); layout(); });
  wc.on('found-in-page', (e, r) => sendUI('main:find-result', { active: r.activeMatchOrdinal, total: r.matches }));
  wc.on('before-input-event', (e, input) => { if (handleShortcut(input)) e.preventDefault(); });
  wc.on('context-menu', (e, p) => contextMenu(t, p));
  // Web content may never navigate into internal pages or local files.
  wc.on('will-navigate', (e, url) => {
    const cur = wc.getURL();
    if (/^(harvin|file|chrome|devtools):/i.test(url) && !cur.startsWith('harvin://')) e.preventDefault();
    if (/^(javascript|data):/i.test(url)) e.preventDefault();
    if (!/^(https?|harvin|about|file):/i.test(url)) { e.preventDefault(); externalProtocol(url); }
  });
  wc.on('will-redirect', (e, url) => { if (/^(harvin|file):/i.test(url)) e.preventDefault(); });
  wc.setWindowOpenHandler(({ url, disposition }) => {
    if (/^(https?):/i.test(url) || url === 'about:blank') {
      const idx = [...tabs.keys()].indexOf(t.id);
      createTab(url, { incognito: t.incognito && !t.banking, banking: t.banking, background: disposition === 'background-tab', openerIndex: idx });
    } else if (!/^(harvin|file|javascript|data):/i.test(url)) externalProtocol(url);
    return { action: 'deny' };
  });
  wc.on('will-attach-webview', e => e.preventDefault());
}

async function externalProtocol(url) {
  const u = safeURL(url); if (!u) return;
  if (!/^(mailto|tel|sms|magnet|zoommtg|msteams|slack|spotify|steam):$/i.test(u.protocol)) return;
  const r = await dialog.showMessageBox(win, { type: 'question', buttons: ['Cancel', 'Open'], defaultId: 0, cancelId: 0, title: 'Open external application?', message: `This page wants to open a "${u.protocol}" link in an external application.`, detail: url.slice(0, 300) });
  if (r.response === 1) shell.openExternal(url);
}

function zoom(dir, t = tabs.get(activeId)) {
  if (!t) return;
  const wc = t.view.webContents;
  const steps = [0.25, 0.33, 0.5, 0.67, 0.75, 0.8, 0.9, 1, 1.1, 1.25, 1.5, 1.75, 2, 2.5, 3, 4, 5];
  if (dir === 0) wc.setZoomFactor(1);
  else {
    const cur = wc.getZoomFactor();
    let i = steps.findIndex(s => s >= cur - 0.001);
    if (i < 0) i = steps.length - 1;
    if (dir > 0) i = Math.min(steps.length - 1, steps[i] > cur + 0.001 ? i : i + 1);
    else i = Math.max(0, steps[i] < cur - 0.001 ? i : i - 1);
    wc.setZoomFactor(steps[i]);
  }
  pushTabs();
}

function contextMenu(t, p) {
  const wc = t.view.webContents;
  const items = [];
  if (p.linkURL && /^https?:/.test(p.linkURL)) {
    items.push({ label: 'Open link in new tab', click: () => createTab(p.linkURL, { incognito: t.incognito, background: true }) });
    items.push({ label: 'Open link in private tab', click: () => createTab(p.linkURL, { incognito: true }) });
    items.push({ label: 'Open link in Secure Banking tab', click: () => createTab(p.linkURL, { banking: true }) });
    items.push({ label: 'Copy link address', click: () => clipboard.writeText(p.linkURL) });
    items.push({ type: 'separator' });
  }
  if (p.mediaType === 'image' && p.srcURL) {
    items.push({ label: 'Open image in new tab', click: () => createTab(p.srcURL, { incognito: t.incognito, background: true }) });
    items.push({ label: 'Save image as…', click: () => wc.downloadURL(p.srcURL) });
    items.push({ label: 'Copy image', click: () => wc.copyImageAt(p.x, p.y) });
    items.push({ label: 'Copy image address', click: () => clipboard.writeText(p.srcURL) });
    items.push({ type: 'separator' });
  }
  if (p.isEditable) {
    if (p.misspelledWord && p.dictionarySuggestions.length) {
      p.dictionarySuggestions.slice(0, 5).forEach(s => items.push({ label: s, click: () => wc.replaceMisspelling(s) }));
      items.push({ type: 'separator' });
    }
    items.push({ role: 'undo' }, { role: 'redo' }, { type: 'separator' }, { role: 'cut' }, { role: 'copy' }, { role: 'paste' }, { role: 'selectAll' }, { type: 'separator' });
  } else if (p.selectionText) {
    const s = p.selectionText.trim().slice(0, 60);
    items.push({ role: 'copy' });
    items.push({ label: `Search for "${s}${p.selectionText.length > 60 ? '…' : ''}"`, click: () => createTab(searchUrl(p.selectionText.trim()), { incognito: t.incognito }) });
    items.push({ type: 'separator' });
  }
  if (!items.length) {
    items.push({ label: 'Back', enabled: wc.navigationHistory.canGoBack(), click: () => wc.navigationHistory.goBack() });
    items.push({ label: 'Forward', enabled: wc.navigationHistory.canGoForward(), click: () => wc.navigationHistory.goForward() });
    items.push({ label: 'Reload', click: () => wc.reload() });
    items.push({ type: 'separator' });
    items.push({ label: 'Save page as…', click: () => savePage(wc) });
    items.push({ label: 'Print…', click: () => wc.print() });
    items.push({ type: 'separator' });
  }
  if (!t.banking) items.push({ label: 'Inspect', click: () => { wc.inspectElement(p.x, p.y); } });
  Menu.buildFromTemplate(items).popup({ window: win });
}
async function savePage(wc) {
  const r = await dialog.showSaveDialog(win, { defaultPath: (wc.getTitle() || 'page').replace(/[\\/:*?"<>|]/g, '_') + '.html', filters: [{ name: 'Web page, complete', extensions: ['html'] }] });
  if (!r.canceled && r.filePath) wc.savePage(r.filePath, 'HTMLComplete').catch(() => {});
}

function nav(fn) { const t = tabs.get(activeId); if (t) fn(t.view.webContents, t); }
function focusAddress() { sendUI('main:focus-address'); ui()?.focus(); }
function openPanel(name) { sendUI('main:open-panel', name); ui()?.focus(); }

function handleShortcut(input) {
  if (input.type !== 'keyDown') return false;
  const c = input.control || input.meta; const s = input.shift; const a = input.alt;
  const k = (input.key || '').toLowerCase();
  const order = [...tabs.keys()];
  if (c && !s && k === 't') { createTab(); focusAddress(); return true; }
  if (c && s && k === 'n') { createTab(null, { incognito: true }); focusAddress(); return true; }
  if (c && !s && k === 'n') { createTab(); focusAddress(); return true; }
  if (c && s && k === 't') { const u = closedStack.pop(); if (u) createTab(u); return true; }
  if ((c && k === 'w') || (c && k === 'f4')) { closeTab(activeId); return true; }
  if ((c && k === 'l') || (a && k === 'd') || k === 'f6') { focusAddress(); return true; }
  if ((c && k === 'r') || k === 'f5') { nav(wc => s || c && k === 'f5' ? wc.reloadIgnoringCache() : wc.reload()); return true; }
  if (c && !s && k === 'd') { toggleBookmark(); return true; }
  if (c && s && k === 'b') { store.settings.showBookmarksBar = !store.settings.showBookmarksBar; saveStore(); sendUI('main:settings', store.settings); return true; }
  if (c && s && k === 'o') { openPanel('bookmarks'); return true; }
  if (c && k === 'h') { openPanel('history'); return true; }
  if (c && k === 'j') { openPanel('downloads'); return true; }
  if (c && s && k === 'delete') { openPanel('settings'); return true; }
  if (c && k === 'f') { sendUI('main:find-open'); ui()?.focus(); return true; }
  if (k === 'f12' || (c && s && k === 'i')) { nav((wc, t) => { if (!t.banking) wc.toggleDevTools(); }); return true; }
  if (c && s && k === 'k') { createTab(null, { banking: true }); return true; }
  if (c && k === 'u') { nav(wc => { const u = wc.getURL(); if (/^https?:/.test(u)) createTab('view-source:' + u); }); return true; }
  if (c && k === 'tab') { const i = order.indexOf(activeId); activate(order[(i + (s ? -1 : 1) + order.length) % order.length]); return true; }
  if (c && k === 'pagedown') { const i = order.indexOf(activeId); activate(order[(i + 1) % order.length]); return true; }
  if (c && k === 'pageup') { const i = order.indexOf(activeId); activate(order[(i - 1 + order.length) % order.length]); return true; }
  if (c && /^[1-9]$/.test(k)) { const n = +k; activate(n === 9 ? order[order.length - 1] : order[n - 1]); return true; }
  if (c && (k === '=' || k === '+')) { zoom(1); return true; }
  if (c && k === '-') { zoom(-1); return true; }
  if (c && k === '0') { zoom(0); return true; }
  if (c && k === 'p') { nav(wc => wc.print()); return true; }
  if (c && k === 's') { nav(wc => savePage(wc)); return true; }
  if (k === 'f11') { win.setFullScreen(!win.isFullScreen()); return true; }
  if (a && k === 'arrowleft') { nav(wc => wc.navigationHistory.goBack()); return true; }
  if (a && k === 'arrowright') { nav(wc => wc.navigationHistory.goForward()); return true; }
  if (a && k === 'home') { nav(wc => wc.loadURL(store.settings.homepage)); return true; }
  return false;
}

function toggleBookmark() {
  const t = tabs.get(activeId); if (!t) return;
  const wc = t.view.webContents; const url = wc.getURL();
  if (!url || url.startsWith('harvin://')) return;
  const i = store.bookmarks.findIndex(b => b.url === url);
  if (i >= 0) store.bookmarks.splice(i, 1);
  else store.bookmarks.push({ id: uid(), title: wc.getTitle() || url, url, favicon: t.favicon || '', folder: 'Bookmarks bar', added: Date.now() });
  saveStore(); pushTabs(); sendUI('main:bookmarks', store.bookmarks);
}

// ---------- Phishing / banking protection ----------
async function threatCheck(t, url) {
  if (!store.settings.phishingProtection && !t.banking) return null;
  const u = safeURL(url); if (!u) return null;
  if (t.threatBypass && t.threatBypass.has(u.host)) return null;
  if (isLocalHost(u.hostname)) return null;
  const feed = intelMod.feedHit(url);
  if (feed) return { level: 'blocklist', reason: feed };
  const look = intelMod.lookalike(u.hostname);
  if (look) return look;
  const g = await intelMod.safeBrowsing(url, store.settings.safeBrowsingKey, (a, o) => net.fetch(a, o), app.getVersion());
  if (g) return { level: 'google', reason: g };
  return null;
}
function warningPage(url, w, t) {
  return 'harvin://warning/?' + new URLSearchParams({ url, level: w.level, reason: w.reason, banking: t.banking ? '1' : '0' }).toString();
}
function onSiteChange(t) {
  const u = safeURL(t.view.webContents.getURL());
  if (!u || !/^https?:$/.test(u.protocol)) { t.site = null; t.leftBank = false; return; }
  const c = intelMod.classify(u.hostname);
  t.site = { kind: c.kind, name: c.name || '', why: c.why || '', host: u.hostname };
  if (t.banking) {
    if (c.kind === 'bank') t.bankHome = c.name;
    t.leftBank = c.kind === 'other';
  } else if (c.kind === 'bank' && store.settings.suggestBankingMode && !t.incognito && !(t.suggested ||= new Set()).has(c.name)) {
    t.suggested.add(c.name);
    sendUI('main:bank-suggest', { tabId: t.id, name: c.name, url: u.origin + '/' });
  }
}
// Remote-control apps used in "screen-sharing" bank frauds
const REMOTE_APPS = { 'anydesk.exe': 'AnyDesk', 'teamviewer.exe': 'TeamViewer', 'teamviewer_service.exe': 'TeamViewer', 'rustdesk.exe': 'RustDesk', 'ultraviewer_desktop.exe': 'UltraViewer',
  'ultraviewer_service.exe': 'UltraViewer', 'tv_w32.exe': 'TeamViewer', 'tv_x64.exe': 'TeamViewer', 'quicksupport.exe': 'QuickSupport', 'anyviewer.exe': 'AnyViewer', 'rcservice.exe': 'AnyViewer',
  'screenconnect.clientservice.exe': 'ScreenConnect', 'supremo.exe': 'Supremo', 'supremoservice.exe': 'Supremo', 'airdroid.exe': 'AirDroid', 'logmein.exe': 'LogMeIn', 'lmiguardiansvc.exe': 'LogMeIn',
  'strwinclt.exe': 'Splashtop', 'srservice.exe': 'Splashtop', 'remoting_host.exe': 'Chrome Remote Desktop', 'aa_v3.exe': 'Ammyy Admin', 'ammyy_admin.exe': 'Ammyy Admin', 'remotepcservice.exe': 'RemotePC',
  'zohoassist.exe': 'Zoho Assist', 'zaservice.exe': 'Zoho Assist', 'getscreen.exe': 'Getscreen', 'hoptodesk.exe': 'HopToDesk', 'dwagent.exe': 'DWAgent', 'parsecd.exe': 'Parsec' };
let lastRemoteApps = [];
function detectRemoteApps() {
  return new Promise(res => {
    if (process.platform !== 'win32') return res([]);
    execFile('tasklist', ['/FO', 'CSV', '/NH'], { windowsHide: true, timeout: 8000 }, (err, out) => {
      if (err) return res([]);
      const found = new Set();
      for (const line of String(out).split(/\r?\n/)) { const name = (line.split('","')[0] || '').replace(/^"/, '').toLowerCase(); if (REMOTE_APPS[name]) found.add(REMOTE_APPS[name]); }
      res([...found]);
    });
  });
}
function outdatedInfo() {
  const ageDays = Math.floor((Date.now() - (BUILD.buildDate || Date.now())) / 86400e3);
  const cur = process.versions.electron.split('.').map(Number);
  const lat = latestEngine ? latestEngine.split('.').map(Number) : null;
  const behind = lat ? (lat[0] > cur[0] || (lat[0] === cur[0] && (lat[1] > cur[1] || (lat[1] === cur[1] && lat[2] > cur[2])))) : false;
  return { ageDays, current: process.versions.electron, chrome: process.versions.chrome, latest: latestEngine, behind, majorBehind: lat ? lat[0] - cur[0] : 0, stale: !!(ageDays > 30 || (lat && lat[0] - cur[0] >= 1)) };
}
async function bankingPreflight(t) {
  const issues = [];
  const od = outdatedInfo();
  if (od.stale) issues.push(`• Harvin's security engine is out of date (build is ${od.ageDays} day(s) old${od.latest ? `, engine ${od.current} vs latest ${od.latest}` : ''}). Install the latest Harvin update before banking.`);
  lastRemoteApps = await detectRemoteApps();
  if (lastRemoteApps.length) issues.push(`• A remote-control app is running: ${lastRemoteApps.join(', ')}.\n   Fraudsters ask victims to install these apps (often pretending to be bank, KYC, refund or customer-care staff) and then watch or control the screen to steal OTPs and money.\n   Close it completely before banking. Never install an app because a caller asked you to.`);
  pushTabs();
  if (!issues.length || !tabs.has(t.id)) return;
  const r = await dialog.showMessageBox(win, {
    type: 'warning', title: 'Secure Banking check', buttons: ['Close banking tab', 'Continue anyway'], defaultId: 0, cancelId: 0,
    message: 'Harvin found a risk before you start banking', detail: issues.join('\n\n')
  });
  if (r.response === 0) closeTab(t.id);
}

// ---------- Updates ----------
let latestEngine = null;
let updateState = { status: 'idle', configured: false, version: null, error: null };
async function checkEngineVersion() {
  try { const r = await net.fetch('https://registry.npmjs.org/electron/latest', { headers: { Accept: 'application/json' } }); if (r.ok) latestEngine = (await r.json()).version || null; } catch { }
}
async function checkForUpdates(manual) {
  await checkEngineVersion();
  const cfg = app.isPackaged && fs.existsSync(path.join(process.resourcesPath, 'app-update.yml'));
  updateState.configured = !!cfg;
  if (cfg && (store.settings.autoUpdate || manual)) {
    try {
      const { autoUpdater } = require('electron-updater');
      if (!checkForUpdates.wired) {
        checkForUpdates.wired = true;
        autoUpdater.autoDownload = true; autoUpdater.autoInstallOnAppQuit = true;
        autoUpdater.on('checking-for-update', () => { updateState.status = 'checking'; sendUI('main:update', { ...updateState, ...outdatedInfo() }); });
        autoUpdater.on('update-not-available', () => { updateState.status = 'latest'; sendUI('main:update', { ...updateState, ...outdatedInfo() }); });
        autoUpdater.on('update-available', (i) => { updateState.status = 'downloading'; updateState.version = i.version; sendUI('main:update', { ...updateState, ...outdatedInfo() }); });
        autoUpdater.on('update-downloaded', (i) => { updateState.status = 'ready'; updateState.version = i.version; sendUI('main:update', { ...updateState, ...outdatedInfo() }); });
        autoUpdater.on('error', (e) => { updateState.status = 'error'; updateState.error = String(e && e.message || e).slice(0, 200); sendUI('main:update', { ...updateState, ...outdatedInfo() }); });
      }
      await autoUpdater.checkForUpdates();
    } catch (e) { updateState.status = 'error'; updateState.error = String(e.message || e).slice(0, 200); }
  } else if (!cfg) updateState.status = 'manual';
  sendUI('main:update', { ...updateState, ...outdatedInfo(), manual });
}

// ---------- Session hardening ----------
const SAFE_PERMS = new Set(['fullscreen', 'clipboard-sanitized-write', 'pointerLock', 'window-management']);
const PERM_LABEL = { media: 'use your camera/microphone', geolocation: 'know your location', notifications: 'show notifications', midi: 'use MIDI devices', midiSysex: 'use MIDI devices', 'clipboard-read': 'read your clipboard', openExternal: 'open an external application', 'idle-detection': 'know when you are idle', 'display-capture': 'capture your screen', hid: 'use HID devices', serial: 'use serial ports', usb: 'use USB devices', 'storage-access': 'use cookies on other sites', 'top-level-storage-access': 'use cookies on other sites' };

function hardenSession(ses, mode) {
  const isPrivate = mode !== 'normal';
  const isBanking = mode === 'banking';
  ses.setUserAgent(UA);
  ses.setSpellCheckerLanguages?.(['en-US']);
  ses.setPermissionCheckHandler((wc, perm, origin) => {
    if (SAFE_PERMS.has(perm)) return true;
    if (isPrivate) return false;
    const o = safeURL(origin)?.origin; return !!(o && store.permissions[o] && store.permissions[o][perm] === true);
  });
  ses.setPermissionRequestHandler(async (wc, perm, cb, details) => {
    if (SAFE_PERMS.has(perm)) return cb(true);
    const origin = safeURL(details.requestingUrl || wc.getURL())?.origin || 'This site';
    if (!/^https:|^http:\/\/(localhost|127\.0\.0\.1)/.test(origin)) return cb(false);
    const saved = !isPrivate && store.permissions[origin]?.[perm];
    if (saved === true || saved === false) return cb(saved);
    let what = PERM_LABEL[perm] || perm;
    if (perm === 'media' && details.mediaTypes) what = 'use your ' + details.mediaTypes.map(m => m === 'video' ? 'camera' : 'microphone').join(' and ');
    const r = await dialog.showMessageBox(win, {
      type: 'question', buttons: ['Block', 'Allow'], defaultId: 0, cancelId: 0, title: 'Permission request',
      message: `${origin} wants to ${what}.`, checkboxLabel: isPrivate ? undefined : 'Remember my decision for this site', checkboxChecked: false
    });
    const allow = r.response === 1;
    if (r.checkboxChecked && !isPrivate) { (store.permissions[origin] ||= {})[perm] = allow; saveStore(); }
    cb(allow);
  });
  ses.setDevicePermissionHandler(() => false);
  ses.setDisplayMediaRequestHandler?.((req, cb) => cb({}));

  ses.webRequest.onBeforeRequest((d, cb) => {
    const u = safeURL(d.url);
    if (!u || !/^(https?|wss?):$/.test(u.protocol)) return cb({});
    const host = u.hostname;
    if (store.settings.blockTrackers && d.resourceType !== 'mainFrame' && isTracker(host)) {
      const t = d.webContents && [...tabs.values()].find(x => x.view.webContents === d.webContents);
      if (t) { t.blocked++; if (t.id === activeId) pushTabs(); }
      return cb({ cancel: true });
    }
    if (d.resourceType === 'mainFrame' && d.webContents && u.protocol.startsWith('http')) {
      const t = [...tabs.values()].find(x => x.view.webContents === d.webContents);
      if (t) return threatCheck(t, d.url).then(w => {
        if (w) { t.threatRedirect = Date.now(); cb({ cancel: true }); setImmediate(() => d.webContents.loadURL(warningPage(d.url, w, t)).catch(() => {})); return; }
        continueRequest();
      }).catch(() => continueRequest());
    }
    return continueRequest();
    function continueRequest() {
    if (store.settings.httpsOnly || isBanking) if ((u.protocol === 'http:' || u.protocol === 'ws:') && !isLocalHost(host) && (isBanking || !httpAllow.has(u.host))) {
      if (d.resourceType === 'mainFrame') {
        const t = d.webContents && [...tabs.values()].find(x => x.view.webContents === d.webContents);
        if (t) t.upgradedFrom = u.host;
      }
      return cb({ redirectURL: d.url.replace(/^http:/, 'https:').replace(/^ws:/, 'wss:') });
    }
    cb({});
    }
  });
  const isThirdParty = (d) => {
    if (d.resourceType === 'mainFrame') return false;
    const top = d.webContents ? safeURL(d.webContents.getURL()) : (d.referrer ? safeURL(d.referrer) : null);
    const req = safeURL(d.url);
    if (!top || !req || !/^https?:/.test(top.protocol)) return !!req;
    return siteOf(top.hostname) !== siteOf(req.hostname);
  };
  ses.webRequest.onBeforeSendHeaders((d, cb) => {
    const h = d.requestHeaders;
    if (store.settings.sendDoNotTrack) { h['DNT'] = '1'; h['Sec-GPC'] = '1'; }
    if (store.settings.blockThirdPartyCookies && !isBanking && isThirdParty(d)) delete h['Cookie'];
    // Trim referrer to origin on cross-site requests
    if (h['Referer'] && isThirdParty(d)) { const r = safeURL(h['Referer']); if (r) h['Referer'] = r.origin + '/'; }
    delete h['X-Client-Data'];
    cb({ requestHeaders: h });
  });
  ses.webRequest.onHeadersReceived((d, cb) => {
    const h = d.responseHeaders || {};
    if (store.settings.blockThirdPartyCookies && !isBanking && isThirdParty(d)) {
      for (const k of Object.keys(h)) if (k.toLowerCase() === 'set-cookie') delete h[k];
    }
    cb({ responseHeaders: h });
  });

  ses.on('will-download', (e, item, wc) => onDownload(item));

  const serve = (req) => {
    const u = new URL(req.url);
    if (u.host === 'ui') {
      const f = path.join(UI_DIR, path.basename(u.pathname === '/' ? 'index.html' : u.pathname));
      return net.fetch(pathToFileURL(f).toString());
    }
    const map = { newtab: 'newtab.html', error: 'error.html', warning: 'warning.html', bank: 'bank.html' };
    if (!map[u.host]) return new Response('Not found', { status: 404 });
    const file = u.pathname === '/' ? map[u.host] : path.basename(u.pathname);
    return net.fetch(pathToFileURL(path.join(PAGES_DIR, file)).toString());
  };
  if (!ses.protocol.isProtocolHandled('harvin')) ses.protocol.handle('harvin', serve);
}

const DANGEROUS = /\.(exe|msi|msix|appx|bat|cmd|com|scr|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|jar|hta|lnk|reg|dll|pif|cpl|msc|iso|img|vhd|vhdx)$/i;
function onDownload(item) {
  const id = uid();
  const name = item.getFilename();
  if (store.settings.warnDangerousDownloads && DANGEROUS.test(name)) {
    const r = dialog.showMessageBoxSync(win, {
      type: 'warning', buttons: ['Cancel download', 'Keep anyway'], defaultId: 0, cancelId: 0, title: 'Potentially dangerous file',
      message: `"${name}" can harm your computer.`, detail: `This file type can run programs on your PC. Only keep it if you trust the source:\n${item.getURL().slice(0, 200)}`
    });
    if (r === 0) { item.cancel(); return; }
  }
  const d = { id, filename: name, url: item.getURL(), state: 'progressing', received: 0, total: item.getTotalBytes(), savePath: '', started: Date.now() };
  downloads.set(id, { d, item });
  const push = () => sendUI('main:download', d);
  let last = 0;
  item.on('updated', (e, state) => {
    d.state = state === 'interrupted' ? 'interrupted' : (item.isPaused() ? 'paused' : 'progressing');
    d.received = item.getReceivedBytes(); d.total = item.getTotalBytes(); d.savePath = item.getSavePath();
    if (Date.now() - last > 250) { last = Date.now(); push(); }
  });
  item.once('done', (e, state) => { d.state = state; d.savePath = item.getSavePath(); d.received = item.getReceivedBytes(); d.filename = path.basename(d.savePath || name); push(); });
  push();
}

// ---------- Password capture / fill ----------
function tabFromSender(wc) { return [...tabs.values()].find(t => t.view.webContents === wc); }
function originOk(url) { const u = safeURL(url); return u && (u.protocol === 'https:' || (u.protocol === 'http:' && isLocalHost(u.hostname))) ? u.origin : null; }
function entriesFor(origin) { return vault.entries ? vault.entries.filter(e => e.origin === origin) : []; }
function refreshPwAvailability(only) {
  for (const t of (only ? [only] : tabs.values())) {
    const o = originOk(t.view.webContents.getURL());
    t.pwCount = !o ? null : (vaultUnlocked() ? entriesFor(o).length : (vaultExists() ? -1 : null));
  }
  pushTabs();
}

ipcMain.on('tab:pw-captured', (e, data) => {
  const t = tabFromSender(e.sender);
  if (!t || t.incognito || t.banking || !store.settings.offerToSavePasswords) return;
  if (!data || typeof data.password !== 'string' || !data.password || data.password.length > 1024) return;
  const origin = originOk(e.sender.getURL());
  if (!origin || store.neverSave.includes(origin)) return;
  let username = String(data.username || '').trim().slice(0, 256);
  // Two-step logins: use the username typed on the previous screen of the same site
  const lu = t.lastTypedUser;
  if (!username && lu && Date.now() - lu.time < 15 * 60000 && siteOf(new URL(origin).hostname) === lu.site) username = lu.username;
  if (vaultUnlocked()) {
    const ex = entriesFor(origin).find(x => x.username === username);
    if (ex && ex.password === data.password) return;
  }
  const id = uid();
  pendingPw.set(id, { origin, username, password: data.password, tabId: t.id });
  setTimeout(() => pendingPw.delete(id), 5 * 60000);
  sendUI('main:pw-offer', { id, origin, username, tabId: t.id, known: vaultUnlocked() ? entriesFor(origin).map(x => x.username) : null });
});
ipcMain.on('tab:user-typed', (e, u) => {
  const t = tabFromSender(e.sender); if (!t || t.incognito || t.banking) return;
  const url = safeURL(e.sender.getURL()); if (!url || typeof u !== 'string') return;
  t.lastTypedUser = { username: u.trim().slice(0, 256), site: siteOf(url.hostname), time: Date.now() };
});

function autofillAllTabs() {
  if (!store.settings.autofillPasswords || !vaultUnlocked()) return;
  for (const t of tabs.values()) {
    if (t.incognito || t.banking) continue;
    const o = originOk(t.view.webContents.getURL()); if (!o) continue;
    const list = entriesFor(o); if (!list.length) continue;
    const best = [...list].sort((a, b) => (b.lastUsed || b.updated || 0) - (a.lastUsed || a.updated || 0))[0];
    t.view.webContents.send('tab:pw-fill', { username: best.username, password: best.password, auto: true });
  }
}
ipcMain.on('tab:login-form', (e, info) => {
  const t = tabFromSender(e.sender);
  if (!t || t.incognito || t.banking || !store.settings.autofillPasswords || !vaultExists()) return;
  const origin = originOk(e.sender.getURL()); if (!origin) return;
  if (!vaultUnlocked()) {
    if (!t.unlockOffered) { t.unlockOffered = true; sendUI('main:pw-unlock-offer', { tabId: t.id, host: new URL(origin).host }); }
    return;
  }
  const list = entriesFor(origin); if (!list.length) return;
  touchVault();
  // Prefer the account whose username is already on the page or was typed on the previous step
  const typed = (info && typeof info.username === 'string' && info.username) ||
    (t.lastTypedUser && Date.now() - t.lastTypedUser.time < 15 * 60000 && t.lastTypedUser.site === siteOf(new URL(origin).hostname) ? t.lastTypedUser.username : '');
  let best = typed ? list.find(x => x.username.toLowerCase() === typed.toLowerCase()) : null;
  if (typed && !best) return; // a username we don't know: don't fill someone else's password
  if (!best) best = [...list].sort((a, b) => (b.lastUsed || b.updated || 0) - (a.lastUsed || a.updated || 0))[0];
  e.sender.send('tab:pw-fill', { username: best.username, password: best.password, auto: true });
});

ipcMain.handle('tab:internal', async (e, cmd, arg) => {
  const url = e.sender.getURL();
  if (!/^harvin:\/\/(newtab|error|warning|bank)\//.test(url)) throw new Error('denied');
  if (cmd === 'bank-list') return intelMod.BANK_LAUNCHER.map(([name, u]) => ({ name, url: u }));
  if (cmd === 'bank-status') { lastRemoteApps = await detectRemoteApps(); return { outdated: outdatedInfo(), remote: lastRemoteApps }; }
  if (cmd === 'open-banking-home') { createTab(null, { banking: true }); return true; }
  if (cmd === 'proceed-threat' && url.startsWith('harvin://warning/')) {
    const t = tabFromSender(e.sender); const target = safeURL(String(arg));
    if (!t || !target || !/^https?:$/.test(target.protocol)) return false;
    const w = new URL(url).searchParams.get('level');
    if (t.banking) return false; // never bypass inside Secure Banking
    if (w === 'blocklist' || w === 'google') { /* allowed only after explicit click in normal tabs */ }
    (t.threatBypass ||= new Set()).add(target.host); e.sender.loadURL(target.toString()); return true;
  }
  if (cmd === 'open-banking' ) { const target = safeURL(String(arg)); if (target && target.protocol === 'https:') { createTab(target.toString(), { banking: true }); } return true; }
  if (cmd === 'bookmarks') return store.bookmarks.slice(0, 24).map(b => ({ title: b.title, url: b.url, favicon: b.favicon }));
  if (cmd === 'search-url') return searchUrl(String(arg || ''));
  if (cmd === 'stats') return { trackers: store.settings.blockTrackers, https: store.settings.httpsOnly, cookies: store.settings.blockThirdPartyCookies, engine: store.settings.searchEngine };
  if (cmd === 'proceed-http' && url.startsWith('harvin://error/')) {
    if (tabFromSender(e.sender)?.banking) return false;
    const u = safeURL(String(arg));
    if (!u || u.protocol !== 'http:') return false;
    httpAllow.add(u.host); e.sender.loadURL(u.toString()); return true;
  }
  if (cmd === 'navigate') { const target = toURL(String(arg)); if (target && /^https?:/.test(target)) e.sender.loadURL(target); return true; }
  return null;
});

// ---------- UI IPC ----------
function fromUI(e) { return win && e.sender === win.webContents; }
const H = (ch, fn) => ipcMain.handle(ch, (e, ...a) => { if (!fromUI(e)) throw new Error('denied'); return fn(...a); });
const ON = (ch, fn) => ipcMain.on(ch, (e, ...a) => { if (fromUI(e)) fn(...a); });

ON('ui:layout', (h) => { chromeHeight = Math.max(0, Math.round(Number(h) || 0)); layout(); });
ON('ui:new-tab', (url, incognito) => createTab(url || null, { incognito: !!incognito }));
ON('ui:close-tab', (id) => closeTab(id));
ON('ui:activate', (id) => activate(id));
ON('ui:navigate', (text) => nav(wc => { const u = toURL(text); if (u) { wc.loadURL(u).catch(() => {}); wc.focus(); } }));
ON('ui:back', () => nav(wc => wc.navigationHistory.goBack()));
ON('ui:forward', () => nav(wc => wc.navigationHistory.goForward()));
ON('ui:reload', () => nav(wc => wc.reload()));
ON('ui:stop', () => nav(wc => wc.stop()));
ON('ui:home', () => nav(wc => wc.loadURL(store.settings.homepage)));
ON('ui:overlay', async (open) => {
  if (open && !overlayOpen) {
    const t = tabs.get(activeId);
    try { if (t) { const img = await t.view.webContents.capturePage(); sendUI('main:snapshot', img.isEmpty() ? '' : img.resize({ width: Math.min(1600, img.getSize().width) }).toDataURL()); } } catch { sendUI('main:snapshot', ''); }
  }
  overlayOpen = !!open; layout(); if (!overlayOpen) nav(wc => wc.focus());
});
ON('ui:app-menu', (x, y) => appMenu(x, y));
ON('ui:find', (text, opts) => nav(wc => { if (text) wc.findInPage(String(text), { forward: !opts?.back, findNext: !!opts?.next }); else wc.stopFindInPage('clearSelection'); }));
ON('ui:find-stop', () => nav(wc => { wc.stopFindInPage('clearSelection'); wc.focus(); }));
ON('ui:zoom', (d) => zoom(Number(d)));
ON('ui:devtools', () => nav((wc, t) => { if (!t.banking) wc.toggleDevTools(); }));
ON('ui:new-banking-tab', (url) => createTab(url || null, { banking: true }));
ON('ui:check-updates', () => checkForUpdates(true));
ON('ui:install-update', () => { try { require('electron-updater').autoUpdater.quitAndInstall(false, true); } catch { } });
ON('ui:print', () => nav(wc => wc.print()));
ON('ui:shortcut-key', (input) => handleShortcut(input));
ON('ui:focus-page', () => nav(wc => wc.focus()));
ON('ui:fullscreen', () => win.setFullScreen(!win.isFullScreen()));

H('ui:update-state', () => ({ ...updateState, ...outdatedInfo() }));
H('ui:intel-state', () => ({ updated: intelMod.intel.updated, counts: intelMod.intel.counts, hosts: intelMod.intel.hosts.size, urls: intelMod.intel.urls.size }));
H('ui:intel-refresh', async () => { const ok = await intelMod.refreshIntel((u, o) => net.fetch(u, o)); return { ok, updated: intelMod.intel.updated, counts: intelMod.intel.counts }; });
H('ui:get-state', () => ({ settings: store.settings, bookmarks: store.bookmarks, vaultExists: vaultExists(), vaultUnlocked: vaultUnlocked(), version: app.getVersion(), chrome: process.versions.chrome, engines: Object.keys(SEARCH) }));
H('ui:bookmark-toggle', () => { toggleBookmark(); return store.bookmarks; });
H('ui:bookmark-add', (b) => { const u = toURL(b?.url); if (!u) throw new Error('Invalid URL'); store.bookmarks.push({ id: uid(), title: String(b.title || u).slice(0, 300), url: u, favicon: '', folder: 'Bookmarks bar', added: Date.now() }); saveStore(); pushTabs(); return store.bookmarks; });
H('ui:bookmark-update', (id, patch) => { const b = store.bookmarks.find(x => x.id === id); if (b) { if (patch.title != null) b.title = String(patch.title).slice(0, 300); if (patch.url) { const u = toURL(patch.url); if (u) b.url = u; } } saveStore(); pushTabs(); return store.bookmarks; });
H('ui:bookmark-delete', (id) => { store.bookmarks = store.bookmarks.filter(x => x.id !== id); saveStore(); pushTabs(); return store.bookmarks; });
H('ui:bookmark-move', (id, dir) => { const i = store.bookmarks.findIndex(x => x.id === id); const j = i + (dir < 0 ? -1 : 1); if (i >= 0 && j >= 0 && j < store.bookmarks.length) { [store.bookmarks[i], store.bookmarks[j]] = [store.bookmarks[j], store.bookmarks[i]]; saveStore(); } return store.bookmarks; });
H('ui:import-chrome', () => importChromeBookmarks());
H('ui:export-bookmarks', () => exportBookmarks());
H('ui:history-list', (q) => { q = String(q || '').toLowerCase(); return store.history.filter(h => !q || h.url.toLowerCase().includes(q) || (h.title || '').toLowerCase().includes(q)).slice(0, 500); });
H('ui:history-delete', (id) => { store.history = store.history.filter(h => h.id !== id); saveStore(); return true; });
H('ui:history-clear', () => { store.history = []; saveStore(); return true; });
H('ui:suggest', (q) => { q = String(q || '').toLowerCase(); if (!q) return []; const seen = new Set(); const out = []; for (const x of [...store.bookmarks, ...store.history]) { if (out.length >= 7) break; if (seen.has(x.url)) continue; if (x.url.toLowerCase().includes(q) || (x.title || '').toLowerCase().includes(q)) { seen.add(x.url); out.push({ url: x.url, title: x.title, bookmark: !!x.folder }); } } return out; });
H('ui:downloads-list', () => [...downloads.values()].map(x => x.d).reverse());
H('ui:download-action', (id, act) => { const x = downloads.get(id); if (!x) return; if (act === 'open' && x.d.state === 'completed') shell.openPath(x.d.savePath); if (act === 'show') shell.showItemInFolder(x.d.savePath); if (act === 'cancel') x.item.cancel(); if (act === 'pause') x.item.pause(); if (act === 'resume' && x.item.canResume()) x.item.resume(); if (act === 'remove') downloads.delete(id); return true; });
H('ui:settings-set', (patch) => {
  for (const [k, v] of Object.entries(patch || {})) if (k in DEFAULTS && typeof v === typeof DEFAULTS[k]) store.settings[k] = v;
  if (!SEARCH[store.settings.searchEngine]) store.settings.searchEngine = 'duckduckgo';
  if (!/^(https?|harvin):\/\//.test(store.settings.homepage)) store.settings.homepage = 'harvin://newtab/';
  saveStore(); applyDns(); touchVault(); sendUI('main:settings', store.settings); return store.settings;
});
H('ui:clear-data', async (what) => {
  if (what.history) store.history = [];
  const opts = { storages: [] };
  if (what.cookies) opts.storages.push('cookies', 'localstorage', 'indexdb', 'websql', 'serviceworkers', 'cachestorage', 'filesystem', 'shadercache');
  if (opts.storages.length) await session.defaultSession.clearStorageData(opts);
  if (what.cache) await session.defaultSession.clearCache();
  if (what.permissions) store.permissions = {};
  saveStore(); return true;
});
H('ui:permissions-list', () => store.permissions);
H('ui:permission-revoke', (origin) => { delete store.permissions[origin]; saveStore(); return store.permissions; });
H('ui:never-save-list', () => store.neverSave);
H('ui:never-save-remove', (o) => { store.neverSave = store.neverSave.filter(x => x !== o); saveStore(); return store.neverSave; });

// vault
H('ui:vault-status', () => ({ exists: vaultExists(), unlocked: vaultUnlocked(), dpapi: safeStorage.isEncryptionAvailable() }));
H('ui:vault-create', async (pw) => { await createVault(String(pw || '')); refreshPwAvailability(); return true; });
H('ui:vault-unlock', async (pw) => { await unlockVault(String(pw || '')); autofillAllTabs(); return true; });
H('ui:vault-lock', () => { lockVault(); return true; });
H('ui:vault-list', () => { if (!vaultUnlocked()) throw new Error('locked'); touchVault(); return vault.entries.map(e => ({ id: e.id, origin: e.origin, username: e.username, created: e.created, updated: e.updated })); });
H('ui:vault-reveal', (id) => { if (!vaultUnlocked()) throw new Error('locked'); touchVault(); return vault.entries.find(e => e.id === id)?.password ?? null; });
H('ui:vault-copy', (id, field) => { if (!vaultUnlocked()) throw new Error('locked'); touchVault(); const e = vault.entries.find(x => x.id === id); if (!e) return false; const val = field === 'username' ? e.username : e.password; clipboard.writeText(val); if (field !== 'username') setTimeout(() => { if (clipboard.readText() === val) clipboard.clear(); }, 30000); return true; });
H('ui:vault-update', (id, patch) => {
  if (!vaultUnlocked()) throw new Error('locked');
  const e = vault.entries.find(x => x.id === id); if (!e) throw new Error('Login not found.');
  const nu = String(patch?.username ?? e.username).trim().slice(0, 256);
  if (nu !== e.username && entriesFor(e.origin).some(x => x.id !== id && x.username === nu)) throw new Error('Another saved login for this site already uses that username.');
  if (patch?.password === '') throw new Error('Password cannot be empty.');
  e.username = nu; if (patch?.password) e.password = String(patch.password); e.updated = Date.now();
  writeVault(); touchVault(); refreshPwAvailability(); return true;
});
H('ui:vault-delete', (id) => { if (!vaultUnlocked()) throw new Error('locked'); vault.entries = vault.entries.filter(e => e.id !== id); writeVault(); refreshPwAvailability(); return true; });
H('ui:vault-add', (x) => {
  if (!vaultUnlocked()) throw new Error('locked');
  const o = originOk(toURL(x?.origin) || ''); if (!o) throw new Error('Enter a valid https:// website address.');
  if (!x.password) throw new Error('Password is required.');
  vault.entries.push({ id: uid(), origin: o, username: String(x.username || ''), password: String(x.password), created: Date.now(), updated: Date.now() });
  writeVault(); refreshPwAvailability(); return true;
});
H('ui:vault-change-master', async (oldPw, newPw) => {
  if (!newPw || newPw.length < 8) throw new Error('New master password must be at least 8 characters.');
  await unlockVault(String(oldPw || ''));
  vault.salt = crypto.randomBytes(16); vault.key.fill(0); vault.key = await kdf(String(newPw), vault.salt);
  writeVault(); return true;
});
H('ui:vault-reset', async () => {
  const r = await dialog.showMessageBox(win, { type: 'warning', buttons: ['Cancel', 'Delete all saved passwords'], defaultId: 0, cancelId: 0, message: 'Delete the password vault?', detail: 'All saved passwords will be permanently erased. This cannot be undone.' });
  if (r.response !== 1) return false;
  lockVault(); try { fs.unlinkSync(vaultFile()); } catch { } refreshPwAvailability(); return true;
});
H('ui:vault-generate', (len) => {
  const n = Math.min(64, Math.max(12, Number(len) || 20));
  const cs = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+?';
  let s = ''; const b = crypto.randomBytes(n * 2);
  for (let i = 0; s.length < n; i++) { const v = b[i % b.length]; if (v < 256 - (256 % cs.length)) s += cs[v % cs.length]; if (i > n * 8) break; }
  return s;
});
H('ui:pw-offer-respond', (id, action, editedUser) => {
  const p = pendingPw.get(id); if (!p) return { ok: false };
  if (typeof editedUser === 'string') p.username = editedUser.trim().slice(0, 256);
  if (action === 'never') { if (!store.neverSave.includes(p.origin)) store.neverSave.push(p.origin); saveStore(); pendingPw.delete(id); return { ok: true }; }
  if (action === 'dismiss') { pendingPw.delete(id); return { ok: true }; }
  if (action === 'save') {
    if (!vaultUnlocked()) return { ok: false, needVault: vaultExists() ? 'unlock' : 'create' };
    const ex = entriesFor(p.origin).find(x => x.username === p.username);
    if (ex) { ex.password = p.password; ex.updated = Date.now(); }
    else vault.entries.push({ id: uid(), origin: p.origin, username: p.username, password: p.password, created: Date.now(), updated: Date.now() });
    writeVault(); touchVault(); pendingPw.delete(id); refreshPwAvailability(); return { ok: true };
  }
  return { ok: false };
});
H('ui:pw-fill', (entryId) => {
  const t = tabs.get(activeId); if (!t) return { status: 'none' };
  if (t.banking) return { status: 'banking' };
  const origin = originOk(t.view.webContents.getURL());
  if (!origin) return { status: 'insecure' };
  if (!vaultExists()) return { status: 'novault' };
  if (!vaultUnlocked()) return { status: 'locked' };
  touchVault();
  const list = entriesFor(origin);
  if (!list.length) return { status: 'none' };
  const e = entryId ? list.find(x => x.id === entryId) : (list.length === 1 ? list[0] : null);
  if (!e) {
    Menu.buildFromTemplate(list.map(x => ({ label: x.username || '(no username)', click: () => { x.lastUsed = Date.now(); t.view.webContents.send('tab:pw-fill', { username: x.username, password: x.password }); t.view.webContents.focus(); } }))).popup({ window: win });
    return { status: 'choose' };
  }
  e.lastUsed = Date.now();
  t.view.webContents.send('tab:pw-fill', { username: e.username, password: e.password });
  t.view.webContents.focus();
  return { status: 'filled' };
});

function appMenu(x, y) {
  const t = tabs.get(activeId);
  const z = t ? Math.round(t.view.webContents.getZoomFactor() * 100) : 100;
  Menu.buildFromTemplate([
    { label: 'New tab', accelerator: 'Ctrl+T', click: () => { createTab(); focusAddress(); } },
    { label: 'New private tab', accelerator: 'Ctrl+Shift+N', click: () => { createTab(null, { incognito: true }); focusAddress(); } },
    { label: 'New Secure Banking tab', accelerator: 'Ctrl+Shift+K', click: () => createTab(null, { banking: true }) },
    { type: 'separator' },
    { label: 'Bookmarks', accelerator: 'Ctrl+Shift+O', click: () => openPanel('bookmarks') },
    { label: 'History', accelerator: 'Ctrl+H', click: () => openPanel('history') },
    { label: 'Downloads', accelerator: 'Ctrl+J', click: () => openPanel('downloads') },
    { label: 'Password manager', click: () => openPanel('passwords') },
    { type: 'separator' },
    { label: `Zoom (${z}%)`, submenu: [{ label: 'Zoom in', accelerator: 'Ctrl+=', click: () => zoom(1) }, { label: 'Zoom out', accelerator: 'Ctrl+-', click: () => zoom(-1) }, { label: 'Reset', accelerator: 'Ctrl+0', click: () => zoom(0) }, { label: 'Full screen', accelerator: 'F11', click: () => win.setFullScreen(!win.isFullScreen()) }] },
    { label: 'Find…', accelerator: 'Ctrl+F', click: () => sendUI('main:find-open') },
    { label: 'Print…', accelerator: 'Ctrl+P', click: () => nav(wc => wc.print()) },
    { label: 'Save page as…', accelerator: 'Ctrl+S', click: () => nav(wc => savePage(wc)) },
    { label: 'More tools', submenu: [{ label: 'Developer tools', accelerator: 'F12', click: () => nav(wc => wc.toggleDevTools()) }, { label: 'View page source', accelerator: 'Ctrl+U', click: () => nav(wc => { const u = wc.getURL(); if (/^https?:/.test(u)) createTab('view-source:' + u); }) }, { label: 'Clear browsing data…', accelerator: 'Ctrl+Shift+Delete', click: () => openPanel('privacy') }] },
    { type: 'separator' },
    { label: 'Privacy & security', click: () => openPanel('privacy') },
    { label: 'Settings', click: () => openPanel('settings') },
    { label: 'Check for updates', click: () => { openPanel('about'); checkForUpdates(true); } },
    { label: 'About Harvin', click: () => openPanel('about') },
    { type: 'separator' },
    { label: 'Exit', click: () => app.quit() }
  ]).popup({ window: win, x: Math.round(x), y: Math.round(y) });
}

// ---------- Bookmarks import/export ----------
function importChromeBookmarks() {
  const base = process.env.LOCALAPPDATA || '';
  const candidates = [
    path.join(base, 'Google', 'Chrome', 'User Data', 'Default', 'Bookmarks'),
    path.join(base, 'Microsoft', 'Edge', 'User Data', 'Default', 'Bookmarks'),
    path.join(base, 'BraveSoftware', 'Brave-Browser', 'User Data', 'Default', 'Bookmarks'),
    path.join(app.getPath('home'), '.config', 'google-chrome', 'Default', 'Bookmarks')
  ];
  let added = 0; const have = new Set(store.bookmarks.map(b => b.url)); const found = [];
  const walk = (node, folder) => {
    if (!node) return;
    if (node.type === 'url' && /^https?:/.test(node.url) && !have.has(node.url)) { have.add(node.url); store.bookmarks.push({ id: uid(), title: node.name || node.url, url: node.url, favicon: '', folder, added: Date.now() }); added++; }
    (node.children || []).forEach(c => walk(c, node.type === 'folder' ? (node.name || folder) : folder));
  };
  for (const f of candidates) {
    try { const j = JSON.parse(fs.readFileSync(f, 'utf8')); found.push(f); Object.values(j.roots || {}).forEach(r => walk(r, r.name || 'Imported')); } catch { }
  }
  saveStore(); pushTabs();
  return { added, sources: found.length };
}
async function exportBookmarks() {
  const r = await dialog.showSaveDialog(win, { defaultPath: 'harvin-bookmarks.html', filters: [{ name: 'HTML', extensions: ['html'] }] });
  if (r.canceled || !r.filePath) return false;
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const body = store.bookmarks.map(b => `    <DT><A HREF="${esc(b.url)}" ADD_DATE="${Math.floor(b.added / 1000)}">${esc(b.title)}</A>`).join('\n');
  fs.writeFileSync(r.filePath, `<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">\n<TITLE>Bookmarks</TITLE>\n<H1>Bookmarks</H1>\n<DL><p>\n${body}\n</DL><p>\n`);
  return true;
}

function applyDns() {
  try {
    app.configureHostResolver({
      enableBuiltInResolver: true,
      secureDnsMode: store.settings.strictSecureDns ? 'secure' : 'automatic',
      secureDnsServers: ['https://cloudflare-dns.com/dns-query', 'https://dns.quad9.net/dns-query']
    });
  } catch (e) { console.error('DNS config failed', e); }
}

// ---------- App lifecycle ----------
function createWindow() {
  const icon = nativeImage.createFromPath(path.join(ROOT, 'assets', 'icon.png'));
  win = new BrowserWindow({
    width: 1280, height: 820, minWidth: 520, minHeight: 360, show: false, icon,
    title: 'Harvin', backgroundColor: '#0f1420', autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(ROOT, 'preload-ui.js'), contextIsolation: true, sandbox: true,
      nodeIntegration: false, webSecurity: true, spellcheck: false, devTools: !app.isPackaged
    }
  });
  win.setMenuBarVisibility(false);
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('will-navigate', e => e.preventDefault());
  win.webContents.on('before-input-event', (e, input) => {
    // Let the UI keep normal text editing; only intercept browser shortcuts
    if (handleShortcut(input)) e.preventDefault();
  });
  win.on('resize', layout);
  win.on('enter-full-screen', layout);
  win.on('leave-full-screen', () => { if (htmlFullscreen) { htmlFullscreen = false; nav(wc => wc.executeJavaScript('document.fullscreenElement && document.exitFullscreen()', true).catch(() => {})); sendUI('main:fullscreen', false); } layout(); });
  win.loadURL('harvin://ui/index.html');
  win.webContents.once('did-finish-load', () => {
    win.show();
    const args = process.argv.slice(app.isPackaged ? 1 : 2).filter(a => /^(https?:|[\w-]+\.[a-z]{2,})/i.test(a));
    if (args.length) args.forEach(a => createTab(a)); else createTab();
    // CI smoke test: proves the packaged browser starts and renders a tab, then exits.
    if (process.env.HARVIN_SMOKE_TEST === '1') {
      setTimeout(() => {
        const t = tabs.get(activeId);
        const ok = !!(t && t.view.webContents.getURL().startsWith('harvin://'));
        try { fs.writeFileSync(path.join(require('os').tmpdir(), 'harvin-smoke.txt'), ok ? 'ok ' + process.versions.chrome : 'fail'); } catch { }
        app.exit(ok ? 0 : 1);
      }, 6000);
    }
  });
  win.on('closed', () => { win = null; });
}

app.on('second-instance', (e, argv) => {
  if (!win) return;
  if (win.isMinimized()) win.restore();
  win.focus();
  argv.filter(a => /^https?:/i.test(a)).forEach(a => createTab(a));
});

app.on('web-contents-created', (e, wc) => {
  wc.on('will-attach-webview', ev => ev.preventDefault());
});
app.on('certificate-error', (e, wc, url, err, cert, cb) => { cb(false); }); // never trust invalid certs
app.on('select-client-certificate', (e, wc, url, list, cb) => { e.preventDefault(); cb(); });
app.on('login', async (e, wc, details, authInfo, cb) => { e.preventDefault(); cb(); });

let quitting = false;
app.on('before-quit', async (e) => {
  if (quitting) return;
  e.preventDefault(); quitting = true;
  try {
    lockVault();
    if (store.settings.clearOnExit) {
      store.history = [];
      await session.defaultSession.clearStorageData();
      await session.defaultSession.clearCache();
    }
    clearTimeout(saveTimer); saveStoreNow();
  } catch { }
  app.quit();
});
app.on('window-all-closed', () => app.quit());

app.whenReady().then(() => {
  loadStore();
  applyDns();
  Menu.setApplicationMenu(null);
  privateSession = session.fromPartition('harvin-private-' + uid()); // in-memory, never written to disk
  hardenSession(session.defaultSession, 'normal');
  hardenSession(privateSession, 'private');
  intelMod.loadIntel(path.join(app.getPath('userData'), 'threat-intel.json'));
  if (store.settings.phishingProtection) intelMod.scheduleIntel((u, o) => net.fetch(u, o));
  setTimeout(() => checkForUpdates(false), 8000);
  setInterval(() => checkForUpdates(false), 4 * 3600e3);
  createWindow();
});


