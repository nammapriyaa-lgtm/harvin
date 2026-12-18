'use strict';
// Runs isolated from page scripts (contextIsolation + sandbox). Page JS cannot reach ipcRenderer.
const { ipcRenderer, contextBridge } = require('electron');

// Internal pages (harvin://newtab, harvin://error) get a tiny API; main re-validates the sender URL.
if (location.protocol === 'harvin:') {
  contextBridge.exposeInMainWorld('harvinInternal', {
    call: (cmd, arg) => ipcRenderer.invoke('tab:internal', cmd, arg)
  });
}

const visible = el => !!(el && el.offsetParent !== null && !el.disabled && el.type !== 'hidden');
function findLogin(root) {
  const pw = [...root.querySelectorAll('input[type=password]')].find(p => p.value);
  if (!pw) return null;
  const scope = pw.form || document;
  const inputs = [...scope.querySelectorAll('input')];
  const idx = inputs.indexOf(pw);
  let user = null;
  for (let i = idx - 1; i >= 0; i--) {
    const el = inputs[i];
    if (/^(text|email|tel|)$/i.test(el.type) && el.value && visible(el)) { user = el; break; }
  }
  if (!user) user = scope.querySelector('input[autocomplete=username],input[type=email],input[name*=user i],input[name*=email i],input[id*=user i],input[id*=email i]');
  return { username: user ? user.value : '', password: pw.value };
}
let lastSent = '';
let lastUser = '';
function userFieldValue() {
  const f = [...document.querySelectorAll('input')].find(el => visible(el) && el.value && /^(text|email|tel|)$/i.test(el.type) &&
    (/username|email/i.test(el.autocomplete || '') || el.type === 'email' || /user|email|login|logon|account|customer|cust|corp|member|mobile|phone|signin|uid/i.test([el.name, el.id, el.placeholder, el.getAttribute('aria-label') || ''].join(' '))));
  return f ? f.value.trim() : '';
}
function capture() {
  try {
    const r = findLogin(document);
    if (!r) {
      // Step 1 of a two-step login (username now, password on the next screen): remember the username
      const u = userFieldValue();
      if (u && u !== lastUser) { lastUser = u; ipcRenderer.send('tab:user-typed', u); }
      return;
    }
    const sig = r.username + '\u0000' + r.password;
    if (sig === lastSent) return;
    lastSent = sig;
    ipcRenderer.send('tab:pw-captured', r);
  } catch { }
}
window.addEventListener('submit', capture, true);
window.addEventListener('click', e => {
  const b = e.target && e.target.closest && e.target.closest('button,input[type=submit],input[type=button],[role=button]');
  if (b) capture();
}, true);
window.addEventListener('keydown', e => { if (e.key === 'Enter' && e.target && e.target.tagName === 'INPUT') capture(); }, true);
window.addEventListener('beforeunload', capture, true);

function setVal(el, v, focus) {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  if (focus) el.focus();
  setter.call(el, v);
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
}
const USERISH = /user|email|e-mail|login|logon|account|customer|cust|corp|member|mobile|phone|signin|uid|userid|loginid/i;
function isUserField(el) {
  if (!visible(el) || !/^(text|email|tel|)$/i.test(el.type)) return false;
  if (/username|email/i.test(el.autocomplete || '') || el.type === 'email') return true;
  return USERISH.test([el.name, el.id, el.placeholder, el.getAttribute('aria-label') || ''].join(' '));
}
function findFields() {
  const pw = [...document.querySelectorAll('input[type=password]')].find(p => visible(p) && !/new-password/i.test(p.autocomplete || ''));
  const scope = (pw && pw.form) || document;
  let user = null;
  if (pw) {
    const all = [...scope.querySelectorAll('input')]; const i = all.indexOf(pw);
    for (let j = i - 1; j >= 0; j--) if (visible(all[j]) && /^(text|email|tel|)$/i.test(all[j].type)) { user = all[j]; break; }
  }
  if (!user) user = [...scope.querySelectorAll('input')].find(isUserField) || null;
  return { pw, user };
}
ipcRenderer.on('tab:pw-fill', (e, { username, password, auto }) => {
  const { pw, user } = findFields();
  // Automatic fill never overwrites what the user already typed
  if (user && username && (!auto || !user.value)) setVal(user, username, !auto && !pw);
  if (pw && (!auto || !pw.value)) setVal(pw, password, !auto);
  if (pw || user) lastSent = (username || '') + '\u0000' + password; // don't re-offer to save the same login
});

// Ask Harvin for saved logins whenever a login form appears (including multi-step and late-loading forms)
const seen = new WeakSet();
let askTimer = null;
function scanForLogin() {
  clearTimeout(askTimer);
  askTimer = setTimeout(() => {
    const { pw, user } = findFields();
    const fresh = [pw, user].filter(f => f && !seen.has(f) && !f.value);
    if (!fresh.length) return;
    fresh.forEach(f => seen.add(f));
    ipcRenderer.send('tab:login-form', { hasPassword: !!pw, username: user && user.value ? user.value.trim() : '' });
  }, 250);
}
if (location.protocol === 'https:' || /^(localhost|127\.0\.0\.1)$/.test(location.hostname)) {
  window.addEventListener('DOMContentLoaded', () => {
    scanForLogin();
    new MutationObserver(scanForLogin).observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ['type', 'style', 'class', 'hidden'] });
  });
  window.addEventListener('load', scanForLogin);
}
