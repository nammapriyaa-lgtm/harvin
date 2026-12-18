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
function capture() {
  try {
    const r = findLogin(document);
    if (!r) return;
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

function setVal(el, v) {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  el.focus(); setter.call(el, v);
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
}
ipcRenderer.on('tab:pw-fill', (e, { username, password }) => {
  const pws = [...document.querySelectorAll('input[type=password]')].filter(visible);
  const pw = pws[0];
  const scope = (pw && pw.form) || document;
  const cands = [...scope.querySelectorAll('input')].filter(el => visible(el) && /^(text|email|tel|)$/i.test(el.type));
  let user = scope.querySelector('input[autocomplete=username]');
  if (!visible(user)) user = null;
  if (!user && pw) { const all = [...scope.querySelectorAll('input')]; const i = all.indexOf(pw); for (let j = i - 1; j >= 0; j--) if (cands.includes(all[j])) { user = all[j]; break; } }
  if (!user) user = cands[0];
  if (user && username) setVal(user, username);
  if (pw) setVal(pw, password);
});
