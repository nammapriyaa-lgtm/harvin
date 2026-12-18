const api = window.harvinInternal;
(async () => {
  const list = await api.call('bank-list'); const box = document.getElementById('banks');
  for (const b of list) {
    const a = document.createElement('a'); a.href = b.url;
    const i = document.createElement('i'); i.textContent = b.name.split(/\s+/).filter(w => /^[A-Z]/.test(w)).map(w => w[0]).join('').slice(0, 3);
    a.append(i, document.createTextNode(b.name)); box.appendChild(a);
  }
  const st = await api.call('bank-status'); const s = document.getElementById('status');
  const probs = [];
  if (st.outdated && st.outdated.stale) probs.push(`Harvin's security engine is out of date (${st.outdated.current}${st.outdated.latest ? ', latest ' + st.outdated.latest : ''}). Update Harvin before banking.`);
  if (st.remote && st.remote.length) probs.push(`Remote-control app running: ${st.remote.join(', ')}. Close it before banking.`);
  if (probs.length) { s.className = 'status bad'; s.textContent = '⚠ ' + probs.join(' '); }
  else s.textContent = '✔ No problems found. Harvin is up to date and no remote-control apps are running.';
})();
document.getElementById('f').addEventListener('submit', e => { e.preventDefault(); const v = document.getElementById('q').value.trim(); if (v) api.call('navigate', v); });
