const api = window.harvinInternal;
document.getElementById('f').addEventListener('submit', e => { e.preventDefault(); const v = document.getElementById('q').value.trim(); if (v) api.call('navigate', v); });
(async () => {
  const bms = await api.call('bookmarks'); const g = document.getElementById('grid');
  for (const b of bms.slice(0, 12)) {
    const a = document.createElement('a'); a.className = 'tile'; a.href = b.url;
    const ic = document.createElement('div'); ic.className = 'ic';
    if (/^https:/.test(b.favicon)) { const i = document.createElement('img'); i.src = b.favicon; i.onerror = () => { i.remove(); ic.textContent = (b.title || '?')[0].toUpperCase(); }; ic.appendChild(i); }
    else ic.textContent = (b.title || '?')[0].toUpperCase();
    const s = document.createElement('span'); s.textContent = b.title;
    a.append(ic, s); g.appendChild(a);
  }
})();
