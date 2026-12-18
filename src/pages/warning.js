const p = new URLSearchParams(location.search);
const url = p.get('url') || '', level = p.get('level') || '', banking = p.get('banking') === '1';
const $ = id => document.getElementById(id);
const titles = { lookalike: 'Possible fake banking site', homograph: 'Deceptive web address', blocklist: 'Dangerous site blocked', google: 'Dangerous site blocked' };
$('title').textContent = titles[level] || 'Dangerous site blocked';
document.title = $('title').textContent;
$('reason').textContent = p.get('reason') || '';
$('url').textContent = url;
$('back').onclick = () => { if (history.length > 2) history.go(-2); else window.harvinInternal.call('navigate', 'harvin://newtab/').catch(() => { location.href = 'harvin://newtab/'; }); };
if (banking) { $('adv').hidden = true; $('bankmsg').hidden = false; }
$('go').onclick = () => window.harvinInternal.call('proceed-threat', url);
