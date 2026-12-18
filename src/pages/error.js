const p = new URLSearchParams(location.search);
const url = p.get('url') || '', code = p.get('code') || '', desc = p.get('desc') || '', http = p.get('http') === '1';
const $ = id => document.getElementById(id);
document.title = (() => { try { return new URL(url).host; } catch { return 'Error'; } })();
$('url').textContent = url; $('code').textContent = desc ? `${desc} (${code})` : code;
const n = parseInt(code, 10);
if (http) {
  $('icon').textContent = '🔒'; $('title').textContent = 'Secure connection not available';
  $('msg').textContent = 'Harvin\'s HTTPS-Only mode tried to load this site securely, but it does not support HTTPS. If you continue, anyone on your network could see or change what you send and receive.';
  $('http').hidden = false;
} else if (n <= -200 && n > -300) {
  $('icon').textContent = '⛔'; $('title').textContent = 'Your connection is not private';
  $('msg').textContent = 'The site\'s security certificate is not trusted. Attackers might be trying to steal your information. Harvin blocked this page to protect you.';
} else if (code === 'crashed') {
  $('icon').textContent = '💥'; $('title').textContent = 'This page crashed'; $('msg').textContent = 'Something went wrong while displaying this page.';
} else if (n === -105 || n === -137) { $('msg').textContent = 'The server\'s address could not be found. Check the spelling, or your network may be blocking encrypted DNS (you can switch it to Auto in Privacy & security).'; }
else if (n === -106) { $('title').textContent = 'No internet'; $('msg').textContent = 'Check your network cables, modem and router, or reconnect to Wi-Fi.'; }
else { $('msg').textContent = 'The page could not be loaded.'; }
$('retry').onclick = () => { if (/^https?:/.test(url)) location.href = url; };
$('http').onclick = () => window.harvinInternal.call('proceed-http', url);
