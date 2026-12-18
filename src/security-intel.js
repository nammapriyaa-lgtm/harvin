'use strict';
/*
 * Harvin security intelligence:
 *  - Verified bank detection (.bank.in is restricted by RBI/NIXI to regulated banks)
 *  - Look-alike / homograph phishing detection for bank & payment brands
 *  - Threat feeds (URLhaus malware, OpenPhish, Phishing Army) refreshed every 6 hours
 *  - Optional Google Safe Browsing (Lookup API v4) with the user's own API key
 */
const fs = require('fs');
const path = require('path');

// Official legacy domains (pre-.bank.in) of major banks. Suffix match.
const VERIFIED_BANKS = {
  'onlinesbi.sbi': 'State Bank of India', 'sbi.co.in': 'State Bank of India',
  'hdfcbank.com': 'HDFC Bank', 'icicibank.com': 'ICICI Bank', 'axisbank.com': 'Axis Bank',
  'kotak.com': 'Kotak Mahindra Bank', 'pnbindia.in': 'Punjab National Bank', 'bankofbaroda.in': 'Bank of Baroda',
  'canarabank.com': 'Canara Bank', 'unionbankofindia.co.in': 'Union Bank of India', 'yesbank.in': 'Yes Bank',
  'idfcfirstbank.com': 'IDFC FIRST Bank', 'indusind.com': 'IndusInd Bank', 'bankofindia.co.in': 'Bank of India',
  'indianbank.in': 'Indian Bank', 'iob.in': 'Indian Overseas Bank', 'centralbankofindia.co.in': 'Central Bank of India',
  'ucobank.com': 'UCO Bank', 'federalbank.co.in': 'Federal Bank', 'rblbank.com': 'RBL Bank', 'aubank.in': 'AU Small Finance Bank',
  'idbibank.in': 'IDBI Bank', 'bandhanbank.com': 'Bandhan Bank',
  'paypal.com': 'PayPal', 'chase.com': 'Chase', 'bankofamerica.com': 'Bank of America', 'wellsfargo.com': 'Wells Fargo'
};
// Official sister companies of banks (insurance, cards, mutual funds) — not banks, but not phishing either.
const RELATED_OFFICIAL = ['sbicard.com', 'sbilife.co.in', 'sbimf.com', 'sbisecurities.in', 'hdfclife.com', 'hdfcergo.com', 'hdfcsec.com', 'hdfcfund.com',
  'icicidirect.com', 'iciciprulife.com', 'icicilombard.com', 'icicipruamc.com', 'axismf.com', 'axisdirect.in', 'kotaksecurities.com', 'kotaklife.com',
  'paytm.com', 'paytmbank.com', 'paytmmoney.com', 'phonepe.com', 'rbi.org.in', 'npci.org.in', 'pnbhousing.com', 'idfcmf.com', 'bankofbaroda.com', 'onlinesbi.com'];
// Payment gateways and card 3-D Secure (OTP) providers that banks legitimately send you to.
const PAYMENT_PARTNERS = ['npci.org.in', 'razorpay.com', 'payu.in', 'payubiz.in', 'billdesk.com', 'ccavenue.com', 'paytm.com', 'paytm.in', 'cashfree.com',
  'juspay.in', 'visa.com', 'mastercard.com', 'americanexpress.com', 'rupay.co.in', 'phonepe.com', 'wibmo.com', 'cardinalcommerce.com', 'arcot.com',
  'gpayments.com', 'paypal.com', 'stripe.com', 'phonepe.com', 'easebuzz.in', 'instamojo.com', 'icicibank.co.in'];
// Brand words that fraudsters put into fake domains.
const BRAND_TOKENS = ['onlinesbi', 'sbibank', 'sbionline', 'sbinet', 'yonosbi', 'yono', 'hdfc', 'icici', 'axisbank', 'kotak', 'pnbindia', 'netpnb', 'bankofbaroda', 'bobworld',
  'canarabank', 'unionbank', 'yesbank', 'idfc', 'indusind', 'paypal', 'paytm', 'phonepe', 'netbanking', 'onlinebanking', 'ebanking', 'bankofamerica',
  'wellsfargo', 'chasebank', 'federalbank', 'rblbank', 'bandhan', 'idbi', 'bankofindia', 'centralbank', 'ucobank', 'indianbank', 'npci', 'bhimupi', 'kycupdate', 'kycverif', 'rewardpoint'];
const EXACT_TOKENS = new Set(['sbi', 'axis', 'pnb', 'chase', 'rbi', 'bob', 'boi', 'iob', 'uco']);
// Banks offered on the Secure Banking start page (typed links protect against fake search ads).
const BANK_LAUNCHER = [
  ['State Bank of India', 'https://www.onlinesbi.sbi/'], ['HDFC Bank', 'https://www.hdfcbank.com/'], ['ICICI Bank', 'https://www.icicibank.com/'],
  ['Axis Bank', 'https://www.axisbank.com/'], ['Kotak Mahindra Bank', 'https://www.kotak.com/'], ['Punjab National Bank', 'https://www.pnbindia.in/'],
  ['Bank of Baroda', 'https://www.bankofbaroda.in/'], ['Canara Bank', 'https://canarabank.com/'], ['Union Bank of India', 'https://www.unionbankofindia.co.in/'],
  ['Bank of India', 'https://bankofindia.co.in/'], ['Indian Bank', 'https://www.indianbank.in/'], ['IDFC FIRST Bank', 'https://www.idfcfirstbank.com/'],
  ['IndusInd Bank', 'https://www.indusind.com/'], ['Yes Bank', 'https://www.yesbank.in/'], ['Federal Bank', 'https://www.federalbank.co.in/'], ['IDBI Bank', 'https://www.idbibank.in/']
];

const MULTI = new Set(['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in', 'bank.in', 'fin.in', 'firm.in', 'gen.in', 'ind.in',
  'co.jp', 'com.br', 'com.cn', 'co.nz', 'co.za', 'com.sg', 'com.mx', 'co.kr', 'com.tr', 'com.hk', 'github.io', 'blogspot.com', 'web.app', 'firebaseapp.com', 'pages.dev',
  'netlify.app', 'vercel.app', 'herokuapp.com', 'glitch.me', 'weebly.com', 'wixsite.com', '000webhostapp.com', 'ngrok.io', 'ngrok-free.app', 'repl.co', 'azurewebsites.net', 'workers.dev']);
function siteOf(host) {
  host = String(host || '').toLowerCase().replace(/\.$/, '');
  const p = host.split('.');
  if (p.length <= 2 || /^\d+$/.test(p[p.length - 1])) return host;
  const last2 = p.slice(-2).join('.');
  return MULTI.has(last2) ? p.slice(-3).join('.') : last2;
}
const suffixIn = (host, list) => list.some(d => host === d || host.endsWith('.' + d));

function classify(host) {
  host = String(host || '').toLowerCase();
  if (host.endsWith('.sbi') || host === 'sbi') return { kind: 'bank', name: 'State Bank of India', why: '.sbi brand domain owned by SBI' };
  if (host.endsWith('.bank.in')) return { kind: 'bank', name: prettyBankIn(host), why: 'RBI-restricted .bank.in domain' };
  for (const [d, name] of Object.entries(VERIFIED_BANKS)) if (host === d || host.endsWith('.' + d)) return { kind: 'bank', name, why: 'Official bank domain' };
  if (suffixIn(host, RELATED_OFFICIAL)) return { kind: 'related' };
  if (suffixIn(host, PAYMENT_PARTNERS)) return { kind: 'payment' };
  return { kind: 'other' };
}
function prettyBankIn(host) {
  const label = siteOf(host).split('.')[0];
  const known = { sbi: 'State Bank of India', hdfc: 'HDFC Bank', icici: 'ICICI Bank', axis: 'Axis Bank', kotak: 'Kotak Mahindra Bank', pnb: 'Punjab National Bank', bankofbaroda: 'Bank of Baroda', rbl: 'RBL Bank', canarabank: 'Canara Bank', yes: 'Yes Bank', idfcfirst: 'IDFC FIRST Bank' };
  return known[label] || (label.toUpperCase() + ' (verified .bank.in)');
}

// Returns null if fine, otherwise { level: 'phishing'|'lookalike'|'homograph', reason }
function lookalike(host) {
  host = String(host || '').toLowerCase();
  const c = classify(host);
  if (c.kind !== 'other') return null;
  const site = siteOf(host);
  if (/(^|\.)xn--/.test(site)) return { level: 'homograph', reason: 'This address uses look-alike international characters that can imitate a real website.' };
  const flat = host.replace(/\.(com|in|net|org|co|info|xyz|top|online|site|live|app|io)$/g, '');
  const segs = flat.split(/[.\-_]+/);
  const joined = flat.replace(/[.\-_]/g, '');
  const hitToken = BRAND_TOKENS.find(t => joined.includes(t));
  const hitExact = segs.find(s => EXACT_TOKENS.has(s));
  if (hitToken || hitExact) {
    return { level: 'lookalike', reason: `This address contains "${hitToken || hitExact}" but it is NOT an official bank or payment website. Fake banking sites use names like this to steal passwords and OTPs.` };
  }
  return null;
}

// ---------------- Threat feeds ----------------
const FEEDS = [
  { id: 'urlhaus', url: 'https://urlhaus.abuse.ch/downloads/hostfile/', type: 'hosts' },
  { id: 'phishingarmy', url: 'https://phishing.army/download/phishing_army_blocklist.txt', type: 'domains' },
  { id: 'openphish', url: 'https://openphish.com/feed.txt', type: 'urls' }
];
const intel = { hosts: new Set(), urls: new Set(), updated: 0, counts: {}, file: null, fetcher: null, timer: null };

function parseFeed(type, text) {
  const out = [];
  for (let line of String(text).split(/\r?\n/)) {
    line = line.trim();
    if (!line || line.startsWith('#') || line.startsWith('!')) continue;
    if (type === 'hosts') { const p = line.split(/\s+/); const h = (p[1] || p[0]).toLowerCase(); if (h && h !== 'localhost' && h.includes('.') && h !== '127.0.0.1' && h !== '0.0.0.0') out.push(h); }
    else if (type === 'domains') out.push(line.toLowerCase());
    else if (type === 'urls') { if (/^https?:\/\//i.test(line)) out.push(normUrl(line)); }
  }
  return out;
}
function normUrl(u) { try { const x = new URL(u); return (x.host + x.pathname).toLowerCase().replace(/\/+$/, ''); } catch { return ''; } }
// Never let a feed take down a whole shared platform
const NEVER_BLOCK = ['google.com', 'googleusercontent.com', 'github.com', 'github.io', 'microsoft.com', 'live.com', 'office.com', 'sharepoint.com', 'dropbox.com',
  'amazonaws.com', 'cloudfront.net', 'azurewebsites.net', 'blogspot.com', 'wordpress.com', 'wix.com', 'weebly.com', 'facebook.com', 'instagram.com', 'apple.com',
  'icloud.com', 'yahoo.com', 'onedrive.live.com', 'docs.google.com', 'sites.google.com', 'forms.gle', 'bit.ly', 'pages.dev', 'workers.dev', 'vercel.app', 'netlify.app', 'firebaseapp.com', 'web.app'];

function loadIntel(file) {
  intel.file = file;
  try {
    const j = JSON.parse(fs.readFileSync(file, 'utf8'));
    intel.hosts = new Set(j.hosts || []); intel.urls = new Set(j.urls || []); intel.updated = j.updated || 0; intel.counts = j.counts || {};
  } catch { }
}
async function refreshIntel(fetcher) {
  intel.fetcher = fetcher || intel.fetcher;
  const hosts = new Set(); const urls = new Set(); const counts = {};
  let okAny = false;
  for (const f of FEEDS) {
    try {
      const r = await intel.fetcher(f.url);
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const items = parseFeed(f.type, await r.text());
      counts[f.id] = items.length; okAny = true;
      for (const it of items) (f.type === 'urls' ? urls : hosts).add(it);
    } catch (e) { counts[f.id] = intel.counts[f.id] ? intel.counts[f.id] + ' (cached)' : 'unavailable'; }
  }
  if (!okAny) return false;
  for (const h of [...hosts]) if (suffixIn(h, NEVER_BLOCK) || classify(h).kind !== 'other') hosts.delete(h);
  // keep old entries from feeds that failed this round
  if (Object.values(counts).some(v => typeof v === 'string')) { for (const h of intel.hosts) hosts.add(h); for (const u of intel.urls) urls.add(u); }
  intel.hosts = hosts; intel.urls = urls; intel.updated = Date.now(); intel.counts = counts;
  try { fs.writeFileSync(intel.file, JSON.stringify({ updated: intel.updated, counts, hosts: [...hosts], urls: [...urls] })); } catch { }
  return true;
}
function scheduleIntel(fetcher) {
  const due = Date.now() - intel.updated > 6 * 3600e3;
  if (due) setTimeout(() => refreshIntel(fetcher).catch(() => {}), 4000);
  else intel.fetcher = fetcher;
  clearInterval(intel.timer);
  intel.timer = setInterval(() => refreshIntel(fetcher).catch(() => {}), 6 * 3600e3);
}
function feedHit(url) {
  let u; try { u = new URL(url); } catch { return null; }
  const host = u.hostname.toLowerCase();
  let h = host;
  while (h && h.includes('.')) { if (intel.hosts.has(h)) return 'This site is on public malware/phishing blocklists (URLhaus, Phishing Army).'; h = h.slice(h.indexOf('.') + 1); }
  const n = normUrl(url);
  if (n && (intel.urls.has(n) || intel.urls.has(n.replace(/\/[^/]*$/, '')))) return 'This page is a reported phishing page (OpenPhish).';
  return null;
}

// ---------------- Google Safe Browsing (optional, user's own key) ----------------
const sbCache = new Map();
async function safeBrowsing(url, key, fetcher, version) {
  if (!key) return null;
  const k = url.split('#')[0];
  const c = sbCache.get(k);
  if (c && Date.now() - c.t < 30 * 60e3) return c.v;
  const body = {
    client: { clientId: 'harvin-browser', clientVersion: version || '1' },
    threatInfo: { threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'], platformTypes: ['ANY_PLATFORM'], threatEntryTypes: ['URL'], threatEntries: [{ url: k }] }
  };
  const ctl = new AbortController(); const to = setTimeout(() => ctl.abort(), 2500);
  try {
    const r = await fetcher('https://safebrowsing.googleapis.com/v4/threatMatches:find?key=' + encodeURIComponent(key), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), signal: ctl.signal });
    const j = await r.json();
    const m = j && j.matches && j.matches[0];
    const v = m ? `Google Safe Browsing reports this site as ${String(m.threatType).replace(/_/g, ' ').toLowerCase()}.` : null;
    sbCache.set(k, { t: Date.now(), v });
    return v;
  } catch { return null; } finally { clearTimeout(to); }
}

module.exports = { classify, lookalike, siteOf, loadIntel, refreshIntel, scheduleIntel, feedHit, safeBrowsing, intel, BANK_LAUNCHER, parseFeed };
