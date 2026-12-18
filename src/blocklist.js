'use strict';
// Built-in tracker / ad / malvertising domain list. Subdomains are matched too.
const DOMAINS = `
doubleclick.net googlesyndication.com googleadservices.com google-analytics.com googletagmanager.com
googletagservices.com adservice.google.com pagead2.googlesyndication.com analytics.google.com
app-measurement.com firebaseinstallations.googleapis.com imasdk.googleapis.com
connect.facebook.net pixel.facebook.com an.facebook.com ads-twitter.com analytics.twitter.com
static.ads-twitter.com ads.linkedin.com px.ads.linkedin.com snap.licdn.com analytics.tiktok.com
ads.tiktok.com business-api.tiktok.com ct.pinterest.com analytics.pinterest.com sc-static.net tr.snapchat.com
bat.bing.com clarity.ms c.clarity.ms adnxs.com adsrvr.org amazon-adsystem.com aax.amazon-adsystem.com
criteo.com criteo.net taboola.com outbrain.com outbrainimg.com scorecardresearch.com quantserve.com
quantcount.com hotjar.com hotjar.io mouseflow.com fullstory.com crazyegg.com luckyorange.com
mixpanel.com segment.io segment.com cdn.segment.com amplitude.com api.amplitude.com heapanalytics.com
newrelic.com nr-data.net bugsnag.com optimizely.com chartbeat.com chartbeat.net parsely.com
moatads.com doubleverify.com adsafeprotected.com rubiconproject.com pubmatic.com openx.net
casalemedia.com indexww.com smartadserver.com yieldmo.com sharethrough.com teads.tv 3lift.com
media.net contextweb.com bidswitch.net sovrn.com lijit.com gumgum.com spotxchange.com spotx.tv
zemanta.com mgid.com revcontent.com adform.net serving-sys.com sizmek.com mathtag.com bluekai.com
krxd.net demdex.net omtrdc.net everesttech.net exelator.com eyeota.net rlcdn.com tapad.com
agkn.com adition.com mc.yandex.ru adfox.ru ads.yahoo.com analytics.yahoo.com
gemini.yahoo.com advertising.com 2mdn.net adcolony.com applovin.com unityads.unity3d.com
branch.io app.link adjust.com appsflyer.com kochava.com onesignal.com pushwoosh.com
zedo.com popads.net popcash.net propellerads.com adcash.com exoclick.com juicyads.com
trafficjunky.net hilltopads.net clickadu.com adsterra.com onclickads.net onclkds.com
stats.wp.com pixel.wp.com statcounter.com histats.com addthis.com sharethis.com
evidon.com kissmetrics.com woopra.com
inspectlet.com smartlook.com logrocket.com sentry-cdn.com
`.split(/\s+/).filter(Boolean).map(d => d.split('/')[0].toLowerCase());
const SET = new Set(DOMAINS);
function isTracker(host) {
  host = String(host || '').toLowerCase();
  let h = host;
  while (h) {
    if (SET.has(h)) return true;
    const i = h.indexOf('.');
    if (i < 0) break;
    h = h.slice(i + 1);
  }
  return false;
}
module.exports = { isTracker, count: SET.size };
