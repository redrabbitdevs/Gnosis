// ==UserScript==
// @name         Gnosis
// @namespace    https://redrabbitdevs.github.io/Gnosis/
// @version      1.0.0
// @description  Lets the Gnosis website ask the sources that refuse websites, such as VirusTotal
// @match        https://redrabbitdevs.github.io/Gnosis/*
// @downloadURL  https://redrabbitdevs.github.io/Gnosis/gnosis.user.js
// @updateURL    https://redrabbitdevs.github.io/Gnosis/gnosis.user.js
// @run-at       document-start
// @inject-into  content
// @sandbox      DOM
// @noframes
// @grant        GM_xmlhttpRequest
// @connect      www.virustotal.com
// @connect      abuse.ch
// @connect      api.abuseipdb.com
// @connect      api.vulncheck.com
// @connect      opentip.kaspersky.com
// @connect      api.metadefender.com
// @connect      www.hybrid-analysis.com
// @connect      tria.ge
// @connect      api.greynoise.io
// @connect      pulsedive.com
// @connect      api.chainabuse.com
// @connect      cti.api.crowdsec.net
// @connect      api.platform.censys.io
// @connect      urlscan.io
// @connect      hashlookup.circl.lu
// @connect      haveibeenpwned.com
// ==/UserScript==

(() => {
  'use strict';
  // The only addresses it asks. All of them look something up. None takes a file or a link for scanning
  const READ = [
    'https://www.virustotal.com/api/v3/', 'https://api.abuseipdb.com/api/v2/', 'https://api.vulncheck.com/v3/index/', 'https://opentip.kaspersky.com/api/v1/search/',
    'https://api.metadefender.com/v4/', 'https://www.hybrid-analysis.com/api/v2/', 'https://tria.ge/api/v0/', 'https://api.greynoise.io/v3/ip/', 'https://pulsedive.com/api/info.php?',
    'https://api.chainabuse.com/v0/reports?', 'https://cti.api.crowdsec.net/v2/smoke/', 'https://api.platform.censys.io/v3/global/asset/', 'https://urlscan.io/api/v1/search/',
    'https://hashlookup.circl.lu/lookup/', 'https://haveibeenpwned.com/api/v3/breachedaccount/',
  ];
  // abuse.ch takes its questions as a form
  const POST = ['https://threatfox-api.abuse.ch/api/v1/', 'https://urlhaus-api.abuse.ch/v1/', 'https://mb-api.abuse.ch/api/v1/', 'https://yaraify-api.abuse.ch/api/v1/'];
  const allowed = (method, url) => {
    let at;
    try { at = new URL(url).href; } catch { return false; }
    return (method === 'GET' ? READ : method === 'POST' ? POST : []).some((a) => at.startsWith(a));
  };
  const say = (data) => window.postMessage({ gnosis: 'script', ...data }, location.origin);

  addEventListener('message', ({ data, origin }) => {
    if (origin !== location.origin || data?.gnosis !== 'page') return;
    if (data.hello) return say({ ready: 1 });
    const { n, method, url, headers, body } = data;
    if (!allowed(method, url)) return say({ n, error: 'Not one of the sources' });
    const failed = () => say({ n, error: 'Could not be reached' });
    try {
      GM_xmlhttpRequest({
        method, url, headers, data: body, timeout: 20000, responseType: 'text',
        // without your cookies, and never on to another address
        anonymous: true, redirect: 'error',
        onload: (r) => (r.finalUrl && !allowed(method, r.finalUrl) ? failed() : say({ n, status: r.status, headers: r.responseHeaders, text: r.responseText })),
        onerror: failed, onabort: failed, ontimeout: failed,
      });
    } catch { failed(); }
  });
  say({ ready: 1 });
})();
