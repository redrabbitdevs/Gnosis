import { SourceError, type Answer, type Ioc, type Source } from '../types.ts';
import { hostOf } from '../net.ts';
import { count, day, facts, getJson, malware, when } from './http.ts';

const NONE: Answer = { status: 'No record', summary: 'Nothing reported' };
/** abuse.ch says what happened in the body, not in the HTTP status. True means there is something to read. */
function found(body: any): boolean {
  const s = String(body?.query_status ?? '');
  if (s === 'ok') return true;
  if (!body || /^no_results?$|not_found$/.test(s)) return false;
  if (/key|auth/i.test(s)) throw new SourceError('key', 'The API key was refused');
  throw new SourceError('down', 'Refused the request');
}
const form = (key: string, data: Record<string, string>): RequestInit => ({ method: 'POST', headers: { 'Auth-Key': key }, body: new URLSearchParams(data) });
const own = (url: unknown, site: string) => (typeof url === 'string' && url.startsWith(site) ? url : undefined);

export function readThreatFox(ioc: Ioc, body: any): Answer {
  if (!found(body)) return { ...NONE, raw: body };
  // searching an address also matches text around it, and addresses are listed with a port, so compare exactly
  const want = ioc.value.toLowerCase();
  const hits = (Array.isArray(body.data) ? body.data : []).filter((x: any) => {
    const got = String(x.ioc ?? '').toLowerCase();
    return got === want || (ioc.type === 'IPv4' && got.replace(/:\d+$/, '') === want);
  });
  const x = hits[0];
  if (!x) return { ...NONE, raw: body };
  return {
    status: 'Flagged', strong: true,
    summary: x.malware_printable && !/^unknown/i.test(x.malware_printable) ? x.malware_printable : x.threat_type_desc || 'Listed',
    note: x.threat_type_desc, malware: malware(x.malware_printable), seen: when(x.last_seen) ?? when(x.first_seen),
    facts: facts(['Listed as', x.ioc !== ioc.value ? x.ioc : ''], ['Confidence', x.confidence_level != null ? x.confidence_level + '%' : ''], ['First seen', day(x.first_seen)], ['Last seen', day(x.last_seen)], ['Entries', hits.length > 1 ? hits.length : '']),
    link: x.id ? 'https://threatfox.abuse.ch/ioc/' + encodeURIComponent(x.id) + '/' : undefined,
    raw: body,
  };
}

export function readUrlhaus(ioc: Ioc, body: any): Answer {
  if (!found(body)) return { ...NONE, raw: body };
  const link = own(body.urlhaus_reference, 'https://urlhaus.abuse.ch/');
  if (ioc.type === 'URL') {
    return {
      status: 'Flagged', strong: true,
      summary: body.threat === 'malware_download' ? 'Malware download' : body.threat || 'Listed',
      note: body.url_status === 'online' ? 'Still online at the last check.' : body.url_status === 'offline' ? 'Offline at the last check.' : undefined,
      seen: when(body.last_online) ?? when(body.date_added), facts: facts(['Listed', day(body.date_added)], ['Tags', (body.tags ?? []).join(', ')]), link, raw: body,
    };
  }
  if (ioc.type === 'Domain' || ioc.type === 'IPv4') {
    const urls = (body.urls ?? []) as any[];
    const n = Number(body.url_count ?? urls.length);
    if (!n) return { ...NONE, raw: body };
    // large file hosts are listed too, so a bad link on a host is not proof against the host
    return {
      status: 'Flagged', summary: `${count(n, 'malware link')} on it`,
      note: `${count(urls.filter((u) => u.url_status === 'online').length, 'link')} still online at the last check. Shared hosts can be listed because of one customer.`,
      facts: facts(['First listed', day(body.firstseen)]), link, raw: body,
    };
  }
  return {
    status: 'Flagged', strong: true, summary: body.signature || 'Malware sample', malware: malware(body.signature), seen: when(body.lastseen) ?? when(body.firstseen),
    facts: facts(['File type', body.file_type], ['First seen', day(body.firstseen)], ['Links', body.url_count]), raw: body,
  };
}

export function readBazaar(_: Ioc, body: any): Answer {
  if (!found(body) || !body.data?.[0]) return { ...NONE, raw: body };
  const x = body.data[0];
  return {
    status: 'Flagged', strong: true, summary: x.signature || 'Malware sample', malware: malware(x.signature), seen: when(x.last_seen) ?? when(x.first_seen),
    facts: facts(['Name', x.file_name], ['File type', x.file_type], ['First seen', day(x.first_seen)], ['Tags', (x.tags ?? []).join(', ')]),
    link: x.sha256_hash ? 'https://bazaar.abuse.ch/sample/' + encodeURIComponent(x.sha256_hash) + '/' : undefined, raw: body,
  };
}

const shared = { key: 'abusech', judges: true, family: 'abuse.ch', freshHours: 6 } as const;
export const threatfox: Source = {
  ...shared, id: 'threatfox', name: 'ThreatFox', types: ['IPv4', 'Domain', 'URL', 'MD5', 'SHA-1', 'SHA-256'],
  ask: async (ioc, key, http) => readThreatFox(ioc, await getJson(http, 'https://threatfox-api.abuse.ch/api/v1/', {
    method: 'POST', headers: { 'Auth-Key': key, 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: 'search_ioc', search_term: ioc.value, exact_match: ioc.type !== 'IPv4' }),
  })),
};
export const urlhaus: Source = {
  ...shared, id: 'urlhaus', name: 'URLhaus', types: ['IPv4', 'Domain', 'URL', 'MD5', 'SHA-256'],
  ask: async (ioc, key, http) => {
    const [where, data]: [string, Record<string, string>] = ioc.type === 'URL' ? ['url', { url: ioc.value }]
      : ioc.type === 'MD5' ? ['payload', { md5_hash: ioc.value }] : ioc.type === 'SHA-256' ? ['payload', { sha256_hash: ioc.value }]
      : ['host', { host: hostOf(ioc.value) }];
    return readUrlhaus(ioc, await getJson(http, `https://urlhaus-api.abuse.ch/v1/${where}/`, form(key, data)));
  },
};
export const bazaar: Source = {
  ...shared, id: 'malwarebazaar', name: 'MalwareBazaar', types: ['MD5', 'SHA-1', 'SHA-256'],
  ask: async (ioc, key, http) => readBazaar(ioc, await getJson(http, 'https://mb-api.abuse.ch/api/v1/', form(key, { query: 'get_info', hash: ioc.value }))),
};
