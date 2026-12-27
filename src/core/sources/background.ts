import type { Answer, Ioc, Source } from '../types.ts';
import { count, day, facts, getJson, known, list, malware } from './http.ts';

const NONE: Answer = { status: 'No record', summary: 'Nothing known' };
const enc = encodeURIComponent;
const info = (a: Omit<Answer, 'status'>): Answer => ({ status: 'Info', ...a });

export function readOtx(ioc: Ioc, b: any): Answer {
  const p = (b?.pulse_info?.pulses ?? []) as any[];
  const n = Number(b?.pulse_info?.count ?? p.length);
  if (!n) return { ...NONE, summary: 'In no reports', raw: b };
  return info({
    summary: `In ${count(n, 'report')}`, note: 'Anyone can write a report there, so this is a lead and not a verdict.', malware: malware(p.flatMap((x) => (x.malware_families ?? []).map((m: any) => m.display_name ?? m))),
    facts: facts(['Reports', list(p.map((x) => x.name), 3)], ['Malware', list(p.flatMap((x) => (x.malware_families ?? []).map((m: any) => m.display_name ?? m)))], ['Groups', list(p.map((x) => x.adversary))], ['Network owner', b.asn], ['Country', b.country_name]),
    link: `https://otx.alienvault.com/indicator/${otxType(ioc)}/${enc(ioc.value)}`, raw: { ...b, pulse_info: { count: n, pulses: p.slice(0, 10) } },
  });
}
const otxType = ({ type, value }: Ioc) => type === 'Domain' ? (value.split('.').length > 2 ? 'hostname' : 'domain') : type === 'URL' ? 'url' : type === 'CVE' ? 'cve' : /^IP/.test(type) ? type : 'file';
export const otx: Source = {
  id: 'otx', web: true, name: 'AlienVault OTX', key: 'otx', judges: false, freshHours: 24, types: ['IPv4', 'IPv6', 'Domain', 'URL', 'MD5', 'SHA-1', 'SHA-256', 'CVE'],
  ask: async (ioc, key, http) => readOtx(ioc, await getJson(http, `https://otx.alienvault.com/api/v1/indicators/${otxType(ioc)}/${enc(ioc.value)}/general`, { headers: { 'X-OTX-API-KEY': key } })),
};

export function readUrlscan(ioc: Ioc, b: any): Answer {
  const r = (b?.results ?? []) as any[];
  if (!r.length) return { ...NONE, summary: 'Never scanned', raw: b };
  const p = r[0].page ?? {};
  return info({
    summary: `${count(Number(b.total ?? r.length), 'past scan')}`,
    facts: facts(['Latest', day(r[0].task?.time)], ['Page title', p.title], ['Address', p.ip], ['Network owner', p.asnname], ['Server', p.server], ['Country', p.country]),
    link: /^[\w-]+$/.test(r[0]._id ?? '') ? `https://urlscan.io/result/${r[0]._id}/` : undefined,
    related: [...known('Address of the page', r.map((x) => x.page?.ip)), ...known('Page on it', ioc.type === 'URL' ? [] : r.map((x) => x.page?.url))], raw: b,
  });
}
const quoted = (s: string) => '"' + s.replace(/[\\"]/g, '\\$&') + '"';
export const urlscan: Source = {
  id: 'urlscan', name: 'urlscan.io', key: 'urlscan', judges: false, freshHours: 24, types: ['IPv4', 'IPv6', 'Domain', 'URL'],
  // searches past scans only, and never starts a new one
  ask: async (ioc, key, http) => readUrlscan(ioc, await getJson(http, 'https://urlscan.io/api/v1/search/?size=20&q=' + enc(`page.${ioc.type === 'URL' ? 'url' : ioc.type === 'Domain' ? 'domain' : 'ip'}:${quoted(ioc.value)}`), { headers: { 'API-Key': key } })),
};

export function readInternetDb(ioc: Ioc, b: any): Answer {
  if (!b?.ip) return { ...NONE, summary: 'No open ports seen', raw: b };
  const v = (b.vulns ?? []) as string[];
  return info({
    summary: (b.ports ?? []).length ? `Open ports ${list(b.ports.map(String), 6)}` : 'No open ports seen',
    note: v.length ? `${count(v.length, 'possible weakness', 'possible weaknesses')}, guessed from software versions.` : undefined,
    facts: facts(['Names', list(b.hostnames ?? [])], ['Tags', list(b.tags ?? [])], ['Weaknesses', list(v)]),
    link: 'https://www.shodan.io/host/' + enc(ioc.value), related: [...known('Name of the address', b.hostnames), ...known('Possible weakness', v)], raw: b,
  });
}
export const internetdb: Source = {
  id: 'internetdb', web: true, name: 'Shodan InternetDB', judges: false, freshHours: 72, perMinute: 60, types: ['IPv4', 'IPv6'],
  ask: async (ioc, _, http) => readInternetDb(ioc, await getJson(http, 'https://internetdb.shodan.io/' + enc(ioc.value))),
};

export function readCensys(ioc: Ioc, b: any): Answer {
  const r = b?.result?.resource;
  if (!r) return { ...NONE, raw: b };
  if (ioc.type === 'Certificate') return info({
    summary: r.parsed?.subject_dn || list(r.names ?? [], 2) || 'Known certificate',
    facts: facts(['Names', list(r.names ?? [])], ['Issued by', r.parsed?.issuer_dn], ['Valid from', day(r.parsed?.validity_period?.not_before)], ['Valid to', day(r.parsed?.validity_period?.not_after)], ['Revoked', r.revoked ? 'Yes' : '']),
    link: 'https://platform.censys.io/certificates/' + enc(ioc.value), related: known('Name on the certificate', (r.names ?? []).map((n: string) => n.replace(/^\*\./, ''))), raw: b,
  });
  const s = (r.services ?? []) as any[];
  return info({
    summary: count(Number(r.service_count ?? s.length), 'open service'),
    facts: facts(['Services', list(s.map((x) => `${x.port} ${x.protocol ?? ''}`.trim()))], ['Network owner', r.autonomous_system?.name], ['Country', r.location?.country], ['Labels', list((r.labels ?? []).map((l: any) => l.value))]),
    link: 'https://platform.censys.io/hosts/' + enc(ioc.value), related: [...known('Name of the address', r.dns?.names), ...known('Certificate it shows', s.map((x) => x.cert?.fingerprint_sha256 && 'cert:' + x.cert.fingerprint_sha256))], raw: b,
  });
}
export const censys: Source = {
  id: 'censys', name: 'Censys', key: 'censys', judges: false, freshHours: 72, types: ['IPv4', 'IPv6', 'Certificate'],
  ask: async (ioc, key, http) => readCensys(ioc, await getJson(http, `https://api.platform.censys.io/v3/global/asset/${ioc.type === 'Certificate' ? 'certificate' : 'host'}/${enc(ioc.value)}`, { headers: { Authorization: 'Bearer ' + key, Accept: 'application/json' } })),
};

export function readIpinfo(_: Ioc, b: any): Answer {
  if (!b?.asn && !b?.country) return { ...NONE, raw: b };
  return info({ summary: [b.as_name, b.country].filter(Boolean).join(', '), facts: facts(['Network', b.asn], ['Owner site', b.as_domain], ['Continent', b.continent]), related: known('Its network', [b.asn]), raw: b });
}
export const ipinfo: Source = {
  id: 'ipinfo', web: true, name: 'IPinfo Lite', key: 'ipinfo', judges: false, freshHours: 168, types: ['IPv4', 'IPv6'],
  ask: async (ioc, key, http) => readIpinfo(ioc, await getJson(http, 'https://api.ipinfo.io/lite/' + enc(ioc.value), { headers: { Authorization: 'Bearer ' + key } })),
};

export function readRipe(ioc: Ioc, b: any): Answer {
  const d = b?.data;
  if (ioc.type === 'ASN') {
    if (!d?.holder) return { ...NONE, raw: b };
    return info({ summary: d.holder, note: d.announced === false ? 'Not in use on the internet right now.' : undefined, facts: facts(['Range', d.block?.desc]), link: 'https://stat.ripe.net/' + ioc.value, raw: b });
  }
  const as = (d?.asns ?? []) as any[];
  if (!d || d.announced === false || !as.length) return { ...NONE, summary: 'Not in use on the internet', raw: b };
  return info({ summary: as.map((a) => (a.holder ? `${a.holder} (AS${a.asn})` : 'AS' + (a.asn ?? a))).join(', '), facts: facts(['Range', d.resource]), link: 'https://stat.ripe.net/' + enc(ioc.value), related: [...known('Its network', as.map((a) => 'AS' + (a.asn ?? a))), ...known('Its range', d.resource?.includes('/') && d.resource !== ioc.value ? [d.resource] : [])], raw: b });
}
export const ripestat: Source = {
  id: 'ripestat', web: true, name: 'RIPEstat', judges: false, freshHours: 72, perMinute: 60, types: ['IPv4', 'IPv6', 'IP range', 'ASN'],
  ask: async (ioc, _, http) => readRipe(ioc, await getJson(http, `https://stat.ripe.net/data/${ioc.type === 'ASN' ? 'as' : 'prefix'}-overview/data.json?sourceapp=gnosis&resource=${enc(ioc.value)}`)),
};

const named = (e: any): string => e?.vcardArray?.[1]?.find((x: any) => x[0] === 'fn')?.[3] ?? '';
export function readRdap(ioc: Ioc, b: any): Answer {
  if (!b?.objectClassName) return { ...NONE, summary: 'No registration found', raw: b };
  const when = (a: string) => day(b.events?.find((e: any) => e.eventAction === a)?.eventDate);
  const who = (role: string) => named((b.entities ?? []).find((e: any) => e.roles?.includes(role)));
  const since = when('registration');
  return info({
    summary: since ? `Registered ${since}` : b.name || 'Registered',
    facts: facts(['Registered name', b.ldhName && b.ldhName.toLowerCase() !== ioc.value ? b.ldhName.toLowerCase() : ''], ['Registrar', who('registrar')], ['Owner', who('registrant')], ['Expires', when('expiration')], ['Changed', when('last changed')], ['Name', ioc.type === 'ASN' ? b.name : ''], ['Status', list(b.status ?? [])], ['Name servers', list((b.nameservers ?? []).map((n: any) => String(n.ldhName).toLowerCase()))]), raw: b,
  });
}
export const rdap: Source = {
  id: 'rdap', web: true, name: 'Registration (RDAP)', judges: false, freshHours: 72, perMinute: 30, types: ['Domain', 'ASN'],
  async ask(ioc, _, http) {
    // rdap.org sends each question on to the registry that holds the answer
    const get = (p: string) => getJson(http, 'https://rdap.org/' + p, { redirect: 'follow', headers: { Accept: 'application/rdap+json' } });
    if (ioc.type === 'ASN') return readRdap(ioc, await get('autnum/' + ioc.value.slice(2)));
    // only the registered part has a record, so www.shop.example.co.uk is shortened until one answers
    let p = ioc.value.split('.');
    if (p.length > 4) p = p.slice(-4);
    for (; p.length > 1; p = p.slice(1)) {
      // some registries call a longer name a bad request instead of saying that they do not have it
      const b = await get('domain/' + enc(p.join('.'))).catch((e) => { if (p.length > 2 && /^Refused/.test(e.message)) return null; throw e; });
      if (b) return readRdap(ioc, b);
    }
    return readRdap(ioc, null);
  },
};

export function readHashlookup(_: Ioc, b: any): Answer {
  if (!b || b.message || !(b['MD5'] || b['SHA-1'] || b['SHA-256'])) return { ...NONE, summary: 'Not a known published file', raw: b };
  const bad = b.KnownMalicious;
  return info({
    summary: bad ? 'Published file, also reported as malicious' : 'Known published file', note: 'Known means that it was published somewhere, such as in an operating system. It does not mean safe.',
    facts: facts(['Name', b.FileName], ['Reported by', bad], ['Product', b.ProductCode?.ProductName ?? b.PackageName], ['Maker', b.ProductCode?.MfgCode ?? b.PackageMaintainer], ['From', b.db ?? b.source]), related: known('Same file', [b['SHA-256'], b['SHA-1'], b['MD5']]), raw: b,
  });
}
export const hashlookup: Source = {
  id: 'hashlookup', name: 'CIRCL hashlookup', judges: false, freshHours: 168, perMinute: 60, types: ['MD5', 'SHA-1', 'SHA-256'],
  ask: async (ioc, _, http) => readHashlookup(ioc, await getJson(http, `https://hashlookup.circl.lu/lookup/${ioc.type.replace('-', '').toLowerCase()}/${ioc.value.toUpperCase()}`)),
};

export function readHibp(_: Ioc, b: any): Answer {
  const r = (Array.isArray(b) ? b : []) as any[];
  if (!r.length) return { ...NONE, summary: 'In no known breach' };
  return info({
    summary: `In ${count(r.length, 'known breach', 'known breaches')}`, note: 'Someone else may be using this address. A breach says nothing about its owner.',
    facts: facts(['Breaches', list(r.map((x) => x.Title ?? x.Name), 8)], ['Latest', day(r.map((x) => String(x.BreachDate ?? '')).sort().at(-1))], ['Leaked', list(r.flatMap((x) => x.DataClasses ?? []), 8)]), raw: b,
  });
}
export const hibp: Source = {
  id: 'hibp', name: 'Have I Been Pwned', key: 'hibp', judges: false, freshHours: 24, types: ['Email'],
  ask: async (ioc, key, http) => readHibp(ioc, await getJson(http, `https://haveibeenpwned.com/api/v3/breachedaccount/${enc(ioc.value)}?truncateResponse=false`, { headers: { 'hibp-api-key': key } })),
};

export function readYaraify(_: Ioc, b: any): Answer {
  if (/key|auth/i.test(b?.query_status ?? '')) return { status: 'No answer', summary: 'The API key was refused' };
  if (b?.query_status !== 'ok') return { ...NONE, summary: 'No match', raw: b };
  const files = (Array.isArray(b.data) ? b.data : []) as any[];
  const rules = [...new Set(((b.data?.tasks ?? []) as any[]).flatMap((t) => [...(t.static_results ?? []), ...(t.unpacker_results ?? [])].map((r: any) => r.rule_name)).filter(Boolean))] as string[];
  const m = b.data?.metadata ?? {};
  if (files.length) return info({ summary: `Shared by ${count(files.length, 'file')}`, facts: facts(['File type', list(files.map((f) => f.file_type ?? f.mime_type ?? f.file_type_mime))], ['First seen', day(files.map((f) => String(f.first_seen ?? '')).filter(Boolean).sort()[0])]), related: known('File that shares it', files.map((f) => f.sha256_hash)), raw: b });
  if (!rules.length && !m.sha256_hash) return { ...NONE, summary: 'No match', raw: b };
  return info({ summary: rules.length ? `Matches ${count(rules.length, 'rule')}` : 'Known file, matches no rule', facts: facts(['Rules', list(rules, 8)], ['First seen', day(m.first_seen)], ['File type', m.file_type_mime]), related: known('Same file', [m.sha256_hash]), raw: b });
}
export const yaraify: Source = {
  id: 'yaraify', name: 'YARAify', key: 'abusech', judges: false, freshHours: 24, types: ['MD5', 'SHA-1', 'SHA-256', 'imphash', 'TLSH'],
  ask: async (ioc, key, http) => readYaraify(ioc, await getJson(http, 'https://yaraify-api.abuse.ch/api/v1/', { method: 'POST', headers: { 'Auth-Key': key, 'Content-Type': 'application/json' }, body: JSON.stringify({ query: ioc.type === 'imphash' ? 'get_imphash' : ioc.type === 'TLSH' ? 'get_tlsh' : 'lookup_hash', search_term: ioc.value, ...(/^(imphash|TLSH)$/.test(ioc.type) ? { result_max: 25 } : {}) }) })),
};
