import type { Answer, Ioc, Source } from '../types.ts';
import { count, day, facts, getJson, known, list, malware, when } from './http.ts';

const NONE: Answer = { status: 'No record', summary: 'Nothing reported' };
const enc = encodeURIComponent;
const HASHES = ['MD5', 'SHA-1', 'SHA-256'] as const;

/** A rating that is not in the documentation. Guessing could hide a threat, so it counts as no answer. */
const odd = (rating: string, raw: unknown): Answer => ({ status: 'No answer', summary: `Sent a rating Gnosis does not know: ${rating.slice(0, 30)}`, raw });
const ZONES: Record<string, Pick<Answer, 'status' | 'summary' | 'weak'>> = {
  Red: { status: 'Flagged', summary: 'Dangerous' }, Orange: { status: 'Flagged', summary: 'Not trusted' },
  Yellow: { status: 'Flagged', weak: true, summary: 'Adware or similar' }, Green: { status: 'Not flagged', summary: 'No threat found' },
};
/** A zone colour is Kaspersky's own verdict. Grey means it has too little to go on. */
export function readKaspersky(ioc: Ioc, b: any): Answer {
  const zone = String(b?.Zone ?? '');
  if (!zone || zone === 'Grey') return { ...NONE, summary: zone ? 'Not enough data' : NONE.summary, raw: b };
  if (!Object.hasOwn(ZONES, zone)) return odd(zone, b);
  const g = b.FileGeneralInfo ?? b.IpGeneralInfo ?? b.DomainGeneralInfo ?? b.UrlGeneralInfo ?? {};
  const w = b.DomainWhoIsInfo ?? b.UrlDomainWhoIs ?? {};
  return {
    ...ZONES[zone],
    facts: facts(['Detected as', list((b.DetectionsInfo ?? []).map((d: any) => d.DetectionName))], ['Categories', list((g.CategoriesWithZone ?? []).map((c: any) => c.Name ?? c))], ['File type', g.Type], ['Signed by', g.Signer], ['First seen', day(g.FirstSeen)], ['Seen', g.HitsCount && count(Number(g.HitsCount), 'time')], ['Country', g.CountryCode], ['Registered', day(w.Created)], ['Registrar', w.RegistrarName ?? w.Registrar]),
    link: 'https://opentip.kaspersky.com/' + enc(ioc.value) + '/results', raw: b,
  };
}
export const kaspersky: Source = {
  id: 'opentip', name: 'Kaspersky OpenTIP', key: 'opentip', judges: true, freshHours: 24, types: ['IPv4', 'Domain', 'URL', ...HASHES],
  ask: async (ioc, key, http) => readKaspersky(ioc, await getJson(http, `https://opentip.kaspersky.com/api/v1/search/${ioc.type === 'IPv4' ? 'ip' : ioc.type === 'Domain' ? 'domain' : ioc.type === 'URL' ? 'url' : 'hash'}?request=${enc(ioc.value)}`, { headers: { 'x-api-key': key } })),
};

const MD_FILE = 3; // of about 20 scanners
const MD_LIST = 2;
export function readMetaDefender(ioc: Ioc, b: any): Answer {
  const s = b?.scan_results;
  if (s) {
    const bad = Number(s.total_detected_avs ?? 0);
    return {
      status: bad >= MD_FILE ? 'Flagged' : 'Not flagged', summary: `${bad} of ${Number(s.total_avs ?? 0)} scanners`,
      facts: facts(['Name', b.file_info?.display_name], ['File type', b.file_info?.file_type_description], ['Threat', b.threat_name], ['Scanned', day(s.start_time)]),
      scanners: Object.entries<any>(s.scan_details ?? {}).map(([name, r]) => ({ name, kind: r.threat_found ? 'Malicious' as const : r.scan_result_i === 0 ? 'Clean' as const : 'No opinion' as const, result: String(r.threat_found || (r.scan_result_i === 0 ? 'Clean' : 'No opinion')) }))
        .sort((x, y) => +(y.kind === 'Malicious') - +(x.kind === 'Malicious') || x.name.localeCompare(y.name)),
      link: b.file_id ? undefined : 'https://metadefender.com/results/hash/' + enc(ioc.value), raw: b,
    };
  }
  const l = b?.lookup_results;
  if (!l) return { ...NONE, raw: b };
  const all = (l.sources ?? []) as any[];
  const bad = Number(l.detected_by ?? 0);
  return {
    status: bad >= MD_LIST ? 'Flagged' : 'Not flagged', summary: `${bad} of ${all.length} lists`,
    facts: facts(['Listed by', list(all.filter((x) => x.assessment && !/^(trustworthy|unrated)$/i.test(x.assessment)).map((x) => `${x.provider} (${x.assessment})`))], ['Country', b.geo_info?.country?.name]), raw: b,
  };
}
export const metadefender: Source = {
  id: 'metadefender', name: 'MetaDefender Cloud', key: 'metadefender', judges: true, freshHours: 24, types: ['IPv4', 'IPv6', 'Domain', 'URL', ...HASHES],
  ask: async (ioc, key, http) => readMetaDefender(ioc, await getJson(http, `https://api.metadefender.com/v4/${/^IP/.test(ioc.type) ? 'ip' : ioc.type === 'Domain' ? 'domain' : ioc.type === 'URL' ? 'url' : 'hash'}/${enc(ioc.value)}`, { headers: { apikey: key } })),
};

export function readPulsedive(_: Ioc, b: any): Answer {
  const risk = String(b?.risk ?? '');
  if (!risk || b.error) return { ...NONE, raw: b };
  if (/^(unknown|retired)$/.test(risk)) return { ...NONE, summary: risk === 'retired' ? 'Retired, no longer judged' : 'Known, but not judged', raw: b };
  if (!/^(none|low|medium|high|critical)$/.test(risk)) return odd(risk, b);
  return {
    status: /^(medium|high|critical)$/.test(risk) ? 'Flagged' : 'Not flagged', weak: risk === 'medium' || undefined, seen: when(b.stamp_seen), summary: risk === 'none' ? 'No risk found' : risk[0].toUpperCase() + risk.slice(1) + ' risk',
    facts: facts(['Threats', list((b.threats ?? []).map((t: any) => t.name))], ['Reasons', list((b.riskfactors ?? []).map((r: any) => r.description))], ['Last seen', day(b.stamp_seen)]),
    link: Number.isInteger(+b.iid) ? 'https://pulsedive.com/indicator/?iid=' + Number(b.iid) : undefined, raw: b,
  };
}
export const pulsedive: Source = {
  id: 'pulsedive', name: 'Pulsedive', key: 'pulsedive', judges: true, freshHours: 24, types: ['IPv4', 'IPv6', 'Domain', 'URL'],
  ask: async (ioc, key, http) => readPulsedive(ioc, await getJson(http, `https://pulsedive.com/api/info.php?indicator=${enc(ioc.value)}&key=${enc(key)}`)),
};

export function readGreyNoise(ioc: Ioc, b: any): Answer {
  const scan = b?.internet_scanner_intelligence;
  const biz = b?.business_service_intelligence;
  const link = 'https://viz.greynoise.io/ip/' + enc(ioc.value);
  if (scan?.found) {
    const c = String(scan.classification || 'unknown');
    return {
      status: c === 'malicious' || c === 'suspicious' ? 'Flagged' : 'Not flagged',
      seen: when(scan.last_seen), summary: ({ malicious: 'Malicious scanner', suspicious: 'Suspicious scanner', benign: 'Harmless scanner' } as Record<string, string>)[c] ?? 'Scans the internet, purpose unknown',
      facts: facts(['Who', scan.actor && scan.actor !== 'unknown' ? scan.actor : ''], ['Seen doing', list((scan.tags ?? []).map((t: any) => t.name))], ['Last seen', day(scan.last_seen)], ['Network owner', scan.metadata?.organization]), link, raw: b,
    };
  }
  if (biz?.found) return { status: 'Not flagged', summary: `Known service: ${biz.name}`, facts: facts(['Kind', biz.category], ['What it does', biz.description]), link, raw: b };
  return { ...NONE, summary: 'Not seen scanning', link, raw: b };
}
export const greynoise: Source = {
  id: 'greynoise', name: 'GreyNoise', key: 'greynoise', judges: true, freshHours: 24, types: ['IPv4'],
  ask: async (ioc, key, http) => readGreyNoise(ioc, await getJson(http, 'https://api.greynoise.io/v3/ip/' + enc(ioc.value), { headers: { key } })),
};

export function readCrowdSec(ioc: Ioc, b: any): Answer {
  const r = String(b?.reputation ?? '');
  const link = 'https://app.crowdsec.net/cti/' + enc(ioc.value);
  if (!r || r === 'unknown') return { ...NONE, link, raw: b };
  if (!/^(malicious|suspicious|safe|known)$/.test(r)) return odd(r, b);
  return {
    status: r === 'malicious' || r === 'suspicious' ? 'Flagged' : 'Not flagged',
    summary: ({ malicious: 'Malicious', suspicious: 'Suspicious', safe: 'Safe', known: 'Reported, not judged' } as Record<string, string>)[r] ?? r, seen: when(b.history?.last_seen),
    facts: facts(['Seen doing', list((b.behaviors ?? []).map((x: any) => x.label))], ['Known as', list([...(b.classifications?.classifications ?? []), ...(b.classifications?.false_positives ?? [])].map((x: any) => x.label))], ['Last seen', day(b.history?.last_seen)], ['Network owner', b.as_name], ['Country', b.location?.country]), link, raw: b,
  };
}
export const crowdsec: Source = {
  id: 'crowdsec', name: 'CrowdSec', key: 'crowdsec', judges: true, freshHours: 48, types: ['IPv4', 'IPv6'],
  ask: async (ioc, key, http) => readCrowdSec(ioc, await getJson(http, 'https://cti.api.crowdsec.net/v2/smoke/' + enc(ioc.value), { headers: { 'x-api-key': key } })),
};

const RISK: Record<string, string> = { MALWARE: 'Malware', SOCIAL_ENGINEERING: 'Phishing', UNWANTED_SOFTWARE: 'Unwanted software' };
export function readWebRisk(_: Ioc, b: any): Answer {
  const t = (b?.threat?.threatTypes ?? []) as string[];
  // it answers the same way for a safe page and for one it has never seen
  return t.length ? { status: 'Flagged', summary: list(t.map((x) => RISK[x] ?? x)), raw: b } : { ...NONE, summary: 'Not listed', raw: b };
}
export const webrisk: Source = {
  id: 'webrisk', web: true, name: 'Google Web Risk', key: 'webrisk', judges: true, freshHours: 6, types: ['URL'],
  ask: async (ioc, key, http) => readWebRisk(ioc, await getJson(http, 'https://webrisk.googleapis.com/v1/uris:search?' + new URLSearchParams([...Object.keys(RISK).map((t) => ['threatTypes', t]), ['uri', ioc.value]]), { headers: { 'x-goog-api-key': key } })),
};

export function readHybrid(_: Ioc, b: any): Answer {
  const v = String(b?.verdict ?? '');
  if (!v || /^no(-|\s)?(verdict|specific threat)$/i.test(v)) return v ? { status: 'Not flagged', summary: 'No specific threat', raw: b } : { ...NONE, raw: b };
  return {
    status: /^(malicious|suspicious)$/i.test(v) ? 'Flagged' : 'Not flagged', summary: v[0].toUpperCase() + v.slice(1), malware: malware(b.vx_family),
    facts: facts(['Family', b.vx_family], ['Threat score', b.threat_score != null ? `${b.threat_score} of 100` : ''], ['Name', b.last_file_name], ['File type', b.type], ['Tags', list(b.tags ?? [])]),
    link: b.sha256 ? 'https://www.hybrid-analysis.com/sample/' + enc(b.sha256) : undefined, related: known('Same file', [b.sha256]), raw: b,
  };
}
export const hybrid: Source = {
  id: 'hybrid', name: 'Hybrid Analysis', key: 'hybrid', judges: true, freshHours: 48, types: [...HASHES, 'SHA-512'],
  async ask(ioc, key, http) {
    const init = { headers: { 'api-key': key, accept: 'application/json', 'User-Agent': 'Falcon Sandbox' } };
    let sha = ioc.type === 'SHA-256' ? ioc.value : '';
    if (!sha) {
      const f = await getJson(http, 'https://www.hybrid-analysis.com/api/v2/search/hash?hash=' + enc(ioc.value), init);
      sha = f?.sha256s?.[0] ?? (Array.isArray(f) ? f[0]?.sha256 : '') ?? '';
      if (!/^[0-9a-f]{64}$/i.test(sha)) return { ...NONE, raw: f };
    }
    return readHybrid(ioc, await getJson(http, `https://www.hybrid-analysis.com/api/v2/overview/${sha}/summary`, init));
  },
};

export function readTriage(_: Ioc, b: any): Answer {
  const score = Number(b?.analysis?.score ?? b?.sample?.score ?? NaN);
  if (isNaN(score)) return { ...NONE, raw: b };
  const id = b.sample?.id;
  return {
    status: score >= 8 ? 'Flagged' : 'Not flagged', summary: `Scored ${score} of 10`, malware: malware(b.analysis?.family ?? []),
    facts: facts(['Family', list(b.analysis?.family ?? [])], ['Name', b.sample?.target], ['Tags', list(b.analysis?.tags ?? [])]),
    link: /^[\w-]+$/.test(id ?? '') ? 'https://tria.ge/' + id : undefined, related: known('Same file', [b.sample?.sha256]), raw: b,
  };
}
export const triage: Source = {
  id: 'triage', name: 'Triage', key: 'triage', judges: true, freshHours: 48, types: [...HASHES, 'SHA-512'],
  async ask(ioc, key, http) {
    const init = { headers: { Authorization: 'Bearer ' + key } };
    const f = await getJson(http, `https://tria.ge/api/v0/search?query=${ioc.type.replace('-', '').toLowerCase()}:${ioc.value}`, init);
    const id = f?.data?.find((x: any) => x.status === 'reported')?.id;
    return typeof id === 'string' && /^[\w-]+$/.test(id) ? readTriage(ioc, await getJson(http, `https://tria.ge/api/v0/samples/${id}/overview.json`, init)) : { ...NONE, raw: f };
  },
};

export function readChainabuse(ioc: Ioc, b: any): Answer {
  const r = (Array.isArray(b) ? b : b?.reports ?? b?.data ?? []) as any[];
  if (!r.length) return { ...NONE, raw: b };
  // anyone can file a report, so an unchecked one alone does not flag a wallet
  const sure = r.filter((x) => x.trusted || x.checked);
  return {
    status: sure.length || r.length > 2 ? 'Flagged' : 'Not flagged', summary: count(Number(b.count) || r.length, 'scam report'),
    note: sure.length ? undefined : 'None of them come from a trusted reporter.',
    facts: facts(['Kind', list(r.map((x) => String(x.scamCategory ?? '').replace(/_/g, ' ').toLowerCase()))], ['Latest', day(r.map((x) => x.createdAt).sort().at(-1))]),
    link: 'https://www.chainabuse.com/address/' + enc(ioc.value), raw: b,
  };
}
export const chainabuse: Source = {
  id: 'chainabuse', name: 'Chainabuse', key: 'chainabuse', judges: true, freshHours: 48, types: ['Wallet'],
  ask: async (ioc, key, http) => readChainabuse(ioc, await getJson(http, 'https://api.chainabuse.com/v0/reports?address=' + enc(ioc.value), { headers: { Authorization: 'Basic ' + btoa(`${key}:${key}`) } })),
};
