import type { Answer, Ioc, Scanner, ScannerKind, Source } from '../types.ts';
import { day, facts, getJson, malware, when } from './http.ts';

const API = 'https://www.virustotal.com/api/v3/';
const FLAG_AT = 5;
const STRONG_AT = 20;
const KIND: Record<string, ScannerKind> = { malicious: 'Malicious', suspicious: 'Suspicious', harmless: 'Clean', undetected: 'No opinion' };
const ORDER: ScannerKind[] = ['Malicious', 'Suspicious', 'Clean', 'No opinion'];

/** VirusTotal names a URL by its text in base64url, without padding. */
const urlId = (url: string) =>
  btoa(String.fromCharCode(...new TextEncoder().encode(url))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const path = ({ type, value }: Ioc) =>
  type === 'URL' ? 'urls/' + urlId(value) : (type === 'Domain' ? 'domains/' : /^IP/.test(type) ? 'ip_addresses/' : 'files/') + encodeURIComponent(value);
const page = ({ type }: Ioc, id: string) =>
  `https://www.virustotal.com/gui/${type === 'URL' ? 'url' : type === 'Domain' ? 'domain' : /^IP/.test(type) ? 'ip-address' : 'file'}/${encodeURIComponent(id)}`;

export function readVirusTotal(ioc: Ioc, body: any): Answer {
  if (!body?.data) return { status: 'No record', summary: 'Nothing reported', raw: body };
  const a = body.data.attributes ?? {};
  // timeouts and scanners that cannot read this kind of file gave no opinion, so they are not counted
  const scanners: Scanner[] = Object.entries<any>(a.last_analysis_results ?? {})
    .filter(([, r]) => KIND[r.category])
    .map(([name, r]) => ({ name: r.engine_name ?? name, kind: KIND[r.category], result: r.result && !/^(clean|unrated)$/i.test(r.result) ? String(r.result) : KIND[r.category] }))
    .sort((x, y) => ORDER.indexOf(x.kind) - ORDER.indexOf(y.kind) || x.name.localeCompare(y.name));
  const s = a.last_analysis_stats ?? {};
  const bad = Number(s.malicious ?? 0);
  const total = bad + Number(s.suspicious ?? 0) + Number(s.harmless ?? 0) + Number(s.undetected ?? 0);
  const link = page(ioc, body.data.id ?? ioc.value);
  if (!total) return { status: 'No record', summary: 'Known, but never scanned', link, raw: body };
  const scanned = day(a.last_analysis_date);
  return {
    status: bad >= FLAG_AT ? 'Flagged' : 'Not flagged',
    strong: bad >= STRONG_AT, score: bad, seen: when(a.last_analysis_date),
    summary: `${bad} of ${total} scanners`,
    malware: bad >= FLAG_AT ? malware(a.popular_threat_classification?.popular_threat_name?.[0]?.value) : undefined,
    note: scanned && `VirusTotal last scanned it on ${scanned}.`,
    facts: facts(
      ['Name', a.meaningful_name], ['File type', a.type_description], ['Threat', a.popular_threat_classification?.suggested_threat_label],
      ['First seen', day(a.first_submission_date)], ['Registered', day(a.creation_date)], ['Registrar', a.registrar],
      ['Network owner', a.as_owner && (a.asn ? `${a.as_owner} (AS${a.asn})` : a.as_owner)], ['Country', a.country], ['Page title', a.title],
    ),
    scanners, link, raw: body,
  };
}

export const virustotal: Source = {
  id: 'virustotal', name: 'VirusTotal', key: 'virustotal', judges: true, freshHours: 24,
  types: ['IPv4', 'IPv6', 'Domain', 'URL', 'MD5', 'SHA-1', 'SHA-256'],
  ask: async (ioc, key, http) => readVirusTotal(ioc, await getJson(http, API + path(ioc), { headers: { 'x-apikey': key } })),
};
