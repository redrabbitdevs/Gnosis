import { SourceError, type Answer, type Ioc, type Source } from '../types.ts';
import { count, day, facts, getJson, known, list } from './http.ts';

const enc = encodeURIComponent;
const NONE: Answer = { status: 'No record', summary: 'Not listed' };

export function readVulncheck(ioc: Ioc, b: any): Answer {
  const v = (b?.data ?? []).find((x: any) => (x.cve ?? []).includes(ioc.value));
  if (!v) return { ...NONE, raw: b };
  return {
    status: 'Flagged', strong: true, summary: 'Known exploited', note: v.shortDescription,
    facts: facts(['Product', [v.vendorProject, v.product].filter(Boolean).join(' ')], ['Listed', day(v.date_added)], ['Listed by CISA', day(v.cisa_date_added)], ['Ransomware', v.knownRansomwareCampaignUse === 'Known' ? 'Known use' : ''], ['Reports of attacks', (v.vulncheck_reported_exploitation ?? []).length || ''], ['Public exploits', (v.vulncheck_xdb ?? []).length || '']),
    link: 'https://console.vulncheck.com/cve/' + enc(ioc.value), raw: v,
  };
}
export const vulncheck: Source = {
  id: 'vulncheck', name: 'VulnCheck KEV', key: 'vulncheck', judges: true, family: 'KEV', freshHours: 12, types: ['CVE'],
  ask: async (ioc, key, http) => readVulncheck(ioc, await getJson(http, 'https://api.vulncheck.com/v3/index/vulncheck-kev?cve=' + enc(ioc.value), { headers: { Authorization: 'Bearer ' + key, Accept: 'application/json' } })),
};

// CWE-506 is "embedded malicious code": a good package that was taken over, which often has no MAL- entry of its own
const CWE = 'CWE-506';
const MAL = (v: any) => [v.id, ...(v.aliases ?? [])].some((a) => /^MAL-/.test(a ?? '')) || !!v.database_specific?.cwe_ids?.includes(CWE);
export function readOsv(ioc: Ioc, b: any): Answer {
  const all = (ioc.type === 'Package' ? b?.vulns ?? [] : b?.id ? [b] : []) as any[];
  if (!all.length) return { ...NONE, summary: ioc.type === 'Package' ? 'No known problems' : NONE.summary, raw: b };
  const bad = all.find(MAL);
  const page = (id: string) => 'https://osv.dev/vulnerability/' + enc(id);
  const related = known('Same or related advisory', all.flatMap((v) => [v.id, ...(v.aliases ?? [])]).filter((x) => x !== ioc.value));
  if (bad) return { status: 'Flagged', strong: true, summary: 'Malicious package', note: bad.summary, facts: facts(['Listed', day(bad.published)]), link: page(bad.id), related, raw: b };
  if (ioc.type === 'Package') return { status: 'Not flagged', summary: `${count(all.length, 'known weakness', 'known weaknesses')}, none marked as malicious`, note: ioc.value.replace(/^pkg:[^/]+\/@/, '').includes('@') ? undefined : 'No version was given, so this counts every version.', facts: facts(['Advisories', list(all.map((v) => v.id), 8)]), related, raw: b };
  const v = all[0];
  return { status: 'Not flagged', summary: v.summary || 'Weakness, not malware', facts: facts(['Packages', list((v.affected ?? []).map((a: any) => a.package && `${a.package.ecosystem}: ${a.package.name}`))], ['Published', day(v.published)], ['Also known as', list(v.aliases ?? [])]), link: page(v.id), related, raw: b };
}
export const osv: Source = {
  id: 'osv', web: true, name: 'OSV', judges: true, family: 'advisories', freshHours: 12, perMinute: 120, types: ['Package', 'Advisory'],
  ask: async (ioc, _, http) => readOsv(ioc, ioc.type === 'Package'
    ? await getJson(http, 'https://api.osv.dev/v1/query', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ package: { purl: ioc.value.replace(/[?#].*$/, '') } }) })
    : await getJson(http, 'https://api.osv.dev/v1/vulns/' + enc(ioc.value))),
};

export function readGithub(ioc: Ioc, b: any): Answer {
  const v = Array.isArray(b) ? b[0] : b;
  if (!v?.ghsa_id) return { ...NONE, raw: b };
  const mal = v.type === 'malware' || !!v.cwes?.some((c: any) => c.cwe_id === CWE);
  const p = (v.vulnerabilities ?? []) as any[];
  return {
    // a weakness has no good or bad about it, so only malware counts toward a verdict for a CVE
    status: mal ? 'Flagged' : ioc.type === 'CVE' ? 'Info' : 'Not flagged', strong: mal,
    summary: mal ? 'Malicious package' : v.severity && v.severity !== 'unknown' ? v.severity[0].toUpperCase() + v.severity.slice(1) + ' severity' : 'Listed', note: v.summary,
    facts: facts(['Packages', list(p.map((x) => x.package && `${x.package.ecosystem}: ${x.package.name} ${x.vulnerable_version_range ?? ''}`.trim()))], ['Fixed in', list(p.map((x) => x.first_patched_version?.identifier ?? x.first_patched_version))], ['Published', day(v.published_at)]),
    link: 'https://github.com/advisories/' + enc(v.ghsa_id), related: known('Same or related advisory', [v.cve_id, v.ghsa_id].filter((x) => x && x !== ioc.value)), raw: b,
  };
}
export const github: Source = {
  id: 'github', web: true, name: 'GitHub Advisories', key: 'github', optional: true, judges: true, family: 'advisories', freshHours: 24, perMinute: 10, types: ['Advisory', 'CVE'],
  ask: async (ioc, key, http) => readGithub(ioc, await getJson(http, 'https://api.github.com/advisories' + (ioc.type === 'CVE' ? '?cve_id=' : '/') + enc(ioc.value), { headers: { Accept: 'application/vnd.github+json', ...(key ? { Authorization: 'Bearer ' + key } : {}) } })),
};

export function readNvd(ioc: Ioc, b: any): Answer {
  const c = b?.vulnerabilities?.[0]?.cve;
  if (!c) return { ...NONE, raw: b };
  const m = c.metrics ?? {};
  const s = (m.cvssMetricV40 ?? m.cvssMetricV31 ?? m.cvssMetricV30 ?? m.cvssMetricV2)?.[0];
  return {
    status: 'Info', summary: s ? `CVSS ${s.cvssData?.baseScore} ${String(s.cvssData?.baseSeverity ?? s.baseSeverity ?? '').toLowerCase()}`.trim() : 'Not scored yet',
    note: c.descriptions?.find((d: any) => d.lang === 'en')?.value?.slice(0, 600),
    facts: facts(['Published', day(c.published)], ['Kind', list((c.weaknesses ?? []).flatMap((w: any) => w.description.map((d: any) => d.value)))], ['CVSS version', s?.cvssData?.version], ['State', c.vulnStatus]),
    link: 'https://nvd.nist.gov/vuln/detail/' + enc(ioc.value), raw: b,
  };
}
export const nvd: Source = {
  id: 'nvd', web: true, name: 'NVD', key: 'nvd', optional: true, judges: false, freshHours: 24, perMinute: 8, types: ['CVE'],
  async ask(ioc, key, http) {
    try { return readNvd(ioc, await getJson(http, 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' + enc(ioc.value), key ? { headers: { apiKey: key } } : {})); }
    // NVD answers 403 when it is asked too often, and that is not about the key
    catch (e) { throw e instanceof SourceError && e.kind === 'key' ? new SourceError('busy', 'Asked too often') : e; }
  },
};
