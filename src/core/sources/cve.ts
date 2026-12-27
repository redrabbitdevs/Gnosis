import type { Answer, Http, Ioc, Source } from '../types.ts';
import { SourceError } from '../types.ts';
import { day, facts, getJson } from './http.ts';

// CISA's own copy on GitHub, kept in step with cisa.gov. One download answers every CVE.
const FEED = 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json';
let catalog: { at: number; list: Promise<Map<string, any>> } | null = null;

function load(http: Http): Promise<Map<string, any>> {
  if (!catalog || Date.now() - catalog.at > 6 * 3600_000) {
    const list = getJson(http, FEED).then((b) => {
      if (!Array.isArray(b?.vulnerabilities) || !b.vulnerabilities.length) throw new SourceError('down', 'Sent an empty list');
      return new Map<string, any>(b.vulnerabilities.map((v: any) => [v.cveID, v]));
    });
    const mine = (catalog = { at: Date.now(), list });
    list.catch(() => { if (catalog === mine) catalog = null; });
  }
  return catalog.list;
}
export const forgetCatalog = () => { catalog = null; };

export function readKev(ioc: Ioc, v: any): Answer {
  if (!v) return { status: 'No record', summary: 'Not listed', note: 'CISA lists only what it has confirmed, so this does not mean it is unexploited.' };
  return {
    status: 'Flagged', strong: true, summary: 'Known exploited', note: v.shortDescription,
    facts: facts(['Product', `${v.vendorProject} ${v.product}`], ['Listed', day(v.dateAdded)], ['Ransomware', v.knownRansomwareCampaignUse === 'Known' ? 'Known use' : ''], ['What to do', v.requiredAction]),
    link: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=' + encodeURIComponent(ioc.value), raw: v,
  };
}
export function readEpss(_: Ioc, body: any): Answer {
  const x = body?.data?.[0];
  if (!x) return { status: 'No record', summary: 'No score', raw: body };
  const p = Number(x.epss) * 100;
  return {
    status: 'Info', summary: `${p < 1 ? 'Under 1' : Math.round(p)}% likely to be exploited`,
    note: `Estimated chance of attacks in the next 30 days. Higher than ${Math.floor(Number(x.percentile) * 100)}% of all CVEs.`,
    facts: facts(['Scored', day(x.date)]), raw: body,
  };
}
export const kev: Source = {
  id: 'kev', web: true, name: 'CISA KEV', judges: true, freshHours: 12, types: ['CVE'],
  ask: async (ioc, _, http) => readKev(ioc, (await load(http)).get(ioc.value)),
};
export const epss: Source = {
  id: 'epss', web: true, name: 'EPSS', judges: false, freshHours: 24, types: ['CVE'],
  ask: async (ioc, _, http) => readEpss(ioc, await getJson(http, 'https://api.first.org/data/v1/epss?cve=' + encodeURIComponent(ioc.value))),
};
