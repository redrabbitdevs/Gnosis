import type { Answer, Ioc, IocType, KeyId, Source } from '../types.ts';
import { virustotal } from './virustotal.ts';
import { abuseipdb } from './abuseipdb.ts';
import { bazaar, threatfox, urlhaus } from './abusech.ts';
import { epss, kev } from './cve.ts';
import { chainabuse, crowdsec, greynoise, hybrid, kaspersky, metadefender, pulsedive, triage, webrisk } from './reputation.ts';
import { censys, hashlookup, hibp, internetdb, ipinfo, otx, rdap, ripestat, urlscan, yaraify } from './background.ts';
import { github, nvd, osv, vulncheck } from './vulns.ts';
import { rule, type Ruling } from '../verdict.ts';
import { adjust, STANDARD, type Policy } from '../policy.ts';

/** The GitHub Pages build, which has no server and asks from the visitor's browser. */
export const PAGES = import.meta.env?.MODE === 'pages';
/** Every source Gnosis knows. */
export const ALL: Source[] = [threatfox, urlhaus, bazaar, virustotal, abuseipdb, kev, vulncheck, osv, github, kaspersky, metadefender, webrisk, hybrid, triage, greynoise, pulsedive, chainabuse, crowdsec,
  epss, nvd, rdap, ripestat, ipinfo, internetdb, censys, urlscan, otx, yaraify, hashlookup, hibp];
/** The sources this version can ask. A website can only ask some, until the Gnosis script is there. */
export let SOURCES = ALL.filter((s) => !PAGES || s.web);
export const askAll = () => { SOURCES = ALL; };
export const sourceById = (id: string) => ALL.find((s) => s.id === id);

/** The verdict for one indicator, from each source's id and answer. */
export function judge<T extends { source: string; answer: Answer | null }>(ioc: Ioc, all: T[], p: Policy = STANDARD, version = 0, now = Date.now()): { ruling: Ruling; replies: T[] } {
  const replies = adjust(p, ioc, all, now);
  return { replies, ruling: rule(replies.map((r) => { const s = sourceById(r.source); return { source: s?.name ?? r.source, judges: s?.judges ?? false, family: s?.family, answer: r.answer }; }), p, version) };
}

export interface KeyInfo { note?: string; name: string; perMinute: number; perDay: number; signUp: string }
/** Starting limits for a free key. The daily one can be changed for each key. */
export const KEYS: Record<KeyId, KeyInfo> = {
  virustotal: { name: 'VirusTotal', perMinute: 4, perDay: 500, signUp: 'https://www.virustotal.com/gui/join-us' },
  abusech: { name: 'abuse.ch', perMinute: 60, perDay: 5000, signUp: 'https://auth.abuse.ch/' },
  abuseipdb: { name: 'AbuseIPDB', perMinute: 60, perDay: 1000, signUp: 'https://www.abuseipdb.com/register' },
  opentip: { name: 'Kaspersky OpenTIP', perMinute: 20, perDay: 2000, signUp: 'https://opentip.kaspersky.com/token' },
  metadefender: { name: 'MetaDefender Cloud', perMinute: 10, perDay: 1000, signUp: 'https://id.opswat.com/' },
  greynoise: { name: 'GreyNoise', perMinute: 10, perDay: 50, signUp: 'https://viz.greynoise.io/signup' },
  pulsedive: { name: 'Pulsedive', perMinute: 10, perDay: 50, signUp: 'https://pulsedive.com/register' },
  crowdsec: { name: 'CrowdSec', perMinute: 5, perDay: 30, signUp: 'https://app.crowdsec.net/' },
  webrisk: { name: 'Google Web Risk', perMinute: 60, perDay: 1000, signUp: 'https://console.cloud.google.com/apis/library/webrisk.googleapis.com' },
  hybrid: { name: 'Hybrid Analysis', perMinute: 5, perDay: 200, signUp: 'https://www.hybrid-analysis.com/signup' },
  triage: { name: 'Triage', perMinute: 20, perDay: 1000, signUp: 'https://tria.ge/signup' },
  vulncheck: { name: 'VulnCheck', perMinute: 30, perDay: 1000, signUp: 'https://console.vulncheck.com/' },
  chainabuse: { name: 'Chainabuse', perMinute: 10, perDay: 50, signUp: 'https://docs.trmlabs.com/guides/chainabuse/welcome-to-chainabuse-api' },
  otx: { name: 'AlienVault OTX', perMinute: 60, perDay: 5000, signUp: 'https://otx.alienvault.com/' },
  urlscan: { name: 'urlscan.io', perMinute: 30, perDay: 1000, signUp: 'https://urlscan.io/user/signup' },
  censys: { name: 'Censys', perMinute: 10, perDay: 50, signUp: 'https://platform.censys.io/' },
  ipinfo: { name: 'IPinfo Lite', perMinute: 120, perDay: 50000, signUp: 'https://ipinfo.io/signup' },
  hibp: { name: 'Have I Been Pwned', perMinute: 10, perDay: 1000, signUp: 'https://haveibeenpwned.com/API/Key', note: 'Paid. Receives full email addresses' },
  github: { name: 'GitHub Advisories', perMinute: 60, perDay: 5000, signUp: 'https://github.com/settings/personal-access-tokens', note: 'Optional. Works without a key, but slower' },
  nvd: { name: 'NVD', perMinute: 60, perDay: 5000, signUp: 'https://nvd.nist.gov/developers/request-an-api-key', note: 'Optional. Works without a key, but slower' },
};
export const isKeyId = (s: string): s is KeyId => Object.hasOwn(KEYS, s);

/** Why a type cannot be looked up with these keys, or '' if at least one source can take it. */
export function blocked(type: IocType, have: KeyId[]): string {
  const able = SOURCES.filter((s) => s.types.includes(type));
  if (!able.length) return ALL.some((s) => s.types.includes(type)) ? 'Needs the Gnosis script, see API keys' : 'Recognized, but no source covers it yet';
  if (able.some((s) => !s.key || s.optional || have.includes(s.key))) return '';
  const names = [...new Set(able.map((s) => KEYS[s.key!].name))];
  return `Add a key for ${names.length > 3 ? names.slice(0, 2).join(', ') + ' or another source' : names.length > 1 ? names.slice(0, -1).join(', ') + ' or ' + names.at(-1) : names[0]} to look this up`;
}
