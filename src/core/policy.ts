import type { Answer, Ioc, IocType } from './types.ts';
import { covers, span } from './net.ts';

export type Trust = 'normal' | 'enough' | 'support' | 'ignore';
export const TRUSTS: Record<Trust, string> = { normal: 'Normal', enough: 'Enough alone', support: 'Supports only', ignore: 'Left out' };
/** `source` is '' for every source, and `until` is null when it does not end. */
export interface Exception { value: string; source: string; why: string; until: number | null }
export interface Policy {
  /** Unrelated sources that must agree before something is malicious. */
  need: number;
  /** VirusTotal scanners that count as a flag, and that are enough alone. */
  scanners: number; many: number;
  /** AbuseIPDB confidence that counts as a flag, in percent. */
  reports: number;
  trust: Record<string, Trust>;
  /** Days after a source last saw something bad until it only supports others. 0 is forever. */
  expiry: { address: number; name: number; file: number };
  exceptions: Exception[];
}
export const STANDARD: Policy = { need: 2, scanners: 5, many: 20, reports: 50, trust: {}, expiry: { address: 0, name: 0, file: 0 }, exceptions: [] };

const DAY = 86400_000;
const kind = (t: IocType): keyof Policy['expiry'] | null => /^IP/.test(t) ? 'address' : ['Domain', 'URL', 'Email'].includes(t) ? 'name' : /^(MD5|SHA|imphash|TLSH)/.test(t) ? 'file' : null;
/** A range covers its addresses and a domain its subdomains. A link needs its own entry, because safe sites host bad links too. */
export const matches = (rule: string, { type, value }: Ioc) =>
  rule.toLowerCase() === value.toLowerCase() || (type === 'Domain' && !span(rule) && !rule.includes('/') && value.endsWith('.' + rule)) || (/^IP/.test(type) && covers(rule, value));

/** The answers as the rules see them. What a rule changed is said in `aside`. The stored answers stay as they were. */
export function adjust<T extends { source: string; answer: Answer | null }>(p: Policy, ioc: Ioc, replies: T[], now: number): T[] {
  const spared = p.exceptions.filter((e) => (e.until === null || e.until > now) && matches(e.value, ioc));
  return replies.map((r) => {
    if (!r.answer || !/^(Flagged|Not flagged|No record)$/.test(r.answer.status)) return r;
    const a = { ...r.answer };
    if (a.score !== undefined && a.status !== 'No record') {
      const at = r.source === 'virustotal' ? p.scanners : r.source === 'abuseipdb' ? p.reports : 0;
      if (at) a.status = a.score >= at ? 'Flagged' : 'Not flagged';
      if (r.source === 'virustotal') a.strong = a.score >= p.many;
    }
    const trust = p.trust[r.source];
    const spare = spared.find((e) => !e.source || e.source === r.source);
    const days = p.expiry[kind(ioc.type) ?? 'address'];
    const only = (why: string) => { a.weak = true; a.strong = false; a.aside = why; };
    if (trust === 'ignore') { a.status = 'Info'; a.aside = 'Left out by your rules'; }
    else if (a.status !== 'Flagged') { /* nothing to weigh */ }
    else if (spare) { a.status = 'Info'; a.aside = 'Not counted, because of an exception: ' + spare.why; }
    else if (days && kind(ioc.type) && a.seen && a.seen < now - days * DAY) only(`Last seen more than ${days} days ago, so it only supports others`);
    else if (trust === 'support') only('Only supports others, by your rules');
    else if (trust === 'enough' && !a.weak) a.strong = true;
    return { ...r, answer: a };
  });
}

/** Reads what someone sent, or says what is wrong with it. */
export function readPolicy(v: any, sources: string[], entry: (s: string) => string | null): Policy | string {
  const whole = (n: unknown, lo: number, hi: number) => typeof n === 'number' && Number.isInteger(n) && n >= lo && n <= hi;
  if (!v || typeof v !== 'object') return 'Could not read those rules.';
  if (!whole(v.need, 1, 5)) return 'The number of sources that must agree is from 1 to 5.';
  if (!whole(v.scanners, 1, 100) || !whole(v.many, 1, 100)) return 'The number of scanners is from 1 to 100.';
  if (v.many < v.scanners) return 'The number of scanners that is enough alone cannot be lower than the number that counts as a flag.';
  if (!whole(v.reports, 1, 100)) return 'The AbuseIPDB confidence is from 1 to 100 percent.';
  const e = v.expiry ?? {};
  if (![e.address, e.name, e.file].every((n) => whole(n, 0, 3650))) return 'The number of days is from 0 to 3650. 0 means that reports always count.';
  const trust: Policy['trust'] = {};
  for (const id of sources) { const t = v.trust?.[id]; if (Object.hasOwn(TRUSTS, t ?? '') && t !== 'normal') trust[id] = t; }
  if (sources.every((id) => trust[id] === 'ignore')) return 'At least one source must count.';
  if (!Array.isArray(v.exceptions) || v.exceptions.length > 500) return 'There can be up to 500 exceptions.';
  const exceptions: Exception[] = [];
  for (const x of v.exceptions) {
    const value = typeof x?.value === 'string' ? entry(x.value) : null;
    const why = typeof x?.why === 'string' ? x.why.trim().slice(0, 200) : '';
    if (!value) return 'An exception needs a domain, address, range or exact value.';
    if (!why) return `Say why ${value} is an exception.`;
    if (x.source && !sources.includes(x.source)) return 'That source does not judge anything.';
    if (x.until !== null && !whole(x.until, 0, 1e14)) return 'That end date could not be read.';
    exceptions.push({ value, source: x.source || '', why, until: x.until });
  }
  return { need: v.need, scanners: v.scanners, many: v.many, reports: v.reports, trust, expiry: { address: e.address, name: e.name, file: e.file }, exceptions };
}
