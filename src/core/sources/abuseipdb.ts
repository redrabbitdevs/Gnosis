import type { Answer, Ioc, Source } from '../types.ts';
import { count, day, facts, getJson, when } from './http.ts';

const FLAG_AT = 50;

export function readAbuseIpdb(ioc: Ioc, body: any): Answer {
  const d = body?.data;
  if (!d) return { status: 'No record', summary: 'Nothing reported', raw: body };
  if (ioc.type === 'IP range') {
    const seen = (d.reportedAddress ?? []) as any[];
    const worst = seen.reduce((m, a) => Math.max(m, Number(a.abuseConfidenceScore ?? 0)), 0);
    if (!seen.length) return { status: 'Not flagged', summary: 'No address reported', note: 'Nothing in this range was reported in the last 90 days.', raw: body };
    const bad = seen.filter((a) => a.abuseConfidenceScore >= FLAG_AT);
    return {
      status: bad.length ? 'Flagged' : 'Not flagged',
      summary: bad.length ? `${count(bad.length, 'address', 'addresses')} flagged` : `Highest is ${worst}% confidence`, score: worst,
      note: `${count(seen.length, 'address', 'addresses')} reported in the last 90 days.`,
      facts: facts(...bad.sort((a, b) => b.abuseConfidenceScore - a.abuseConfidenceScore).slice(0, 10).map((a): [string, unknown] => [a.ipAddress, `${a.abuseConfidenceScore}% confidence`])),
      raw: body,
    };
  }
  const score = Number(d.abuseConfidenceScore ?? 0);
  return {
    status: score >= FLAG_AT ? 'Flagged' : 'Not flagged',
    summary: `${score}% confidence`, score, seen: when(d.lastReportedAt),
    note: d.totalReports ? `${count(d.totalReports, 'report')} in 90 days${d.lastReportedAt ? ', latest ' + day(d.lastReportedAt) : ''}.` : 'No reports in 90 days.',
    facts: facts(['Provider', d.isp], ['Use', d.usageType], ['Domain', d.domain], ['Country', d.countryCode], ['Tor', d.isTor ? 'Tor exit or relay' : ''], ['Allowlisted', d.isWhitelisted ? 'Yes, by AbuseIPDB' : '']),
    link: 'https://www.abuseipdb.com/check/' + encodeURIComponent(ioc.value),
    raw: body,
  };
}

export const abuseipdb: Source = {
  id: 'abuseipdb', name: 'AbuseIPDB', key: 'abuseipdb', judges: true, freshHours: 12,
  types: ['IPv4', 'IPv6', 'IP range'],
  async ask(ioc, key, http) {
    const range = ioc.type === 'IP range';
    const q = new URLSearchParams({ [range ? 'network' : 'ipAddress']: ioc.value, maxAgeInDays: '90' });
    return readAbuseIpdb(ioc, await getJson(http, `https://api.abuseipdb.com/api/v2/${range ? 'check-block' : 'check'}?${q}`, { headers: { Key: key, Accept: 'application/json' } }));
  },
};
