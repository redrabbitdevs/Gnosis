import type { Ioc, Verdict } from './types.ts';
import type { TeamVerdict } from './api.ts';
import { TLP, type Tlp } from './tlp.ts';

export type Format = 'text' | 'csv' | 'json' | 'stix';
export interface ExportRow extends Ioc {
  /** A UUID that stays the same, so a second STIX import updates the first. */
  id: string;
  verdict: Verdict;
  why: string;
  flagged: number;
  answered: number;
  evidence: { source: string; summary: string }[];
  team: TeamVerdict | null;
  /** Known-safe lists it is on. */
  care: string[];
  note: string;
  tags: string[];
  saved: number;
  checked: number;
  changed: boolean;
}
export interface Options { title: string; tlp: Tlp | null; evidence: boolean; notes: boolean; defang: boolean; now: number }

const day = (t: number) => new Date(t).toISOString().slice(0, 10);
export const isBad = (r: Pick<ExportRow, 'verdict' | 'team'>) =>
  r.team ? r.team.verdict === 'Confirmed malicious' : ['Malicious', 'Exploited', 'Suspicious'].includes(r.verdict);

/** Writes a value so nothing can be clicked by accident. Hashes and CVEs stay as they are. */
export function defang({ type, value }: Ioc): string {
  if (type === 'URL') return value.replace(/^([a-z]+:\/\/)([^/?#]*)/i, (_, scheme: string, host: string) => scheme.replace(/^http/i, 'hxxp').replace(/^ftp/i, 'fxp') + host.replace(/\./g, '[.]'));
  if (type === 'Domain' || type === 'IPv4' || type === 'IP range') return value.replace(/\./g, '[.]');
  if (type === 'IPv6') return value.replace(/:/g, '[:]');
  return value;
}

export function build(format: Format, rows: ExportRow[], o: Options): string {
  const show = (r: ExportRow) => (o.defang ? defang(r) : r.value);
  if (format === 'csv') return csv(rows, o, show);
  if (format === 'stix') return JSON.stringify(stix(rows, o), null, 2);
  if (format === 'json') return JSON.stringify({
    title: o.title, tlp: o.tlp, exported: new Date(o.now).toISOString(),
    indicators: rows.map((r) => ({
      indicator: show(r), type: r.type, verdict: r.verdict, why: r.why, flagged_by: r.flagged, sources_that_judge: r.answered,
      team_verdict: r.team && { verdict: r.team.verdict, reason: r.team.why, date: day(r.team.at) }, caution: r.care,
      ...(o.evidence ? { evidence: r.evidence } : {}), ...(o.notes ? { note: r.note, tags: r.tags } : {}), saved: day(r.saved), checked: day(r.checked),
    })),
  }, null, 2);
  const lines = [...(o.tlp ? [o.tlp, ''] : []), `${o.title}: ${rows.length} ${rows.length === 1 ? 'indicator' : 'indicators'}, exported ${day(o.now)}`];
  for (const r of rows) {
    lines.push('', `${r.verdict.toUpperCase()}  ${show(r)}`, `  ${r.type}. ${r.flagged} of ${r.answered} sources flag it. Checked ${day(r.checked)}`, `  Why: ${r.why}`);
    if (r.team) lines.push(`  Team verdict: ${r.team.verdict}. ${r.team.why}`);
    if (r.care.length) lines.push(`  Check before blocking: ${r.care.join(', ')}`);
    if (o.evidence) for (const e of r.evidence) lines.push(`  - ${e.source}: ${e.summary}`);
    if (o.notes && r.note) lines.push('  Note: ' + r.note.replace(/\n/g, '\n    '));
    if (o.notes && r.tags.length) lines.push('  Tags: ' + r.tags.join(', '));
  }
  return [...lines, ...(o.tlp ? ['', o.tlp] : [])].join('\n') + '\n';
}

function csv(rows: ExportRow[], o: Options, show: (r: ExportRow) => string): string {
  // a cell that starts like a formula would run when a spreadsheet opens it
  const cell = (v: unknown) => { const s = String(v); return '"' + (/^[=+\-@\t\r]/.test(s) ? "'" + s : s).replace(/"/g, '""') + '"'; };
  const head = ['indicator', 'type', 'verdict', 'flagged_by', 'sources_that_judge', 'why', 'team_verdict', 'caution', ...(o.evidence ? ['evidence'] : []), ...(o.notes ? ['note', 'tags'] : []), 'saved', 'checked', 'tlp'];
  return [head.join(','), ...rows.map((r) => [
    show(r), r.type, r.verdict, r.flagged, r.answered, r.why, r.team ? `${r.team.verdict}: ${r.team.why}` : '', r.care.join('; '),
    ...(o.evidence ? [r.evidence.map((e) => `${e.source}: ${e.summary}`).join('; ')] : []), ...(o.notes ? [r.note, r.tags.join('; ')] : []),
    day(r.saved), day(r.checked), o.tlp ?? '',
  ].map(cell).join(','))].join('\r\n') + '\r\n';
}

const quote = (v: string) => "'" + v.replace(/\\/g, '\\\\').replace(/'/g, "\\'") + "'";
function pattern({ type, value }: Ioc): string | null {
  const q = quote(value);
  switch (type) {
    case 'IPv4': return `[ipv4-addr:value = ${q}]`;
    case 'IPv6': return `[ipv6-addr:value = ${q}]`;
    case 'IP range': return `[${value.includes(':') ? 'ipv6' : 'ipv4'}-addr:value ISSUBSET ${q}]`;
    case 'Domain': return `[domain-name:value = ${q}]`;
    case 'URL': return `[url:value = ${q}]`;
    case 'MD5': return `[file:hashes.MD5 = ${q}]`;
    case 'SHA-1': case 'SHA-256': return `[file:hashes.'${type}' = ${q}]`;
    default: return null;
  }
}
/** What a STIX file will hold. Tools may block whatever is listed, so only bad indicators go in. */
export const stixRows = (rows: ExportRow[]) => rows.filter((r) => isBad(r) && (r.type === 'CVE' || pattern(r)));
function stix(rows: ExportRow[], o: Options) {
  const time = (t: number) => new Date(t).toISOString();
  const refs = o.tlp ? { object_marking_refs: ['marking-definition--' + TLP[o.tlp].stix] } : {};
  const mark = o.tlp ? [{
    type: 'marking-definition', spec_version: '2.1', id: 'marking-definition--' + TLP[o.tlp].stix, created: '2022-10-01T00:00:00.000Z', name: o.tlp,
    extensions: { 'extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d': { extension_type: 'property-extension', tlp_2_0: o.tlp.slice(4).toLowerCase() } },
  }] : [];
  const objects = stixRows(rows).map((r) => {
    const cve = r.type === 'CVE';
    const base = {
      type: cve ? 'vulnerability' : 'indicator', spec_version: '2.1', id: `${cve ? 'vulnerability' : 'indicator'}--${r.id}`,
      created: time(r.saved), modified: time(Math.max(r.saved, r.checked, r.team?.at ?? 0)), name: r.value,
      ...(o.evidence ? { description: r.team ? `Confirmed by an analyst. ${r.why}` : r.why } : {}),
    };
    return {
      ...base,
      ...(cve ? { external_references: [{ source_name: 'cve', external_id: r.value }] } : {
        indicator_types: [r.verdict === 'Malicious' || r.team ? 'malicious-activity' : 'anomalous-activity'],
        pattern: pattern(r), pattern_type: 'stix', valid_from: time(r.saved),
      }),
      ...(o.notes && r.tags.length ? { labels: r.tags } : {}), ...refs,
    };
  });
  return { type: 'bundle', id: 'bundle--' + crypto.randomUUID(), ...(objects.length ? { objects: [...mark, ...objects] } : {}) };
}
