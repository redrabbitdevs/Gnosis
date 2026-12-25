import type { Ioc, Verdict } from './types.ts';
import type { CaseFile, TeamVerdict } from './api.ts';
import { TLP, type Tlp } from './tlp.ts';

export type Format = 'text' | 'csv' | 'json' | 'stix' | 'ticket' | 'summary';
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
export interface Options { title: string; tlp: Tlp | null; evidence: boolean; notes: boolean; defang: boolean; now: number; file?: CaseFile | null }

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
  if (format === 'ticket') return ticket(rows, o, show);
  if (format === 'summary') return summary(rows, o, show);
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

// ---- reports, in Markdown. Everything in them comes from what was saved, and nothing is guessed
const md = (s: string) => s.replace(/\r?\n/g, ' ').replace(/([\\`*_|<>[\]#])/g, '\\$1');
const code = (s: string) => '`' + s.replace(/`/g, "'").replace(/\|/g, '%7C').replace(/\s+/g, ' ') + '`';
const stamp = (t: number) => new Date(t).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
const table = (head: string[], rows: string[][]) => [`| ${head.join(' | ')} |`, `|${' --- |'.repeat(head.length)}`, ...rows.map((r) => `| ${r.join(' | ')} |`)].join('\n');
const n = (k: number, one: string, many = one + 's') => `${k} ${k === 1 ? one : many}`;
/** The team's word counts first, as it does in every export. */
const sorted = (rows: ExportRow[]) => {
  const bad = rows.filter(isBad);
  return { bad, block: bad.filter((r) => (r.verdict === 'Malicious' || r.team) && !r.care.length), check: bad.filter((r) => !((r.verdict === 'Malicious' || r.team) && !r.care.length)), cleared: rows.filter((r) => r.team?.verdict === 'False positive') };
};
const frame = (o: Options, body: string[]) => [...(o.tlp ? [`**${o.tlp}**`] : []), ...body, ...(o.tlp ? [`**${o.tlp}**`] : [])].join('\n\n') + '\n';
/** Free text can hold live links too. */
const safe = (s: string, o: Options) => md(o.defang ? s.replace(/\bhttp(s?):\/\//gi, 'hxxp$1://') : s);

function ticket(rows: ExportRow[], o: Options, show: (r: ExportRow) => string): string {
  const { block, check, cleared } = sorted(rows);
  const f = o.file;
  const say = (r: ExportRow) => `- ${code(show(r))} (${r.type})`;
  const known = new Map(rows.map((r) => [r.value, code(show(r))]));
  return frame(o, [
    `# ${md(o.title)}`,
    ...(f ? [[`- Status: ${f.status}`, ...(f.leadName ? [`- Lead: ${md(f.leadName)}`] : []), `- Opened: ${stamp(f.opened)}`, ...(f.closed ? [`- Closed: ${stamp(f.closed)}`] : [])].join('\n')] : []),
    '## Summary', f?.summary ? safe(f.summary, o) : `${n(rows.length, 'indicator')} looked at, ${block.length + check.length} considered bad.`,
    ...(block.length ? ['## Candidates to block', block.map(say).join('\n')] : []),
    ...(check.length ? ['## Check before blocking', check.map((r) => `${say(r)}: ${r.care.length ? 'also on ' + md(r.care.join(', ')) : r.verdict.toLowerCase()}`).join('\n')] : []),
    ...(cleared.length ? ['## Cleared by the team', cleared.map((r) => `${say(r)}: ${safe(r.team!.why, o)}`).join('\n')] : []),
    '## Indicators', table(['Indicator', 'Type', 'Verdict', 'Checked', ...(o.evidence ? ['Evidence'] : []), ...(o.notes ? ['Note'] : [])], rows.map((r) => [code(show(r)), r.type, r.verdict + (r.team ? ` (team: ${r.team.verdict.toLowerCase()})` : ''), day(r.checked),
      ...(o.evidence ? [md(r.evidence.map((e) => `${e.source}: ${e.summary}`).join('; '))] : []), ...(o.notes ? [safe([r.note, r.tags.join(', ')].filter(Boolean).join('. '), o)] : [])])),
    ...(f?.timeline.length ? ['## Timeline', [...f.timeline].reverse().map((e) => `- ${stamp(e.at)}: ${safe(e.text, o)}${e.about ? ` ${known.get(e.about) ?? ''}` : ''}${o.notes && e.link ? ` (${safe(e.link, o)})` : ''}`).join('\n')] : []),
    ...(f?.tasks.length ? ['## Tasks', f.tasks.map((t) => `- [${t.done ? 'x' : ' '}] ${safe(t.text, o)}${t.name ? ` (${md(t.name)})` : ''}`).join('\n')] : []),
  ]);
}

function summary(rows: ExportRow[], o: Options, show: (r: ExportRow) => string): string {
  const { bad, block, cleared } = sorted(rows);
  const f = o.file;
  const events = f?.timeline.filter((e) => e.kind === 'event').reverse() ?? [];
  const open = f?.tasks.filter((t) => !t.done) ?? [];
  const worst = [...bad].sort((a, b) => b.flagged - a.flagged).slice(0, 5);
  return frame(o, [
    `# ${md(o.title)}`, `As of ${day(o.now)}.${f ? ` The case is ${f.status.toLowerCase()}.` : ''}`,
    ...(f?.summary ? ['## In short', safe(f.summary, o)] : []),
    '## What was found',
    `${n(rows.length, 'indicator was', 'indicators were')} examined. ${bad.length ? `${n(bad.length, 'is', 'are')} considered bad, and ${block.length ? n(block.length, 'is a candidate', 'are candidates') + ' for blocking' : 'none can be blocked without a closer look'}.` : 'None is considered bad. That does not prove that they are safe.'}${cleared.length ? ` The team cleared ${cleared.length}.` : ''}`,
    ...(o.evidence && worst.length ? [worst.map((r) => `- ${code(show(r))}: ${r.team ? 'confirmed malicious by the team' : r.verdict.toLowerCase()}, flagged by ${r.flagged} of ${r.answered} sources`).join('\n')] : []),
    ...(events.length ? ['## What happened', events.map((e) => `- ${day(e.at)}: ${safe(e.text, o)}`).join('\n')] : []),
    ...(f ? ['## What is left', open.length ? open.map((t) => `- ${safe(t.text, o)}`).join('\n') : 'No open tasks.'] : []),
  ]);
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
/** What may go to another tool by itself. Anything on a known-safe list needs a person's word first. */
export const sendable = (rows: ExportRow[]) => stixRows(rows).filter((r) => r.team || !r.care.length);
/** What a STIX file will hold. Tools may block whatever is listed, so only bad indicators go in. */
export const stixRows = (rows: ExportRow[]) => rows.filter((r) => isBad(r) && (r.type === 'CVE' || pattern(r)));
export function stixObjects(rows: ExportRow[], o: Options): any[] {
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
  return objects.length ? [...mark, ...objects] : [];
}
function stix(rows: ExportRow[], o: Options) {
  const objects = stixObjects(rows, o);
  return { type: 'bundle', id: 'bundle--' + crypto.randomUUID(), ...(objects.length ? { objects } : {}) };
}
