import tlds from 'tlds/index.json' with { type: 'json' };
import { parse, refang, type Rules } from './detect.ts';
import { TLP, type Tlp } from './tlp.ts';
import type { IocType } from './types.ts';

export interface Find {
  key: string;
  type: IocType;
  value: string;
  /** The words around it, or why it was left out. */
  about: string;
  /** Not chosen to begin with. */
  out: boolean;
  /** Cannot be chosen at all. */
  locked: boolean;
  /** What goes into the lookup. A private link is already cut down to its domain here. */
  send: string;
}

const NET: IocType[] = ['IPv4', 'IPv6', 'IP range', 'Domain', 'URL', 'Email'];
const REAL = new Set<string>(tlds);
// endings that are real domains too, but in a report nearly always a file
const FILE = /\.(zip|mov|sh|py|pl|rs|md|app|cab|exe|dll|sys|bat|cmd|ps1|psm1|vbs|vbe|js|jse|ts|hta|lnk|iso|img|vhdx?|msi|scr|jar|apk|bin|dat|tmp|log|txt|rtf|pdf|docx?|docm|xlsx?|xlsm|pptx?|html?|php|aspx?|jsp|json|xml|ya?ml|ini|cfg|conf|reg|rar|7z|gz|tar|png|jpe?g|gif|svg|eml|msg|csv|one|dmg|pkg|elf|so)$/i;
const PREFIX: Partial<Record<IocType, string>> = { MD5: 'md5:', imphash: 'imphash:', 'SHA-256': 'sha256:', Certificate: 'cert:' };

/** Finds what is worth looking up in prose. Everything it leaves out is still listed, with the reason. */
export function pull(text: string, rules: Rules): Find[] {
  const by = new Map<string, Find & { danger: boolean; file: boolean; version: boolean; odd: boolean; reason: string }>();
  for (const m of text.matchAll(/[^\s<>"'|;,`\u201c\u201d\u2018\u2019\u00ab\u00bb]+/g)) {
    const raw = m[0];
    const t = refang(raw);
    let c = read(t, rules);
    // "url=https://…", "[text](https://…)" and "IP:203.0.113.47"
    if (!c || c.type === 'Unknown') { const at = t.search(/https?:\/\//i); c = read(at > 0 ? t.slice(at) : t.replace(/^[a-z0-9-]+[:=]|^[*_]+|[*_]+$/gi, ''), rules); }
    if (!c || c.type === 'Unknown') continue;
    const ioc = c.isPrivate && c.asks ? c.asks : { type: c.type as IocType, value: c.value };
    const key = ioc.type + ' ' + ioc.value;
    const danger = t !== raw;
    const had = by.get(key);
    if (had) { had.danger ||= danger; continue; }
    const start = text.lastIndexOf('\n', m.index) + 1;
    const end = text.indexOf('\n', m.index);
    const line = text.slice(start, end < 0 ? undefined : end);
    const at = m.index - start;
    by.set(key, {
      key, ...ioc, danger, out: false, locked: !!c.locked,
      about: c.isPrivate ? 'From a link that looks private. Only its domain is looked up' : around(line, at, at + raw.length),
      reason: c.locked ? c.note ?? '' : '',
      send: (c.fixed ? PREFIX[ioc.type] ?? '' : '') + ioc.value,
      file: ioc.type === 'Domain' && FILE.test(ioc.value),
      version: ioc.type === 'IPv4' && /\b(version|ver|v|build|release)\.?$/i.test(line.slice(0, at).trimEnd()),
      odd: ioc.type === 'Domain' && !REAL.has(ioc.value.split('.').at(-1)!) && !/\.xn--[^.]+$/.test(ioc.value),
    });
  }
  const all = [...by.values()];
  // when a writer defangs the bad ones, the rest are usually the writer's own links
  const marked = all.some((x) => x.danger);
  return all.map(({ danger, file, version, odd, reason, ...f }) => {
    const why = reason || (danger ? '' : file ? 'Looks like a file name' : version ? 'Looks like a version number' : odd ? 'Does not end like a real domain'
      : marked && NET.includes(f.type) ? 'Written as a normal link, so probably not a threat' : '');
    return why ? { ...f, about: why, out: true } : f;
  });
}
const read = (t: string, rules: Rules) => parse(t, {}, rules).items[0];

function around(line: string, from: number, to: number): string {
  let s = line.slice(Math.max(0, from - 40), to + 40);
  if (from > 40) s = '\u2026' + s.replace(/^\S*\s/, '');
  if (to + 40 < line.length) s = s.replace(/\s\S*$/, '') + '\u2026';
  return s.trim();
}

/** The label written in a report. If there are several, the strictest one counts. */
export function findLabel(text: string): Tlp | null {
  const all = [...text.matchAll(/\bTLP\s?:\s?(RED|AMBER\s?\+\s?STRICT|AMBER|GREEN|CLEAR|WHITE)(?![\w+])/gi)].map((m) => 'TLP:' + m[1].toUpperCase().replace(/\s/g, '').replace('WHITE', 'CLEAR'));
  return (Object.keys(TLP) as Tlp[]).find((t) => all.includes(t)) ?? null;
}
