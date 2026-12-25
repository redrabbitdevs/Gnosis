import { one, type Rules } from './detect.ts';
import { stricter, TLP, tlpOf, type Tlp } from './tlp.ts';
import type { Ioc } from './types.ts';

/** What feeds, files and tools can put into one collection. */
export const MOST = 2000;
/** Something another platform listed. It is that platform's word, so it never sets a verdict here. */
export interface Listed extends Ioc { about: string }
export interface Import { items: Listed[]; /** The strictest label on anything in it. */ tlp: Tlp | null; /** Taken back by whoever listed them. */ gone: Ioc[]; left: { expired: number; complex: number; held: number; unknown: number } }

// labels of TLP 2.0, and of version 1, which many feeds still use
const LABELS = new Map<string, Tlp>([...(Object.entries(TLP) as [Tlp, { stix: string }][]).map(([t, x]) => [x.stix, t] as [string, Tlp]),
  ['613f2e26-407d-48c7-9eca-b8e91df99dc9', 'TLP:CLEAR'], ['34098fce-860f-48ae-8e50-ebd3cc5e41da', 'TLP:GREEN'], ['f88d31f6-486f-44da-b317-01333bde0b82', 'TLP:AMBER'], ['5e57c739-391a-4eb3-b6be-7d15ca92d5ed', 'TLP:RED']]);
const FIELD: Record<string, string> = { 'ipv4-addr:value': '', 'ipv6-addr:value': '', 'domain-name:value': '', 'url:value': '', 'email-addr:value': '', 'file:hashes.md5': 'md5:', 'file:hashes.sha-1': '', 'file:hashes.sha-256': 'sha256:', 'file:hashes.sha-512': '', 'file:hashes.imphash': 'imphash:', 'x509-certificate:hashes.sha-256': 'cert:', 'autonomous-system:number': 'AS' };
const text = (v: unknown, max = 200) => (typeof v === 'string' ? v.replace(/\s+/g, ' ').trim().slice(0, max) : '');

// sticky, so each character is read once: other tools send these, and a slow pattern would hold up everyone
const PART = /\s+|'((?:[^'\\]|\\[^])*)'|[a-z][\w-]*:[\w-]+(?:\.(?:'[\w-]+'|[\w-]+))*|\d+(?![\w.])|[A-Z]+\b|[=[\]()]/iy;
/** The values in a pattern, or null if they mean something only together or in a way this cannot tell. */
export function values(pattern: string): string[] | null {
  const parts: string[] = [];
  if (pattern.length > 100_000) return null;
  PART.lastIndex = 0;
  for (let at = 0; at < pattern.length; at = PART.lastIndex) {
    const m = PART.exec(pattern);
    if (!m) return null;
    if (m[1] !== undefined) parts.push("'" + m[1].replace(/\\([^])/g, '$1'));
    else if (m[0].trim()) parts.push(m[0]);
  }
  const out: string[] = [];
  let and = false;
  let files = true;
  for (let i = 0; i < parts.length; i++) {
    const t = parts[i];
    if (/^[[\]()]$/.test(t) || t.toUpperCase() === 'OR') continue;
    if (t.toUpperCase() === 'AND') { and = true; continue; }
    const field = t.toLowerCase().replaceAll("'", '').replace(/hashes\.sha(\d)/, 'hashes.sha-$1');
    const value = parts[i + 2];
    if (!Object.hasOwn(FIELD, field) || !/^(=|ISSUBSET)$/i.test(parts[i + 1] ?? '') || !/^['\d]/.test(value ?? '')) return null;
    out.push(FIELD[field] + value.replace(/^'/, ''));
    files &&= field.startsWith('file:hashes.');
    i += 2;
  }
  // several hashes of one file all name that file, so each stands alone. Anything else joined by AND does not
  return out.length && (!and || (files && parts.filter((t) => t === '[').length === 1)) ? out : null;
}

/** Reads a STIX 2 bundle or a TAXII envelope. Only what could be looked up is kept. */
export function readStix(body: any, rules: Pick<Rules, 'hold'>, now = Date.now()): Import {
  const objects: any[] = Array.isArray(body?.objects) ? body.objects.filter((o: any) => o && typeof o === 'object') : [];
  const items = new Map<string, Listed>();
  const gone = new Map<string, Ioc>();
  const out: Import = { items: [], tlp: null, gone: [], left: { expired: 0, complex: 0, held: 0, unknown: 0 } };
  const marks = new Map(objects.filter((o) => o.type === 'marking-definition').map((o) => [o.id, o]));
  const labelOf = (ref: string): Tlp | null => {
    const known = LABELS.get(String(ref).toLowerCase().replace('marking-definition--', ''));
    if (known) return known;
    const m = marks.get(ref);
    return [...Object.values(m?.extensions ?? {}).map((e: any) => e?.tlp_2_0), m?.definition?.tlp, m?.name].map(tlpOf).find(Boolean) ?? null;
  };
  const add = (o: any, value: string, about: string, dead: boolean) => {
    // a mark on one property counts for the whole, because what is kept mixes several of them
    const refs = [o.object_marking_refs, Array.isArray(o.granular_markings) ? o.granular_markings.map((g: any) => g?.marking_ref) : []].flatMap((l) => (Array.isArray(l) ? l : []));
    for (const ref of refs) out.tlp = stricter(labelOf(ref), out.tlp);
    const r = one(value, { hold: rules.hold, blocked: () => '' });
    if (r === null) { out.left.unknown++; return; }
    if (r === 'held') { out.left.held++; return; }
    const key = r.type + ' ' + r.value;
    if (dead) gone.set(key, r); else if (!items.has(key)) items.set(key, { ...r, about });
  };
  const judged = objects.filter((o) => o.type === 'indicator' || o.type === 'vulnerability');
  for (const o of judged) {
    const over = +new Date(o.valid_until ?? NaN) < now;
    const dead = o.revoked === true;
    if (over && !dead) { out.left.expired++; continue; }
    if (o.type === 'vulnerability') { const id = [o.name, ...(Array.isArray(o.external_references) ? o.external_references.map((r: any) => r?.external_id) : [])].find((x) => /^CVE-\d{4}-\d{4,}$/i.test(x ?? '')); if (id) add(o, id, text(o.description), dead); else out.left.unknown++; continue; }
    const all = typeof o.pattern === 'string' && (o.pattern_type ?? 'stix') === 'stix' ? values(o.pattern) : null;
    if (!all) { out.left.complex++; continue; }
    const kinds = text((o.indicator_types ?? o.labels ?? []).filter?.((x: unknown) => typeof x === 'string').join(', '), 100);
    for (const v of all) add(o, v, [kinds, Number.isInteger(o.confidence) ? `${o.confidence}% confidence` : '', text(o.name) === v ? '' : text(o.name), text(o.description)].filter(Boolean).join('. ').slice(0, 300), dead);
  }
  // plain observations count only when nothing in the file is called an indicator
  if (!judged.length) for (const o of objects) if (/^(ipv4-addr|ipv6-addr|domain-name|url|email-addr)$/.test(o.type) && typeof o.value === 'string') add(o, o.value, 'Seen, not judged', false);
  out.items = [...items.values()];
  out.gone = [...gone].filter(([k]) => !items.has(k)).map(([, v]) => v);
  return out;
}
export const countLeft = (l: Import['left']) => l.expired + l.complex + l.held + l.unknown;
