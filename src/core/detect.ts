import type { Ioc, IocType } from './types.ts';
import { heldBy, hostOf, isInternal, v4, v6 } from './net.ts';

const HOST = /^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{2,59})$/i;
const FILEISH = /\.(zip|mov|sh|py|pl|rs|md|app)$/i;
const INTERNAL_NAME = /(^|\.)(localhost|localdomain|local|internal|intranet|private|corp|lan|home|home\.arpa)$/i;
const PURL = /^pkg:[a-z][a-z0-9.+-]*\/[^\s?#]+/i;
const WALLET = [/^bc1[a-z0-9]{11,71}$/i, /^[13][1-9A-HJ-NP-Za-km-z]{25,34}$/, /^0x[0-9a-f]{40}$/i, /^T[1-9A-HJ-NP-Za-km-z]{33}$/];
const DNS = ['8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9'];

/** Values with the same shape: read as the first unless switched, or written with a prefix such as imphash: */
export const ALIKE: Partial<Record<IocType, IocType>> = { MD5: 'imphash', 'SHA-256': 'Certificate' };

export function refang(s: string): string {
  return s
    .replace(/\[:\/\/\]/g, '://')
    .replace(/h(xx|tt)p(s?)\s*(\[:\]|:)/gi, 'http$2:')
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.')
    .replace(/\[:\]/g, ':')
    .replace(/\[at\]|\(at\)|\[@\]/gi, '@');
}

export interface Shape { type: IocType | 'Unknown'; value: string; note?: string; skip?: boolean; locked?: boolean; fixed?: boolean }

/** What a single cleaned value is, from the most distinctive shape to domains last. */
export function shape(t: string): Shape {
  const p = t.match(/^(md5|imphash|sha256|cert|tlsh)[:=]([0-9a-z]+)$/i);
  if (p) {
    const c = shape(p[2]);
    const k = p[1].toLowerCase();
    if (c.type === 'MD5' && (k === 'md5' || k === 'imphash')) return { ...c, type: k === 'md5' ? 'MD5' : 'imphash', fixed: true };
    if (c.type === 'SHA-256' && (k === 'sha256' || k === 'cert')) return { ...c, type: k === 'cert' ? 'Certificate' : 'SHA-256', fixed: true };
    if (c.type === 'TLSH' && k === 'tlsh') return c;
  }
  if (PURL.test(t)) return { type: 'Package', value: t };
  if (/^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/i.test(t)) return { type: 'Advisory', value: 'GHSA' + t.slice(4).toLowerCase() };
  if (/^AS\d{1,10}$/i.test(t) && +t.slice(2) < 4294967296) return { type: 'ASN', value: t.toUpperCase() };
  const net = t.match(/^([0-9a-f.:]+)\/(\d{1,3})$/i);
  if (net) {
    const four = v4(net[1]) !== null;
    if (four ? +net[2] <= 32 : v6(net[1]) !== null && +net[2] <= 128) {
      const value = t.toLowerCase();
      if (isInternal(value)) return { type: 'IP range', value, skip: true, locked: true, note: 'Private range, skipped' };
      return { type: 'IP range', value, note: four && +net[2] < 24 ? 'Wider than /24, which a free AbuseIPDB key may refuse' : undefined };
    }
  }
  if (/^(T1)?[0-9a-f]{70}$/i.test(t)) return { type: 'TLSH', value: t.toUpperCase() };
  if (WALLET.some((w) => w.test(t))) return { type: 'Wallet', value: t };
  if (/^CVE-\d{4}-\d{4,19}$/i.test(t)) return { type: 'CVE', value: t.toUpperCase() };
  if (/^(https?|ftp):\/\/[^/]+/i.test(t)) {
    const host = hostOf(t);
    if (!URL.canParse(t)) return { type: 'Unknown', value: t, skip: true, locked: true, note: 'Not a complete link, so it will not be looked up' };
    if (isInternal(host) || INTERNAL_NAME.test(host)) return { type: 'URL', value: t, skip: true, locked: true, note: 'Internal address, skipped' };
    return { type: 'URL', value: t };
  }
  if (/^[^@\s]+@[^@\s]+$/.test(t) && HOST.test(t.split('@')[1])) return INTERNAL_NAME.test(t) ? { type: 'Email', value: t.toLowerCase(), skip: true, locked: true, note: 'Internal address, skipped' } : { type: 'Email', value: t.toLowerCase(), note: 'Its domain is what gets looked up' };
  if (/^[0-9a-f]+$/i.test(t)) {
    const type = ({ 32: 'MD5', 40: 'SHA-1', 64: 'SHA-256', 128: 'SHA-512' } as Record<number, IocType>)[t.length];
    if (type) return { type, value: t.toLowerCase() };
  }
  const bare = t.replace(/:\d{1,5}$/, '');
  if (v4(bare) !== null) return isInternal(bare) ? { type: 'IPv4', value: bare, skip: true, locked: true, note: 'Private address, skipped' } : { type: 'IPv4', value: bare };
  if (v6(t) !== null) return isInternal(t) ? { type: 'IPv6', value: t.toLowerCase(), skip: true, locked: true, note: 'Private address, skipped' } : { type: 'IPv6', value: t.toLowerCase() };
  if (HOST.test(t)) {
    if (INTERNAL_NAME.test(t)) return { type: 'Domain', value: t.toLowerCase(), skip: true, locked: true, note: 'Internal name, skipped' };
    return { type: 'Domain', value: t.toLowerCase(), note: FILEISH.test(t) ? 'Could be a file name. Skip it if so' : undefined };
  }
  return { type: 'Unknown', value: t, skip: true, locked: true, note: 'Not recognized, so it will not be looked up' };
}

/** True for anything whose host only means something inside a network. Asked again right before a question goes out. */
export function isLocal(value: string): boolean {
  const host = hostOf(value);
  return isInternal(value) || isInternal(host) || INTERNAL_NAME.test(host);
}

const SECRET = /(token|secret|signature|password|passwd|apikey|session|invite|ticket|jwt)$|^(key|sig|pwd|pass|reset|code|sid|auth|otp|api_key)$/i;
/** A link that may let its holder in: a named secret, a sign-in, an email address or a long random part. */
export function isPrivateLink(u: string): boolean {
  const m = u.match(/^[a-z]+:\/\/([^/?#]*)(.*)$/i);
  if (!m) return false;
  if (/@|%40/i.test(u)) return true;
  const parts = m[2].split(/[?&;#]/);
  const path = parts.shift()!;
  return parts.some((q) => {
    const i = q.indexOf('=');
    return i > 0 && q.length - i > 6 && (SECRET.test(q.slice(0, i)) || /^eyJ/.test(q.slice(i + 1)));
  }) || path.split('/').some((x) => x.length >= 20 && /\d/.test(x) && /[a-z]/i.test(x) && !/[.-]/.test(x));
}

/** What the person changed on the Look up screen. Keys are Item.key. */
export interface Choices {
  /** Include something skipped, or skip something included. */
  flip?: Record<string, boolean>;
  /** Send a private link whole. */
  full?: Record<string, boolean>;
  /** Read every hash of this shape as its look-alike. */
  read?: Partial<Record<IocType, boolean>>;
}
export interface Rules {
  hold: string[];
  /** Why a type cannot be looked up now, or '' if it can. */
  blocked(type: IocType): string;
}
export interface Item extends Shape {
  key: string;
  skipped: boolean;
  held: boolean;
  isPrivate: boolean;
  /** What outside sources will be told. */
  asks: Ioc | null;
  /** An email address is only sent whole when a source that needs it has a key. */
  also?: Ioc;
}

/**
 * Turns pasted text into the exact list of things that would be sent out.
 * The screen uses it to preview, and the server runs it again before asking anyone.
 */
export function parse(text: string, choices: Choices, rules: Rules): { items: Item[]; duplicates: number; asks: Ioc[] } {
  const seen = new Set<string>();
  const items: Item[] = [];
  let duplicates = 0;
  const parts = refang(text).split(/[\s,;"'<>|]+/)
    .map((t) => t.replace(/^[([]+|[)\].]+$/g, '').replace(/([^:]):$/, '$1')).filter(Boolean);
  for (const t of parts) {
    const c = shape(t);
    const other = c.type !== 'Unknown' && !c.fixed && choices.read?.[c.type] ? ALIKE[c.type] : undefined;
    if (other) c.type = other;
    const key = c.type + ' ' + c.value;
    if (seen.has(key)) { duplicates++; continue; }
    seen.add(key);
    items.push(decide(c, key, choices, rules));
  }
  const asks = new Map<string, Ioc>();
  for (const i of items) for (const a of [i.asks, i.also]) if (a) asks.set(a.type + ' ' + a.value, a);
  return { items, duplicates, asks: [...asks.values()] };
}

function decide(c: Shape, key: string, choices: Choices, rules: Rules): Item {
  const base = { ...c, key, held: false, isPrivate: false, asks: null, skipped: true };
  if (c.type === 'Unknown') return base;
  // before anything else, and nothing on the screen can override it
  if (heldBy(rules.hold, c.value)) return { ...base, held: true, locked: true, note: 'Held back. It is on your never look up list' };
  if (c.locked) return base;
  const isPrivate = c.type === 'URL' && isPrivateLink(c.value);
  const trim = isPrivate && !choices.full?.[key];
  const host = hostOf(c.value);
  const asks: Ioc = trim || c.type === 'Email'
    ? { type: v4(host) !== null ? 'IPv4' : v6(host) !== null ? 'IPv6' : 'Domain', value: host }
    : { type: c.type, value: c.value };
  // an address or link can hide an internal host that only shows once it is taken apart
  if (isLocal(asks.value)) return { ...base, locked: true, note: 'Internal address, skipped' };
  const why = rules.blocked(asks.type);
  if (why) return { ...base, locked: true, note: why };
  let note = c.note;
  if (isPrivate) note = trim ? `Looks like a private link. Only ${host} is looked up` : 'The full link will be sent to outside sources';
  else if (DNS.includes(c.value)) note = 'Public DNS server. Check before blocking it';
  const skipped = choices.flip?.[key] ? !c.skip : !!c.skip;
  const whole = c.type === 'Email' && !rules.blocked('Email');
  if (whole) note = 'Its domain is looked up, and the full address goes to Have I Been Pwned';
  return { ...base, note, isPrivate, skipped, asks: skipped ? null : asks, ...(whole && !skipped ? { also: { type: c.type, value: c.value } } : {}) };
}

/** One exact value from another tool. Null if it is not an indicator, and 'held' if it, or part of it, must stay inside. */
export function one(value: string, rules: Rules): Ioc | 'held' | null {
  const c = shape(refang(value.trim()));
  if (c.type === 'Unknown') return null;
  const d = decide({ ...c, skip: false }, '', {}, rules);
  return d.asks && !d.isPrivate ? { type: c.type, value: c.value } : 'held';
}
/** Cleans an entry for the never look up list. Returns null if it is not something that can be held. */
export function holdEntry(text: string): string | null {
  const t = refang(text.trim()).replace(/^\*\./, '').replace(/^\./, '').toLowerCase();
  const c = shape(t);
  if (c.type === 'Unknown') return null;
  return c.type === 'URL' ? t : c.type === 'Domain' ? t.replace(/\.$/, '') : c.value.toLowerCase();
}
