/** Addresses as numbers, so ranges can be compared. IPv4 inside IPv6 (::ffff:0:0/96) is read as IPv4. */
export interface Span { v: 4 | 6; lo: bigint; hi: bigint }

export function v4(s: string): bigint | null {
  const p = s.split('.');
  if (p.length !== 4 || !p.every((o) => /^(0|[1-9]\d{0,2})$/.test(o) && +o < 256)) return null;
  return p.reduce((a, o) => a * 256n + BigInt(o), 0n);
}

export function v6(s: string): bigint | null {
  if (!/^[0-9a-f:]+$/i.test(s) || !s.includes(':')) return null;
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const parts = halves.map((h) => (h ? h.split(':') : []));
  if (!parts.flat().every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return null;
  const count = parts.flat().length;
  if (halves.length === 1 ? count !== 8 : count > 7) return null;
  const groups = halves.length === 1 ? parts[0] : [...parts[0], ...Array(8 - count).fill('0'), ...parts[1]];
  return groups.reduce((a, g) => a * 65536n + BigInt('0x' + g), 0n);
}

export function span(s: string): Span | null {
  const [ip, bits, more] = s.split('/');
  if (more !== undefined || (bits !== undefined && !/^\d{1,3}$/.test(bits))) return null;
  const four = v4(ip);
  const n = four ?? v6(ip);
  if (n === null) return null;
  const width = four === null ? 128 : 32;
  const length = bits === undefined ? width : +bits;
  if (length > width) return null;
  const size = 1n << BigInt(width - length);
  const lo = (n / size) * size;
  const mapped = 0xffffn << 32n;
  if (width === 128 && length >= 96 && lo >> 32n === 0xffffn) return { v: 4, lo: lo - mapped, hi: lo - mapped + size - 1n };
  return { v: width === 32 ? 4 : 6, lo, hi: lo + size - 1n };
}

/** True when range a holds all of range b. */
export const covers = (a: string, b: string) => { const x = span(a); const y = span(b); return !!x && !!y && x.v === y.v && x.lo <= y.lo && y.hi <= x.hi; };
export const overlaps = (a: Span, b: Span) => a.v === b.v && a.lo <= b.hi && b.lo <= a.hi;

// private, loopback, link-local, carrier, benchmark-free multicast and reserved space: no outside source knows these
const INTERNAL = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3', '::/127', 'fc00::/7', 'fe80::/10', 'ff00::/8']
  .map((r) => span(r)!);
/** True when the whole address or range is internal. */
export const isInternal = (s: string) => {
  const a = span(s);
  return !!a && INTERNAL.some((r) => r.v === a.v && r.lo <= a.lo && a.hi <= r.hi);
};

/** The host in a URL, email or plain name. Browser rules turn forms such as http://0x7f000001 into a plain address. */
export function hostOf(s: string): string {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    try {
      return new URL(s.replace(/^ftp:/i, 'http:')).hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
    } catch {
      s = s.replace(/^[^/]*\/\//, '').split(/[/?#]/)[0];
    }
  }
  return s.replace(/^.*@/, '').replace(/\.$/, '').toLowerCase();
}

/**
 * The never look up list. A domain covers its subdomains, links and email addresses,
 * and a range covers everything that overlaps it. Returns the entry that matched.
 */
export function heldBy(rules: string[], value: string): string {
  const host = hostOf(value);
  const mine = span(value) ?? span(host);
  return rules.find((rule) => {
    const r = span(rule);
    if (r) return !!mine && overlaps(r, mine);
    return value.toLowerCase() === rule || host === rule || host.endsWith('.' + rule);
  }) ?? '';
}
