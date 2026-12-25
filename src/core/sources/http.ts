import { readText } from '../body.ts';
import { SourceError, type Http, type Related } from '../types.ts';

/** Some services refuse requests that carry a runtime's default name, so Gnosis gives its own. */
export const named: Http = (url, init = {}) => fetch(url, { ...init, headers: { 'User-Agent': 'Gnosis', ...init.headers } });

/** One request, with each kind of failure turned into words a person can act on. Returns null for "not found". */
export async function getJson(http: Http, url: string, init: RequestInit = {}): Promise<any> {
  let res: Response;
  try {
    res = await http(url, { redirect: 'error', ...init, signal: AbortSignal.timeout(20_000) });
  } catch (e) {
    throw new SourceError('down', (e as Error).name === 'TimeoutError' ? 'Timed out' : 'Could not be reached');
  }
  if (res.status === 404) return null;
  if (res.status === 403 && res.headers.get('x-ratelimit-remaining') === '0') throw new SourceError('limit', 'Limit of your plan reached');
  if (res.status === 401 || res.status === 403) throw new SourceError('key', 'The API key was refused');
  if (res.status === 402) throw new SourceError('limit', 'Limit of your plan reached');
  if (res.status === 429) {
    // a daily limit says how long is left; anything over a few minutes is not worth waiting for
    const wait = Number(res.headers.get('retry-after'));
    throw new SourceError(wait > 300 || res.headers.get('x-ratelimit-remaining') === '0' ? 'limit' : 'busy', 'Limit of your plan reached');
  }
  if (res.status >= 500) throw new SourceError('down', 'Had a problem on its side');
  if (!res.ok) throw new SourceError('down', `Refused the request (${res.status})`);
  try {
    return JSON.parse(await readText(res));
  } catch {
    throw new SourceError('down', 'Sent something unreadable');
  }
}

/** The first few different values, and how many more there are. */
export const list = (all: unknown[], max = 5): string => {
  const v = [...new Set(all.filter((x) => typeof x === 'string' && x).map(String))];
  return v.slice(0, max).join(', ') + (v.length > max ? ` and ${v.length - max} more` : '');
};
/** Names that say what something is. "Trojan" or "generic" would tie unrelated files together. */
export const malware = (...names: unknown[]): string[] | undefined => {
  const v = [...new Set(names.flat().filter((n): n is string => typeof n === 'string' && n.length > 2 && n.length < 80 && !/^(unknown.*|generic|agent|malware|trojan|none|n\/a|adware|unsafe)$/i.test(n.trim())).map((n) => n.trim()))].slice(0, 5);
  return v.length ? v : undefined;
};
export const known = (how: string, values: unknown): Related[] =>
  [...new Set((Array.isArray(values) ? values : []).filter((v) => typeof v === 'string' && v && v.length < 2000))].slice(0, 25).map((value) => ({ value, how }));

/** A date as a number, or nothing if it cannot be read. */
export const when = (v: unknown): number | undefined => {
  const t = typeof v === 'number' ? v * 1000 : typeof v === 'string' && v ? +new Date(v.replace(' UTC', 'Z').replace(' ', 'T')) : NaN;
  return Number.isFinite(t) && t > 0 ? t : undefined;
};
export const day = (v: unknown): string => {
  const d = typeof v === 'number' ? new Date(v * 1000) : typeof v === 'string' ? new Date(v.replace(' UTC', 'Z').replace(' ', 'T')) : null;
  return d && !isNaN(+d) ? d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }) : '';
};
export const facts = (...pairs: [string, unknown][]): [string, string][] =>
  pairs.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => [k, String(v)]);
export const count = (n: number, one: string, many = one + 's') => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;
