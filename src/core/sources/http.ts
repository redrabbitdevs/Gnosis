import { SourceError, type Http } from '../types.ts';

/** One request, with each kind of failure turned into words a person can act on. Returns null for "not found". */
export async function getJson(http: Http, url: string, init: RequestInit = {}): Promise<any> {
  let res: Response;
  try {
    res = await http(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(20_000) });
  } catch (e) {
    throw new SourceError('down', (e as Error).name === 'TimeoutError' ? 'Timed out' : 'Could not be reached');
  }
  if (res.status === 404) return null;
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
    return await res.json();
  } catch {
    throw new SourceError('down', 'Sent something unreadable');
  }
}

export const day = (v: unknown): string => {
  const d = typeof v === 'number' ? new Date(v * 1000) : typeof v === 'string' ? new Date(v.replace(' UTC', 'Z').replace(' ', 'T')) : null;
  return d && !isNaN(+d) ? d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }) : '';
};
export const facts = (...pairs: [string, unknown][]): [string, string][] =>
  pairs.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => [k, String(v)]);
export const count = (n: number, one: string, many = one + 's') => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;
