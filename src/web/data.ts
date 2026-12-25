import type { Config } from '../core/api.ts';
import { holdEntry } from '../core/detect.ts';
import { KEYS } from '../core/sources/index.ts';
import type { KeyId } from '../core/types.ts';

/** The GitHub Pages build identifies indicators only. Lookups there wait for the helper. */
export const PAGES = import.meta.env.MODE === 'pages';

export async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  let r: Response;
  try {
    r = await fetch('/api/' + path, { method, headers: body === undefined ? undefined : { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    throw new Error('The Gnosis server is not answering. Check that it is still running.');
  }
  const out = await r.json().catch(() => null);
  // signed out elsewhere, or too long ago
  if (r.status === 401) dispatchEvent(new Event('gnosis-out'));
  if (!r.ok || out === null) throw new Error(out?.error ?? 'The Gnosis server is not answering. Check that it is still running.');
  return out as T;
}

const HOLD = 'gnosis.hold';
const NO_KEYS = Object.fromEntries(Object.keys(KEYS).map((k) => [k, { shared: null, mine: null }])) as Config['keys'];
function local(): Config {
  try { return { keys: NO_KEYS, hold: JSON.parse(localStorage.getItem(HOLD) ?? '[]') }; } catch { return { keys: NO_KEYS, hold: [] }; }
}
const keep = (hold: Config['hold']): Config => { localStorage.setItem(HOLD, JSON.stringify(hold)); return local(); };

export const getConfig = async (): Promise<Config> => PAGES ? local() : call('GET', 'config');
export async function addHold(text: string, why: string): Promise<Config> {
  const value = holdEntry(text);
  if (!value) throw new Error('Enter a domain, address, range or exact value.');
  return PAGES ? keep([{ value, why: why.trim(), at: Date.now() }, ...local().hold.filter((h) => h.value !== value)]) : call('POST', 'hold', { value: text, why });
}
export const dropHold = async (value: string): Promise<Config> =>
  PAGES ? keep(local().hold.filter((h) => h.value !== value)) : call('DELETE', 'hold?value=' + encodeURIComponent(value));

export const haveKeys = (c: Config): KeyId[] => (Object.keys(c.keys) as KeyId[]).filter((k) => c.keys[k].shared || c.keys[k].mine);

export const dateTime = (t: number) => new Date(t).toLocaleString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
export function ago(t: number, now: number): string {
  const m = Math.max(0, Math.round((now - t) / 60_000));
  const say = (n: number, unit: string) => `${n} ${unit}${n === 1 ? '' : 's'} ago`;
  return m < 1 ? 'just now' : m < 60 ? say(m, 'minute') : m < 48 * 60 ? say(Math.round(m / 60), 'hour') : say(Math.round(m / 1440), 'day');
}

export const date = (t: number) => new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
