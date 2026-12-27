import type { Config } from '../core/api.ts';
import { PAGES, SOURCES } from '../core/sources/index.ts';
import type { KeyId } from '../core/types.ts';

export { PAGES };

const waiting = new Map<number, [(out: any) => void, (e: Error) => void]>();
let backend: Worker | null = null;
let count = 0;
function local<T>(method: string, path: string, body?: unknown): Promise<T> {
  if (!backend) {
    backend = new Worker(new URL('./backend.ts', import.meta.url), { type: 'module' });
    backend.onmessage = ({ data }) => { const w = waiting.get(data.n); waiting.delete(data.n); if (data.error) w?.[1](new Error(data.error)); else w?.[0](data.out); };
    backend.onerror = () => { for (const [, no] of waiting.values()) no(new Error('This browser could not start Gnosis. Update it, or try another one.')); waiting.clear(); };
    navigator.storage?.persist?.();
  }
  return new Promise((ok, no) => { waiting.set(++count, [ok, no]); backend!.postMessage({ n: count, method, path, body }); });
}

export async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  if (PAGES) return local(method, path, body);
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

export const getConfig = (): Promise<Config> => call('GET', 'config');
export const addHold = (value: string, why: string): Promise<Config> => call('POST', 'hold', { value, why });
export const dropHold = (value: string): Promise<Config> => call('DELETE', 'hold?value=' + encodeURIComponent(value));

/** Whether this version can use a key at all. */
export const usable = (k: KeyId) => SOURCES.some((s) => s.key === k);
const added = (c: Config) => (Object.keys(c.keys) as KeyId[]).filter((k) => c.keys[k].shared || c.keys[k].mine);
export const haveKeys = (c: Config): KeyId[] => added(c).filter(usable);
export const unusable = (c: Config): KeyId[] => added(c).filter((k) => !usable(k));

export const dateTime = (t: number) => new Date(t).toLocaleString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
export function ago(t: number, now: number): string {
  const m = Math.max(0, Math.round((now - t) / 60_000));
  const say = (n: number, unit: string) => `${n} ${unit}${n === 1 ? '' : 's'} ago`;
  return m < 1 ? 'just now' : m < 60 ? say(m, 'minute') : m < 48 * 60 ? say(Math.round(m / 60), 'hour') : say(Math.round(m / 1440), 'day');
}

export const date = (t: number) => new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
