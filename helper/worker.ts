import { KEYS, sourceById } from '../src/core/sources/index.ts';
import { named } from '../src/core/sources/http.ts';
import { shape } from '../src/core/detect.ts';
import { SourceError, type Http, type KeyId } from '../src/core/types.ts';

/**
 * Asks the sources on behalf of the GitHub Pages version, because browsers may not ask most of them directly.
 * It stores nothing and logs nothing. ORIGIN is the site that may use it, INVITE holds one or more codes
 * separated by spaces, each with an optional daily number such as code:2000, and each shared key is a secret such as KEY_VIRUSTOTAL.
 */
export interface Env { ORIGIN?: string; INVITE?: string; /** Counts what each code used. */ QUOTA?: { idFromName(n: string): any; get(id: any): { fetch(url: string, init: RequestInit): Promise<Response> } }; [key: `KEY_${string}`]: string | undefined }

const hash = async (s: string) => new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
/** Compares every code in full, so timing says nothing about how close a guess was. */
async function invited(code: string, env: Env): Promise<{ name: string; perDay: number } | null> {
  const mine = await hash(code);
  let found: { name: string; perDay: number } | null = null;
  for (const entry of (env.INVITE ?? '').split(/\s+/)) {
    const [, c, n] = entry.match(/^(.*?)(?::(\d+))?$/)!;
    if (c.length < 20) continue;
    // named by its hash, so the code itself is stored nowhere else
    if ((await hash(c)).reduce((d, b, i) => d | (b ^ mine[i]), 0) === 0) found = { name: [...mine].map((b) => b.toString(16).padStart(2, '0')).join(''), perDay: n ? Number(n) : PER_DAY };
  }
  return found;
}
const PER_MINUTE = 120;
const PER_DAY = 500;
const MAX_BODY = 10_000;

/** One per invite code. Counts every question for a minute, and those with a shared key for a day. */
export class Quota {
  private storage: { get(k: string): Promise<any>; put(k: string, v: unknown): Promise<void> };
  constructor(state: { storage: Quota['storage'] }) { this.storage = state.storage; }
  async fetch(req: Request): Promise<Response> {
    const { shared, perDay } = await req.json() as { shared: boolean; perDay: number };
    const now = new Date().toISOString();
    const [day, minute] = [now.slice(0, 10), now.slice(0, 16)];
    const was = await this.storage.get('used') ?? {};
    const used = { day, minute, today: was.day === day ? was.today : 0, now: was.minute === minute ? was.now : 0 };
    if (used.now >= PER_MINUTE) return new Response('busy');
    if (shared && used.today >= perDay) return new Response('limit');
    used.now++;
    if (shared) used.today++;
    await this.storage.put('used', used);
    return new Response('');
  }
}

/** Reads no more than a question can need, even when the sender does not say how long it is. */
async function short(req: Request): Promise<string | null> {
  if (Number(req.headers.get('Content-Length')) > MAX_BODY) return null;
  const reader = req.body?.getReader();
  if (!reader) return '';
  const text = new TextDecoder();
  let out = '';
  for (let size = 0; ;) {
    const { done, value } = await reader.read();
    if (done) return out + text.decode();
    size += value.length;
    if (size > MAX_BODY) { await reader.cancel().catch(() => {}); return null; }
    out += text.decode(value, { stream: true });
  }
}
const shared = (id: KeyId, env: Env) => env[`KEY_${id.toUpperCase()}`] ?? '';
// a source that sends us somewhere else is treated as a failure, so a key never follows a redirect. RDAP is meant to redirect
const http: Http = (url, init = {}) => named(url, { ...init, redirect: init.redirect === 'follow' ? 'follow' : 'manual' });

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const origin = req.headers.get('Origin');
    const cors: Record<string, string> = env.ORIGIN && origin === env.ORIGIN
      ? { 'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Headers': 'authorization, content-type, x-source-key', 'Access-Control-Allow-Methods': 'GET, POST', 'Access-Control-Max-Age': '86400' } : {};
    const say = (status: number, body: unknown) => Response.json(body, { status, headers: { ...cors, Vary: 'Origin', 'Cache-Control': 'no-store' } });
    if (!env.ORIGIN || !env.INVITE || !env.QUOTA) return say(503, { error: 'This helper is not set up yet. Set ORIGIN and INVITE, and deploy it with its own settings file.' });
    if (origin !== env.ORIGIN) return say(403, { error: 'This helper belongs to another site.' });
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    const invite = await invited((req.headers.get('Authorization') ?? '').replace(/^Bearer /, ''), env);
    if (!invite) return say(401, { error: 'The invite code was refused.' });
    const path = new URL(req.url).pathname;
    if (path === '/' && req.method === 'GET') return say(200, { gnosis: 1, perMinute: PER_MINUTE, keys: (Object.keys(KEYS) as KeyId[]).filter((k) => shared(k, env)) });
    if (path !== '/ask' || req.method !== 'POST') return say(404, { error: 'Not found' });
    const text = await short(req);
    if (text === null) return say(413, { error: 'That is too much text at once.' });
    let b: any = null;
    try { b = JSON.parse(text); } catch { /* answered below */ }
    const source = sourceById(String(b?.source));
    // the value is checked again here, so this cannot be used to send anything else
    const c = typeof b?.value === 'string' ? shape(b.value) : null;
    if (!source?.types.includes(b.type) || !c || c.type === 'Unknown' || c.locked || c.value !== b.value) return say(400, { error: 'Could not read that request' });
    const own = req.headers.get('X-Source-Key') ?? '';
    const key = own || (source.key ? shared(source.key, env) : '');
    if (source.key && !key && !source.optional) return say(200, { fail: 'key', why: 'The helper has no key for it' });
    let full: string;
    try {
      full = await (await env.QUOTA.get(env.QUOTA.idFromName(invite.name)).fetch('https://quota/', { method: 'POST', body: JSON.stringify({ shared: !own && !!key, perDay: invite.perDay }) })).text();
    } catch { return say(200, { fail: 'down', why: 'The helper could not check its limits' }); }
    if (full) return say(200, { fail: full, why: full === 'busy' ? 'The helper is busy' : 'Daily limit of your invite code reached' });
    try {
      const { raw: _, ...answer } = await source.ask({ type: b.type, value: b.value }, key, http);
      return say(200, { answer });
    } catch (e) {
      return say(200, e instanceof SourceError ? { fail: e.kind, why: e.message } : { fail: 'down', why: 'Sent something unexpected' });
    }
  },
};
