import { KEYS, sourceById } from '../src/core/sources/index.ts';
import { named } from '../src/core/sources/http.ts';
import { shape } from '../src/core/detect.ts';
import { SourceError, type Http, type KeyId } from '../src/core/types.ts';

/**
 * Asks the sources on behalf of the GitHub Pages version, because browsers may not ask most of them directly.
 * It stores nothing and logs nothing. ORIGIN is the site that may use it, INVITE holds one or more codes
 * separated by spaces, and each shared key is a secret such as KEY_VIRUSTOTAL.
 */
export interface Env { ORIGIN?: string; INVITE?: string; [key: `KEY_${string}`]: string | undefined }

const hash = async (s: string) => new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
/** Compares every code in full, so timing says nothing about how close a guess was. */
async function invited(code: string, env: Env): Promise<boolean> {
  const codes = (env.INVITE ?? '').split(/\s+/).filter((c) => c.length >= 20);
  const mine = await hash(code);
  let ok = false;
  for (const c of codes) ok = (await hash(c)).reduce((d, b, i) => d | (b ^ mine[i]), 0) === 0 || ok;
  return ok;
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
    if (!env.ORIGIN || !env.INVITE) return say(503, { error: 'This helper is not set up yet. Set ORIGIN and INVITE.' });
    if (origin !== env.ORIGIN) return say(403, { error: 'This helper belongs to another site.' });
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    if (!await invited((req.headers.get('Authorization') ?? '').replace(/^Bearer /, ''), env)) return say(401, { error: 'The invite code was refused.' });
    const path = new URL(req.url).pathname;
    if (path === '/' && req.method === 'GET') return say(200, { gnosis: 1, keys: (Object.keys(KEYS) as KeyId[]).filter((k) => shared(k, env)) });
    if (path !== '/ask' || req.method !== 'POST') return say(404, { error: 'Not found' });
    const text = await req.text();
    let b: any = null;
    if (text.length < 10_000) try { b = JSON.parse(text); } catch { /* answered below */ }
    const source = sourceById(String(b?.source));
    // the value is checked again here, so this cannot be used to send anything else
    const c = typeof b?.value === 'string' ? shape(b.value) : null;
    if (!source?.types.includes(b.type) || !c || c.type === 'Unknown' || c.locked || c.value !== b.value) return say(400, { error: 'Could not read that request' });
    const key = req.headers.get('X-Source-Key') || (source.key ? shared(source.key, env) : '');
    if (source.key && !key && !source.optional) return say(200, { fail: 'key', why: 'The helper has no key for it' });
    try {
      const { raw: _, ...answer } = await source.ask({ type: b.type, value: b.value }, key, http);
      return say(200, { answer });
    } catch (e) {
      return say(200, e instanceof SourceError ? { fail: e.kind, why: e.message } : { fail: 'down', why: 'Sent something unexpected' });
    }
  },
};
