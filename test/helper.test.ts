import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import helper, { Quota, type Env } from '../helper/worker.ts';

const CODE = 'a'.repeat(24);
/** Stands in for Cloudflare's storage. */
function quota() {
  const all = new Map<string, Quota>();
  return { idFromName: (n: string) => n, get: (n: string) => {
    if (!all.has(n)) { const kept = new Map<string, any>(); all.set(n, new Quota({ storage: { get: async (k) => structuredClone(kept.get(k)), put: async (k, v) => { kept.set(k, structuredClone(v)); } } })); }
    return { fetch: (u: string, i: RequestInit) => all.get(n)!.fetch(new Request(u, i)) };
  } };
}
const env: Env = { ORIGIN: 'https://me.github.io', QUOTA: quota(), INVITE: `${CODE} ${'b'.repeat(24)}:2 short`, KEY_VIRUSTOTAL: 'shared-vt' };
const real = globalThis.fetch;
let sent: { url: string; init: any }[] = [];
let reply: () => Response = () => Response.json({ data: { id: 'x', attributes: { last_analysis_stats: { malicious: 7, harmless: 60 }, last_analysis_results: {} } } });
const stand = reply;
afterEach(() => { globalThis.fetch = real; sent = []; reply = stand; });
async function ask(body: unknown, { path = '/ask', method = 'POST', code = CODE, origin = 'https://me.github.io', key = '', e = env } = {}) {
  globalThis.fetch = (async (url: string, init: any) => { sent.push({ url, init }); return reply(); }) as any;
  const r = await helper.fetch(new Request('https://h.workers.dev' + path, { method, headers: { Origin: origin, Authorization: 'Bearer ' + code, ...(key ? { 'X-Source-Key': key } : {}) }, body: method === 'POST' ? JSON.stringify(body) : undefined }), e);
  return { status: r.status, cors: r.headers.get('access-control-allow-origin'), body: r.status === 204 ? null : await r.json() as any };
}
const vt = { source: 'virustotal', type: 'Domain', value: 'a.example' };

test('answers only its own site, and only with an invite code', async () => {
  assert.deepEqual((await ask(null, { path: '/', method: 'GET' })).body, { gnosis: 1, perMinute: 120, keys: ['virustotal'] });
  assert.equal((await ask(null, { path: '/', method: 'GET', code: 'b'.repeat(24) })).status, 200);
  assert.equal((await ask(vt, { origin: 'https://evil.example' })).status, 403);
  assert.equal((await ask(vt, { origin: 'https://evil.example' })).cors, null);
  for (const code of ['', 'short', 'c'.repeat(24), 'b'.repeat(24) + ':2', env.INVITE!]) assert.equal((await ask(vt, { code })).status, 401);
  assert.equal((await ask(vt, { e: { ORIGIN: env.ORIGIN } })).status, 503);
  assert.equal((await ask(vt, { e: { ...env, QUOTA: undefined } })).status, 503, 'never without its limits');
  assert.equal((await ask(null, { method: 'OPTIONS', code: '' })).cors, 'https://me.github.io');
  assert.equal(sent.length, 0);
});
test('uses the shared key, or the person\u2019s own', async () => {
  const a = await ask(vt);
  assert.equal(a.body.answer.summary, '7 of 67 scanners');
  assert.ok(!('raw' in a.body.answer));
  await ask(vt, { key: 'mine' });
  assert.deepEqual(sent.map((s) => s.init.headers['x-apikey']), ['shared-vt', 'mine']);
  assert.equal((await ask({ source: 'abuseipdb', type: 'IPv4', value: '203.0.113.4' })).body.fail, 'key');
});
test('cannot be used to reach anything else', async () => {
  for (const b of [{}, null, { ...vt, source: 'constructor' }, { ...vt, type: 'CVE' }, { ...vt, value: '../../x' }, { ...vt, value: '10.0.0.1', type: 'IPv4' }, { ...vt, value: 5 }, { ...vt, value: 'http://intranet.corp/', type: 'URL' }]) assert.equal((await ask(b)).status, 400, JSON.stringify(b));
  assert.equal((await ask(vt, { path: '/other' })).status, 404);
  assert.equal(sent.length, 0);
});
test('a redirect is a failure, so keys stay where they belong', async () => {
  reply = () => new Response(null, { status: 302, headers: { location: 'https://evil.example/' } });
  assert.equal((await ask(vt)).body.fail, 'down');
  assert.equal(sent[0].init.redirect, 'manual');
  assert.equal(sent.length, 1);
});
test('each invite code has its own limits', async () => {
  const code = 'b'.repeat(24);
  const e = { ...env, QUOTA: quota() };
  for (const fail of [undefined, undefined, 'limit']) assert.equal((await ask(vt, { code, e })).body.fail, fail);
  assert.equal((await ask(vt, { code, e, key: 'mine' })).body.fail, undefined, 'their own key does not use up the shared ones');
  assert.equal((await ask(vt, { e })).body.fail, undefined, 'and other codes go on');
  const all = await Promise.all(Array.from({ length: 125 }, () => ask(vt, { code, e, key: 'mine' })));
  assert.ok(all.filter((a) => a.body.fail === 'busy').length >= 7 || new Date().getSeconds() < 2);
});
test('stops reading a request that is too long', async () => {
  let read = 0;
  const body = new ReadableStream({ pull(c) { read++; if (read > 1000) c.close(); else c.enqueue(new Uint8Array(1000)); } });
  const r = await helper.fetch(new Request('https://h.workers.dev/ask', { method: 'POST', headers: { Origin: env.ORIGIN!, Authorization: 'Bearer ' + CODE }, body, duplex: 'half' } as any), env);
  assert.equal(r.status, 413);
  assert.ok(read < 20);
});
