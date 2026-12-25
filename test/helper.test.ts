import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import helper, { type Env } from '../helper/worker.ts';

const CODE = 'a'.repeat(24);
const env: Env = { ORIGIN: 'https://me.github.io', INVITE: `${CODE} ${'b'.repeat(24)} short`, KEY_VIRUSTOTAL: 'shared-vt' };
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
  assert.deepEqual((await ask(null, { path: '/', method: 'GET' })).body, { gnosis: 1, keys: ['virustotal'] });
  assert.equal((await ask(null, { path: '/', method: 'GET', code: 'b'.repeat(24) })).status, 200);
  assert.equal((await ask(vt, { origin: 'https://evil.example' })).status, 403);
  assert.equal((await ask(vt, { origin: 'https://evil.example' })).cors, null);
  for (const code of ['', 'short', 'c'.repeat(24), env.INVITE!]) assert.equal((await ask(vt, { code })).status, 401);
  assert.equal((await ask(vt, { e: { ORIGIN: env.ORIGIN } })).status, 503);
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
