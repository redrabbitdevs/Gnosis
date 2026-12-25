import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Store } from '../src/server/store.ts';
import { Runner } from '../src/server/runner.ts';
import { createApp } from '../src/server/app.ts';

const opened: { server: Server; runner: Runner }[] = [];
afterEach(() => { for (const o of opened.splice(0)) { o.runner.close(); o.server.close(); o.server.closeAllConnections(); } });
const PW = 'correct horse battery';
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const IDP = 'https://login.example.com';
/** A stand-in provider. `claims` changes what it says, so wrong answers can be tried. */
function idp(claims: Record<string, unknown> = {}, key = privateKey) {
  let nonce = ''; let challenge = '';
  const http = (async (url: string, init: RequestInit = {}) => {
    const u = String(url);
    if (u.endsWith('openid-configuration')) return Response.json({ issuer: IDP, authorization_endpoint: IDP + '/a', token_endpoint: IDP + '/t', jwks_uri: IDP + '/k' });
    if (u.endsWith('/k')) return Response.json({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: '1', use: 'sig' }] });
    const verifier = new URLSearchParams(String(init.body)).get('code_verifier')!;
    if (createHash('sha256').update(verifier).digest('base64url') !== challenge) return Response.json({ error: 'invalid_grant' }, { status: 400 });
    const part = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const body = part({ alg: 'RS256', kid: '1' }) + '.' + part({ iss: IDP, aud: 'gnosis', sub: 'u1', exp: Date.now() / 1000 + 60, nonce, name: 'Sam Lee', ...claims });
    return Response.json({ id_token: body + '.' + sign('sha256', Buffer.from(body), key).toString('base64url') });
  }) as typeof fetch;
  return { http, seen: (to: string) => { const q = new URL(to).searchParams; nonce = q.get('nonce')!; challenge = q.get('code_challenge')!; return q.get('state')!; } };
}

async function start(http?: typeof fetch) {
  const store = new Store(':memory:');
  let sent: { url: string; key: string }[] = [];
  const runner = new Runner(store, async (url, init = {}) => { sent.push({ url: String(url), key: (init.headers as any)?.['x-apikey'] }); return new Response('{}', { status: 404 }); }, 5);
  const server = createApp(store, runner, { http });
  await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok));
  opened.push({ server, runner });
  const root = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  /** One browser, with its own cookies. */
  const browser = () => {
    const jar = new Map<string, string>();
    const go = async (path: string, init: RequestInit = {}) => {
      const r = await fetch(root + path, { ...init, redirect: 'manual', headers: { ...init.headers, cookie: [...jar].map(([k, v]) => k + '=' + v).join('; ') } });
      for (const c of r.headers.getSetCookie()) { const [, k, v] = c.match(/^([^=]+)=([^;]*)/)!; if (/Max-Age=0/.test(c)) jar.delete(k); else jar.set(k, v); }
      return r;
    };
    const call = async (method: string, path: string, body?: unknown) => {
      const r = await go('/api/' + path, { method, headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined });
      return { status: r.status, body: await r.json() as any };
    };
    return { jar, go, call };
  };
  const admin = browser();
  const invite = async (email: string, role: string) => {
    const { body } = await admin.call('POST', 'people/invites', { email, role });
    const b = browser();
    assert.equal((await b.call('POST', 'session/join', { token: body.token, name: email.split('@')[0], password: PW + email })).status, 200);
    return { ...b, token: body.token as string, id: (await b.call('GET', 'session')).body.me.id as string };
  };
  const first = () => admin.call('POST', 'session/first', { name: 'Alex', email: 'Alex@Example.com', password: PW });
  return { store, browser, admin, invite, first, sent: () => sent.splice(0) };
}
const settled = async (b: { call: (m: string, p: string) => Promise<any> }, id: string) => { for (let i = 0; i < 200; i++) { const v = (await b.call('GET', 'lookups/' + id)).body; if (!v.waiting) return v; await new Promise((r) => setTimeout(r, 10)); } };

test('nothing changes until the first account, which then owns what was there', async () => {
  const s = await start();
  await s.admin.call('PUT', 'keys/virustotal/mine', { key: 'alone-key', perDay: 5 });
  const { body } = await s.admin.call('POST', 'collections', { name: 'Before' });
  assert.equal((await s.admin.call('POST', 'session/first', { name: 'Alex', email: 'a@b.co', password: 'short' })).status, 400);
  assert.equal((await s.first()).status, 200);
  assert.equal((await s.admin.call('GET', 'collections/' + body.id)).body.access, 'owner');
  assert.equal((await s.admin.call('GET', 'config')).body.keys.virustotal.mine.last4, '-key');
  const out = s.browser();
  for (const p of ['config', 'history', 'collections', 'people', 'lookups/x', 'records/1', 'scanners/1']) assert.equal((await out.call('GET', p)).status, 401, p);
  assert.equal((await out.call('POST', 'session/first', { name: 'X', email: 'x@y.zz', password: PW })).status, 409);
});

test('signs in, out, slows down guessing, and never stores a password or session in the clear', async () => {
  const s = await start(); await s.first();
  const b = s.browser();
  assert.equal((await b.call('POST', 'session/in', { email: 'alex@example.com', password: PW })).status, 200);
  assert.equal((await b.call('GET', 'session')).body.me.name, 'Alex');
  const all = JSON.stringify([...s.store.db.prepare('SELECT * FROM person').all(), ...s.store.db.prepare('SELECT * FROM session').all()]);
  assert.ok(!all.includes(PW) && !all.includes(b.jar.get('gnosis')!));
  const kept = b.jar.get('gnosis')!;
  await b.call('POST', 'session/out', {});
  b.jar.set('gnosis', kept);
  assert.equal((await b.call('GET', 'config')).status, 401);
  for (let i = 0; i < 5; i++) assert.equal((await b.call('POST', 'session/in', { email: 'alex@example.com', password: 'wrong' })).status, 400);
  assert.equal((await b.call('POST', 'session/in', { email: 'alex@example.com', password: PW })).status, 429);
});

test('the server checks the role on every request', async () => {
  const s = await start(); await s.first();
  const member = await s.invite('sam@example.com', 'Member');
  const viewer = await s.invite('vi@example.com', 'Viewer');
  assert.equal((await member.call('POST', 'session/join', { token: member.token, name: 'x', password: PW })).status, 404, 'a link works once');
  assert.equal((await member.call('GET', 'people')).status, 403);
  assert.equal((await member.call('POST', 'people/invites', { email: 'q@example.com', role: 'Admin' })).status, 403);
  assert.equal((await member.call('PUT', 'people/people/' + member.id, { role: 'Admin' })).status, 403);
  assert.equal((await member.call('PUT', 'keys/virustotal/shared', { key: 'k'.repeat(9), perDay: 5 })).status, 403);
  assert.equal((await member.call('PUT', 'keys/virustotal/mine', { key: 'k'.repeat(9), perDay: 5 })).status, 200);
  assert.equal((await member.call('POST', 'hold', { value: 'ours.example', why: '' })).status, 200);
  assert.equal((await member.call('DELETE', 'hold?value=ours.example')).status, 403);
  for (const [m, p, b] of [['POST', 'lookups', { text: 'CVE-2021-44228' }], ['POST', 'collections', { name: 'x' }], ['PUT', 'team', { type: 'Domain', value: 'a.example', verdict: null }], ['PUT', 'keys/virustotal/mine', { key: 'k'.repeat(9), perDay: 5 }], ['POST', 'hold', { value: 'a.example' }]] as const) assert.equal((await viewer.call(m, p, b)).status, 403, p);
  const me = (await s.admin.call('GET', 'session')).body.me.id;
  assert.match((await s.admin.call('PUT', 'people/people/' + me, { role: 'Member' })).body.error, /at least one admin/);
});

test('lookups and collections stay with their owner until they are shared', async () => {
  const s = await start(); await s.first();
  const sam = await s.invite('sam@example.com', 'Member');
  const jo = await s.invite('jo@example.com', 'Member');
  const vi = await s.invite('vi@example.com', 'Viewer');
  await sam.call('PUT', 'keys/virustotal/mine', { key: 'sam-own-key', perDay: 50 });
  const id = (await sam.call('POST', 'lookups', { text: 'a.example' })).body.id;
  const v = await settled(sam, id);
  assert.equal(s.sent().find((q) => q.url.includes('virustotal'))!.key, 'sam-own-key');
  assert.equal((await jo.call('GET', 'lookups/' + id)).status, 404);
  assert.equal((await jo.call('GET', 'scanners/' + v.rows[0].replies[0].answer.id)).status, 404);
  assert.equal((await jo.call('GET', 'history')).body.length, 0);
  const c = (await sam.call('POST', 'collections', { name: 'Case' })).body.id;
  assert.equal((await sam.call('POST', `collections/${c}/items`, { lookup: id })).body.saved, 1);
  const rec = (await sam.call('GET', 'collections/' + c)).body.items[0].records[0];
  assert.equal(rec.by, 'sam');
  for (const b of [jo, vi, s.admin]) assert.equal((await b.call('GET', 'collections/' + c)).status, 404);
  assert.equal((await jo.call('GET', 'records/' + rec.id + '?source=virustotal')).status, 404);
  await sam.call('PUT', `collections/${c}/share`, { person: '*', way: 'view' });
  assert.equal((await jo.call('GET', 'collections/' + c)).body.access, 'view');
  assert.equal((await jo.call('PUT', 'collections/' + c, { name: 'Mine now' })).status, 403);
  await sam.call('PUT', `collections/${c}/share`, { person: jo.id, way: 'edit' });
  await sam.call('PUT', `collections/${c}/share`, { person: vi.id, way: 'edit' });
  assert.equal((await jo.call('PUT', 'collections/' + c, { name: 'Case 2' })).status, 200);
  assert.equal((await jo.call('DELETE', 'collections/' + c)).status, 403);
  assert.equal((await jo.call('PUT', `collections/${c}/share`, { person: '*', way: 'edit' })).status, 403);
  assert.equal((await vi.call('PUT', 'collections/' + c, { name: 'x' })).status, 403, 'a viewer never edits');
  // TLP:RED is for named people
  await sam.call('PUT', 'collections/' + c, { name: 'Case', tlp: 'TLP:RED' });
  assert.equal((await s.admin.call('GET', 'collections/' + c)).status, 404);
  assert.equal((await sam.call('PUT', `collections/${c}/share`, { person: '*', way: 'view' })).status, 400);
  // an answer bought with a personal key is not reused for someone else
  await jo.call('PUT', 'keys/virustotal/mine', { key: 'jos-own-key', perDay: 50 });
  await settled(jo, (await jo.call('POST', 'lookups', { text: 'a.example' })).body.id);
  assert.equal(s.sent()[0].key, 'jos-own-key');
  // removing someone hands over their collections and drops their keys
  await s.admin.call('DELETE', 'people/people/' + sam.id);
  assert.equal((await sam.call('GET', 'config')).status, 401);
  assert.equal((await s.admin.call('GET', 'collections/' + c)).body.access, 'owner');
  assert.equal((s.store.db.prepare('SELECT count(*) AS n FROM source_key WHERE owner = ?').get(sam.id) as any).n, 0);
});

test('a member can use shared keys only up to the daily number', async () => {
  const s = await start(); await s.first();
  await s.admin.call('PUT', 'keys/virustotal/shared', { key: 'shared-key-1', perDay: 500 });
  assert.equal((await s.admin.call('PUT', 'people/settings', { cap: 2, issuer: '', clientId: '', only: false })).body.settings.cap, 2);
  const sam = await s.invite('sam@example.com', 'Member');
  assert.equal((await sam.call('POST', 'lookups', { text: 'a.example b.example c.example' })).status, 429);
  assert.equal((await sam.call('POST', 'lookups', { text: 'a.example b.example CVE-2021-44228' })).status, 200);
  assert.match((await sam.call('POST', 'lookups', { text: 'c.example' })).body.error, /you have 0 of 2 left/);
  await sam.call('PUT', 'keys/virustotal/mine', { key: 'sams-own-key', perDay: 500 });
  assert.equal((await sam.call('POST', 'lookups', { text: 'c.example' })).status, 200);
});

test('company sign-in links by the provider\u2019s own id, only through an invite', async () => {
  const p = idp({ email: 'alex@example.com' });
  const s = await start(p.http); await s.first();
  assert.equal((await s.admin.call('PUT', 'people/settings', { cap: 9, issuer: IDP, clientId: 'gnosis', clientSecret: 'very-secret', only: true })).status, 200);
  assert.ok(!JSON.stringify(s.store.db.prepare('SELECT * FROM setting').all()).includes('very-secret'));
  const through = async (b: ReturnType<typeof s.browser>, query = '') => {
    const to = (await b.go('/auth/start' + query)).headers.get('location')!;
    return (await b.go(`/auth/back?code=c&state=${p.seen(to)}`)).headers.get('location')!;
  };
  const sam = s.browser();
  assert.match(decodeURIComponent(await through(sam)), /not connected/, 'the same email address is not enough');
  const { token } = (await s.admin.call('POST', 'people/invites', { email: 'sam@example.com', role: 'Member' })).body;
  assert.match((await sam.call('POST', 'session/join', { token, name: 'Sam', password: PW })).body.error, /turned off/);
  assert.equal(await through(sam, '?join=' + token), '/');
  assert.equal((await sam.call('GET', 'session')).body.me.name, 'Sam Lee');
  const again = s.browser();
  assert.equal(await through(again), '/');
  // someone else's browser cannot finish a sign-in it did not start
  const to = (await again.go('/auth/start')).headers.get('location')!;
  assert.match(decodeURIComponent((await s.browser().go(`/auth/back?code=c&state=${p.seen(to)}`)).headers.get('location')!), /started elsewhere/);
  assert.equal((await s.browser().call('POST', 'session/in', { email: 'alex@example.com', password: PW })).status, 200, 'the emergency admin keeps a password');
});
test('company sign-in refuses answers that do not add up', async () => {
  const other = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
  for (const p of [idp({ aud: 'other-app' }), idp({ iss: 'https://evil.example.com' }), idp({ exp: 1 }), idp({ nonce: 'x' }), idp({ sub: '' }), idp({}, other)]) {
    const s = await start(p.http); await s.first();
    await s.admin.call('PUT', 'people/settings', { cap: 9, issuer: IDP, clientId: 'gnosis', only: false });
    const b = s.browser();
    const state = p.seen((await b.go('/auth/start')).headers.get('location')!);
    assert.match(decodeURIComponent((await b.go(`/auth/back?code=c&state=${state}`)).headers.get('location')!), /add up|verified/);
    assert.equal((await b.call('GET', 'session')).body.me, null);
  }
});
