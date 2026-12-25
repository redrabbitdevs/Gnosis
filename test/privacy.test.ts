import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import { Store } from '../src/server/store.ts';
import { Runner } from '../src/server/runner.ts';
import { createApp } from '../src/server/app.ts';
import { People } from '../src/server/people.ts';
import { ALONE, NO_TEAM, routes } from '../src/server/routes.ts';
import { Safe } from '../src/server/safe.ts';
import { Watcher } from '../src/server/watch.ts';
import { clientOf, Tries } from '../src/server/limit.ts';
import type { Me } from '../src/core/api.ts';

const closing: (() => void)[] = [];
afterEach(() => closing.splice(0).forEach((f) => f()));

/** Two members of one team, without going through http. */
function team() {
  const store = new Store(':memory:');
  const asked: string[] = [];
  const runner = new Runner(store, async (u) => { asked.push(String(u)); return Response.json({ data: { id: 'x', attributes: { last_analysis_stats: { malicious: 9, harmless: 60 }, last_analysis_results: {} } } }); }, 1);
  closing.push(() => runner.close());
  const all: Record<string, Me> = Object.fromEntries(['ann', 'ben', 'cat'].map((id) => [id, { ...ALONE, id, name: id, role: 'Member' }]));
  const logged: string[] = [];
  const book = routes(store, runner, new Safe(store), new Watcher(store), { ...NO_TEAM, on: () => true, get: (id) => all[id] ?? null, log: (_, w) => { logged.push(w); }, cap: () => 1000 });
  store.setKey('virustotal', 'shared', 'k'.repeat(10), 1000);
  const as = (who: string) => (m: string, path: string, body: any = {}) => { const u = new URL('http://x/' + path); return book.handle(all[who], m, u.pathname.slice(1).split('/'), u.searchParams, async () => body) as Promise<any>; };
  const done = async (who: string, id: string) => { for (;;) { const v = await as(who)('GET', 'lookups/' + id); if (!v.waiting) return v; await new Promise((ok) => setTimeout(ok, 5)); } };
  const look = async (who: string, text: string, tlp?: string) => { const { id } = await as(who)('POST', 'lookups', { text, tlp }); return done(who, id); };
  return { store, runner, as, look, done, asked, logged, book };
}
const refused = (p: Promise<any>, status: number) => assert.rejects(p, (e: any) => e.status === status);

test('nobody else learns that something in a TLP:RED collection was looked up', async () => {
  const t = team();
  const ann = t.as('ann');
  const first = await t.look('ann', 'secret.example');
  const { id } = await ann('POST', 'collections', { name: 'Case', tlp: 'TLP:RED' });
  await ann('POST', `collections/${id}/items`, { lookup: first.id });
  assert.deepEqual((await t.look('ben', 'secret.example')).rows[0].seen, [], 'not from the lookup it was saved from');
  await ann('PUT', `collections/${id}/share`, { person: 'cat', way: 'edit' });
  const { checking } = await t.as('cat')('POST', `collections/${id}/check`);
  assert.equal(t.store.read(checking.lookup)!.tlp, 'TLP:RED');
  const { seen } = (await t.look('ben', 'secret.example')).rows[0];
  assert.ok(seen.length === 1 && t.store.earlier({ type: 'Domain', value: 'secret.example' }, Date.now() + 1, 'ben').every((e) => e.person === 'ben'), 'not from a check, by the owner or an editor');
  await t.done('cat', checking.lookup);
});
test('a collection that becomes TLP:RED hides its earlier checks', async () => {
  const t = team();
  const ann = t.as('ann');
  const l = await t.look('ann', 'later.example');
  const { id } = await ann('POST', 'collections', { name: 'Case' });
  await ann('POST', `collections/${id}/items`, { lookup: l.id });
  const seen = () => t.store.earlier({ type: 'Domain', value: 'later.example' }, Date.now() + 1, 'ben').length;
  assert.equal(seen(), 1);
  await ann('PUT', 'collections/' + id, { name: 'Case', tlp: 'TLP:RED' });
  assert.equal(seen(), 0);
});
test('a TLP:RED answer is not handed to others, whose own answer would then show its age', async () => {
  const t = team();
  await t.look('ann', 'quiet.example', 'TLP:RED');
  const n = t.asked.filter((u) => u.includes('virustotal')).length;
  const v = await t.look('ben', 'quiet.example');
  assert.equal(t.asked.filter((u) => u.includes('virustotal')).length, n + 1);
  assert.ok(v.rows[0].replies.every((r: any) => !r.answer.reused));
});
test('only the owner can loosen a label, and every change is kept', async () => {
  const t = team();
  const ann = t.as('ann'); const ben = t.as('ben');
  const { id } = await ann('POST', 'collections', { name: 'Case', tlp: 'TLP:AMBER' });
  await ann('PUT', `collections/${id}/share`, { person: 'ben', way: 'edit' });
  for (const tlp of [null, 'TLP:GREEN', 'TLP:CLEAR']) await refused(ben('PUT', 'collections/' + id, { name: 'Case', tlp }), 403);
  assert.equal((await ben('PUT', 'collections/' + id, { name: 'New name' })).tlp, 'TLP:AMBER', 'leaving it out keeps it');
  assert.equal((await ben('PUT', 'collections/' + id, { name: 'Case', tlp: 'TLP:RED' })).tlp, 'TLP:RED');
  const c = await ann('PUT', 'collections/' + id, { name: 'Case', tlp: 'TLP:GREEN' });
  assert.deepEqual(c.labels.map((l: any) => [l.was, l.now]), [['TLP:RED', 'TLP:GREEN'], ['TLP:AMBER', 'TLP:RED']]);
  assert.ok(t.logged.includes('Changed the sharing label of a restricted collection from TLP:RED to TLP:GREEN'));
});
test('internal hosts are stopped again right before asking', async () => {
  const t = team();
  const id = t.store.create('ann', [{ type: 'Domain', value: 'server.local' }, { type: 'Email', value: 'a@server.local' }, { type: 'URL', value: 'http://10.0.0.5/' }], () => ['virustotal']);
  t.runner.add(t.store.waiting(id));
  const v = await t.done('ann', id);
  assert.deepEqual(v.rows.map((r: any) => r.replies[0].answer.summary), Array(3).fill('Internal address, never sent'));
  assert.equal(t.asked.length, 0);
});

test('addresses are only taken from the proxies in the settings', () => {
  const req = (ip: string, chain?: string) => ({ socket: { remoteAddress: ip }, headers: chain ? { 'x-forwarded-for': chain } : {} }) as any;
  assert.equal(clientOf(req('::ffff:10.0.0.2', '1.1.1.1, 203.0.113.9'), 0), '10.0.0.2');
  assert.equal(clientOf(req('10.0.0.2', '1.1.1.1, 203.0.113.9'), 1), '203.0.113.9');
  assert.equal(clientOf(req('2001:db8::1'), 0), clientOf(req('2001:db8::ffff'), 0));
  const t = new Tries(1, 1000, 2);
  assert.deepEqual([t.take('a'), t.take('a'), t.take('b'), t.take('c')], [true, false, true, true]);
});
test('a flood of sign-ins is turned away instead of queued', async () => {
  const store = new Store(':memory:');
  const people = new People(store);
  let running = 0; let most = 0;
  people.check = async () => { most = Math.max(most, ++running); await new Promise((ok) => setTimeout(ok, 30)); running--; return null; };
  store.db.exec("INSERT INTO person VALUES ('me', 'A', 'a@b.co', 'Admin', 'x', NULL, 0, NULL)");
  const runner = new Runner(store);
  const server = createApp(store, runner, { people, proxies: 1 });
  await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok));
  closing.push(() => { runner.close(); server.close(); server.closeAllConnections(); });
  const go = async (n: number, ip = '203.0.113.9') => { const r = await fetch(`http://127.0.0.1:${(server.address() as AddressInfo).port}/api/session/in`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': ip }, body: JSON.stringify({ email: `u${n}@x.co`, password: 'p' }) }); return r.status; };
  const flood = await Promise.all(Array.from({ length: 20 }, (_, i) => go(i)));
  assert.ok(most <= 4);
  assert.ok(flood.includes(503) && flood.every((s) => s === 400 || s === 503));
  let last = 0;
  for (let i = 100; i < 130; i++) last = await go(i);
  assert.equal(last, 429, 'many accounts from one address');
  assert.equal(await go(200, '198.51.100.7'), 400, 'other addresses go on');
});
test('the password queue is bounded', async () => {
  const store = new Store(':memory:');
  const people = new People(store);
  const all = await Promise.allSettled(Array.from({ length: 14 }, () => people.check('a@b.co', 'x')));
  assert.equal(all.filter((r) => r.status === 'rejected').length, 4);
});
