import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../src/server/store.ts';
import { Runner } from '../src/server/runner.ts';
import { ALONE, NO_TEAM, routes } from '../src/server/routes.ts';
import { Safe } from '../src/server/safe.ts';
import { Watcher } from '../src/server/watch.ts';
import { judge } from '../src/core/sources/index.ts';
import { matches, readPolicy, STANDARD, type Policy } from '../src/core/policy.ts';
import { holdEntry } from '../src/core/detect.ts';
import { SourceError, type Answer, type Ioc } from '../src/core/types.ts';
import type { Agreement, HealthRow, LookupView, Me } from '../src/core/api.ts';

const ip: Ioc = { type: 'IPv4', value: '203.0.113.9' };
const NOW = Date.UTC(2026, 11, 1);
const vt = (score: number, more: Partial<Answer> = {}) => ({ source: 'virustotal', answer: { status: score >= 5 ? 'Flagged' : 'Not flagged', strong: score >= 20, summary: `${score} of 90 scanners`, score, ...more } as Answer });
const abuse = (score: number, more: Partial<Answer> = {}) => ({ source: 'abuseipdb', answer: { status: score >= 50 ? 'Flagged' : 'Not flagged', summary: `${score}% confidence`, score, ...more } as Answer });
const say = (p: Partial<Policy>, ...r: { source: string; answer: Answer | null }[]) => judge(ip, r, { ...STANDARD, ...p }, 3, NOW);

test('the standard rules judge as before', () => {
  assert.equal(say({}, vt(7), abuse(80)).ruling.verdict, 'Malicious');
  assert.equal(say({}, vt(7), abuse(10)).ruling.verdict, 'Suspicious');
  assert.equal(say({}, vt(25)).ruling.verdict, 'Malicious');
});
test('thresholds, trust and the number that must agree change the verdict and are explained', () => {
  assert.equal(say({ scanners: 10 }, vt(7), abuse(80)).ruling.verdict, 'Suspicious');
  assert.equal(say({ scanners: 10 }, vt(7)).replies[0].answer!.status, 'Not flagged');
  assert.equal(say({ reports: 20 }, vt(7), abuse(30)).ruling.verdict, 'Malicious');
  const three = say({ need: 3 }, vt(7), abuse(80)).ruling;
  assert.equal(three.verdict, 'Suspicious'); assert.match(three.why, /ask for 3 unrelated sources/); assert.match(three.rule, /version 3$/);
  const one = say({ need: 1 }, vt(7)).ruling;
  assert.equal(one.verdict, 'Malicious'); assert.match(one.why, /^VirusTotal flags it, and your rules ask for one source/);
  assert.equal(say({ trust: { abuseipdb: 'enough' } }, abuse(80)).ruling.verdict, 'Malicious');
  const support = say({ trust: { virustotal: 'support' } }, vt(25), abuse(80)).ruling;
  assert.equal(support.verdict, 'Suspicious'); assert.match(support.why, /VirusTotal flags it\. Only supports others/);
  const out = say({ trust: { virustotal: 'ignore' } }, vt(25), abuse(10));
  assert.equal(out.ruling.verdict, 'No detections'); assert.equal(out.ruling.answered, 1); assert.match(out.ruling.why, /Not counted, by your rules: VirusTotal/); assert.equal(out.replies[0].answer!.aside, 'Left out by your rules');
});
test('old reports only support others, and one without a date still counts', () => {
  const p = { expiry: { address: 30, name: 0, file: 0 } };
  const old = NOW - 60 * 86400_000;
  assert.equal(say(p, vt(25, { seen: old })).ruling.verdict, 'Suspicious');
  assert.equal(say(p, vt(25, { seen: NOW - 86400_000 })).ruling.verdict, 'Malicious');
  assert.equal(say(p, vt(25)).ruling.verdict, 'Malicious');
  assert.equal(judge({ type: 'SHA-256', value: 'a' }, [vt(25, { seen: old })], { ...STANDARD, ...p }, 0, NOW).ruling.verdict, 'Malicious');
});
test('an exception covers what it names, for as long as it says', () => {
  const ex = (more: object) => ({ exceptions: [{ value: '203.0.113.0/24', source: '', why: 'Our scanner', until: null, ...more }] });
  const r = say(ex({}), vt(25), abuse(80));
  assert.equal(r.ruling.verdict, 'No verdict'); assert.match(r.replies[0].answer!.aside!, /Our scanner/); assert.match(r.ruling.why, /do not count them here/);
  assert.equal(say(ex({ until: NOW - 1 }), vt(25)).ruling.verdict, 'Malicious');
  assert.equal(say(ex({ source: 'abuseipdb' }), vt(7), abuse(80)).ruling.verdict, 'Suspicious');
  assert.ok(matches('example.com', { type: 'Domain', value: 'a.example.com' }));
  assert.ok(!matches('example.com', { type: 'Domain', value: 'badexample.com' }));
  assert.ok(!matches('example.com', { type: 'URL', value: 'https://example.com/bad' }));
  assert.ok(!matches('203.0.113.0/24', { type: 'IP range', value: '203.0.0.0/16' }));
  const url = holdEntry('https://example.com/Some/Path');
  if (url) assert.ok(matches(url, { type: 'URL', value: 'https://example.com/Some/Path' }) || !url.includes('/'));
});
test('rules that make no sense are refused', () => {
  const read = (x: object) => readPolicy({ ...STANDARD, ...x }, ['virustotal', 'abuseipdb'], holdEntry);
  assert.deepEqual(read({}), STANDARD);
  for (const x of [{ need: 0 }, { need: 1.5 }, { scanners: 30 }, { reports: 0 }, { expiry: { address: -1, name: 0, file: 0 } }, { trust: { virustotal: 'ignore', abuseipdb: 'ignore' } }, { exceptions: [{ value: 'example.com', why: '', source: '', until: null }] }, { exceptions: 'x' }]) assert.equal(typeof read(x), 'string', JSON.stringify(x));
});

function start(ask: (id: string) => Promise<Answer> = async () => ({ status: 'No record', summary: '' })) {
  const store = new Store(':memory:');
  const all: Record<string, Me> = { ann: { ...ALONE, id: 'ann', name: 'Ann' }, ben: { ...ALONE, id: 'ben', name: 'Ben', role: 'Member' } };
  store.names = () => new Map(Object.values(all).map((p) => [p.id, p.name]));
  const runner = new Runner(store, undefined, 1, (s) => ask(s.id));
  const book = routes(store, runner, new Safe(store), new Watcher(store), { ...NO_TEAM, on: () => true, get: (id) => all[id] ?? null });
  const as = (who: string) => (m: string, path: string, body: any = {}): Promise<any> => book.handle(all[who], m, path.split('/'), new URLSearchParams(), async () => body);
  const look = (who: string, ioc: Ioc, tlp: 'TLP:RED' | null, ...r: ReturnType<typeof vt>[]) => {
    const l = store.create(who, [ioc], () => r.map((x) => x.source), { tlp });
    for (const t of store.waiting(l)) store.finish(t, store.addAnswer(t, who, r.find((x) => x.source === t.source)!.answer), false);
    return l;
  };
  return { store, runner, as, look };
}
test('new rules apply to lookups at once, and saved verdicts keep the version that made them', async () => {
  const s = start(); const ann = s.as('ann');
  const l = s.look('ann', ip, null, vt(7), abuse(80));
  const c = (await ann('POST', 'collections', { name: 'x' })).id;
  await ann('POST', `collections/${c}/items`, { lookup: l });
  const policy = { ...STANDARD, scanners: 10 };
  assert.deepEqual((({ looked, changed }) => ({ looked, changed }))(await ann('POST', 'rules/preview', { policy })), { looked: 1, changed: 1 });
  await assert.rejects(s.as('ben')('PUT', 'rules', { policy, why: 'x', from: 0 }), (e: any) => e.status === 403);
  await assert.rejects(ann('PUT', 'rules', { policy, why: '', from: 0 }), (e: any) => e.status === 400);
  assert.equal((await ann('PUT', 'rules', { policy, why: 'Too many alarms', from: 0 })).version, 1);
  await assert.rejects(ann('PUT', 'rules', { policy, why: 'x', from: 0 }), (e: any) => e.status === 409);
  const row = ((await ann('GET', 'lookups/' + l)) as LookupView).rows[0];
  assert.equal(row.verdict, 'Suspicious');
  assert.equal(row.replies.find((r) => r.source === 'virustotal')!.answer!.status, 'Not flagged');
  const [rec] = (await ann('GET', 'collections/' + c)).items[0].records;
  assert.equal(rec.verdict, 'Malicious');
  assert.equal(rec.replies.find((r: any) => r.source === 'virustotal').answer.status, 'Flagged');
});
test('agreement compares the rules with the team, and never names restricted work of others', async () => {
  const s = start(); const ann = s.as('ann'); const ben = s.as('ben');
  s.look('ann', ip, 'TLP:RED', vt(25));
  await ann('PUT', 'team', { ...ip, verdict: 'False positive', why: 'Ours' });
  s.look('ben', { type: 'IPv4', value: '203.0.113.10' }, null, vt(25));
  await ben('PUT', 'team', { type: 'IPv4', value: '203.0.113.10', verdict: 'Confirmed malicious', why: 'Seen' });
  s.store.db.exec('DELETE FROM lookup'); // the comparison outlives the lookups
  const a: Agreement = await ann('GET', 'agreement');
  assert.deepEqual([a.decided, a.unknown, a.right, a.missed, a.alarms], [2, 0, 1, 0, 1]);
  assert.deepEqual(a.sources, [{ id: 'virustotal', right: 1, missed: 0, alarms: 1 }]);
  assert.deepEqual(a.differ.map((d) => d.value), [ip.value]);
  assert.deepEqual((await ben('GET', 'agreement')).differ, []);
});
test('health counts how questions went', async () => {
  const s = start(async (id) => { if (id === 'internetdb') throw new SourceError('down', 'Had a problem on its side'); return { status: 'No record', summary: '' }; });
  const l = s.store.create('ann', [ip], () => ['internetdb', 'ripestat']);
  s.runner.add(s.store.waiting(l));
  await new Promise((ok) => setTimeout(ok, 120));
  s.runner.close();
  const rows: HealthRow[] = await s.as('ann')('GET', 'health');
  const of = (id: string) => rows.find((r) => r.id === id)!;
  assert.deepEqual([of('ripestat').state, of('ripestat').ok], ['Working', 1]);
  assert.deepEqual([of('internetdb').state, of('internetdb').failed, of('internetdb').why], ['Trouble', of('internetdb').failed, 'Had a problem on its side']);
  assert.ok(of('internetdb').failed >= 1);
  assert.equal(of('virustotal').state, 'Off');
});
