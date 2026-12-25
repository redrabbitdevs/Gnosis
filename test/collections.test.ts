import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Me } from '../src/core/api.ts';
import { Runner } from '../src/server/runner.ts';
import { Watcher } from '../src/server/watch.ts';
import { Safe } from '../src/server/safe.ts';
import { ALONE, NO_TEAM, routes } from '../src/server/routes.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Store, type Task } from '../src/server/store.ts';
import { build, defang, type ExportRow, type Options } from '../src/core/export.ts';
import type { Answer } from '../src/core/types.ts';

const A = (status: Answer['status'], summary = 's', extra: Partial<Answer> = {}): Answer => ({ status, summary, ...extra });
const finish = (s: Store, lookup: string, say: (t: Task) => Answer | null) => { for (const t of s.waiting(lookup)) { const a = say(t); if (a) s.finish(t, s.addAnswer(t, 'shared', a), false); } };
const two = () => ['virustotal', 'threatfox'];
function saved() {
  const s = new Store(':memory:');
  const l = s.create('me', [{ type: 'Domain', value: 'a.example' }, { type: 'Domain', value: 'b.example' }], two);
  finish(s, l, (t) => t.source === 'virustotal' ? A('Flagged', '9 of 90 scanners', { scanners: [{ name: 'X', kind: 'Malicious', result: 'phishing' }] }) : A('No record'));
  const c = s.addCollection('me', 'Invoice phishing', 'TLP:AMBER');
  return { s, l, c };
}

test('a saved verdict keeps everything behind it, even after the lookup is deleted', () => {
  const { s, l, c } = saved();
  assert.deepEqual(s.save('me', c, l, undefined, 'From the mail'), { saved: 2, updated: 0, waiting: 0 });
  s.db.prepare('UPDATE lookup SET at = 0').run(); s.db.prepare('UPDATE answer SET at = 0').run(); s.tidy();
  assert.equal(s.read(l), null);
  const i = s.collection(c, 'me')!.items[0];
  assert.equal(i.note, 'From the mail');
  const [rec] = i.records;
  assert.equal(rec.verdict, 'Suspicious');
  assert.match(rec.rule, /One source flags it/);
  assert.equal(rec.replies.length, 2);
  assert.deepEqual(s.recordScanners(rec.id, 'virustotal', 'me'), [{ name: 'X', kind: 'Malicious', result: 'phishing' }]);
});

test('unfinished indicators are not saved, and saving twice adds a record', () => {
  const { s, l, c } = saved();
  s.again(l, 1);
  assert.deepEqual(s.save('me', c, l, undefined, ''), { saved: 1, updated: 0, waiting: 1 });
  assert.deepEqual(s.save('me', c, l, [0], 'x'), { saved: 0, updated: 1, waiting: 0 });
  assert.equal(s.collection(c, 'me')!.items[0].records.length, 2);
  assert.equal(s.save('me', c, 'nope', undefined, ''), null);
});

test('checking again adds a record and shows what changed', () => {
  const { s, l, c } = saved();
  s.save('me', c, l, undefined, '');
  const run = s.check('me', c, two);
  assert.equal(s.collection(c, 'me')!.checking!.waiting, 4);
  finish(s, run, (t) => t.ioc.value === 'b.example' ? A('No answer', 'Timed out') : t.source === 'threatfox' ? null : A('Flagged'));
  assert.equal(s.collection(c, 'me')!.items[0].records.length, 1);
  finish(s, run, () => A('Flagged', 'Botnet', { strong: true }));
  const v = s.collection(c, 'me')!;
  assert.equal(v.checking, null);
  assert.deepEqual(v.items.map((i) => i.records.map((r) => r.kind + ' ' + r.verdict)), [['check Malicious', 'save Suspicious'], ['save Suspicious']]);
  assert.deepEqual(s.collections('', 'me').map((x) => [x.count, x.worst, x.changed]), [[2, 'Malicious', 1]]);
});

test('search covers names, indicators, notes and tags', () => {
  const { s, l, c } = saved();
  s.save('me', c, l, [1], 'Reported by finance');
  s.editItem(s.collection(c, 'me')!.items[0].id, 'Reported by finance', ['Phish kit']);
  for (const q of ['invoice', 'b.example', 'finance', 'phish kit']) assert.equal(s.collections(q, 'me').length, 1, q);
  assert.equal(s.collections('a.example', 'me').length, 0);
  assert.deepEqual(s.savedIn({ type: 'Domain', value: 'b.example' }, 'me').map((x) => x.name), ['Invoice phishing']);
  s.dropCollection(c);
  assert.equal((s.db.prepare('SELECT count(*) AS n FROM verdict_record').get() as any).n, 0);
});

test('a team verdict sits beside the sources, and its history is kept', () => {
  const s = new Store(':memory:');
  const ioc = { type: 'Domain', value: 'a.example' } as const;
  s.setTeam('me', ioc, 'False positive', 'Ours'); s.setTeam('me', ioc, 'Confirmed malicious', 'Not ours');
  assert.equal(s.team(ioc)!.verdict, 'Confirmed malicious');
  s.setTeam('me', ioc, null, '');
  assert.equal(s.team(ioc), null);
  assert.equal((s.db.prepare('SELECT count(*) AS n FROM team_verdict').get() as any).n, 3);
});

const row = (x: Partial<ExportRow>): ExportRow => ({ id: '7b0f3b0e-2f3c-4f0e-9d7d-0a6a1f2b3c4d', type: 'Domain', value: 'a.example', verdict: 'Malicious', why: 'w', flagged: 1, answered: 2, evidence: [{ source: 'ThreatFox', summary: 'Botnet' }], team: null, care: [], note: '', tags: [], saved: 0, checked: 86400000, changed: false, ...x });
const opt: Options = { title: 'T', tlp: 'TLP:AMBER+STRICT', evidence: true, notes: true, defang: true, now: 0 };
test('text and CSV carry the label, defang, and never start a formula', () => {
  assert.equal(defang({ type: 'URL', value: 'https://a.example/x.y?z=1.2' }), 'hxxps://a[.]example/x.y?z=1.2');
  const text = build('text', [row({})], opt);
  assert.ok(text.startsWith('TLP:AMBER+STRICT\n') && text.trimEnd().endsWith('TLP:AMBER+STRICT') && text.includes('a[.]example'));
  const csv = build('csv', [row({ note: '=HYPERLINK("x")' })], opt);
  assert.ok(csv.includes(`"'=HYPERLINK(""x"")"`) && csv.includes('"TLP:AMBER+STRICT"'));
});
test('STIX holds only bad indicators and leaves out false positives', () => {
  const team = (verdict: 'False positive' | 'Confirmed malicious') => ({ verdict, why: 'r', at: 0, by: '' });
  const rows = [row({}), row({ value: 'fp.example', team: team('False positive') }), row({ value: 'ok.example', verdict: 'No detections' }), row({ value: 'yes.example', verdict: 'Unknown', team: team('Confirmed malicious') }), row({ type: 'URL', value: "http://a.example/it's\\x", verdict: 'Suspicious' }), row({ type: 'CVE', value: 'CVE-2021-44228', verdict: 'Exploited' })];
  const b = JSON.parse(build('stix', rows, opt));
  assert.deepEqual(b.objects.map((x: any) => x.name), ['TLP:AMBER+STRICT', 'a.example', 'yes.example', "http://a.example/it's\\x", 'CVE-2021-44228']);
  assert.equal(b.objects[3].pattern, "[url:value = 'http://a.example/it\\'s\\\\x']");
  assert.equal(JSON.parse(build('stix', [rows[1]], opt)).objects, undefined);
});

test('a team verdict set in something TLP:RED stays there', async () => {
  const store = new Store(':memory:');
  const all: Record<string, Me> = Object.fromEntries(['ann', 'ben', 'cat'].map((id) => [id, { ...ALONE, id, name: id, role: 'Member' }]));
  const book = routes(store, new Runner(store), new Safe(store), new Watcher(store), { ...NO_TEAM, on: () => true, get: (id) => all[id] ?? null });
  const ask = (who: string, m: string, path: string, body: any = {}): Promise<any> => book.handle(all[who], m, path.split('/'), new URLSearchParams(), async () => body);
  const ioc = { type: 'Domain' as const, value: 'a.example' };
  const look = (who: string, tlp: any = null) => { const l = store.create(who, [ioc], () => ['virustotal'], { tlp }); for (const t of store.waiting(l)) store.finish(t, store.addAnswer(t, 'shared', { status: 'Flagged', summary: '20 of 70' }), false); return l; };
  const red = store.addCollection('ann', 'Restricted', 'TLP:RED');
  store.save('ann', red, look('ann'), undefined, '');
  const seen = async (who: string, path: string) => { const v = await ask(who, 'GET', path); return (v.rows ?? v.items)[0].team?.why ?? null; };
  const mine = look('ann'); const bens = look('ben');
  // with and without saying where it was set
  for (const where of [{}, { collection: red }]) {
    await ask('ann', 'PUT', 'team', { ...ioc, ...where, verdict: 'Confirmed malicious', why: 'Named source' });
    assert.equal(await seen('ann', 'collections/' + red), 'Named source');
    assert.equal(await seen('ben', 'lookups/' + bens), null);
    assert.equal(await seen('ann', 'lookups/' + mine), null, 'an ordinary lookup can be exported');
  }
  await ask('ben', 'PUT', 'team', { ...ioc, lookup: bens, verdict: 'False positive', why: 'Looks fine' });
  assert.equal(await seen('ann', 'collections/' + red), 'Named source', 'nobody else can replace it');
  assert.equal(await seen('ben', 'lookups/' + bens), 'Looks fine');
  assert.ok(!JSON.stringify(await ask('ben', 'GET', 'agreement')).includes('Named source'));
  await ask('ben', 'PUT', 'team', { ...ioc, lookup: bens, verdict: null });
  assert.equal(await seen('ann', 'collections/' + red), 'Named source');
  for (const [who, where] of [['ben', { collection: red }], ['ben', { lookup: mine }]] as const) await assert.rejects(ask(who, 'PUT', 'team', { ...ioc, ...where, verdict: null }), (e: any) => e.status === 404);
  await ask('ann', 'PUT', `collections/${red}/share`, { person: 'cat', way: 'view' });
  assert.equal(await seen('cat', 'collections/' + red), 'Named source');
  await assert.rejects(ask('cat', 'PUT', 'team', { ...ioc, collection: red, verdict: null }), (e: any) => e.status === 403);
  // a case elsewhere does not tell it either
  const other = store.addCollection('ben', 'Other', null); store.save('ben', other, bens, undefined, '');
  assert.ok(!JSON.stringify(await ask('ben', 'PUT', `collections/${other}/case`, { status: 'Open' })).includes('Named source'));
  // removing it there hides the team's, which stays for the rest
  await ask('ben', 'PUT', 'team', { ...ioc, lookup: bens, verdict: 'False positive', why: 'Looks fine' });
  await ask('ann', 'PUT', 'team', { ...ioc, collection: red, verdict: null });
  assert.equal(await seen('ann', 'collections/' + red), null);
  assert.equal(await seen('ben', 'lookups/' + bens), 'Looks fine');
});
test('a team verdict follows a TLP:RED lookup and a later label', () => {
  const store = new Store(':memory:');
  const ioc = { type: 'Domain' as const, value: 'a.example' };
  const look = (tlp: any) => { const l = store.create('ann', [ioc], () => ['virustotal'], { tlp }); for (const t of store.waiting(l)) store.finish(t, store.addAnswer(t, 'shared', { status: 'Flagged', summary: '20 of 70' }), false); return l; };
  const l = look('TLP:RED');
  store.setTeam('ann', ioc, 'Confirmed malicious', 'From a call', { lookup: l });
  assert.equal(store.team(ioc), null);
  assert.equal(store.team(ioc, store.placeOf({ lookup: l }, 'ann'))!.why, 'From a call');
  const a = store.addCollection('ann', 'A', null);
  store.save('ann', a, l, undefined, '');
  assert.equal(store.collection(a, 'ann')!.items[0].team!.why, 'From a call');
  const b = store.addCollection('ann', 'B', null);
  store.save('ann', b, look(null), undefined, '');
  store.setTeam('ann', ioc, 'False positive', 'Ours', { collection: b });
  assert.equal(store.team(ioc)!.why, 'Ours');
  store.editCollection('ann', b, 'B', 'TLP:RED');
  assert.equal(store.team(ioc), null);
  store.editCollection('ann', b, 'B', 'TLP:GREEN');
  assert.equal(store.team(ioc), null, 'loosening the collection does not tell everyone');
  store.setTeam('ann', ioc, 'Confirmed malicious', 'After all', { collection: b });
  assert.equal(store.collection(b, 'ann')!.items[0].team!.why, 'After all');
  assert.equal(store.collection(a, 'ann')!.items[0].team!.why, 'From a call');
  store.dropCollection(a);
  assert.equal((store.db.prepare("SELECT count(*) AS n FROM team_verdict WHERE place = ?").get('c:' + a) as any).n, 0);
});

test('team verdicts from an earlier version go into their TLP:RED collection', () => {
  const dir = mkdtempSync(join(tmpdir(), 'gnosis-')); const key = Buffer.alloc(32, 7).toString('base64');
  let store = new Store(dir, key);
  const ioc = { type: 'Domain' as const, value: 'a.example' };
  const c = store.addCollection('ann', 'A', 'TLP:RED');
  store.receive('ann', c, 'x', [{ ...ioc, about: '' }], null);
  store.setTeam('ann', ioc, 'Confirmed malicious', 'Old'); store.setTeam('ann', { type: 'Domain', value: 'b.example' }, 'Confirmed malicious', 'Open');
  store.db.exec('ALTER TABLE team_verdict DROP COLUMN red; ALTER TABLE team_verdict DROP COLUMN place'); store.db.close();
  store = new Store(dir, key);
  assert.equal(store.team(ioc), null);
  assert.equal(store.team(ioc, 'c:' + c)!.why, 'Old');
  assert.equal(store.team({ type: 'Domain', value: 'b.example' })!.why, 'Open');
  store.db.close();
});
