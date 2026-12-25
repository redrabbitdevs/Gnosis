import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../src/server/store.ts';
import { Runner } from '../src/server/runner.ts';
import { ALONE, NO_TEAM, routes } from '../src/server/routes.ts';
import { Safe } from '../src/server/safe.ts';
import { Watcher } from '../src/server/watch.ts';
import { build, type ExportRow } from '../src/core/export.ts';
import type { CollectionView, Me } from '../src/core/api.ts';

function start() {
  const store = new Store(':memory:');
  const all: Record<string, Me> = Object.fromEntries(['ann', 'ben', 'cat'].map((id) => [id, { ...ALONE, id, name: id.toUpperCase(), role: 'Member' }]));
  store.names = () => new Map(Object.values(all).map((p) => [p.id, p.name]));
  const book = routes(store, new Runner(store), new Safe(store), new Watcher(store), { ...NO_TEAM, on: () => true, get: (id) => all[id] ?? null });
  const as = (who: string) => (m: string, path: string, body: any = {}): Promise<any> => book.handle(all[who], m, path.split('/'), new URLSearchParams(), async () => body);
  const id = store.addCollection('ann', 'Invoice phishing', null);
  const look = (value: string, bad: boolean) => { const l = store.create('ann', [{ type: 'Domain', value }], () => ['virustotal']); for (const t of store.waiting(l)) store.finish(t, store.addAnswer(t, 'shared', { status: bad ? 'Flagged' : 'No record', summary: '9 of 90 scanners' }), false); return l; };
  store.save('ann', id, look('a.example', true), undefined, '');
  return { store, as, id, look, c: `collections/${id}` };
}
const refused = (p: Promise<any>, status: number) => assert.rejects(p, (e: any) => e.status === status);

test('a case keeps what people wrote and what happened in one order', async () => {
  const s = start(); const ann = s.as('ann');
  await refused(ann('POST', s.c + '/case/tasks', { text: 'x' }), 404);
  let c: CollectionView = await ann('PUT', s.c + '/case', { status: 'Open', summary: 'A mail' });
  await ann('POST', s.c + '/case/events', { text: 'Mail arrived', at: 1000, item: c.items[0].id, link: 'https://tickets.example/1' });
  s.store.save('ann', s.id, s.look('a.example', false), undefined, '');
  c = await ann('PUT', s.c + '/case', { status: 'Closed', lead: 'ann', summary: 'A mail' });
  const said = c.file!.timeline.map((e) => e.text);
  assert.equal(said.at(-1), 'Mail arrived');
  for (const t of ['Opened the case', 'Saved an indicator', 'Verdict changed from Suspicious to Unknown', 'Status changed from Open to Closed', 'Lead changed to ANN']) assert.ok(said.includes(t), t);
  assert.ok(c.file!.closed);
  assert.equal((await ann('PUT', s.c + '/case', { status: 'In progress', lead: 'ann', summary: '' })).file.closed, null);
  for (const b of [{ text: 'x', at: Date.now() + 1e7 }, { text: '', at: 1 }, { text: 'x', at: 1, link: 'javascript:alert(1)' }, { text: 'x', at: 'soon' }]) await refused(ann('POST', s.c + '/case/events', b), 400);
  const step = c.file!.timeline.find((e) => e.text === 'Opened the case')!;
  await refused(ann('DELETE', s.c + '/case/events/' + step.id), 404);
});
test('work goes only to people who can open the case', async () => {
  const s = start(); const ann = s.as('ann'); const ben = s.as('ben');
  await ann('PUT', s.c + '/case', { status: 'Open' });
  await refused(ann('POST', s.c + '/case/tasks', { text: 'Block it', person: 'ben' }), 400);
  await ann('PUT', s.c + '/share', { person: 'ben', way: 'view' });
  let c = await ann('POST', s.c + '/case/tasks', { text: 'Block it', person: 'ben' });
  assert.deepEqual(c.file.people.map((p: any) => p.id), ['ann', 'ben']);
  assert.equal((await ben('GET', 'collections'))[0].file.mine, 1);
  const task = s.c + '/case/tasks/' + c.file.tasks[0].id;
  await refused(ben('PUT', task, { person: 'ben', done: true }), 403);
  await refused(s.as('cat')('GET', s.c), 404);
  await ann('PUT', s.c + '/share', { person: 'ben', way: null });
  c = await ann('PUT', task, { person: 'ben', done: true });
  assert.ok(c.file.tasks[0].done, 'a task can still be finished after its person left');
});
test('reports say only what was saved, defanged and labelled', async () => {
  const s = start(); const ann = s.as('ann');
  await ann('PUT', s.c + '/case', { status: 'Open', summary: 'See http://a.example/x | now' });
  await ann('POST', s.c + '/case/events', { text: 'Mail <b>arrived</b>', at: 0 });
  const { file } = await ann('POST', s.c + '/case/tasks', { text: 'Reset passwords' });
  const row = (value: string, more: Partial<ExportRow> = {}): ExportRow => ({ id: value, type: 'Domain', value, verdict: 'Malicious', why: 'w', flagged: 2, answered: 3, evidence: [{ source: 'VT', summary: '9 | 90' }], team: null, care: [], note: '', tags: [], saved: 0, checked: 0, changed: false, ...more });
  const rows = [row('a.example'), row('cdn.example', { care: ['Cloud'] }), row('maybe.example', { verdict: 'Suspicious' }), row('ok.example', { team: { verdict: 'False positive', why: 'Ours', at: 0, by: '' } })];
  const o = { title: 'Case | 1', tlp: 'TLP:AMBER' as const, evidence: true, notes: true, defang: true, now: 0, file };
  const t = build('ticket', rows, o);
  assert.match(t, /^\*\*TLP:AMBER\*\*\n\n# Case \\\| 1/);
  assert.match(t, /Candidates to block\n\n- `a\[\.\]example` \(Domain\)\n\n## Check before blocking\n\n- `cdn\[\.\]example` \(Domain\): also on Cloud\n- `maybe/);
  assert.match(t, /Cleared by the team\n\n- `ok/);
  assert.ok(!t.includes('http://') && !t.includes('<b>') && t.includes('- [ ] Reset passwords'));
  assert.ok(t.trimEnd().endsWith('**TLP:AMBER**'));
  const e = build('summary', rows, o);
  assert.match(e, /4 indicators were examined\. 3 are considered bad, and 1 is a candidate for blocking\. The team cleared 1\./);
  assert.ok(!e.includes('VT') && e.includes('Mail \\<b\\>arrived'));
  assert.match(build('summary', [], { ...o, file: null, evidence: false }), /0 indicators were examined\. None is considered bad/);
});
