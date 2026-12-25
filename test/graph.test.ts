import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Store } from '../src/server/store.ts';
import { graph } from '../src/server/graph.ts';
import { layout } from '../src/core/layout.ts';
import { readThreatFox } from '../src/core/sources/abusech.ts';
import type { Answer } from '../src/core/types.ts';

test('a graph joins what the saved answers mention, and nothing private', () => {
  const s = new Store(':memory:');
  const say: Record<string, Partial<Answer>> = {
    'a.example': { related: [{ value: '203.0.113.9', how: 'Address' }, { value: '10.0.0.5', how: 'Address' }], malware: ['Emotet'] },
    'b.example': { related: [{ value: '203.0.113.9', how: 'Address' }, { value: 'a.example', how: 'Name' }], malware: ['emotet'] },
    'c.example': {},
  };
  const l = s.create('ann', Object.keys(say).map((value) => ({ type: 'Domain' as const, value })), () => ['urlscan']);
  for (const t of s.waiting(l)) s.finish(t, s.addAnswer(t, 'shared', { status: 'Info', summary: 's', ...say[t.ioc.value] }), false);
  const c = s.addCollection('ann', 'x', 'TLP:RED');
  s.save('ann', c, l, undefined, '');
  s.addHold('203.0.113.9', '');
  const g = graph(s, c, 'ann')!;
  assert.deepEqual(g.nodes.map((n) => n.value).sort(), ['203.0.113.9', 'Emotet', 'a.example', 'b.example']);
  assert.equal(g.edges.length, 5);
  assert.equal(g.alone, 1);
  assert.ok(g.nodes.find((n) => n.value === '203.0.113.9')!.held);
  assert.equal(graph(s, c, 'ben'), null);
});
test('malware names come from the answer, without empty words', () => {
  const read = (malware_printable: string) => readThreatFox({ type: 'Domain', value: 'a.example' }, { query_status: 'ok', data: [{ ioc: 'a.example', malware_printable }] }).malware;
  assert.deepEqual(read('Cobalt Strike'), ['Cobalt Strike']);
  assert.equal(read('Unknown malware'), undefined);
});
test('the drawing is steady, inside its frame, and keeps points apart', () => {
  const keys = Array.from({ length: 80 }, (_, i) => 'n' + i);
  const edges = keys.slice(1).map((k, i) => ({ from: k, to: keys[i % 6] }));
  const a = layout(keys, edges, 1000, 640);
  assert.deepEqual(a, layout(keys, edges, 1000, 640));
  const p = [...a.values()];
  assert.ok(p.every((q) => q.x >= 59 && q.x <= 941 && q.y >= 59 && q.y <= 581));
  let near = Infinity;
  p.forEach((q, i) => p.slice(i + 1).forEach((r) => { near = Math.min(near, Math.hypot(q.x - r.x, q.y - r.y)); }));
  assert.ok(near > 12, 'closest ' + near);
  assert.ok(Number.isFinite(layout(['x'], [], 100, 100).get('x')!.x));
  assert.equal(layout([], [], 100, 100).size, 0);
});
