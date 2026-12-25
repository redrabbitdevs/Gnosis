import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Store, type Task } from '../src/server/store.ts';
import { Safe } from '../src/server/safe.ts';
import { Watcher } from '../src/server/watch.ts';
import type { Answer } from '../src/core/types.ts';

const lists: Record<string, string[]> = { tranco10k: ['popular.com', 'github.io'], 'amazon-aws': ['198.51.100.0/24', '2001:db8::/32'], 'common-ioc-false-positive': ['d41d8cd98f00b204e9800998ecf8427e'] };
const misp = (async (url: string) => { const n = String(url).split('/').at(-2)!; return n in lists ? Response.json({ list: lists[n] }) : new Response('', { status: 404 }); }) as typeof fetch;

test('known-safe lists match sites, addresses, ranges and files, without asking anyone', async () => {
  let asked = 0;
  const s = new Store(':memory:');
  const safe = new Safe(s, ((u: string) => { asked++; return misp(u); }) as typeof fetch);
  const names = (type: any, value: string) => safe.check({ type, value }).map((c) => c.name + (c.match && ' via ' + c.match));
  assert.deepEqual(names('IPv4', '8.8.8.8'), ['Public DNS servers'], 'works before anything is copied');
  await safe.refresh();
  const first = asked;
  assert.deepEqual(names('URL', 'https://evil.github.io/x'), ['Popular websites via github.io']);
  assert.deepEqual(names('Domain', 'popular.com'), ['Popular websites']);
  assert.deepEqual(names('Domain', 'notpopular.com'), []);
  assert.deepEqual(names('IPv4', '198.51.100.7'), ['Shared cloud hosting']);
  assert.deepEqual(names('IP range', '198.51.100.0/25'), ['Shared cloud hosting']);
  assert.deepEqual(names('IP range', '198.51.0.0/16'), [], 'a range wider than the list entry does not match');
  assert.deepEqual(names('IPv6', '2001:db8::5'), ['Shared cloud hosting']);
  assert.deepEqual(names('MD5', 'd41d8cd98f00b204e9800998ecf8427e'), ['Common harmless files']);
  assert.equal(asked, first);
  // kept in the database, and switched off one by one
  const again = new Safe(s, misp);
  again.set('popular', false);
  assert.deepEqual(again.check({ type: 'Domain', value: 'popular.com' }), []);
});

function watched(alert: 'verdict' | 'count' = 'verdict', tlp: any = null) {
  const s = new Store(':memory:');
  const posts: any[] = [];
  const w = new Watcher(s, (async (_: string, init: RequestInit) => { posts.push(JSON.parse(String(init.body))); return new Response('ok'); }) as any);
  const two = () => ['virustotal', 'threatfox'];
  const finish = (l: string, say: (t: Task) => Answer) => { for (const t of s.waiting(l)) s.finish(t, s.addAnswer(t, 'shared', say(t)), false); };
  const l = s.create('me', [{ type: 'Domain', value: 'a.example' }], two);
  finish(l, (t) => t.source === 'virustotal' ? { status: 'Flagged', summary: '9 of 90 scanners' } : { status: 'No record', summary: '' });
  const c = s.addCollection('me', 'Case', tlp);
  s.save('me', c, l, undefined, '');
  w.set(c, 7, 30, alert);
  const run = (say: (t: Task) => Answer, auto = true) => { finish(s.check('me', c, two, auto), say); return w.sending; };
  return { s, w, c, posts, run };
}
const bad = (): Answer => ({ status: 'Flagged', summary: 'x' });

test('a scheduled check that changes a verdict makes one alert and one message', async () => {
  const x = watched();
  x.w.configure('https://hooks.slack.com/services/T/B/secret', false);
  assert.ok(!JSON.stringify(x.s.db.prepare('SELECT * FROM setting').all()).includes('secret'));
  assert.equal(x.w.settings().host, 'hooks.slack.com');
  await x.run(bad);
  await x.run(bad);
  assert.deepEqual(x.w.alerts('me').map((a) => [a.value, a.was, a.now]), [['a.example', 'Suspicious', 'Malicious']]);
  assert.deepEqual(x.posts, [{ text: 'Gnosis: 1 verdict changed in Case.\na[.]example: Suspicious to Malicious' }]);
  assert.deepEqual(x.w.alerts('someone-else'), []);
  x.w.read('me', x.w.alerts('me')[0].id);
  assert.deepEqual(x.w.alerts('me'), []);
});
test('no alert for a check by hand, or when things only look better because a source was silent', async () => {
  const x = watched();
  await x.run(bad, false);
  assert.equal(x.w.alerts('me').length, 0);
  await x.run((t) => t.source === 'virustotal' ? { status: 'No answer', summary: 'Timed out' } : { status: 'No record', summary: '' });
  assert.equal(x.w.alerts('me').length, 0);
});
test('TLP:RED is never named in a message, and Teams gets a card', async () => {
  const x = watched('verdict', 'TLP:RED');
  x.w.configure('https://example.webhook.office.com/x', false);
  await x.run(bad);
  const text = JSON.stringify(x.posts[0]);
  assert.ok(text.includes('AdaptiveCard') && text.includes('restricted collection') && !text.includes('Case') && !text.includes('example:'));
});
test('runs when due, as the owner, and shows why it could not', () => {
  const x = watched();
  const ran: string[] = [];
  x.w.run((c, who) => ran.push(who));
  assert.deepEqual(ran, []);
  x.s.db.prepare('UPDATE watch SET next = 1').run();
  x.w.run(() => { throw new Error('No lookups left today.'); });
  assert.equal(x.w.get(x.c)!.note, 'No lookups left today.');
  assert.ok(x.w.get(x.c)!.next > Date.now());
  x.s.db.prepare('UPDATE watch SET until = 1').run();
  x.w.run(() => {});
  assert.equal(x.w.get(x.c), null);
});
