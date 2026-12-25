import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Store } from '../src/server/store.ts';
import { Runner } from '../src/server/runner.ts';
import { createApp } from '../src/server/app.ts';
import { Connect, incoming, mayGo } from '../src/server/connect.ts';
import { readStix, values } from '../src/core/stix.ts';
import { build } from '../src/core/export.ts';
import { rowsOf } from '../src/core/rows.ts';
import { readText } from '../src/core/body.ts';
import { tlpOf, type Tlp } from '../src/core/tlp.ts';

const ids = { tenant: '11111111-1111-4111-8111-111111111111', client: '22222222-2222-4222-8222-222222222222', workspace: '33333333-3333-4333-8333-333333333333' };
type Sent = { url: string; method: string; auth: string; body: string; redirect?: string };
function start(answer: (s: Sent) => { status?: number; body?: unknown; headers?: Record<string, string> } = () => ({ body: {} })) {
  const store = new Store(':memory:');
  const sent: Sent[] = [];
  const http = (async (url: string, init: RequestInit = {}) => {
    const s = { url: String(url), method: init.method ?? 'GET', auth: new Headers(init.headers).get('authorization') ?? '', body: String(init.body ?? ''), redirect: init.redirect };
    sent.push(s);
    const a = answer(s);
    return new Response(a.body === undefined ? '' : JSON.stringify(a.body), { status: a.status ?? 200, headers: a.headers });
  }) as unknown as typeof fetch;
  const connect = new Connect(store, http);
  const collection = store.addCollection('local', 'Phishing', 'TLP:GREEN');
  const save = (value: string, bad = true, type: any = 'Domain') => {
    const l = store.create('local', [{ type, value }], () => ['virustotal']);
    for (const t of store.waiting(l)) store.finish(t, store.addAnswer(t, 'shared', bad ? { status: 'Flagged', summary: '20 of 70' } : { status: 'No record', summary: '0 of 70' }), false);
    store.save('local', collection, l, undefined, '');
  };
  return { store, connect, collection, sent, save, item: (v: string) => store.collection(collection, 'local')!.items.find((i) => i.value === v)! };
}
const splunk = { kind: 'splunk', name: 'SOC', url: 'https://splunk.example:8088/', secret: 'tok', tlp: 'TLP:GREEN' };

test('reads the values in a STIX pattern, and nothing it cannot be sure of', () => {
  assert.deepEqual(values("[domain-name:value = 'a.example' OR ipv4-addr:value = '203.0.113.4']"), ['a.example', '203.0.113.4']);
  assert.deepEqual(values("[file:hashes.'SHA-256' = 'AB' AND file:hashes.MD5 = 'CD']"), ['sha256:AB', 'md5:CD']);
  assert.deepEqual(values("[url:value = 'https://a.example/x?q=NOT \\'1\\' AND 2']"), ["https://a.example/x?q=NOT '1' AND 2"]);
  assert.deepEqual(values('[autonomous-system:number = 64500]'), ['AS64500']);
  for (const p of ["[ipv4-addr:value = '203.0.113.4' AND domain-name:value = 'a.example']", "[domain-name:value LIKE '%.example']", "[domain-name:value != 'a.example']", "[file:name = 'a.exe']", "[a:b = 'x'] FOLLOWEDBY [domain-name:value = 'b.example']", 'alert tcp any', '']) assert.equal(values(p), null, p);
});
test('a crafted pattern cannot hold up the server', () => {
  const t = performance.now();
  for (const p of ["'\\\\".repeat(20000), 'a-'.repeat(49000), '[' + "domain-name:value = 'x' AND ".repeat(3000), ' '.repeat(99000) + "'", 'a:b.'.repeat(24000), "[a:b.'".repeat(16000), 'x'.repeat(1e6)]) assert.equal(values(p), null);
  assert.ok(performance.now() - t < 1000);
});
test('reads its own export back, with the label', () => {
  const s = start(); s.save('a.example'); s.save('b.example', false);
  const stix = (tlp: Tlp | null) => JSON.parse(build('stix', rowsOf(s.store.collection(s.collection, 'local')!.items), { title: 'x', tlp, evidence: true, notes: true, defang: false, now: Date.now() }));
  for (const tlp of ['TLP:RED', 'TLP:AMBER+STRICT', 'TLP:CLEAR', null] as const) {
    const got = readStix(stix(tlp), { hold: [] });
    assert.deepEqual(got.items.map((i) => i.value), ['a.example']);
    assert.equal(got.tlp, tlp);
  }
  assert.equal(readStix(stix(null), { hold: ['example'] }).left.held, 1);
});
test('leaves out what expired, was taken back, or is internal', () => {
  const i = (value: string, more = {}) => ({ type: 'indicator', pattern: `[domain-name:value = '${value}']`, pattern_type: 'stix', ...more });
  const got = readStix({ objects: [i('a.example', { confidence: 80, indicator_types: ['malicious-activity'] }), i('old.example', { valid_until: '2020-01-01T00:00:00Z' }), i('b.example', { revoked: true, object_marking_refs: ['marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed'] }), i('srv.corp.local'), i('x', { pattern_type: 'snort' }), { type: 'vulnerability', name: 'CVE-2024-3094' }, null, 7] }, { hold: [] });
  assert.deepEqual(got.items.map((x) => x.value), ['a.example', 'CVE-2024-3094']);
  assert.equal(got.items[0].about, 'malicious-activity. 80% confidence');
  assert.deepEqual(got.gone.map((x) => x.value), ['b.example']);
  assert.equal(got.tlp, 'TLP:RED');
  assert.deepEqual(got.left, { expired: 1, complex: 1, held: 1, unknown: 0 });
  for (const bad of [null, [], { objects: 'x' }, { objects: [{ type: 'indicator', object_marking_refs: 'x', labels: 'y' }] }]) assert.equal(readStix(bad, { hold: [] }).items.length, 0);
});
test('a feed is read page by page, once, and never changes what is there', async () => {
  let page = 0;
  const env = (v: string[], more = {}) => ({ objects: v.map((x) => ({ type: 'indicator', pattern_type: 'stix', pattern: `[domain-name:value = '${x}']`, object_marking_refs: ['marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421'] })), ...more });
  const s = start((q) => !q.url.includes('/objects/') ? { body: { can_read: true } } : ++page === 1 ? { body: env(['a.example', 'b.example'], { more: true, next: 'n 1' }), headers: { 'X-TAXII-Date-Added-Last': '2026-12-01T00:00:00.000001Z' } } : page === 2 ? { body: env(['c.example']), headers: { 'X-TAXII-Date-Added-Last': '2026-12-02T00:00:00.000001Z' } } : { body: {} });
  s.save('a.example');
  const id = await s.connect.add({ kind: 'taxii-in', name: 'Feed', url: 'https://t.example/api/collections/1/objects/', user: 'u', secret: 'p', days: 30 }, s.collection, 'local');
  await s.connect.due();
  const c = s.store.collection(s.collection, 'local')!;
  assert.deepEqual(c.items.map((i) => i.value).sort(), ['a.example', 'b.example', 'c.example']);
  assert.equal(c.tlp, 'TLP:AMBER');
  assert.equal(s.item('a.example').records.length, 1);
  assert.equal(s.item('b.example').records[0].verdict, 'No verdict');
  assert.match(s.sent[2].url, /next=n\+1/);
  assert.equal(s.sent[1].auth, 'Basic ' + Buffer.from('u:p').toString('base64'));
  assert.ok(s.sent.every((q) => q.redirect === 'error'));
  await s.connect.due();
  assert.equal(s.sent.length, 3, 'not due again yet');
  await s.connect.readNow(id);
  assert.match(decodeURIComponent(s.sent[3].url), /added_after=2026-12-02T00:00:00\.000001Z/);
  assert.equal(s.connect.list('local')[0].note, 'Nothing new.');
  assert.ok(!JSON.stringify(s.connect.list('local')).includes('"p"'));
  assert.equal(s.connect.list('someone')[0].into, 'A collection you cannot open');
});
test('sends only what is bad, once, and takes it back when that changes', async () => {
  const s = start((q) => ({ body: q.method === 'POST' ? { code: 0 } : {} }));
  s.save('a.example'); s.save('b.example', false); s.save('c.example');
  const id = await s.connect.add(splunk, null, 'local');
  await s.connect.sendNow(id, s.collection);
  const events = () => s.sent.at(-1)!.body.split('\n').map((l) => JSON.parse(l).event);
  assert.deepEqual(events().map((e) => [e.indicator, e.action, e.tlp]).sort(), [['a.example', 'listed', 'TLP:GREEN'], ['c.example', 'listed', 'TLP:GREEN']]);
  const n = s.sent.length;
  await s.connect.sendNow(id, s.collection);
  assert.equal(s.sent.length, n, 'nothing new to say');
  s.store.setTeam('local', { type: 'Domain', value: 'a.example' }, 'False positive', 'Ours');
  await s.connect.sendNow(id, s.collection);
  assert.deepEqual(events(), [{ action: 'withdrawn', id: s.item('a.example').id }]);
  s.store.addHold('c.example', '');
  await s.connect.sendNow(id, s.collection);
  assert.deepEqual(events(), [{ action: 'withdrawn', id: s.item('c.example').id }]);
  assert.equal(s.connect.outlets(s.collection)[0].there, 0);
});
test('a stricter label or a deleted collection takes everything back', async () => {
  const s = start((q) => ({ body: q.method === 'POST' ? { code: 0 } : {} }));
  s.save('a.example');
  const id = await s.connect.add(splunk, null, 'local');
  s.connect.keep(id, s.collection, true);
  await s.connect.due();
  assert.equal(s.connect.outlets(s.collection)[0].there, 1);
  s.store.editCollection('local', s.collection, 'Phishing', 'TLP:RED');
  await s.connect.due();
  assert.match(s.sent.at(-1)!.body, /withdrawn/);
  assert.equal(s.connect.outlets(s.collection)[0].allowed, false);
  s.store.editCollection('local', s.collection, 'Phishing', 'TLP:GREEN');
  await s.connect.due();
  s.store.dropCollection(s.collection);
  await s.connect.due();
  assert.match(s.sent.at(-1)!.body, /withdrawn/);
  const n = s.sent.length;
  await s.connect.due();
  assert.equal(s.sent.length, n);
  for (const [t, l, ok] of [['TLP:RED', 'TLP:AMBER+STRICT', false], [null, 'TLP:CLEAR', false], [null, 'TLP:GREEN', true], ['TLP:AMBER', 'TLP:GREEN', false], ['TLP:GREEN', 'TLP:AMBER', true], ['TLP:CLEAR', 'TLP:CLEAR', true]] as const) assert.equal(mayGo(t, l), ok, `${t} to ${l}`);
});
test('tools that refuse one of many are asked again only about that one', async () => {
  let picky = true;
  const s = start((q) => q.url.includes('/token') ? { body: { access_token: 'AT' } } : q.url.includes('sentinel') ? { body: picky ? { errors: [{ recordIndex: 0, validationErrorMessages: ['bad pattern'] }] } : undefined }
    : q.url.endsWith('_bulk') ? { body: { errors: picky, items: q.body.trim().split('\n').filter((l) => /"(index|delete)":\{"_index/.test(l)).map((l, i) => ({ [l.includes('"delete"') ? 'delete' : 'index']: picky && !i ? { status: 400, error: { reason: 'bad pattern' } } : { status: 200 } })) } }
    : q.method === 'POST' ? { status: 202, body: { status: 'complete' } } : { body: { can_write: true } });
  s.save('a.example'); s.save('b.example');
  for (const b of [{ kind: 'sentinel', ...ids }, { kind: 'elastic', url: 'https://e.example', index: 'gnosis' }, { kind: 'taxii-out', url: 'https://t.example/r/collections/1/' }]) {
    picky = b.kind !== 'taxii-out';
    const id = await s.connect.add({ name: 'Tool', secret: 'k', tlp: 'TLP:AMBER', ...b }, null, 'local');
    await s.connect.sendNow(id, s.collection);
    const out = () => s.connect.outlets(s.collection).find((o) => o.id === id)!;
    if (picky) { assert.match(out().note, /did not accept 1 of 2: bad pattern/); assert.equal(out().there, 1); }
    picky = false;
    await s.connect.sendNow(id, s.collection);
    assert.equal(out().there, 2, b.kind); assert.equal(out().failed, false);
    s.store.setTeam('local', { type: 'Domain', value: 'a.example' }, 'False positive', 'Ours');
    await s.connect.sendNow(id, s.collection);
    assert.match(s.sent.at(-1)!.body, b.kind === 'elastic' ? /^\{"delete"/ : /"revoked":true/);
    s.store.setTeam('local', { type: 'Domain', value: 'a.example' }, null as any, '');
  }
  const azure = s.sent.find((q) => q.url.includes('sentinel'))!;
  assert.equal(azure.auth, 'Bearer AT');
  assert.equal(JSON.parse(azure.body).sourcesystem, 'Gnosis');
});
test('refuses unsafe addresses and keys that do not work, and keeps nothing', async () => {
  const s = start(() => ({ status: 401 }));
  for (const url of ['http://splunk.example', 'https://u:p@splunk.example', 'file:///etc/passwd', '']) await assert.rejects(s.connect.add({ ...splunk, url }, null, 'local'), /https/);
  await assert.rejects(s.connect.add({ ...splunk, tlp: 'TLP:RED' }, null, 'local'), /label/);
  await assert.rejects(s.connect.add(splunk, null, 'local'), /refused the key/);
  await assert.rejects(s.connect.add({ kind: 'taxii-in', name: 'x', url: 'https://t.example/' }, s.collection, 'local'), /collections/);
  assert.equal(s.connect.list('local').length, 0);
});
test('keys are kept locked', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'gnosis-'));
  const store = new Store(dir, Buffer.alloc(32, 7).toString('base64'));
  const c = new Connect(store, (async () => new Response('{}')) as any);
  await c.add({ ...splunk, secret: 'very-secret-token' }, null, 'local');
  const token = c.addToken('local', 'SOAR', store.addCollection('local', 'x', null), false);
  const all = JSON.stringify([store.db.prepare('SELECT * FROM connector').all().map((r: any) => ({ ...r, secret: Buffer.from(r.secret).toString('latin1') })), store.db.prepare('SELECT * FROM ingest_key').all()]);
  assert.ok(!all.includes('very-secret-token') && !all.includes(token));
  store.db.close();
});
test('understands lists, STIX and plain alerts', () => {
  assert.deepEqual(incoming({ indicators: ['hxxp://a[.]example/x', { value: '203.0.113.4' }, '10.0.0.1', 5], title: 'Alert 7', tlp: 'TLP:AMBER' }, []), { items: [{ type: 'URL', value: 'http://a.example/x', about: 'Alert 7' }, { type: 'IPv4', value: '203.0.113.4', about: 'Alert 7' }], tlp: 'TLP:AMBER', left: 2 });
  const alert = incoming({ alert: { src: { ip: '203.0.113.9' }, note: 'TLP:RED call to evil[.]example' }, tlp: 'TLP:GREEN' }, ['evil.example']);
  assert.deepEqual(alert.items.map((i) => i.value), ['203.0.113.9']);
  assert.equal(alert.tlp, 'TLP:RED', 'the stricter one counts');
});
test('a key adds to one collection and opens nothing else', async () => {
  const store = new Store(':memory:');
  const runner = new Runner(store);
  const server = createApp(store, runner);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${(server.address() as any).port}/api/`;
  const call = async (method: string, path: string, body?: unknown, key?: string) => { const r = await fetch(base + path, { method, headers: { ...(body ? { 'Content-Type': 'application/json' } : {}), ...(key ? { Authorization: 'Bearer ' + key } : {}) }, body: body ? JSON.stringify(body) : undefined }); return { status: r.status, body: await r.json() as any }; };
  try {
    const { id } = (await call('POST', 'collections', { name: 'Alerts' })).body;
    const made = (await call('POST', 'integrations/tokens', { name: 'SOAR', collection: id, look: true })).body;
    const send = (b: unknown, key = made.token) => call('POST', 'ingest', b, key);
    assert.deepEqual((await send({ indicators: ['a.example', '10.0.0.1'] })).body, { saved: 1, known: 0, left_out: 1, looked_up: 1, note: '' });
    assert.equal((await send({ indicators: ['a.example'] })).body.known, 1);
    const red = (await send({ indicators: ['b.example'], tlp: 'TLP:RED' })).body;
    assert.equal(red.looked_up, 0);
    assert.equal(store.labelOf(id), 'TLP:RED');
    assert.equal((await send({ indicators: Array.from({ length: 1001 }, (_, i) => `x${i}.example`) })).status, 413);
    assert.equal((await call('GET', 'ingest', undefined, made.token)).status, 404);
    assert.equal((await send({}, 'gn_' + 'x'.repeat(43))).status, 401);
    assert.equal((await send({}, '')).status, 401);
    // with sign-in on, the key still works there and nowhere else
    await call('POST', 'session/first', { name: 'Ann', email: 'a@example.com', password: 'correct horse battery' });
    assert.equal((await send({ indicators: ['c.example'] })).body.saved, 1);
    assert.equal((await call('GET', 'collections', undefined, made.token)).status, 401);
    assert.equal((await call('GET', 'integrations', undefined, made.token)).status, 401);
    store.db.prepare('DELETE FROM ingest_key').run();
    assert.equal((await send({ indicators: ['d.example'] })).status, 401);
  } finally { runner.close(); server.close(); server.closeAllConnections(); }
});

test('a key stops with the access of whoever made it', async () => {
  const s = start();
  const token = 'Bearer ' + ((s.store.share(s.collection, 'eve', 'edit')), s.connect.addToken('eve', 'SOAR', s.collection, false));
  assert.equal(s.connect.bearer(token)!.collection, s.collection);
  for (const way of ['view', null] as const) { s.store.share(s.collection, 'eve', way); assert.equal(s.connect.bearer(token), null); }
  assert.equal(s.connect.tokens('local')[0].stopped, true);
  // shared with everyone counts too, until TLP:RED ends that
  s.store.share(s.collection, '*', 'edit');
  assert.ok(s.connect.bearer(token));
  s.store.editCollection('local', s.collection, 'Phishing', 'TLP:RED');
  assert.equal(s.connect.bearer(token), null);
  const gone = new Connect(s.store, fetch, (id) => id !== 'local');
  assert.equal(gone.bearer('Bearer ' + gone.addToken('local', 'x', s.collection, false)), null);
});
test('a feed stops with the access of whoever connected it', async () => {
  const s = start((q) => ({ body: q.url.includes('/objects/') ? { objects: [{ type: 'indicator', pattern: "[domain-name:value = 'a.example']" }] } : { can_read: true } }));
  s.store.share(s.collection, 'eve', 'edit');
  const id = await s.connect.add({ kind: 'taxii-in', name: 'Feed', url: 'https://t.example/collections/1' }, s.collection, 'eve');
  s.store.share(s.collection, 'eve', null);
  const n = s.sent.length;
  await s.connect.readNow(id);
  assert.equal(s.sent.length, n);
  assert.equal(s.store.known(s.collection).size, 0);
  assert.match(s.connect.list('local')[0].note, /^Stopped/);
});
test('finds the label of an alert wherever it is written', () => {
  for (const [v, t] of [['TLP:RED', 'TLP:RED'], ['red', 'TLP:RED'], ['tlp:amber+strict', 'TLP:AMBER+STRICT'], ['AMBER_STRICT', 'TLP:AMBER+STRICT'], ['TLP: White', 'TLP:CLEAR'], ['TLPv2: Green', 'TLP:GREEN'], [3, 'TLP:RED'], [2, 'TLP:AMBER'], ['purple', null], ['', null], [null, null], [9, null]] as const) assert.equal(tlpOf(v), t, String(v));
  const ip = { ip: '203.0.113.9' };
  let deep: unknown = { tlp: 'red' }; for (let i = 0; i < 40; i++) deep = { x: deep };
  for (const b of [{ tlp: 'RED', ...ip }, { tlp: 'red', indicators: ['a.example'] }, { alert: { tlp: 'red' }, ...ip }, { alert: { TLP: 4 }, ...ip }, { tags: ['tlp:red'], indicators: ['a.example'] }, { title: 'TLP:RED only', indicators: ['a.example'] }, { indicators: [{ value: 'a.example', tlp: 'RED' }, 'b.example'] },
    { marking: ['RED'], ...ip }, { deep, ...ip }, { message: '{"tlp":"RED"}', ...ip }, { note: 'TLP-RED', ...ip }, { tlp: 'GREEN', tlp_level: 'red', ...ip }, { tlp: 'red', objects: [{ type: 'domain-name', value: 'a.example' }] }, { tlp: '', tags: ['tlp:red'], ...ip }]) {
    const got = incoming(b, []);
    assert.equal(got.tlp, 'TLP:RED', JSON.stringify(b).slice(0, 80)); assert.ok(got.items.length);
  }
  assert.throws(() => incoming({ tlp: 'secret', indicators: ['a.example'] }, []), /label/);
  assert.equal(incoming({ color: 'red', status: 'green', ...ip }, []).tlp, null);
});
test('a mark on part of a STIX object counts', () => {
  const o = (granular: unknown) => ({ objects: [{ type: 'indicator', pattern: "[domain-name:value = 'a.example']", object_marking_refs: ['marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb'], granular_markings: granular }] });
  assert.equal(readStix(o([{ marking_ref: 'marking-definition--E828B379-4e03-4974-9ac4-e53a884c97c1', selectors: ['description'] }]), { hold: [] }).tlp, 'TLP:RED');
  for (const odd of [undefined, 'x', [null, 5, { lang: 'en' }, { marking_ref: 7 }]]) assert.equal(readStix(o(odd), { hold: [] }).tlp, 'TLP:GREEN');
});
test('taking something back says nothing about it again', async () => {
  for (const b of [splunk, { kind: 'taxii-out', url: 'https://t.example/collections/1' }, { kind: 'sentinel', ...ids }]) {
    const s = start((q) => q.url.includes('/token') ? { body: { access_token: 'AT' } } : ({ body: q.method === 'POST' ? { code: 0 } : { can_write: true } }));
    s.save('a.example');
    s.store.setTeam('local', { type: 'Domain', value: 'a.example' }, 'Confirmed malicious', 'Seen at Contoso');
    const id = await s.connect.add({ name: 'Tool', secret: 'k', tlp: 'TLP:AMBER', ...b }, null, 'local');
    await s.connect.sendNow(id, s.collection);
    assert.doesNotMatch((s.store.db.prepare('SELECT body FROM sent').get() as any).body, /20 of 70|Phishing|scanners|Suspicious|description/);
    s.store.editCollection('local', s.collection, 'Phishing', 'TLP:RED');
    await s.connect.sendNow(id, s.collection);
    const said = s.sent.at(-1)!.body;
    if (b.kind === 'splunk') assert.deepEqual(Object.keys(JSON.parse(said).event), ['action', 'id']);
    else { const o = JSON.parse(said); assert.deepEqual(Object.keys((o.objects ?? o.stixobjects)[0]).sort(), ['created', 'id', 'modified', 'object_marking_refs', 'pattern', 'pattern_type', 'revoked', 'spec_version', 'type', 'valid_from']); }
  }
});
test('an endless answer is cut off', async () => {
  let sent = 0;
  const endless = () => new Response(new ReadableStream({ pull(c) { sent += 65536; c.enqueue(new Uint8Array(65536).fill(32)); } }));
  await assert.rejects(readText(endless(), 1_000_000), /too long/);
  assert.ok(sent < 1_400_000);
  sent = 0;
  const c = new Connect(new Store(':memory:'), (async () => endless()) as any);
  await assert.rejects(c.add(splunk, null, 'me'), /too much at once/);
  assert.ok(sent < 11_000_000);
  assert.equal(await readText(new Response('h\u00e9')), 'h\u00e9');
});
