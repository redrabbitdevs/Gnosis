import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { request, type Server } from 'node:http';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { Store } from '../src/server/store.ts';
import { Runner } from '../src/server/runner.ts';
import { createApp } from '../src/server/app.ts';
import { forgetCatalog } from '../src/core/sources/cve.ts';
import type { LookupView } from '../src/core/api.ts';

// stand-ins shaped like each source's real replies
const vt = (bad: number, id = 'x') => ({ data: { id, attributes: { last_analysis_date: 1766448000, last_analysis_stats: { malicious: bad, suspicious: 0, harmless: 60, undetected: 30, timeout: 4 }, last_analysis_results: { B: { engine_name: 'B', category: 'undetected', result: 'unrated' }, A: { engine_name: 'A', category: 'malicious', result: 'phishing' }, T: { category: 'timeout', result: null } } } } });
const reply = (body: unknown, status = 200, headers = {}) => new Response(JSON.stringify(body), { status, headers });
let sent: { url: string; init: RequestInit }[] = [];
// sources that need no key are asked too. They know nothing here unless a test says so
let quiet: string[] = [];
let answer: (url: string, init: RequestInit) => Response | Promise<Response>;
const normal = (url: string, init: RequestInit) => {
  if (url.includes('virustotal')) return url.endsWith('/nobody.example') ? reply({ error: { code: 'NotFoundError' } }, 404) : reply(vt(6));
  if (url.includes('abuseipdb')) return url.includes('check-block') ? reply({ data: { reportedAddress: [{ ipAddress: '203.0.113.47', abuseConfidenceScore: 92 }] } }) : reply({ data: { abuseConfidenceScore: 92, totalReports: 148, isp: 'Example Net' } });
  if (url.includes('threatfox')) return JSON.parse(init.body as string).search_term === '203.0.113.47'
    ? reply({ query_status: 'ok', data: [{ id: '9', ioc: '1203.0.113.47:80' }, { id: '41', ioc: '203.0.113.47:443', malware_printable: 'Cobalt Strike', threat_type_desc: 'C2 server', confidence_level: 100, first_seen: '2026-12-20 10:00:00 UTC' }] })
    : reply({ query_status: 'no_result', data: 'Your search did not yield any results' });
  if (url.includes('urlhaus')) return reply({ query_status: 'no_results' });
  if (url.includes('mb-api')) return reply({ query_status: 'hash_not_found' });
  if (url.includes('kev-data')) return reply({ vulnerabilities: [{ cveID: 'CVE-2021-44228', vendorProject: 'Apache', product: 'Log4j2', dateAdded: '2021-12-10', shortDescription: 'x' }] });
  if (url.includes('epss')) return reply({ data: [{ cve: 'CVE-2021-44228', epss: '0.944', percentile: '0.999', date: '2026-12-24' }] });
  throw new Error('unexpected ' + url);
};

const opened: { server: Server; runner: Runner }[] = [];
afterEach(() => { for (const o of opened.splice(0)) { o.runner.close(); o.server.close(); o.server.closeAllConnections(); } });
async function start(store = new Store(':memory:')) {
  sent = []; quiet = []; answer = normal; forgetCatalog();
  const runner = new Runner(store, async (url, init = {}) => { if (/rdap\.org|internetdb|stat\.ripe|hashlookup|osv\.dev|nvd\.nist|api\.github/.test(url)) { quiet.push(url); return reply({}, 404); } sent.push({ url, init }); return answer(url, init); }, 5);
  const server = createApp(store, runner);
  await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok));
  opened.push({ server, runner });
  const port = (server.address() as AddressInfo).port;
  const call = async (method: string, path: string, body?: unknown) => {
    const r = await fetch(`http://127.0.0.1:${port}/api/${path}`, { method, headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined });
    return { status: r.status, body: await r.json() as any };
  };
  const look = async (text: string, more = {}) => (await call('POST', 'lookups', { text, ...more })).body.id as string;
  const done = async (id: string): Promise<LookupView> => {
    for (let i = 0; i < 300; i++) { const v = (await call('GET', 'lookups/' + id)).body as LookupView; if (!v.waiting) return v; await new Promise((r) => setTimeout(r, 10)); }
    throw new Error('never finished');
  };
  return { store, runner, port, call, look, done };
}
const keys = async (s: Awaited<ReturnType<typeof start>>, ...ids: string[]) => { for (const id of ids) await s.call('PUT', `keys/${id}/shared`, { key: 'secret-key-' + id, perDay: 500 }); };

test('asks every source that has a key and applies the rules', async () => {
  const s = await start();
  await keys(s, 'virustotal', 'abuseipdb', 'abusech');
  const v = await s.done(await s.look('203.0.113[.]47 nobody.example CVE-2021-44228 203.0.113.0/24'));
  assert.deepEqual(v.rows.map((r) => [r.value, r.verdict]), [['203.0.113.47', 'Malicious'], ['nobody.example', 'Unknown'], ['CVE-2021-44228', 'Exploited'], ['203.0.113.0/24', 'Suspicious']]);
  const tf = v.rows[0].replies.find((r) => r.source === 'threatfox')!.answer!;
  assert.equal(tf.summary, 'Cobalt Strike');
  assert.equal(tf.link, 'https://threatfox.abuse.ch/ioc/41/');
  const x = v.rows[0].replies.find((r) => r.source === 'virustotal')!.answer!;
  assert.equal(x.summary, '6 of 96 scanners');
  assert.ok(!('raw' in x));
  assert.deepEqual((await s.call('GET', 'scanners/' + x.id)).body.map((e: any) => [e.name, e.kind, e.result]), [['A', 'Malicious', 'phishing'], ['B', 'No opinion', 'No opinion']]);
  assert.equal((sent.find((q) => q.url.includes('virustotal'))!.init.headers as any)['x-apikey'], 'secret-key-virustotal');
});

test('reuses fresh answers, shows their age, and asks again on request', async () => {
  const s = await start();
  await keys(s, 'virustotal');
  await s.done(await s.look('a.example'));
  const id = await s.look('a.example');
  const v = await s.done(id);
  assert.equal(sent.length, 1);
  assert.equal(v.rows[0].replies[0].answer!.reused, true);
  assert.equal(v.rows[0].seen.length, 1);
  await s.call('POST', `lookups/${id}/again`, { pos: 0, source: 'virustotal' });
  assert.equal((await s.done(id)).rows[0].replies[0].answer!.reused, false);
  assert.equal(sent.length, 2);
  assert.equal((await s.call('GET', 'config')).body.keys.virustotal.shared.used, 2);
});

test('nothing on the never look up list leaves the server', async () => {
  const s = await start();
  await keys(s, 'virustotal', 'abusech');
  assert.equal((await s.call('POST', 'hold', { value: '*.ourcompany[.]example' })).status, 200);
  assert.equal((await s.call('POST', 'hold', { value: 'nonsense' })).status, 400);
  assert.match((await s.call('POST', 'hold', { value: '8.0.0.0/4' })).body.error, /too wide/);
  assert.match((await s.call('POST', 'hold', { value: 'vpn.ourcompany.example' })).body.error, /covered by ourcompany\.example/);
  assert.equal((await s.call('POST', 'hold', { value: '203.0.112.0/24' })).status, 200);
  assert.equal((await s.call('POST', 'hold', { value: '203.0.112.0/20' })).status, 200, 'a wider range may be added');
  assert.match((await s.call('POST', 'hold', { value: '203.0.113.0/24' })).body.error, /covered/);
  const r = await s.call('POST', 'lookups', { text: 'vpn.ourcompany.example', flip: { 'Domain vpn.ourcompany.example': true } });
  assert.equal(r.status, 400);
  // added while the lookup is still waiting
  let free!: () => void;
  answer = async (u, i) => { await new Promise<void>((ok) => { free = ok; }); return normal(u, i); };
  const id = s.store.create('me', [{ type: 'Domain', value: 'later.example' }], () => ['virustotal']);
  await s.call('POST', 'hold', { value: 'later.example' });
  s.runner.add(s.store.waiting(id));
  assert.match((await s.done(id)).rows[0].replies[0].answer!.summary, /never look up/);
  assert.equal(sent.length, 0);
  free?.();
});

test('private links are trimmed on the server too', async () => {
  const s = await start();
  await keys(s, 'virustotal');
  await s.done(await s.look('https://a.example/reset?token=abcdef123456'));
  assert.deepEqual(sent.map((q) => q.url), ['https://www.virustotal.com/api/v3/domains/a.example']);
});

test('own key first, limits, refused keys and outages', async () => {
  const s = await start();
  await keys(s, 'virustotal');
  await s.call('PUT', 'keys/virustotal/mine', { key: 'my-own-key', perDay: 1 });
  let v = await s.done(await s.look('a.example b.example'));
  assert.equal((sent[0].init.headers as any)['x-apikey'], 'my-own-key');
  assert.equal(v.rows[1].replies[0].answer!.summary, 'Daily limit reached');
  await s.call('DELETE', 'keys/virustotal/mine');
  answer = () => reply({}, 401);
  v = await s.done(await s.look('c.example'));
  assert.equal(v.rows[0].verdict, 'No verdict');
  assert.equal(v.rows[0].replies[0].answer!.summary, 'The API key was refused');
  await keys(s, 'virustotal');
  let n = 0;
  answer = (u, i) => (n++ ? normal(u, i) : reply({}, 503));
  assert.equal((await s.done(await s.look('d.example'))).rows[0].replies[0].answer!.status, 'Flagged');
  answer = () => { throw new Error('offline'); };
  await s.call('PUT', 'keys/virustotal/shared', { key: 'another-key', perDay: 500 });
});

test('a refused daily limit is not retried', async () => {
  const s = await start();
  await keys(s, 'abuseipdb');
  for (const [status, headers] of [[402, {}], [429, { 'retry-after': '29241', 'x-ratelimit-remaining': '0' }]] as const) {
    sent = []; answer = () => reply({}, status, headers);
    const v = await s.done(await s.look(status === 402 ? '203.0.113.1' : '203.0.113.2'));
    assert.equal(v.rows[0].replies[0].answer!.summary, 'Limit of your plan reached');
    assert.equal(sent.length, 1);
  }
});

test('keeps to the pace of the key, and can be stopped', async () => {
  const s = await start();
  await keys(s, 'virustotal');
  const id = await s.look(Array.from({ length: 10 }, (_, i) => `n${i}.example`).join(' '));
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(sent.length, 4);
  const v = (await s.call('POST', `lookups/${id}/stop`, {})).body as LookupView;
  assert.equal(v.waiting, 0);
  assert.equal(v.rows[9].replies[0].answer!.summary, 'Stopped before it was asked');
});

test('history finds defanged text and takes wildcards literally', async () => {
  const s = await start();
  await s.done(await s.look('CVE-2021-44228 CVE-2020-0001'));
  assert.equal((await s.call('GET', 'history')).body[0].count, 2);
  assert.deepEqual((await s.call('GET', 'history?q=cve-2021')).body[0].hits, [{ value: 'CVE-2021-44228', verdict: 'Exploited' }]);
  assert.equal((await s.call('GET', 'history?q=%25')).body.length, 0);
});

test('keys are encrypted on disk, survive a restart, and never come back out', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'gnosis-'));
  try {
    const a = new Store(dir, undefined);
    a.setKey('virustotal', 'shared', 'super-secret-value-9876', 500);
    a.db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    a.db.close();
    assert.ok(!readFileSync(join(dir, 'gnosis.db')).includes('super-secret'));
    const s = await start(new Store(dir, undefined));
    const c = await s.call('GET', 'config');
    assert.ok(!JSON.stringify(c.body).includes('super-secret'));
    assert.equal(c.body.keys.virustotal.shared.last4, '9876');
    assert.equal(s.store.pickKey('virustotal', 'me')!.key, 'super-secret-value-9876');
    s.store.db.close();
  } finally { rmSync(dir, { recursive: true }); }
});

test('other websites cannot reach it', async () => {
  const s = await start();
  const raw = (headers: Record<string, string>, method = 'GET', body = '') => new Promise<number>((ok, no) => {
    const r = request({ host: '127.0.0.1', port: s.port, path: '/api/' + (method === 'GET' ? 'config' : 'hold'), method, headers }, (x) => { x.resume(); ok(x.statusCode!); });
    r.on('error', no); r.end(body);
  });
  assert.equal(await raw({ host: 'evil.example' }), 403);
  assert.equal(await raw({ host: 'localhost', origin: 'https://evil.example' }), 403);
  assert.equal(await raw({ host: 'localhost', 'sec-fetch-site': 'cross-site' }), 403);
  assert.equal(await raw({ host: 'localhost', 'content-type': 'text/plain' }, 'POST', '{"value":"a.example"}'), 415);
  assert.equal(await raw({ host: 'localhost' }), 200);
});

test('lists what the answers mention, and asks nothing about it', async () => {
  const s = await start();
  await keys(s, 'virustotal', 'urlscan', 'censys');
  const was = answer;
  answer = (u, i) => u.includes('urlscan') ? reply({ total: 1, results: [{ _id: 'x', page: { ip: '203.0.113.9', url: 'https://a.example/login' }, task: {} }, { page: { ip: '10.0.0.1' } }] }) : u.includes('censys') ? reply({}) : was(u, i);
  const id = await s.look('a.example');
  assert.equal((await s.done(id)).rows[0].links, 2);
  await s.call('POST', 'hold', { value: '203.0.113.0/24' });
  const n = sent.length + quiet.length;
  const v = (await s.call('GET', `related/${id}/0`)).body;
  assert.deepEqual(v.links.map((l: any) => [l.type, l.value, l.by[0], l.verdict, l.held]), [['IPv4', '203.0.113.9', 'urlscan.io', null, true], ['URL', 'https://a.example/login', 'urlscan.io', null, false]]);
  assert.equal(sent.length + quiet.length, n);
  assert.equal((await s.call('GET', `related/${id}/7`)).status, 404);
});
