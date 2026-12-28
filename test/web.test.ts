import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { through } from '../src/web/script.ts';
import { Safe } from '../src/server/safe.ts';
import { Store } from '../src/server/store.ts';
import { ALL, KEYS, SOURCES } from '../src/core/sources/index.ts';

test('only sources known to answer websites are asked from a browser', () => {
  assert.deepEqual(ALL.filter((s) => s.web).map((s) => s.id).sort(), ['epss', 'github', 'internetdb', 'ipinfo', 'kev', 'nvd', 'osv', 'otx', 'rdap', 'ripestat', 'webrisk']);
  assert.equal(SOURCES.length, ALL.length, 'the server asks them all');
});
test('a key only goes to its own source', async () => {
  for (const s of ALL.filter((s) => s.web && s.key)) {
    const urls: string[] = [];
    await s.ask({ type: s.types[0], value: s.types[0] === 'IPv4' ? '203.0.113.9' : s.types[0] === 'URL' ? 'https://a.example/' : s.types[0] === 'CVE' ? 'CVE-2021-44228' : 'GHSA-jfh8-c2jp-5v3q' }, 'secret-key', (async (u: string, i?: RequestInit) => { urls.push(u); if (/secret-key/.test(u + JSON.stringify(i?.headers ?? {}))) assert.notEqual(i?.redirect, 'follow'); return Response.json({}); }) as any).catch(() => {});
    assert.ok(urls.length && new Set(urls.map((u) => new URL(u).host)).size === 1, KEYS[s.key!].name);
  }
});

/** Runs the script people install, with a stand-in for the browser around it. */
function install(reply: (q: any) => any) {
  const asked: any[] = [], said: any[] = [];
  let hear: (e: any) => void = () => {};
  const code = readFileSync(new URL('../addon/gnosis.user.js', import.meta.url), 'utf8');
  const origin = 'https://redrabbitdevs.github.io';
  new Function('window', 'location', 'addEventListener', 'GM_xmlhttpRequest', code)({ postMessage: (d: any, to: string) => { assert.equal(to, origin); said.push(d); } }, { origin }, (_: string, f: any) => { hear = f; }, (q: any) => { asked.push(q); reply(q); });
  return { asked, said, code, hear: (data: any, from = origin) => hear({ data: { gnosis: 'page', ...data }, origin: from }) };
}
const EXAMPLE: Record<string, string> = { IPv4: '203.0.113.9', 'IP range': '203.0.113.0/24', IPv6: '2001:db8::1', Domain: 'a.example', URL: 'https://a.example/', MD5: 'a'.repeat(32), 'SHA-1': 'a'.repeat(40), 'SHA-256': 'a'.repeat(64), 'SHA-512': 'a'.repeat(128), CVE: 'CVE-2021-44228', imphash: 'a'.repeat(32), TLSH: 'T1' + 'A'.repeat(70), Certificate: 'a'.repeat(64), Wallet: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', Email: 'a@a.example' };

test('the script reaches every source that refuses websites, for every type', async () => {
  const s = install((q) => q.onload({ status: 200, finalUrl: q.url, responseHeaders: 'content-type: application/json\r\n', responseText: '{"data":[{"id":"abc-1","status":"reported","sha256":"' + 'b'.repeat(64) + '"}]}' }));
  const t = through((q) => { s.hear(q); t.got(s.said.at(-1)); });
  for (const source of ALL.filter((x) => !x.web)) for (const type of source.types) {
    const before = s.asked.length;
    await source.ask({ type, value: EXAMPLE[type] }, 'secret-key', t.http).catch(() => {});
    assert.ok(s.asked.length > before, `${source.name}, ${type}`);
  }
  for (const q of s.asked) {
    assert.equal(q.anonymous, true);
    assert.equal(q.redirect, 'error');
    const host = new URL(q.url).hostname;
    assert.ok([...s.code.matchAll(/@connect\s+(\S+)/g)].some(([, c]) => host === c || host.endsWith('.' + c)), host);
  }
});
test('the script refuses everything else', () => {
  const s = install((q) => q.onload({ status: 200, finalUrl: 'https://evil.example/', responseHeaders: '', responseText: 'secret' }));
  for (const [method, url] of [['GET', 'https://evil.example/'], ['GET', 'https://www.virustotal.com/gui/'], ['GET', 'https://www.virustotal.com/api/v3/../../gui/'], ['GET', 'https://www.virustotal.com.evil.example/api/v3/'], ['GET', 'https://www.virustotal.com@evil.example/api/v3/'],
    ['POST', 'https://www.virustotal.com/api/v3/urls'], ['POST', 'https://urlscan.io/api/v1/search/'], ['DELETE', 'https://www.virustotal.com/api/v3/x'], ['GET', 'file:///etc/passwd'], ['GET', '']]) s.hear({ n: 1, method, url });
  s.hear({ n: 2, method: 'GET', url: 'https://www.virustotal.com/api/v3/domains/a.example' }, 'https://evil.example');
  assert.equal(s.asked.length, 0);
  s.hear({ n: 3, method: 'GET', url: 'https://www.virustotal.com/api/v3/domains/a.example' });
  assert.deepEqual(s.said.at(-1), { gnosis: 'script', n: 3, error: 'Could not be reached' }, 'an answer from another address is dropped');
});
test('failures through the script read the same as anywhere else', async () => {
  const vt = ALL.find((s) => s.id === 'virustotal')!, ioc = { type: 'Domain', value: 'a.example' } as const;
  const by = (r: any) => { const t = through((q) => t.got({ n: q.n, ...r })); return vt.ask(ioc, 'k', t.http); };
  await assert.rejects(by({ status: 401, text: '{}' }), /key was refused/);
  await assert.rejects(by({ status: 429, headers: 'Retry-After: 9000', text: '{}' }), { kind: 'limit' });
  await assert.rejects(by({ error: 'x' }), /Could not be reached/);
  assert.equal((await by({ status: 404, text: '{}' })).status, 'No record');
  await assert.rejects(through(() => {}, 5).http('https://a.example/'), /Timed out/);
});
test('large lists of IPv6 ranges load quickly and still match', () => {
  const store = new Store(':memory:');
  new Safe(store);
  const list = Array.from({ length: 60_000 }, (_, i) => `2600:${(i >> 16).toString(16)}:${(i & 0xffff).toString(16)}::/64`);
  store.db.prepare('INSERT INTO known_list VALUES (?, ?, ?)').run('amazon-aws', Date.now(), JSON.stringify([...list, '203.0.113.0/24']));
  const start = performance.now();
  const safe = new Safe(store);
  assert.ok(performance.now() - start < 3000, 'took ' + (performance.now() - start));
  assert.equal(safe.check({ type: 'IPv6', value: '2600:0:1f::9' }).length, 1);
  assert.equal(safe.check({ type: 'IPv6', value: '2601:0:1f::9' }).length, 0);
  assert.equal(safe.check({ type: 'IPv4', value: '203.0.113.9' }).length, 1);
  assert.equal(safe.check({ type: 'IPv4', value: '203.0.114.9' }).length, 0);
});
