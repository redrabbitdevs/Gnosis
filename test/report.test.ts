import { test } from 'node:test';
import assert from 'node:assert/strict';
import { findLabel, pull } from '../src/core/report.ts';
import { raises } from '../src/core/tlp.ts';
import { Store } from '../src/server/store.ts';

const rules = { hold: ['ourcompany.example'], blocked: () => '' };
const REPORT = `TLP:AMBER
Full write-up: https://research.example.org/blog/fake-invoices
The emails link to hxxp://login-update[.]example/invoice.zip. Opening invoice.zip runs loader.exe with SHA-256 9f2b61c04d7a83e5126bc09af14e77d2358b6a90ce41f7d28b05e39c7ae4d913.
The loader contacts 203.0.113[.]47. Since version 4.2.1.9 it also tries old-login[.]example. It spreads with CVE-2021-44228.
A log shows vpn.ourcompany.example reached from 10.0.0.5. It calls System.Net.WebClient.`;

test('finds what matters in prose and says why the rest is left out', () => {
  const all = pull(REPORT, rules);
  assert.deepEqual(all.filter((f) => !f.out).map((f) => f.value), ['http://login-update.example/invoice.zip', '9f2b61c04d7a83e5126bc09af14e77d2358b6a90ce41f7d28b05e39c7ae4d913', '203.0.113.47', 'old-login.example', 'CVE-2021-44228']);
  const why = Object.fromEntries(all.filter((f) => f.out).map((f) => [f.value, f.about]));
  assert.match(why['loader.exe'], /file name/);
  assert.match(why['4.2.1.9'], /version/);
  assert.match(why['https://research.example.org/blog/fake-invoices'], /normal link/);
  assert.match(why['system.net.webclient'], /real domain/);
  assert.deepEqual(all.filter((f) => f.locked).map((f) => f.value), ['vpn.ourcompany.example', '10.0.0.5']);
});

test('reads values stuck to other text, and cuts private links down', () => {
  const f = pull('See [here](https://evil.com/a), url=http://bad.net/x and IP:203.0.113.9\nhttps://share.com/reset?token=abcdef123456 imphash:d41d8cd98f00b204e9800998ecf8427e', rules);
  assert.deepEqual(f.map((x) => x.send), ['https://evil.com/a', 'http://bad.net/x', '203.0.113.9', 'share.com', 'imphash:d41d8cd98f00b204e9800998ecf8427e']);
  assert.ok(!JSON.stringify(f[3]).includes('abcdef123456'));
});

test('the strictest label counts, and it carries over to a collection', () => {
  assert.equal(findLabel('TLP:GREEN header, TLP: AMBER + STRICT footer'), 'TLP:AMBER+STRICT');
  assert.equal(findLabel('TLP:WHITE'), 'TLP:CLEAR');
  assert.equal(findLabel('TLP:REDACTED'), null);
  assert.ok(raises('TLP:AMBER', 'TLP:GREEN') && raises('TLP:GREEN', null) && !raises('TLP:CLEAR', null) && !raises(null, 'TLP:GREEN') && !raises('TLP:GREEN', 'TLP:RED'));
  const s = new Store(':memory:');
  const l = s.create('me', [{ type: 'Domain', value: 'a.example' }], () => [], { tlp: 'TLP:AMBER' });
  const c = s.addCollection('me', 'X', 'TLP:GREEN');
  s.save('me', c, l, undefined, '');
  assert.equal(s.collection(c, 'me')!.tlp, 'TLP:AMBER');
});
