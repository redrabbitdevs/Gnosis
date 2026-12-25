import { test } from 'node:test';
import assert from 'node:assert/strict';
import { holdEntry, isPrivateLink, parse, shape } from '../src/core/detect.ts';
import { heldBy, hostOf, isInternal } from '../src/core/net.ts';
import { rule, type Reply } from '../src/core/verdict.ts';
import { loosens } from '../src/core/tlp.ts';
import { blocked } from '../src/core/sources/index.ts';

const open = { hold: [] as string[], blocked: () => '' };
const H64 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';

test('recognizes each type', () => {
  const cases: [string, string][] = [
    ['203.0.113.47', 'IPv4'], ['203.0.113.47:443', 'IPv4'], ['2001:db8::1', 'IPv6'], ['203.0.113.0/24', 'IP range'], ['2001:db8::/32', 'IP range'],
    ['AS64500', 'ASN'], ['login-update.example', 'Domain'], ['https://a.example/x', 'URL'], ['bob@a.example', 'Email'],
    ['d41d8cd98f00b204e9800998ecf8427e', 'MD5'], ['imphash:d41d8cd98f00b204e9800998ecf8427e', 'imphash'], ['a'.repeat(40), 'SHA-1'], [H64, 'SHA-256'],
    ['cert:' + H64, 'Certificate'], ['b'.repeat(128), 'SHA-512'], ['T1' + 'A1'.repeat(35), 'TLSH'], ['cve-2021-44228', 'CVE'],
    ['GHSA-jfh8-c2jp-5v3q', 'Advisory'], ['pkg:npm/left-pad@1.0.0', 'Package'], ['bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', 'Wallet'],
    ['hello', 'Unknown'], ['256.1.1.1', 'Unknown'], ['1.2.3', 'Unknown'], ['https://', 'Unknown'],
  ];
  for (const [text, type] of cases) assert.equal(shape(text).type, type, text);
});

test('cleans, splits and removes duplicates', () => {
  const noEmail = { ...open, blocked: (t: string) => (t === 'Email' ? 'no key' : '') };
  assert.deepEqual(parse('bob@mail.example', {}, open).asks.map((a) => a.value), ['mail.example', 'bob@mail.example']);
  const r = parse('hxxp://evil[.]example/a.zip, (203.0.113[.]47)\n203.0.113.47; "evil[dot]example" bob[at]mail.example', {}, noEmail);
  assert.deepEqual(r.asks.map((a) => a.value), ['http://evil.example/a.zip', '203.0.113.47', 'evil.example', 'mail.example']);
  assert.equal(r.duplicates, 1);
});

test('internal addresses and names are never sent, even when included by hand', () => {
  for (const v of ['10.0.0.5', '192.168.1.1', '100.64.0.1', '127.0.0.1', '::1', 'fe80::1', '10.0.0.0/8', 'http://10.0.0.5/a', 'http://0x0a000005/a', 'http://[::1]/', 'http://intranet.corp/x', 'nas.local']) {
    const first = parse(v, {}, open);
    assert.equal(first.asks.length, 0, v);
    assert.equal(parse(v, { flip: { [first.items[0].key]: true } }, open).asks.length, 0, v);
  }
  assert.equal(isInternal('8.8.8.8'), false);
});

test('the never look up list covers everything under an entry', () => {
  const rules = ['ourcompany.example', '198.18.0.0/15', '2001:db8:1::/48', H64];
  for (const v of ['ourcompany.example', 'vpn.ourcompany.example', 'https://a.ourcompany.example/x', 'https://ourcompany.example./x', 'https://u:p@ourcompany.example:8443/', 'x@ourcompany.example', '198.19.255.255', '198.18.4.0/24', '198.0.0.0/8', 'http://198.18.0.1/x', 'http://0xC6120001/x', '::ffff:c612:1', '2001:db8:1::5', H64])
    assert.ok(heldBy(rules, v), v);
  for (const v of ['notourcompany.example', 'ourcompany.example.evil.example', 'https://evil.example/ourcompany.example', '198.20.0.0', '2001:db8:2::1']) assert.equal(heldBy(rules, v), '', v);
  const held = parse('vpn.ourcompany.example', {}, { ...open, hold: rules });
  assert.equal(held.items[0].held, true);
  assert.equal(parse('vpn.ourcompany.example', { flip: { [held.items[0].key]: true } }, { ...open, hold: rules }).asks.length, 0);
  assert.equal(holdEntry('*.OurCompany[.]example'), 'ourcompany.example');
  assert.equal(holdEntry('not a thing'), null);
  assert.equal(holdEntry('10.0.0.0/8'), '10.0.0.0/8');
});

test('private links are cut down to the domain unless sent on purpose', () => {
  const link = 'https://a.example/reset?user_token=7Yd2mKq9Lx4Rt8Vb';
  const r = parse(link, {}, open);
  assert.deepEqual(r.asks, [{ type: 'Domain', value: 'a.example' }]);
  assert.deepEqual(parse(link, { full: { [r.items[0].key]: true } }, open).asks, [{ type: 'URL', value: link }]);
  for (const u of ['https://a.example/s/9fK2mQ7xLp4Rt8Vb1Zc3', 'https://u:p@b.example/', 'https://c.example/?to=bob%40x.example']) assert.ok(isPrivateLink(u), u);
  for (const u of ['https://a.example/?q=hello+world', 'https://a.example/2026/12/some-long-article-title-2026', 'https://a.example/invoice.zip']) assert.ok(!isPrivateLink(u), u);
});

test('look-alikes can be switched, and prefixes win', () => {
  const md5 = 'd41d8cd98f00b204e9800998ecf8427e';
  assert.equal(parse(md5, { read: { MD5: true } }, open).asks[0].type, 'imphash');
  assert.equal(parse('md5:' + md5, { read: { MD5: true } }, open).asks[0].type, 'MD5');
});

test('says why a type cannot be looked up', () => {
  assert.equal(blocked('CVE', []), '');
  assert.match(blocked('URL', []), /^Add a key for abuse\.ch, VirusTotal or another source to/);
  assert.equal(blocked('Domain', ['abusech']), '');
  assert.match(blocked('Wallet', ['virustotal']), /^Add a key for Chainabuse to/);
  assert.match(blocked('Email', ['virustotal']), /Have I Been Pwned/);
  assert.equal(hostOf('ftp://A.example:21/x'), 'a.example');
});

test('verdict rules', () => {
  const r = (source: string, status: any, extra: Partial<Reply> & { strong?: boolean } = {}): Reply => ({ source, judges: extra.judges ?? true, family: extra.family, answer: status && { status, summary: 's', strong: extra.strong } });
  const v = (...x: Reply[]) => rule(x).verdict;
  assert.equal(v(r('CISA KEV', 'Flagged', { strong: true }), r('EPSS', 'Info', { judges: false })), 'Exploited');
  assert.equal(v(r('ThreatFox', 'Flagged', { strong: true }), r('VirusTotal', null)), 'Malicious');
  assert.equal(v(r('VirusTotal', 'Flagged'), r('AbuseIPDB', 'Flagged')), 'Malicious');
  assert.equal(v(r('ThreatFox', 'Flagged', { family: 'abuse.ch' }), r('URLhaus', 'Flagged', { family: 'abuse.ch' })), 'Suspicious');
  assert.equal(v(r('VirusTotal', 'Flagged'), r('AbuseIPDB', null)), 'Waiting');
  assert.equal(v(r('VirusTotal', 'Not flagged'), r('ThreatFox', 'No record')), 'No detections');
  assert.equal(v(r('VirusTotal', 'No record')), 'Unknown');
  assert.equal(v(r('VirusTotal', 'No answer')), 'No verdict');
  assert.equal(v(r('EPSS', 'Info', { judges: false })), 'No verdict');
  assert.match(rule([r('ThreatFox', 'No record'), r('VirusTotal', 'No answer')]).why, /VirusTotal did not answer/);
});

test('internal hosts are never sent, however they are written', () => {
  const rules = { hold: [], blocked: () => '' };
  for (const t of ['alice@server.local', 'alice@dc01.corp', 'Alice@Mail.Internal', 'http://user:pw@db.lan/x', 'http://nas.localdomain/?mail=a@b.example', 'https://intranet.home/reset/abc123def456ghi789jkl'])
    for (const choices of [{}, { flip: { ['Email ' + t.toLowerCase()]: true, ['URL ' + t]: true }, full: { ['URL ' + t]: true } }])
      assert.deepEqual(parse(t, choices, rules).asks, [], t);
  assert.deepEqual(parse('bob@evil.example', {}, rules).asks.map((a) => a.value), ['evil.example', 'bob@evil.example']);
});

test('a lesser problem is suspicious, and never helps to make something malicious', () => {
  const f = (source: string, weak = false): Reply => ({ source, judges: true, answer: { status: 'Flagged', summary: 'x', weak } });
  assert.equal(rule([f('Kaspersky', true)]).verdict, 'Suspicious');
  assert.match(rule([f('Kaspersky', true)]).why, /^Kaspersky found a lesser problem/);
  assert.equal(rule([f('Kaspersky', true), f('VirusTotal')]).verdict, 'Suspicious');
  assert.equal(rule([f('Kaspersky', true), f('Pulsedive', true)]).verdict, 'Suspicious');
  assert.equal(rule([f('Kaspersky'), f('VirusTotal')]).verdict, 'Malicious');
});

test('a label only gets looser on purpose', () => {
  assert.deepEqual([loosens('TLP:RED', null), loosens('TLP:RED', 'TLP:AMBER'), loosens(null, 'TLP:CLEAR'), loosens('TLP:AMBER', 'TLP:CLEAR')], [true, true, true, true]);
  assert.deepEqual([loosens(null, 'TLP:GREEN'), loosens('TLP:CLEAR', null), loosens('TLP:GREEN', 'TLP:RED'), loosens('TLP:RED', 'TLP:RED'), loosens(null, null)], [false, false, false, false, false]);
});
