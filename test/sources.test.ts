import { test } from 'node:test';
import assert from 'node:assert/strict';
import { KEYS, SOURCES, judge, sourceById } from '../src/core/sources/index.ts';
import { shape } from '../src/core/detect.ts';
import type { Answer, Ioc, IocType } from '../src/core/types.ts';

// replies shaped like the ones in each provider's documentation or open-source client
const H = 'a'.repeat(64);
const j = (b: unknown, status = 200, headers = {}) => new Response(JSON.stringify(b), { status, headers });
type Sent = { url: string; headers: Record<string, string>; body: any }[];
async function ask(id: string, type: IocType, value: string, ...replies: Response[]): Promise<Answer & { sent: Sent }> {
  const sent: Sent = [];
  const a = await sourceById(id)!.ask({ type, value }, 'KEY', async (url, init = {}) => { sent.push({ url, headers: init.headers as any ?? {}, body: init.body }); return replies.shift()!; });
  return { ...a, sent };
}

test('every key has a source, and every source without a key has a pace', () => {
  for (const id of Object.keys(KEYS)) assert.ok(SOURCES.some((s) => s.key === id), id);
  for (const s of SOURCES) if (!s.key || s.optional) assert.ok(s.perMinute || ['kev', 'epss'].includes(s.id), s.id);
  assert.equal(new Set(SOURCES.map((s) => s.id)).size, SOURCES.length);
});

test('sources that judge', async () => {
  const cases: [string, IocType, string, unknown, string, string, string][] = [
    ['opentip', 'SHA-256', H, { Zone: 'Red', FileGeneralInfo: { Type: 'PE32' }, DetectionsInfo: [{ DetectionName: 'Trojan.X' }] }, 'Flagged', 'Dangerous', 'request=' + H],
    ['opentip', 'Domain', 'a.example', { Zone: 'Orange' }, 'Flagged', 'Not trusted', ''],
    ['opentip', 'SHA-256', H, { Zone: 'Yellow' }, 'Flagged', 'Adware or similar', ''],
    ['opentip', 'Domain', 'a.example', { Zone: 'Purple' }, 'No answer', 'Sent a rating Gnosis does not know: Purple', ''],
    ['opentip', 'Domain', 'a.example', { Zone: 'Grey' }, 'No record', 'Not enough data', 'search/domain'],
    ['opentip', 'IPv4', '203.0.113.4', { Zone: 'Green' }, 'Not flagged', 'No threat found', 'search/ip'],
    ['metadefender', 'MD5', 'b'.repeat(32), { scan_results: { total_detected_avs: 9, total_avs: 21, scan_details: { Avira: { threat_found: 'TR/X', scan_result_i: 1 } } } }, 'Flagged', '9 of 21 scanners', '/v4/hash/'],
    ['metadefender', 'IPv4', '203.0.113.4', { lookup_results: { detected_by: 1, sources: [{ provider: 'x', assessment: 'scanner' }, { provider: 'y', assessment: 'trustworthy' }] } }, 'Not flagged', '1 of 2 lists', '/v4/ip/'],
    ['pulsedive', 'Domain', 'a.example', { iid: 5, risk: 'critical', threats: [{ name: 'Emotet' }], riskfactors: [], stamp_seen: '2026-12-01 10:00:00' }, 'Flagged', 'Critical risk', 'indicator=a.example'],
    ['pulsedive', 'Domain', 'a.example', { iid: 5, risk: 'unknown' }, 'No record', 'Known, but not judged', ''],
    ['greynoise', 'IPv4', '203.0.113.4', { internet_scanner_intelligence: { found: true, classification: 'malicious', tags: [{ name: 'SSH Bruteforcer' }] }, business_service_intelligence: { found: false } }, 'Flagged', 'Malicious scanner', '/v3/ip/203.0.113.4'],
    ['greynoise', 'IPv4', '203.0.113.4', { internet_scanner_intelligence: { found: false }, business_service_intelligence: { found: true, name: 'Google DNS' } }, 'Not flagged', 'Known service: Google DNS', ''],
    ['crowdsec', 'IPv4', '203.0.113.4', { reputation: 'suspicious', behaviors: [{ label: 'SSH Bruteforce' }] }, 'Flagged', 'Suspicious', '/v2/smoke/'],
    ['webrisk', 'URL', 'http://a.example/', { threat: { threatTypes: ['SOCIAL_ENGINEERING'] } }, 'Flagged', 'Phishing', 'uri=http%3A%2F%2Fa.example%2F'],
    ['webrisk', 'URL', 'http://a.example/', {}, 'No record', 'Not listed', ''],
    ['chainabuse', 'Wallet', '0x1', { reports: [{ scamCategory: 'PHISHING', trusted: true, createdAt: '2026-01-02T00:00:00Z' }] }, 'Flagged', '1 scam report', 'address=0x1'],
    ['chainabuse', 'Wallet', '0x1', [{ scamCategory: 'OTHER' }], 'Not flagged', '1 scam report', ''],
    ['vulncheck', 'CVE', 'CVE-2024-1', { data: [{ cve: ['CVE-2024-1'], vendorProject: 'A', product: 'B', date_added: '2024-01-01T00:00:00Z' }] }, 'Flagged', 'Known exploited', 'cve=CVE-2024-1'],
    ['vulncheck', 'CVE', 'CVE-2024-1', { data: [{ cve: ['CVE-2024-10'] }] }, 'No record', 'Not listed', ''],
    ['osv', 'Package', 'pkg:npm/evil@1.0.0', { vulns: [{ id: 'GHSA-x' }, { id: 'MAL-2024-1', summary: 'Malicious code in evil' }] }, 'Flagged', 'Malicious package', 'v1/query'],
    ['osv', 'Package', 'pkg:npm/%40a/b', { vulns: [{ id: 'GHSA-x' }] }, 'Not flagged', '1 known weakness, none marked as malicious', ''],
    ['osv', 'Package', 'pkg:npm/event-stream@3.3.6', { vulns: [{ id: 'GHSA-mh6f-8j2x-4483', database_specific: { cwe_ids: ['CWE-506'] } }] }, 'Flagged', 'Malicious package', ''],
    ['github', 'Advisory', 'GHSA-x', { ghsa_id: 'GHSA-x', type: 'reviewed', cwes: [{ cwe_id: 'CWE-506' }] }, 'Flagged', 'Malicious package', ''],
    ['github', 'Advisory', 'GHSA-x', { ghsa_id: 'GHSA-x', type: 'malware' }, 'Flagged', 'Malicious package', '/advisories/GHSA-x'],
    ['github', 'CVE', 'CVE-2024-1', [{ ghsa_id: 'GHSA-x', type: 'reviewed', severity: 'critical', vulnerabilities: [{ package: { ecosystem: 'npm', name: 'a' }, vulnerable_version_range: '< 2', first_patched_version: '2.0' }] }], 'Info', 'Critical severity', 'cve_id=CVE-2024-1'],
  ];
  for (const [id, type, value, body, status, summary, url] of cases) {
    const a = await ask(id, type, value, j(body));
    assert.deepEqual([id, a.status, a.summary], [id, status, summary]);
    assert.ok(a.sent[0].url.includes(url), a.sent[0].url);
    assert.ok(!a.link || a.link.startsWith('https://'));
  }
});

test('sandboxes find the report first, then read it', async () => {
  const h = await ask('hybrid', 'MD5', 'b'.repeat(32), j({ sha256s: [H] }), j({ sha256: H, verdict: 'malicious', vx_family: 'Emotet' }));
  assert.deepEqual([h.status, h.summary, h.related![0].value], ['Flagged', 'Malicious', H]);
  assert.ok(h.sent[1].url.endsWith(`/overview/${H}/summary`));
  assert.equal((await ask('hybrid', 'MD5', 'b'.repeat(32), j({ sha256s: ['../../x'] }))).status, 'No record');
  const t = await ask('triage', 'SHA-512', 'c'.repeat(128), j({ data: [{ id: '240101-abc', status: 'reported' }] }), j({ sample: { id: '240101-abc', sha256: H }, analysis: { score: 10, family: ['emotet'] } }));
  assert.deepEqual([t.status, t.summary, t.link], ['Flagged', 'Scored 10 of 10', 'https://tria.ge/240101-abc']);
  assert.ok(t.sent[0].url.endsWith('query=sha512:' + 'c'.repeat(128)));
});

test('background sources describe and never judge', async () => {
  const cases: [string, IocType, string, unknown, string][] = [
    ['otx', 'Domain', 'www.a.example', { pulse_info: { count: 2, pulses: [{ name: 'P', malware_families: [{ display_name: 'M' }] }] } }, 'In 2 reports'],
    ['urlscan', 'Domain', 'a.example', { total: 3, results: [{ _id: 'x-1', page: { ip: '203.0.113.9', url: 'https://a.example/login' }, task: { time: '2026-12-01T00:00:00Z' } }] }, '3 past scans'],
    ['internetdb', 'IPv4', '203.0.113.4', { ip: '203.0.113.4', ports: [22, 443], hostnames: ['h.example'], vulns: ['CVE-2024-1111'], tags: [] }, 'Open ports 22, 443'],
    ['censys', 'IPv4', '203.0.113.4', { result: { resource: { services: [{ port: 443, protocol: 'HTTPS', cert: { fingerprint_sha256: H } }], dns: { names: ['h.example'] } } } }, '1 open service'],
    ['censys', 'Certificate', H, { result: { resource: { names: ['*.a.example'], parsed: { subject_dn: 'CN=a.example', validity_period: { not_after: '2027-01-01T00:00:00Z' } } } } }, 'CN=a.example'],
    ['ipinfo', 'IPv4', '203.0.113.4', { asn: 'AS64500', as_name: 'Example', country: 'Norway' }, 'Example, Norway'],
    ['ripestat', 'IPv4', '203.0.113.4', { data: { announced: true, resource: '203.0.113.0/24', asns: [{ asn: 64500, holder: 'EXAMPLE' }] } }, 'EXAMPLE (AS64500)'],
    ['ripestat', 'ASN', 'AS64500', { data: { announced: true, holder: 'EXAMPLE' } }, 'EXAMPLE'],
    ['hashlookup', 'SHA-1', 'd'.repeat(40), { FileName: 'a.dll', 'SHA-1': 'D'.repeat(40), 'SHA-256': H }, 'Known published file'],
    ['hibp', 'Email', 'a@b.example', [{ Name: 'X', Title: 'X', BreachDate: '2024-01-01', DataClasses: ['Passwords'] }], 'In 1 known breach'],
    ['yaraify', 'imphash', 'e'.repeat(32), { query_status: 'ok', data: [{ sha256_hash: H }] }, 'Shared by 1 file'],
    ['yaraify', 'SHA-256', H, { query_status: 'ok', data: { metadata: { sha256_hash: H }, tasks: [{ static_results: [{ rule_name: 'R1' }] }] } }, 'Matches 1 rule'],
    ['nvd', 'CVE', 'CVE-2024-1', { vulnerabilities: [{ cve: { descriptions: [{ lang: 'en', value: 'D' }], metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8, baseSeverity: 'CRITICAL', version: '3.1' } }] } } }] }, 'CVSS 9.8 critical'],
  ];
  for (const [id, type, value, body, summary] of cases) {
    const a = await ask(id, type, value, j(body));
    assert.deepEqual([id, a.status, a.summary], [id, 'Info', summary]);
    assert.equal(sourceById(id)!.judges, false);
    for (const x of a.related ?? []) assert.notEqual(shape(x.value).type, 'Unknown', id + ' ' + x.value);
    // nothing found, nothing sent, or an odd body never breaks it
    for (const b of [{}, [], { data: null }, { error: 'x' }]) assert.equal((await ask(id, type, value, j(b))).status, 'No record', id + JSON.stringify(b));
    assert.equal((await ask(id, type, value, j({}, 404), j({}, 404), j({}, 404))).status, 'No record');
  }
  const judges = SOURCES.filter((s) => s.judges && s.id !== 'kev' && s.key !== 'abusech');
  for (const s of judges) for (const b of [{}, { error: 'x' }]) assert.equal((await ask(s.id, s.types[0], 'x', j(b), j(b))).status, 'No record', s.id);
});

test('a registration is found for the part of the name that is registered', async () => {
  const a = await ask('rdap', 'Domain', 'www.shop.a.example', j({}, 400), j({}, 404), j({ objectClassName: 'domain', ldhName: 'A.EXAMPLE', events: [{ eventAction: 'registration', eventDate: '2026-12-20T00:00:00Z' }], entities: [{ roles: ['registrar'], vcardArray: ['vcard', [['fn', {}, 'text', 'Reg Inc']]] }] }));
  assert.equal(a.summary, 'Registered 20 Dec 2026');
  assert.deepEqual(a.facts, [['Registered name', 'a.example'], ['Registrar', 'Reg Inc']]);
  assert.deepEqual(a.sent.map((s) => s.url.split('/').at(-1)), ['www.shop.a.example', 'shop.a.example', 'a.example']);
});

test('limits without a key are not blamed on a key', async () => {
  await assert.rejects(ask('github', 'CVE', 'CVE-2024-1', j({}, 403, { 'x-ratelimit-remaining': '0' })), { kind: 'limit' });
  await assert.rejects(ask('nvd', 'CVE', 'CVE-2024-1', j({}, 403)), { kind: 'busy' });
  await assert.rejects(ask('crowdsec', 'IPv4', '203.0.113.4', j({}, 403)), { kind: 'key' });
});

test('a described CVE gets no verdict from the description', () => {
  const info: Answer = { status: 'Info', summary: 'Critical severity' };
  const none: Answer = { status: 'No record', summary: '' };
  assert.equal(judge({ type: 'IPv4', value: '203.0.113.1' }, [{ source: 'kev', answer: none }, { source: 'github', answer: info }]).ruling.verdict, 'Unknown');
  assert.equal(judge({ type: 'IPv4', value: '203.0.113.1' }, [{ source: 'kev', answer: none }, { source: 'vulncheck', answer: { status: 'Flagged', strong: true, summary: 'x' } }]).ruling.verdict, 'Exploited');
  // the same advisory in two databases is one opinion
  const nf: Ioc = { type: 'Advisory', value: 'x' };
  assert.equal(judge({ type: 'IPv4', value: '203.0.113.1' }, [{ source: 'osv', answer: { status: 'Not flagged', summary: '' } }, { source: 'github', answer: { status: 'Not flagged', summary: '' } }]).ruling.verdict, 'No detections', nf.type);
});
