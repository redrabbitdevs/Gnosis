import { test } from 'node:test';
import assert from 'node:assert/strict';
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
