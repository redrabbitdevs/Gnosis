import { readText } from '../core/body.ts';
import { hostOf, span, type Span } from '../core/net.ts';
import type { Care, SafeList } from '../core/api.ts';
import type { Ioc } from '../core/types.ts';
import type { Records as Store } from './records.ts';

const BASE = 'https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/';
const WEEK = 7 * 86400_000;
const many = (names: string, end: string) => names.split(' ').map((n) => n + end);

interface Group { id: string; name: string; means: string; lists: string[]; fixed?: string[] }
/** What each match means. Attackers use all of these too, so a match never changes a verdict. */
export const GROUPS: Group[] = [
  // the public copy of this one lists 60,000 open resolvers, many of them home routers, so only the big services are used
  { id: 'dns', name: 'Public DNS servers', means: 'Many devices use it every day. Malware reaching it proves little', lists: [], fixed: ['8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9', '149.112.112.112', '208.67.222.222', '208.67.220.220', '94.140.14.14', '94.140.15.15', '2001:4860:4860::8888', '2001:4860:4860::8844', '2606:4700:4700::1111', '2606:4700:4700::1001', '2620:fe::fe', 'dns.google', 'one.one.one.one', 'cloudflare-dns.com', 'dns.quad9.net'] },
  { id: 'popular', name: 'Popular websites', means: 'One of the 10,000 most visited sites, or part of one', lists: ['tranco10k'] },
  { id: 'cloud', name: 'Shared cloud hosting', means: 'The address belongs to a cloud provider and may change hands', lists: ['amazon-aws', 'microsoft-azure', 'google-gcp', 'oracle-oci', 'digitalocean', 'linode', 'hetzner', 'vultr', 'scaleway', 'alibaba-cloud', 'tencent-cloud'] },
  { id: 'cdn', name: 'Content delivery networks', means: 'One address serves many unrelated sites', lists: ['cloudflare', 'akamai', 'fastly', 'cdn77', 'bunny-net', 'cachefly', 'sucuri'] },
  { id: 'research', name: 'Research scanners', means: 'Scans the whole internet for research', lists: many('shodan censys shadowforce rapid7 stretchoid binaryedge academyforinternetresearch internetmeasurementresearch university leakix recyber intrinsec tenableasm bitsight', '-scanning').concat('shadowserver') },
  { id: 'short', name: 'Link shorteners', means: 'The address says nothing about where the link goes', lists: ['url-shortener'] },
  { id: 'files', name: 'Common harmless files', means: 'An empty or very common file that turns up everywhere', lists: ['common-ioc-false-positive', 'empty-hashes'] },
  { id: 'sink', name: 'Sinkholes', means: 'Run by defenders to catch infected devices, so contact with it can mean an infection', lists: ['sinkholes'] },
];

interface Loaded { hosts: Set<string>; exact: Set<string>; nets: Map<string, Set<bigint>> }
const key = (v: 4 | 6, size: bigint) => v + '/' + size;

export class Safe {
  private groups = new Map<string, Loaded>();
  private store: Store;
  private http: typeof fetch;
  constructor(store: Store, http: typeof fetch = fetch) {
    this.store = store;
    this.http = http;
    store.db.exec('CREATE TABLE IF NOT EXISTS known_list (name TEXT PRIMARY KEY, at INTEGER NOT NULL, body TEXT NOT NULL); CREATE TABLE IF NOT EXISTS known_off (id TEXT PRIMARY KEY);');
    this.load();
  }
  private load() {
    const rows = new Map((this.store.db.prepare('SELECT name, body FROM known_list').all() as any[]).map((r) => [r.name, r.body]));
    for (const g of GROUPS) {
      const l: Loaded = { hosts: new Set(), exact: new Set(), nets: new Map() };
      for (const v of [...g.fixed ?? [], ...g.lists.flatMap((n) => JSON.parse(rows.get(n) ?? '[]') as string[])]) {
        const s = span(v);
        if (s) {
          const size = s.hi - s.lo + 1n;
          if (!l.nets.has(key(s.v, size))) l.nets.set(key(s.v, size), new Set());
          // counted in blocks: whole IPv6 numbers end in the same zeros, which makes a large Set of them take many seconds
          l.nets.get(key(s.v, size))!.add(s.lo / size);
        } else if (/^[0-9a-f]{32,128}$/i.test(v)) l.exact.add(v.toLowerCase());
        else l.hosts.add(v.toLowerCase().replace(/^\.|\.$/g, ''));
      }
      this.groups.set(g.id, l);
    }
  }
  private off(): Set<string> { return new Set((this.store.db.prepare('SELECT id FROM known_off').all() as any[]).map((r) => r.id)); }
  set(id: string, on: boolean) {
    if (!GROUPS.some((g) => g.id === id)) return;
    this.store.db.prepare(on ? 'DELETE FROM known_off WHERE id = ?' : 'INSERT OR IGNORE INTO known_off VALUES (?)').run(id);
  }
  lists(): SafeList[] {
    const off = this.off();
    const at = new Map((this.store.db.prepare('SELECT name, at FROM known_list').all() as any[]).map((r) => [r.name, r.at]));
    return GROUPS.map((g) => ({ id: g.id, name: g.name, means: g.means, on: !off.has(g.id), at: g.lists.length ? Math.max(0, ...g.lists.map((n) => at.get(n) ?? 0)) || null : 0 }));
  }

  /** Checked against the copies kept here, so nothing is sent anywhere. */
  check({ type, value }: Ioc): Care[] {
    const host = hostOf(value);
    const net: Span | null = type === 'IPv4' || type === 'IPv6' || type === 'IP range' ? span(value) : type === 'URL' ? span(host) : null;
    const names: string[] = [];
    if (!net && (type === 'Domain' || type === 'URL' || type === 'Email')) { const p = host.split('.'); for (let i = 0; i < p.length - 1; i++) names.push(p.slice(i).join('.')); }
    const off = this.off();
    return GROUPS.filter((g) => !off.has(g.id)).flatMap((g) => {
      const l = this.groups.get(g.id)!;
      const name = names.find((n) => l.hosts.has(n));
      const hit = net ? [...l.nets].some(([k, set]) => { const [v, s] = k.split('/'); const size = BigInt(s); return +v === net.v && net.hi - net.lo < size && set.has(net.lo / size); })
        : names.length ? !!name : l.exact.has(value.toLowerCase());
      return hit ? [{ name: g.name, means: g.means, match: name && name !== host ? name : '' }] : [];
    });
  }

  /** Copies the open MISP warning lists once a week. A list that fails keeps its last copy. */
  async refresh(): Promise<void> {
    const at = new Map((this.store.db.prepare('SELECT name, at FROM known_list').all() as any[]).map((r) => [r.name, r.at]));
    const due = GROUPS.flatMap((g) => g.lists).filter((n) => (at.get(n) ?? 0) < Date.now() - WEEK);
    let got = 0;
    for (const name of due) {
      try {
        const r = await this.http(`${BASE}${name}/list.json`, { signal: AbortSignal.timeout(30_000) });
        const list = r.ok ? (JSON.parse(await readText(r)) as any)?.list : null;
        if (!Array.isArray(list) || !list.length || list.length > 200_000 || !list.every((x) => typeof x === 'string')) continue;
        this.store.db.prepare('INSERT INTO known_list VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET at = excluded.at, body = excluded.body').run(name, Date.now(), JSON.stringify(list));
        got++;
      } catch { /* tried again tomorrow */ }
    }
    if (got) this.load();
  }
}
