import { shape } from '../core/detect.ts';
import { heldBy, hostOf } from '../core/net.ts';
import { sourceById } from '../core/sources/index.ts';
import type { Edge, GraphView, Link, LinksView, Node } from '../core/api.ts';
import type { Answer, Ioc } from '../core/types.ts';
import type { Records as Store } from './records.ts';

type Replies = { source: string; answer: Answer | null }[];
const MOST = 300;

/** What the answers mention besides the indicator itself. Private addresses and unreadable values are left out. */
export function links(ioc: Ioc, replies: Replies): Omit<Link, 'verdict' | 'held'>[] {
  const all = new Map<string, Omit<Link, 'verdict' | 'held'>>();
  const add = (value: string, how: string, by: string) => {
    const c = shape(value.trim());
    if (c.type === 'Unknown' || c.locked || c.value === ioc.value) return;
    const key = c.type + ' ' + c.value;
    const seen = all.get(key);
    if (!seen) all.set(key, { type: c.type, value: c.value, how, by: [by] });
    else if (!seen.by.includes(by)) seen.by.push(by);
  };
  if (ioc.type === 'URL') add(hostOf(ioc.value), 'Host of the link', 'Gnosis');
  for (const r of replies) for (const x of r.answer?.related ?? []) add(x.value, x.how, sourceById(r.source)?.name ?? r.source);
  return [...all.values()].slice(0, 200);
}
/** The last verdict this person may see, and whether it must never be looked up. */
function known(store: Store, who: string) {
  const hold = store.hold().map((h) => h.value);
  return (x: Ioc) => {
    const e = store.earlier(x, Date.now() + 1, who, 1)[0];
    return { verdict: e ? store.decide(x, store.replies(e.lookup, e.pos)).ruling.verdict : null, held: !!heldBy(hold, x.value) };
  };
}
export function linksOf(store: Store, id: string, pos: number, who: string): LinksView | null {
  const l = store.read(id);
  const item = l?.person === who ? l.items.find((i) => i.pos === pos) : null;
  if (!item) return null;
  const more = known(store, who);
  return { ...item.ioc, tlp: l!.tlp, links: links(item.ioc, item.replies.map((r) => ({ source: r.source, answer: r.stored?.answer ?? null }))).map((x) => ({ ...x, ...more(x) })) };
}

/** How the indicators in a collection hang together, from the answers saved with them. Nothing is asked. */
export function graph(store: Store, collection: string, who: string): GraphView | null {
  if (!store.access(collection, who)) return null;
  const { name, tlp } = store.db.prepare('SELECT name, tlp FROM collection WHERE id = ?').get(collection) as any;
  const saved = (store.db.prepare('SELECT type, value, (SELECT body FROM verdict_record WHERE item = s.id ORDER BY id DESC LIMIT 1) AS body FROM saved_item s WHERE collection = ? ORDER BY at, rowid').all(collection) as any[])
    .map((i) => ({ type: i.type, value: i.value, body: JSON.parse(i.body) as { verdict: Node['verdict']; replies: Replies } }));
  const nodes = new Map<string, Node>();
  const edges = new Map<string, Edge>();
  const keyOf = (x: Ioc) => x.type + ' ' + x.value;
  for (const s of saved) nodes.set(keyOf(s), { key: keyOf(s), type: s.type, value: s.value, kind: 'saved', verdict: s.body.verdict, held: false });
  const join = (from: string, to: string, how: string, by: string[]) => {
    // told once, whichever end mentions the other
    const e = edges.get(from + '\n' + to) ?? edges.get(to + '\n' + from);
    if (!e) edges.set(from + '\n' + to, { from, to, how, by: [...by] });
    else for (const b of by) if (!e.by.includes(b)) e.by.push(b);
  };
  for (const s of saved) {
    for (const l of links(s, s.body.replies)) {
      const key = keyOf(l);
      if (!nodes.has(key)) nodes.set(key, { key, type: l.type, value: l.value, kind: 'found', verdict: null, held: false });
      join(keyOf(s), key, l.how, l.by);
    }
    for (const r of s.body.replies) for (const m of r.answer?.malware ?? []) {
      const key = 'Malware ' + m.toLowerCase();
      if (!nodes.has(key)) nodes.set(key, { key, type: 'Malware', value: m, kind: 'malware', verdict: null, held: false });
      join(keyOf(s), key, 'Malware named for it', [sourceById(r.source)?.name ?? r.source]);
    }
  }
  const degree = new Map<string, number>();
  for (const e of edges.values()) for (const k of [e.from, e.to]) degree.set(k, (degree.get(k) ?? 0) + 1);
  const joined = [...nodes.values()].filter((n) => degree.has(n.key)).sort((a, b) => degree.get(b.key)! - degree.get(a.key)!);
  const kept = joined.slice(0, MOST);
  const has = new Set(kept.map((n) => n.key));
  const more = known(store, who);
  for (const n of kept) if (n.kind === 'found') Object.assign(n, more(n as Ioc));
  return { name, tlp, nodes: kept, edges: [...edges.values()].filter((e) => has.has(e.from) && has.has(e.to)), alone: saved.filter((s) => !degree.has(keyOf(s))).length, left: joined.length - kept.length };
}
