import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createReadStream, statSync } from 'node:fs';
import { extname, join, normalize, sep } from 'node:path';
import { holdEntry, parse, refang, type Choices } from '../core/detect.ts';
import { blocked, isKeyId, judge, KEYS, sourceById, SOURCES } from '../core/sources/index.ts';
import { isTlp } from '../core/tlp.ts';
import type { Config, HistoryRow, LookupView, Row } from '../core/api.ts';
import type { IocType, KeyId, Verdict } from '../core/types.ts';
import { ME, slim, type Owner, type Store } from './store.ts';
import type { Runner } from './runner.ts';

const MAX_BODY = 1_000_000;
const MAX_ITEMS = 1000;
class Bad extends Error {
  status: number;
  constructor(status: number, message: string) { super(message); this.status = status; }
}
const MIME: Record<string, string> = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.woff': 'font/woff' };
const SAFE = {
  'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cross-Origin-Opener-Policy': 'same-origin',
};

const have = (store: Store): KeyId[] => [...new Set(store.slots().map((s) => s.id))];
export function view(store: Store, id: string): LookupView | null {
  const l = store.read(id);
  if (!l) return null;
  const order = new Map(SOURCES.map((s, i) => [s.id, i]));
  let waiting = 0;
  let total = 0;
  const rows = l.items.map(({ pos, ioc, replies }): Row => {
    replies.sort((a, b) => (order.get(a.source) ?? 99) - (order.get(b.source) ?? 99));
    total += replies.length;
    waiting += replies.filter((r) => !r.stored).length;
    const team = store.team(ioc);
    const { verdict, why, top, flagged, answered } = judge(replies.map((r) => ({ source: r.source, answer: r.stored?.answer ?? null })));
    return {
      ...ioc, pos, verdict, why, top, flagged, answered, team, savedIn: store.savedIn(ioc),
      replies: replies.map(({ source, reused, stored }) => {
        if (!stored) return { source, answer: null };
        return { source, answer: slim(stored.answer, { id: stored.id, at: stored.at, reused }) };
      }),
      seen: store.earlier(ioc, l.at).map((e) => ({ lookup: e.lookup, at: e.at, verdict: judge(store.replies(e.lookup, e.pos)).verdict })),
    };
  });
  return { id, at: l.at, tlp: l.tlp, now: Date.now(), waiting, total, rows };
}

function history(store: Store, text: string): HistoryRow[] {
  const q = refang(text.trim()).toLowerCase();
  return (q ? store.withText(q) : store.recent()).map((id) => {
    const l = store.read(id)!;
    const ruled = l.items.map((i) => ({ value: i.ioc.value, verdict: judge(i.replies.map((r) => ({ source: r.source, answer: r.stored?.answer ?? null }))).verdict }));
    const tally: Partial<Record<Verdict, number>> = {};
    for (const r of ruled) tally[r.verdict] = (tally[r.verdict] ?? 0) + 1;
    const hits = q ? ruled.filter((r) => r.value.toLowerCase().includes(q)).slice(0, 5) : [];
    return { id, at: l.at, count: l.items.length, first: hits[0]?.value ?? ruled[0]?.value ?? '', tally, hits };
  });
}

function config(store: Store): Config {
  const slots = store.slots();
  const slot = (id: KeyId, owner: Owner) => {
    const s = slots.find((x) => x.id === id && x.owner === owner);
    return s ? { last4: s.last4, perDay: s.perDay, used: s.used } : null;
  };
  return { keys: Object.fromEntries((Object.keys(KEYS) as KeyId[]).map((id) => [id, { shared: slot(id, 'shared'), mine: slot(id, ME) }])) as Config['keys'], hold: store.hold() };
}

async function readBody(req: IncomingMessage): Promise<any> {
  if (!/^application\/json\b/i.test(req.headers['content-type'] ?? '')) throw new Bad(415, 'Send JSON');
  const parts: Buffer[] = [];
  let size = 0;
  for await (const p of req) {
    size += p.length;
    if (size > MAX_BODY) throw new Bad(413, 'That is too much text at once. Split it into smaller batches.');
    parts.push(p);
  }
  let body: unknown;
  try { body = JSON.parse(Buffer.concat(parts).toString('utf8')); } catch { throw new Bad(400, 'Could not read that request'); }
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Bad(400, 'Could not read that request');
  return body;
}
const flags = (v: unknown): Record<string, boolean> =>
  v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).filter(([, x]) => x === true)) : {};
const perDay = (v: unknown): number => {
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 1 || v > 10_000_000) throw new Bad(400, 'The daily limit must be a whole number above 0.');
  return v;
};

const GONE = 'This collection does not exist. It may have been deleted.';
const words = (v: unknown, max: number) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
const named = (v: unknown) => words(v, 100) || refuse('Give the collection a name.');
const label = (v: unknown) => (v === null || v === undefined ? null : isTlp(v) ? v : refuse('That is not a sharing label.'));
function refuse(message: string): never { throw new Bad(400, message); }

export function createApp(store: Store, runner: Runner, opts: { web?: string; hosts?: string[] } = {}) {
  const hosts = new Set(['localhost', '127.0.0.1', '[::1]', ...(opts.hosts ?? [])]);

  async function api(req: IncomingMessage, url: URL): Promise<unknown> {
    const [, , what, id, act, sub] = url.pathname.split('/').map(decodeURIComponent);
    const m = req.method;
    if (what === 'config' && m === 'GET') return config(store);
    if (what === 'history' && m === 'GET') return history(store, url.searchParams.get('q') ?? '');
    if (what === 'scanners' && m === 'GET') return store.scanners(Number(id)) ?? fail();
    if (what === 'lookups' && !id && m === 'POST') {
      const b = await readBody(req);
      if (typeof b.text !== 'string') throw new Bad(400, 'Nothing to look up');
      // the preview is only a preview: what gets sent is worked out again here
      const choices: Choices = { flip: flags(b.flip), full: flags(b.full), read: flags(b.read) };
      const keys = have(store);
      const { asks } = parse(b.text, choices, { hold: store.hold().map((h) => h.value), blocked: (t) => blocked(t, keys) });
      if (!asks.length) throw new Bad(400, 'Nothing to look up');
      if (asks.length > MAX_ITEMS) throw new Bad(400, `Up to ${MAX_ITEMS} indicators at a time. This has ${asks.length}.`);
      const lookup = store.create(asks, (t: IocType) => SOURCES.filter((s) => s.types.includes(t) && (!s.key || keys.includes(s.key))).map((s) => s.id), { tlp: label(b.tlp) });
      runner.add(store.waiting(lookup));
      return { id: lookup };
    }
    if (what === 'lookups' && id) {
      if (!act && m === 'GET') return view(store, id) ?? fail('This lookup does not exist. Lookups are deleted after 90 days.');
      if (act === 'stop' && m === 'POST') { await readBody(req); runner.stop(id); return view(store, id) ?? fail(); }
      if (act === 'again' && m === 'POST') {
        const b = await readBody(req);
        if (!Number.isInteger(b.pos) || (b.source !== undefined && typeof b.source !== 'string')) throw new Bad(400, 'Could not read that request');
        if (!store.again(id, b.pos, b.source)) fail();
        // asking by hand gives a refused key another chance
        for (const k of have(store)) if (b.source === undefined || sourceById(b.source)?.key === k) runner.keyChanged(k);
        runner.add(store.waiting(id).filter((t) => t.pos === b.pos && (b.source === undefined || t.source === b.source)));
        return view(store, id);
      }
    }
    if (what === 'collections') return collections(req, id, act, sub, url);
    if (what === 'records' && id && m === 'GET') return store.recordScanners(Number(id), url.searchParams.get('source') ?? '') ?? fail();
    if (what === 'team' && m === 'PUT') {
      const b = await readBody(req);
      if (typeof b.type !== 'string' || typeof b.value !== 'string') throw new Bad(400, 'Could not read that request');
      const ioc = { type: b.type as IocType, value: b.value };
      if (b.verdict === null) store.setTeam(ioc, null, '');
      else {
        if (b.verdict !== 'Confirmed malicious' && b.verdict !== 'False positive') throw new Bad(400, 'Choose one of the two.');
        const why = words(b.why, 500);
        if (!why) throw new Bad(400, 'Add a reason, so others can trust it.');
        store.setTeam(ioc, b.verdict, why);
      }
      return { team: store.team(ioc) };
    }
    if (what === 'keys' && id && (act === 'shared' || act === 'mine')) {
      if (!isKeyId(id)) fail();
      const owner: Owner = act === 'shared' ? 'shared' : ME;
      if (m === 'PUT') {
        const b = await readBody(req);
        const limit = perDay(b.perDay);
        if (b.key === undefined) store.setLimit(id as KeyId, owner, limit);
        else {
          const key = typeof b.key === 'string' ? b.key.trim() : '';
          if (!/^[\x21-\x7e]{8,512}$/.test(key)) throw new Bad(400, 'That does not look like an API key. Check that all of it was copied.');
          store.setKey(id as KeyId, owner, key, limit);
        }
      } else if (m === 'DELETE') store.dropKey(id as KeyId, owner);
      else fail();
      runner.keyChanged(id as KeyId);
      return config(store);
    }
    if (what === 'hold' && m === 'POST') {
      const b = await readBody(req);
      const value = typeof b.value === 'string' ? holdEntry(b.value) : null;
      if (!value) throw new Bad(400, 'Enter a domain, address, range or exact value.');
      store.addHold(value, typeof b.why === 'string' ? b.why.trim().slice(0, 200) : '');
      return config(store);
    }
    if (what === 'hold' && m === 'DELETE') { store.dropHold(url.searchParams.get('value') ?? ''); return config(store); }
    return fail();
  }
  async function collections(req: IncomingMessage, id: string | undefined, act: string | undefined, item: string | undefined, url: URL): Promise<unknown> {
    const m = req.method;
    if (!id) {
      if (m === 'GET') return store.collections(refang((url.searchParams.get('q') ?? '').trim()).toLowerCase());
      if (m !== 'POST') return fail();
      const b = await readBody(req);
      return { id: store.addCollection(named(b.name), label(b.tlp)) };
    }
    const c = store.collection(id) ?? fail(GONE);
    if (!act) {
      if (m === 'PUT') { const b = await readBody(req); store.editCollection(id, named(b.name), label(b.tlp)); return store.collection(id); }
      if (m === 'DELETE') { store.dropCollection(id); return {}; }
      return m === 'GET' ? c : fail();
    }
    if (act === 'items' && !item && m === 'POST') {
      const b = await readBody(req);
      if (typeof b.lookup !== 'string' || (b.pos !== undefined && !(Array.isArray(b.pos) && b.pos.every(Number.isInteger)))) throw new Bad(400, 'Could not read that request');
      return store.save(id, b.lookup, b.pos, words(b.note, 5000)) ?? fail('This lookup does not exist. Lookups are deleted after 90 days.');
    }
    if (act === 'items' && item) {
      if (!c.items.some((i) => i.id === item)) fail();
      if (m === 'PUT') {
        const b = await readBody(req);
        const tags = Array.isArray(b.tags) ? [...new Set(b.tags.map((t: unknown) => words(t, 50)).filter(Boolean))].slice(0, 30) as string[] : [];
        store.editItem(item, words(b.note, 5000), tags);
      } else if (m === 'DELETE') store.dropItem(item);
      else fail();
      return store.collection(id);
    }
    if (act === 'check' && m === 'POST') {
      await readBody(req);
      if (c.checking) return c;
      const keys = have(store);
      const lookup = store.check(id, (t) => SOURCES.filter((x) => x.types.includes(t) && (!x.key || keys.includes(x.key))).map((x) => x.id));
      runner.add(store.waiting(lookup));
      return store.collection(id);
    }
    return fail();
  }
  function fail(message = 'Not found'): never { throw new Bad(404, message); }

  function file(req: IncomingMessage, res: ServerResponse, url: URL) {
    if (!opts.web || (req.method !== 'GET' && req.method !== 'HEAD')) fail();
    let path = normalize(join(opts.web!, decodeURIComponent(url.pathname)));
    if (!path.startsWith(normalize(opts.web! + sep)) && path !== normalize(opts.web!)) fail();
    if (statSync(path, { throwIfNoEntry: false })?.isDirectory()) path = join(path, 'index.html');
    const info = statSync(path, { throwIfNoEntry: false });
    if (!info?.isFile()) fail();
    res.writeHead(200, { ...SAFE, 'Content-Type': MIME[extname(path)] ?? 'application/octet-stream', 'Content-Length': info!.size, 'Cache-Control': url.pathname.startsWith('/assets/') ? 'public, max-age=31536000, immutable' : 'no-cache' });
    if (req.method === 'HEAD') res.end();
    else createReadStream(path).on('error', () => res.destroy()).pipe(res);
  }

  return createServer(async (req, res) => {
    const send = (status: number, body: unknown) => { if (!res.headersSent) res.writeHead(status, { ...SAFE, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(body)); };
    try {
      // there is no sign-in yet, so other websites must not be able to reach this through the browser
      const host = req.headers.host ?? '';
      if (!hosts.has(host.replace(/:\d+$/, '').toLowerCase())) throw new Bad(403, 'This address is not allowed. Add it to GNOSIS_HOSTS.');
      if (req.headers.origin && URL.parse(req.headers.origin)?.host !== host) throw new Bad(403, 'Requests from other sites are not allowed.');
      const site = req.headers['sec-fetch-site'];
      const url = new URL(req.url ?? '/', 'http://gnosis');
      if (!url.pathname.startsWith('/api/')) return file(req, res, url);
      if (site && site !== 'same-origin' && site !== 'none') throw new Bad(403, 'Requests from other sites are not allowed.');
      send(200, await api(req, url));
    } catch (e) {
      if (e instanceof Bad) return send(e.status, { error: e.message });
      if (e instanceof URIError || e instanceof TypeError && (e as any).code === 'ERR_INVALID_URL') return send(400, { error: 'Bad address' });
      console.error(e);
      send(500, { error: 'Something went wrong on the server. Its log has the details.' });
    }
  });
}
