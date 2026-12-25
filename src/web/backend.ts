/// <reference lib="webworker" />
import init, { type Database } from '@sqlite.org/sqlite-wasm';
import { Records, type Db } from '../server/records.ts';
import { Runner } from '../server/runner.ts';
import { Safe } from '../server/safe.ts';
import { Watcher } from '../server/watch.ts';
import { ALONE, Bad, routes } from '../server/routes.ts';
import { KEYS } from '../core/sources/index.ts';
import { SourceError, type Answer, type Ioc, type KeyId, type Source } from '../core/types.ts';

// The GitHub Pages version runs the same code as the server, in the background of the tab, on a database that
// only this browser can read. Questions go out through the helper.

const FILE = '/gnosis.db';
const SHARED = 'helper'; // stands in for a shared key, which only the helper knows
type Sqlite = Awaited<ReturnType<typeof init>>;

function open(sqlite: Sqlite, db: Database): Db {
  const run = <T>(sql: string, v: any[], fn: (s: ReturnType<Database['prepare']>) => T): T => {
    const s = db.prepare(sql);
    try { if (v.length) s.bind(v.map((x) => (x === undefined ? null : x))); return fn(s); } finally { s.finalize(); }
  };
  return {
    exec: (sql) => { db.exec(sql); },
    prepare: (sql) => ({
      run: (...v) => run(sql, v, (s) => { while (s.step()); return { changes: db.changes() as number, lastInsertRowid: sqlite.capi.sqlite3_last_insert_rowid(db) as bigint }; }),
      get: (...v) => run(sql, v, (s) => (s.step() ? s.get({}) : undefined)),
      all: (...v) => run(sql, v, (s) => { const out: any[] = []; while (s.step()) out.push(s.get({})); return out; }),
    }),
  };
}

async function start() {
  const sqlite = await init();
  let pool: Awaited<ReturnType<Sqlite['installOpfsSAHPoolVfs']>>;
  try { pool = await sqlite.installOpfsSAHPoolVfs({ name: 'gnosis' }); }
  catch (e) {
    throw new Bad(409, /NoModificationAllowed|Access Handles cannot/i.test(String((e as Error).name + e)) ? 'Gnosis is already open in another tab. Use that one, or close it and reload.'
      : 'This browser does not let Gnosis save anything here. Leave private browsing, or try another browser.');
  }
  let raw: Database;
  let made: ReturnType<typeof build>;
  const build = () => {
    raw = new pool.OpfsSAHPoolDb(FILE) as unknown as Database;
    const db = open(sqlite, raw);
    const text = new TextEncoder();
    const store = new Records(db, { lock: (t) => text.encode(t), unlock: (b) => new TextDecoder().decode(b) });
    store.keepRaw = false;
    const get = (n: string): string => db.prepare('SELECT value FROM setting WHERE name = ?').get(n)?.value ?? '';
    const put = (n: string, v: string) => { db.prepare('INSERT INTO setting VALUES (?, ?) ON CONFLICT DO UPDATE SET value = excluded.value').run(n, v); };
    const ask = async (source: Source, ioc: Ioc, key: string): Promise<Answer> => {
      // CISA's list is a public file that any site may read
      if (source.id === 'kev') return source.ask(ioc, '', (u, i) => fetch(u, i));
      await turn(Number(get('pace')) || 60);
      const r = await reach(get('helper'), get('invite'), { method: 'POST', body: JSON.stringify({ source: source.id, ...ioc }), headers: { 'Content-Type': 'application/json', ...(key && key !== SHARED ? { 'X-Source-Key': key } : {}) } }, 'ask');
      if (r.answer) return r.answer;
      throw new SourceError(r.fail ?? 'down', r.why ?? 'The helper sent something unreadable');
    };
    const runner = new Runner(store, undefined, undefined, ask);
    const safe = new Safe(store, (u, i) => fetch(u, i));
    const watcher = new Watcher(store);
    const { handle, due } = routes(store, runner, safe, watcher);
    return { store, runner, safe, handle, due, get, put, db };
  };
  made = build();

  // stays under the helper's limit instead of running into it
  const sent: number[] = [];
  async function turn(perMinute: number) {
    for (;;) {
      const now = Date.now();
      while (sent.length && sent[0] <= now - 60_000) sent.shift();
      if (sent.length < perMinute) { sent.push(now); return; }
      await new Promise((ok) => setTimeout(ok, sent[0] + 60_100 - now));
    }
  }
  async function reach(helper: string, invite: string, more: RequestInit = {}, path = ''): Promise<any> {
    if (!helper) throw new SourceError('down', 'No helper is connected');
    let r: Response;
    try { r = await fetch(helper + '/' + path, { ...more, headers: { ...more.headers, Authorization: 'Bearer ' + invite }, redirect: 'error', signal: AbortSignal.timeout(60_000) }); }
    catch { throw new SourceError('down', 'The helper could not be reached'); }
    const b = await r.json().catch(() => null);
    if (!r.ok || !b) throw new SourceError('down', b?.error ?? 'The helper is not answering as expected');
    return b;
  }
  /** Takes over the list of shared keys, never the keys themselves. */
  async function sync(helper = made.get('helper'), invite = made.get('invite')) {
    const b = await reach(helper, invite);
    if (b.gnosis !== 1 || !Array.isArray(b.keys)) throw new SourceError('down', 'That address is not a Gnosis helper');
    made.put('pace', String(Number(b.perMinute) || 60));
    const has = new Set(made.store.slots().filter((s) => s.owner === 'shared').map((s) => s.id));
    for (const id of Object.keys(KEYS) as KeyId[]) {
      if (b.keys.includes(id) && !has.has(id)) made.store.setKey(id, 'shared', SHARED, KEYS[id].perDay);
      if (!b.keys.includes(id) && has.has(id)) made.store.dropKey(id, 'shared');
      if (b.keys.includes(id) !== has.has(id)) made.runner.keyChanged(id);
    }
  }
  const helper = () => made.get('helper') && new URL(made.get('helper')).host;

  /** A copy without keys or the invite code, so it can be kept or passed on more freely. */
  function backup(): Uint8Array {
    const copy = new sqlite.oo1.DB(':memory:') as Database;
    try {
      const bytes = pool.exportFile(FILE) as Uint8Array;
      const p = sqlite.wasm.allocFromTypedArray(bytes);
      copy.checkRc(sqlite.capi.sqlite3_deserialize(copy.pointer!, 'main', p, bytes.byteLength, bytes.byteLength, sqlite.capi.SQLITE_DESERIALIZE_FREEONCLOSE | sqlite.capi.SQLITE_DESERIALIZE_RESIZEABLE));
      copy.exec("DELETE FROM source_key; DELETE FROM setting; DELETE FROM known_list; VACUUM;");
      return sqlite.capi.sqlite3_js_db_export(copy.pointer!) as Uint8Array;
    } finally { copy.close(); }
  }
  async function restore(bytes: Uint8Array) {
    const old = pool.exportFile(FILE) as Uint8Array;
    const keep = { keys: made.db.prepare('SELECT * FROM source_key').all(), settings: made.db.prepare('SELECT * FROM setting').all(), lists: made.db.prepare('SELECT * FROM known_list').all() };
    made.runner.close();
    raw.close();
    try {
      await pool.importDb(FILE, bytes);
      made = build();
      if (made.db.prepare('PRAGMA integrity_check').get()?.integrity_check !== 'ok') throw new Error('damaged');
      // older backups are brought up to date when opened, and anything else fails here
      made.store.collections('', ALONE.id);
      made.store.recent(ALONE.id);
      for (const k of keep.keys) made.db.prepare('INSERT OR REPLACE INTO source_key VALUES (?, ?, ?, ?, ?)').run(k.id, k.owner, k.secret, k.last4, k.per_day);
      for (const s of keep.settings) made.put(s.name, s.value);
      for (const l of keep.lists) made.db.prepare('INSERT OR REPLACE INTO known_list VALUES (?, ?, ?)').run(l.name, l.at, l.body);
      raw.close();
      made = build();
    } catch {
      made.runner.close();
      try { raw.close(); } catch { /* it never opened */ }
      await pool.importDb(FILE, old);
      made = build();
      throw new Bad(400, 'That file is not a Gnosis backup, or it is damaged. Nothing was changed.');
    }
  }

  async function handle(method: string, path: string, body: any): Promise<unknown> {
    const url = new URL('http://gnosis/' + path);
    const parts = url.pathname.slice(1).split('/').map(decodeURIComponent);
    if (parts[0] === 'helper') {
      if (method === 'DELETE') { made.put('helper', ''); made.put('invite', ''); for (const s of made.store.slots()) if (s.owner === 'shared') made.store.dropKey(s.id, 'shared'); }
      else {
        const at = URL.parse(/^https?:\/\//.test(body.address) ? body.address : 'https://' + body.address);
        if (!at || (at.protocol !== 'https:' && !/^(localhost|127\.0\.0\.1)$/.test(at.hostname))) throw new Bad(400, 'Enter the address of the helper, such as gnosis-helper.example.workers.dev.');
        try { await sync(at.origin, String(body.invite).trim()); } catch (e) { throw new Bad(400, (e as Error).message.replace(/\.?$/, '.')); }
        made.put('helper', at.origin); made.put('invite', String(body.invite).trim());
      }
      return handle('GET', 'config', undefined);
    }
    if (parts[0] === 'backup') { if (method === 'GET') return backup(); await restore(new Uint8Array(body)); return handle('GET', 'config', undefined); }
    if (parts[0] === 'lookups' && method === 'POST' && !parts[1] && !helper()) throw new Bad(400, 'Connect a helper first.');
    if (parts[0] === 'keys' && parts[2] === 'shared') throw new Bad(403, 'Shared keys are set in the helper.');
    const out = await made.handle(ALONE, method, parts, url.searchParams, async () => body ?? {});
    return parts[0] === 'config' || parts[0] === 'keys' || parts[0] === 'hold' ? { ...out as object, helper: helper() } : out;
  }

  // the same rounds the server makes, for as long as the tab is open
  const rounds = () => { if (helper()) made.due(); };
  const daily = () => { made.store.tidy(); made.safe.refresh().catch(() => {}); };
  made.runner.add(made.store.waiting());
  setTimeout(() => { daily(); rounds(); if (helper()) sync().catch(() => {}); }, 1000);
  setInterval(rounds, 5 * 60_000);
  setInterval(daily, 86400_000);
  return handle;
}

const ready = start();
ready.catch(() => {});
onmessage = async ({ data: { n, method, path, body } }: MessageEvent) => {
  try { postMessage({ n, out: await (await ready)(method, path, body) }); }
  catch (e) {
    if (!(e instanceof Bad)) console.error(e);
    postMessage({ n, error: e instanceof Bad ? e.message : 'Something went wrong in this browser. Reload the page and try again.' });
  }
};
