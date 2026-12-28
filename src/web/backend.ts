/// <reference lib="webworker" />
import init, { type Database } from '@sqlite.org/sqlite-wasm';
import { Records, type Db } from '../server/records.ts';
import { Runner } from '../server/runner.ts';
import { Safe } from '../server/safe.ts';
import { Watcher } from '../server/watch.ts';
import { ALONE, Bad, routes } from '../server/routes.ts';
import { askAll, SOURCES } from '../core/sources/index.ts';
import { through } from './script.ts';
import { SourceError, type Answer, type Ioc, type Source } from '../core/types.ts';

// The GitHub Pages version runs the same code as the server, in the background of the tab, on a database that
// only this browser can read. It asks the sources that allow it straight from the browser.

const FILE = '/gnosis.db';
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

const script = through((ask) => postMessage({ ask }));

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
    const ask = async (source: Source, ioc: Ioc, key: string): Promise<Answer> => {
      if (!source.web && !SOURCES.includes(source)) throw new SourceError('down', 'Needs the Gnosis script');
      return source.ask(ioc, key, source.web ? (u, i) => fetch(u, i) : script.http);
    };
    const runner = new Runner(store, undefined, undefined, ask);
    const safe = new Safe(store, (u, i) => fetch(u, i));
    const watcher = new Watcher(store);
    const { handle, due } = routes(store, runner, safe, watcher);
    // left over from an earlier version, which asked through a server of its own
    db.exec("DELETE FROM setting WHERE name IN ('helper', 'invite', 'pace'); DELETE FROM source_key WHERE owner = 'shared';");
    return { store, runner, safe, handle, due, db };
  };
  made = build();

  /** A copy without keys, so it can be kept or passed on more freely. */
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
      for (const s of keep.settings) made.db.prepare('INSERT OR REPLACE INTO setting VALUES (?, ?)').run(s.name, s.value);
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
    if (parts[0] === 'backup') { if (method === 'GET') return backup(); await restore(new Uint8Array(body)); return handle('GET', 'config', undefined); }
    if (parts[0] === 'keys' && parts[2] === 'shared') throw new Bad(403, 'Shared keys need Gnosis on a computer or server.');
    return made.handle(ALONE, method, parts, url.searchParams, async () => body ?? {});
  }

  // the same rounds the server makes, for as long as the tab is open
  const rounds = () => made.due();
  const daily = () => { made.store.tidy(); made.safe.refresh().catch(() => {}); };
  made.runner.add(made.store.waiting());
  setTimeout(() => { daily(); rounds(); }, 1000);
  setInterval(rounds, 5 * 60_000);
  setInterval(daily, 86400_000);
  return handle;
}

const ready = start();
ready.catch(() => {});
onmessage = async ({ data }: MessageEvent) => {
  if (data.script) return askAll();
  if (data.reply) return script.got(data.reply);
  const { n, method, path, body } = data;
  try { postMessage({ n, out: await (await ready)(method, path, body) }); }
  catch (e) {
    if (!(e instanceof Bad)) console.error(e);
    postMessage({ n, error: e instanceof Bad ? e.message : 'Something went wrong in this browser. Reload the page and try again.' });
  }
};
