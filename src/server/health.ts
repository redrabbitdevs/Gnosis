import { SOURCES } from '../core/sources/index.ts';
import type { HealthRow } from '../core/api.ts';
import type { Records as Store } from './records.ts';

export type Outcome = 'ok' | 'failed' | 'limit' | 'key' | 'reused';
const DAYS = 7;
const OLD = 30;
const day = (t = Date.now()) => new Date(t).toISOString().slice(0, 10);

/** Counts how each source is doing. It never records what was asked or by whom. */
export class Health {
  private store: Store;
  constructor(store: Store) {
    this.store = store;
    store.db.exec(`CREATE TABLE IF NOT EXISTS source_day (day TEXT NOT NULL, source TEXT NOT NULL, ok INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0, "limit" INTEGER NOT NULL DEFAULT 0, "key" INTEGER NOT NULL DEFAULT 0, reused INTEGER NOT NULL DEFAULT 0, ms INTEGER NOT NULL DEFAULT 0, slowest INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (day, source)) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS source_last (source TEXT PRIMARY KEY, ok INTEGER, bad INTEGER, kind TEXT NOT NULL DEFAULT '', why TEXT NOT NULL DEFAULT '');`);
    store.db.prepare('DELETE FROM source_day WHERE day < ?').run(day(Date.now() - 90 * 86400_000));
  }
  note = (source: string, what: Outcome, ms = 0, why = '') => {
    this.store.db.prepare(`INSERT INTO source_day (day, source, "${what}", ms, slowest) VALUES (?, ?, 1, ?, ?) ON CONFLICT DO UPDATE SET "${what}" = "${what}" + 1, ms = ms + excluded.ms, slowest = max(slowest, excluded.slowest)`).run(day(), source, ms, ms);
    if (what === 'ok') this.store.db.prepare("INSERT INTO source_last (source, ok) VALUES (?, ?) ON CONFLICT DO UPDATE SET ok = excluded.ok, kind = '', why = ''").run(source, Date.now());
    else if (what !== 'reused') this.store.db.prepare('INSERT INTO source_last (source, bad, kind, why) VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET bad = excluded.bad, kind = excluded.kind, why = excluded.why').run(source, Date.now(), what, why);
  };
  view(who: string): HealthRow[] {
    const { db } = this.store;
    const sums = new Map((db.prepare('SELECT source, sum(ok) AS ok, sum(failed) AS failed, sum("limit") AS "limit", sum("key") AS "key", sum(reused) AS reused, sum(ms) AS ms, max(slowest) AS slowest FROM source_day WHERE day > ? GROUP BY source').all(day(Date.now() - DAYS * 86400_000)) as any[]).map((r) => [r.source, r]));
    const last = new Map((db.prepare('SELECT * FROM source_last').all() as any[]).map((r) => [r.source, r]));
    const old = new Map<string, number>();
    const before = Date.now() - OLD * 86400_000;
    for (const c of db.prepare('SELECT id FROM collection').all() as any[]) if (this.store.access(c.id, who))
      for (const r of db.prepare(`SELECT json_extract(j.value, '$.source') AS source, count(*) AS n FROM saved_item s JOIN verdict_record v ON v.id = (SELECT max(id) FROM verdict_record WHERE item = s.id), json_each(v.body, '$.replies') j WHERE s.collection = ? AND json_extract(j.value, '$.at') < ? GROUP BY 1`).all(c.id, before) as any[]) old.set(r.source, (old.get(r.source) ?? 0) + r.n);
    return SOURCES.map((s): HealthRow => {
      const n = sums.get(s.id) ?? { ok: 0, failed: 0, limit: 0, key: 0, reused: 0, ms: 0, slowest: 0 };
      const l = last.get(s.id);
      const slot = s.key ? this.store.slots().filter((k) => k.id === s.key && (k.owner === who || k.owner === 'shared')).sort((a) => (a.owner === who ? -1 : 1))[0] : undefined;
      const tried = n.ok + n.failed;
      const state = s.key && !s.optional && !slot ? 'Off'
        : slot && slot.used >= slot.perDay ? 'Limit reached'
        : l?.kind === 'key' ? 'Key refused'
        : !l ? 'Not used yet'
        : (l.kind && l.kind !== 'limit') || (tried >= 5 && n.failed / tried > 0.2) ? 'Trouble' : l.kind === 'limit' ? 'Limit reached' : 'Working';
      return { id: s.id, name: s.name, state, why: l?.why ?? '', ok: n.ok, failed: n.failed, limit: n.limit, refused: n.key, reused: n.reused, average: tried ? Math.round(n.ms / tried) : 0, slowest: n.slowest, lastOk: l?.ok ?? null, used: slot ? slot.used : null, perDay: slot ? slot.perDay : null, old: old.get(s.id) ?? 0 };
    });
  }
}
