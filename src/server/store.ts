import { DatabaseSync } from 'node:sqlite';
import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Answer, Ioc, IocType, KeyId } from '../core/types.ts';
import { sourceById } from '../core/sources/index.ts';
import type { HoldEntry } from '../core/api.ts';

/** Until sign-in arrives there is one person. Shared and personal keys are already kept apart. */
export const ME = 'me';
export type Owner = 'shared' | typeof ME;
const KEEP_DAYS = 90;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS lookup (id TEXT PRIMARY KEY, at INTEGER NOT NULL, person TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS item (lookup TEXT NOT NULL REFERENCES lookup(id) ON DELETE CASCADE, pos INTEGER NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (lookup, pos)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS item_value ON item (value, type);
CREATE TABLE IF NOT EXISTS answer (id INTEGER PRIMARY KEY, type TEXT NOT NULL, value TEXT NOT NULL, source TEXT NOT NULL, owner TEXT NOT NULL, at INTEGER NOT NULL, status TEXT NOT NULL, body TEXT NOT NULL, raw TEXT);
CREATE INDEX IF NOT EXISTS answer_for ON answer (type, value, source, at);
CREATE TABLE IF NOT EXISTS task (lookup TEXT NOT NULL REFERENCES lookup(id) ON DELETE CASCADE, pos INTEGER NOT NULL, source TEXT NOT NULL, answer INTEGER REFERENCES answer(id), asked INTEGER NOT NULL, fresh INTEGER NOT NULL DEFAULT 0, reused INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (lookup, pos, source)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS task_answer ON task (answer);
CREATE TABLE IF NOT EXISTS source_key (id TEXT NOT NULL, owner TEXT NOT NULL, secret BLOB NOT NULL, last4 TEXT NOT NULL, per_day INTEGER NOT NULL, PRIMARY KEY (id, owner));
CREATE TABLE IF NOT EXISTS usage (id TEXT NOT NULL, owner TEXT NOT NULL, day TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (id, owner, day));
CREATE TABLE IF NOT EXISTS hold_entry (value TEXT PRIMARY KEY, why TEXT NOT NULL, at INTEGER NOT NULL);
`;

export interface Task { lookup: string; pos: number; source: string; ioc: Ioc; fresh: boolean; asked: number }
export interface StoredAnswer { id: number; at: number; owner: string; answer: Answer }

const today = () => new Date().toISOString().slice(0, 10);

export class Store {
  db: DatabaseSync;
  private master: Buffer;

  constructor(dir: string, secret = process.env.GNOSIS_SECRET) {
    if (dir !== ':memory:') mkdirSync(dir, { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(dir === ':memory:' ? dir : join(dir, 'gnosis.db'));
    this.db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 3000;' + SCHEMA);
    this.master = secret ? Buffer.from(secret, 'base64') : dir === ':memory:' ? randomBytes(32) : keyFile(join(dir, 'secret.key'));
    if (this.master.length !== 32) throw new Error('GNOSIS_SECRET must be 32 bytes in base64. Make one with: openssl rand -base64 32');
  }

  tx<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const out = fn();
      this.db.exec('COMMIT');
      return out;
    } catch (e) {
      this.db.exec('ROLLBACK');
      throw e;
    }
  }

  // ---- keys: AES-256-GCM, bound to their row so one cannot be swapped for another
  setKey(id: KeyId, owner: Owner, key: string, perDay: number) {
    const iv = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', this.master, iv).setAAD(Buffer.from(id + owner));
    const secret = Buffer.concat([iv, c.update(key, 'utf8'), c.final(), c.getAuthTag()]);
    this.db.prepare('INSERT OR REPLACE INTO source_key VALUES (?, ?, ?, ?, ?)').run(id, owner, secret, key.slice(-4), perDay);
  }
  setLimit(id: KeyId, owner: Owner, perDay: number) {
    this.db.prepare('UPDATE source_key SET per_day = ? WHERE id = ? AND owner = ?').run(perDay, id, owner);
  }
  dropKey(id: KeyId, owner: Owner) {
    this.db.prepare('DELETE FROM source_key WHERE id = ? AND owner = ?').run(id, owner);
  }
  slots(): { id: KeyId; owner: Owner; last4: string; perDay: number; used: number }[] {
    return this.db.prepare('SELECT k.id, k.owner, k.last4, k.per_day AS perDay, coalesce(u.n, 0) AS used FROM source_key k LEFT JOIN usage u ON u.id = k.id AND u.owner = k.owner AND u.day = ?').all(today()) as any;
  }
  /** Your own key is used first. */
  pickKey(id: KeyId): { owner: Owner; key: string; perDay: number; used: number } | null {
    const slots = this.slots().filter((s) => s.id === id);
    const slot = slots.find((s) => s.owner === ME) ?? slots[0];
    if (!slot) return null;
    const row = this.db.prepare('SELECT secret FROM source_key WHERE id = ? AND owner = ?').get(id, slot.owner) as { secret: Uint8Array };
    const b = Buffer.from(row.secret);
    const d = createDecipheriv('aes-256-gcm', this.master, b.subarray(0, 12)).setAAD(Buffer.from(id + slot.owner)).setAuthTag(b.subarray(-16));
    return { owner: slot.owner, key: d.update(b.subarray(12, -16), undefined, 'utf8') + d.final('utf8'), perDay: slot.perDay, used: slot.used };
  }
  countUse(id: KeyId, owner: Owner) {
    this.db.prepare('INSERT INTO usage VALUES (?, ?, ?, 1) ON CONFLICT DO UPDATE SET n = n + 1').run(id, owner, today());
  }

  // ---- never look up list
  hold(): HoldEntry[] {
    return this.db.prepare('SELECT value, why, at FROM hold_entry ORDER BY at DESC, value').all() as any;
  }
  addHold(value: string, why: string) {
    this.db.prepare('INSERT INTO hold_entry VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET why = excluded.why').run(value, why, Date.now());
  }
  dropHold(value: string) {
    this.db.prepare('DELETE FROM hold_entry WHERE value = ?').run(value);
  }

  // ---- lookups
  create(asks: Ioc[], sourcesFor: (type: IocType) => string[]): string {
    const id = randomUUID();
    const at = Date.now();
    const item = this.db.prepare('INSERT INTO item VALUES (?, ?, ?, ?)');
    const task = this.db.prepare('INSERT INTO task (lookup, pos, source, asked) VALUES (?, ?, ?, ?)');
    this.tx(() => {
      this.db.prepare('INSERT INTO lookup VALUES (?, ?, ?)').run(id, at, ME);
      asks.forEach((a, pos) => {
        item.run(id, pos, a.type, a.value);
        for (const s of sourcesFor(a.type)) task.run(id, pos, s, at);
      });
    });
    return id;
  }
  /** Asks again. The earlier answer stays in the database and in any other lookup that used it. */
  again(lookup: string, pos: number, source?: string): number {
    return Number(this.db.prepare('UPDATE task SET answer = NULL, fresh = 1, reused = 0, asked = ? WHERE lookup = ? AND pos = ? AND (? IS NULL OR source = ?)').run(Date.now(), lookup, pos, source ?? null, source ?? null).changes);
  }
  waiting(lookup?: string): Task[] {
    return (this.db.prepare(`SELECT t.lookup, t.pos, t.source, t.fresh, t.asked, i.type, i.value FROM task t JOIN item i USING (lookup, pos) JOIN lookup l ON l.id = t.lookup WHERE t.answer IS NULL AND (? IS NULL OR t.lookup = ?) ORDER BY l.at, t.pos`).all(lookup ?? null, lookup ?? null) as any[])
      .map((r) => ({ lookup: r.lookup, pos: r.pos, source: r.source, fresh: !!r.fresh, asked: r.asked, ioc: { type: r.type, value: r.value } }));
  }
  isWaiting(t: Task): boolean {
    const r = this.db.prepare('SELECT answer, asked FROM task WHERE lookup = ? AND pos = ? AND source = ?').get(t.lookup, t.pos, t.source) as any;
    return !!r && r.answer === null && r.asked === t.asked;
  }
  /** A recent answer that this person may see. "No answer" is never reused. */
  reuse(t: Task, owner: Owner): number | null {
    const hours = sourceById(t.source)?.freshHours ?? 0;
    const since = t.fresh ? t.asked : Date.now() - hours * 3600_000;
    const r = this.db.prepare("SELECT id FROM answer WHERE type = ? AND value = ? AND source = ? AND at >= ? AND status <> 'No answer' AND owner IN ('shared', ?) ORDER BY at DESC LIMIT 1").get(t.ioc.type, t.ioc.value, t.source, since, owner) as any;
    return r?.id ?? null;
  }
  addAnswer(t: Task, owner: Owner, a: Answer): number {
    const { raw, ...body } = a;
    return Number(this.db.prepare('INSERT INTO answer (type, value, source, owner, at, status, body, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
      .run(t.ioc.type, t.ioc.value, t.source, owner, Date.now(), a.status, JSON.stringify(body), raw === undefined ? null : JSON.stringify(raw)).lastInsertRowid);
  }
  finish(t: Task, answer: number, reused: boolean) {
    this.db.prepare('UPDATE task SET answer = ?, reused = ? WHERE lookup = ? AND pos = ? AND source = ? AND asked = ? AND answer IS NULL').run(answer, +reused, t.lookup, t.pos, t.source, t.asked);
  }
  read(lookup: string): { at: number; items: { pos: number; ioc: Ioc; replies: { source: string; reused: boolean; stored: StoredAnswer | null }[] }[] } | null {
    const l = this.db.prepare('SELECT at FROM lookup WHERE id = ?').get(lookup) as any;
    if (!l) return null;
    const items = (this.db.prepare('SELECT pos, type, value FROM item WHERE lookup = ? ORDER BY pos').all(lookup) as any[])
      .map((i) => ({ pos: i.pos as number, ioc: { type: i.type, value: i.value } as Ioc, replies: [] as any[] }));
    const byPos = new Map(items.map((i) => [i.pos, i]));
    for (const r of this.db.prepare('SELECT t.pos, t.source, t.reused, a.id, a.at, a.owner, a.body FROM task t LEFT JOIN answer a ON a.id = t.answer WHERE t.lookup = ?').all(lookup) as any[])
      byPos.get(r.pos)!.replies.push({ source: r.source, reused: !!r.reused, stored: r.id === null ? null : { id: r.id, at: r.at, owner: r.owner, answer: JSON.parse(r.body) } });
    return { at: l.at, items };
  }
  scanners(answer: number): unknown[] | null {
    const r = this.db.prepare('SELECT body FROM answer WHERE id = ?').get(answer) as any;
    return r ? JSON.parse(r.body).scanners ?? [] : null;
  }
  recent(limit = 200): string[] {
    return (this.db.prepare('SELECT id FROM lookup ORDER BY at DESC LIMIT ?').all(limit) as any[]).map((r) => r.id);
  }
  /** Lookups that hold a value containing this text. LIKE wildcards in the text are taken literally. */
  withText(q: string, limit = 200): string[] {
    return (this.db.prepare("SELECT DISTINCT l.id, l.at FROM lookup l JOIN item i ON i.lookup = l.id WHERE lower(i.value) LIKE ? ESCAPE '\\' ORDER BY l.at DESC LIMIT ?").all('%' + q.toLowerCase().replace(/[\\%_]/g, '\\$&') + '%', limit) as any[]).map((r) => r.id);
  }
  earlier(ioc: Ioc, before: number, limit = 5): { lookup: string; pos: number; at: number }[] {
    return this.db.prepare('SELECT i.lookup, i.pos, l.at FROM item i JOIN lookup l ON l.id = i.lookup WHERE i.type = ? AND i.value = ? AND l.at < ? ORDER BY l.at DESC LIMIT ?').all(ioc.type, ioc.value, before, limit) as any;
  }
  replies(lookup: string, pos: number): { source: string; answer: Answer | null }[] {
    return (this.db.prepare('SELECT t.source, a.body FROM task t LEFT JOIN answer a ON a.id = t.answer WHERE t.lookup = ? AND t.pos = ?').all(lookup, pos) as any[]).map((r) => ({ source: r.source, answer: r.body ? JSON.parse(r.body) : null }));
  }
  tidy() {
    const old = Date.now() - KEEP_DAYS * 86400_000;
    this.tx(() => {
      this.db.prepare('DELETE FROM lookup WHERE at < ?').run(old);
      this.db.prepare('DELETE FROM answer WHERE at < ? AND id NOT IN (SELECT answer FROM task WHERE answer IS NOT NULL)').run(old);
      this.db.prepare('DELETE FROM usage WHERE day < ?').run(new Date(old).toISOString().slice(0, 10));
    });
  }
}

function keyFile(path: string): Buffer {
  if (!existsSync(path)) writeFileSync(path, randomBytes(32).toString('base64'), { mode: 0o600, flag: 'wx' });
  return Buffer.from(readFileSync(path, 'utf8').trim(), 'base64');
}
