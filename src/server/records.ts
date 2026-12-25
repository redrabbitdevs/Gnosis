import type { Answer, Ioc, IocType, KeyId } from '../core/types.ts';
import { judge, sourceById } from '../core/sources/index.ts';
import { worst } from '../core/verdict.ts';
import { STANDARD, type Policy } from '../core/policy.ts';
import { raises, type Tlp } from '../core/tlp.ts';
import type { RecordEvent } from './watch.ts';
import type { Access, Care, CollectionRow, CollectionView, Decision, HoldEntry, SavedItem, SaveResult, SentAnswer, TeamVerdict, Where, VerdictRecord } from '../core/api.ts';

/** Whose key or answer it is: 'shared', or a person's id. */
export type Owner = string;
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
CREATE TABLE IF NOT EXISTS collection (id TEXT PRIMARY KEY, name TEXT NOT NULL, tlp TEXT, at INTEGER NOT NULL, person TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS share (collection TEXT NOT NULL REFERENCES collection(id) ON DELETE CASCADE, person TEXT NOT NULL, edit INTEGER NOT NULL, PRIMARY KEY (collection, person)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS saved_item (id TEXT PRIMARY KEY, collection TEXT NOT NULL REFERENCES collection(id) ON DELETE CASCADE, type TEXT NOT NULL, value TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '[]', at INTEGER NOT NULL, person TEXT NOT NULL, UNIQUE (collection, type, value));
CREATE INDEX IF NOT EXISTS saved_value ON saved_item (value, type);
CREATE TABLE IF NOT EXISTS verdict_record (id INTEGER PRIMARY KEY, item TEXT NOT NULL REFERENCES saved_item(id) ON DELETE CASCADE, at INTEGER NOT NULL, kind TEXT NOT NULL, lookup TEXT NOT NULL, body TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS record_item ON verdict_record (item, id);
CREATE TABLE IF NOT EXISTS check_run (lookup TEXT PRIMARY KEY REFERENCES lookup(id) ON DELETE CASCADE, collection TEXT NOT NULL REFERENCES collection(id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS check_for ON check_run (collection);
CREATE TABLE IF NOT EXISTS team_verdict (id INTEGER PRIMARY KEY, type TEXT NOT NULL, value TEXT NOT NULL, verdict TEXT, why TEXT NOT NULL, at INTEGER NOT NULL, person TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS label_change (id INTEGER PRIMARY KEY, collection TEXT NOT NULL REFERENCES collection(id) ON DELETE CASCADE, at INTEGER NOT NULL, person TEXT NOT NULL, was TEXT, now TEXT);
CREATE INDEX IF NOT EXISTS team_for ON team_verdict (value, type, id);
`;

export interface Task { person: string; lookup: string; pos: number; source: string; ioc: Ioc; fresh: boolean; asked: number; /** Nobody else may learn that this was looked up. */ red: boolean }
export interface StoredAnswer { id: number; at: number; owner: string; answer: Answer }

type Snapshot = Omit<VerdictRecord, 'id' | 'at' | 'kind' | 'by' | 'replies'> & { version?: number; replies: { source: string; id: number; at: number; answer: Answer }[] };
/** An answer without its long parts, which are fetched only when someone opens them. */
export function slim({ scanners, strong: _, weak: _w, raw: _raw, related: _r, malware: _m, score: _c, seen: _t, ...rest }: Answer, more: { id: number; at: number; reused: boolean }): SentAnswer {
  return { ...rest, ...more, hasScanners: !!scanners?.length };
}
/** Whether a lookup came with TLP:RED, checks a collection that has it now, or is where something in one came from. */
const isRed = (l: string, type: string, value: string) => `(${l}.tlp IS 'TLP:RED'
  OR EXISTS (SELECT 1 FROM check_run r JOIN collection c ON c.id = r.collection WHERE r.lookup = ${l}.id AND c.tlp = 'TLP:RED')
  OR EXISTS (SELECT 1 FROM saved_item s JOIN collection c ON c.id = s.collection JOIN verdict_record v ON v.item = s.id WHERE s.value = ${value} AND s.type = ${type} AND c.tlp = 'TLP:RED' AND v.lookup = ${l}.id))`;
const today = () => new Date().toISOString().slice(0, 10);

/** The part of node:sqlite this uses, so that a browser can stand in for it. */
export interface Db {
  exec(sql: string): void;
  prepare(sql: string): { run(...v: any[]): { changes: number | bigint; lastInsertRowid: number | bigint }; get(...v: any[]): any; all(...v: any[]): any[] };
}
/** Keeps secrets unreadable in the database. */
export interface Box { lock(text: string, place: string): Uint8Array; unlock(b: Uint8Array, place: string): string }

export class Records {
  db: Db;
  private box: Box;
  /** Whether to keep each source's full reply as well. */
  keepRaw = true;

  constructor(db: Db, box: Box) {
    this.db = db;
    this.box = box;
    this.db.exec('PRAGMA foreign_keys = ON;' + SCHEMA);
    this.addColumn('lookup', 'tlp', 'TEXT');
    this.addColumn('check_run', 'auto', 'INTEGER NOT NULL DEFAULT 0');
    this.addColumn('team_verdict', 'saw', 'TEXT');
    // `place` is where it was set, and `red` keeps it there
    this.addColumn('team_verdict', 'place', "TEXT NOT NULL DEFAULT ''");
    if (this.addColumn('team_verdict', 'red', 'INTEGER NOT NULL DEFAULT 0')) this.keepOld();
    this.addColumn('verdict_record', 'person', "TEXT NOT NULL DEFAULT 'me'");
  }

  /** For databases made by an earlier version. */
  addColumn(table: string, name: string, kind: string): boolean {
    if (this.db.prepare(`PRAGMA table_info(${table})`).all().some((c) => c.name === name)) return false;
    this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${kind}`);
    return true;
  }
  /** Team verdicts from before they knew their place: those on something in a TLP:RED collection go into it. */
  private keepOld() {
    for (const t of this.db.prepare('SELECT id, type, value, person FROM team_verdict').all() as any[]) {
      const where = this.guess(t, t.person);
      if (where) this.db.prepare('UPDATE team_verdict SET place = ?, red = 1 WHERE id = ?').run(this.placeOf(where, t.person), t.id);
    }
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

  lock(text: string, place: string): Uint8Array { return this.box.lock(text, place); }
  unlock(b: Uint8Array, place: string): string { return this.box.unlock(b, place); }

  // ---- keys, bound to their row so one cannot be swapped for another
  setKey(id: KeyId, owner: Owner, key: string, perDay: number) {
    const secret = this.lock(key, id + owner);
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
  /** A person's own key is used first. */
  pickKey(id: KeyId, person: string): { owner: Owner; key: string; perDay: number; used: number } | null {
    const slots = this.slots().filter((s) => s.id === id);
    const slot = slots.find((s) => s.owner === person) ?? slots.find((s) => s.owner === 'shared');
    if (!slot) return null;
    const row = this.db.prepare('SELECT secret FROM source_key WHERE id = ? AND owner = ?').get(id, slot.owner) as { secret: Uint8Array };
    return { owner: slot.owner, key: this.unlock(row.secret, id + slot.owner), perDay: slot.perDay, used: slot.used };
  }
  countUse(id: KeyId | 'lookup', owner: Owner, n = 1) {
    this.db.prepare('INSERT INTO usage VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET n = n + excluded.n').run(id, owner, today(), n);
  }
  /** Indicators each person looked up with a shared key today. */
  lookupsToday(): { person: string; n: number }[] {
    return this.db.prepare("SELECT owner AS person, n FROM usage WHERE id = 'lookup' AND day = ?").all(today()) as any;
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
  create(who: string, asks: Ioc[], sourcesFor: (type: IocType) => string[], opts: { check?: string; auto?: boolean; tlp?: Tlp | null } = {}): string {
    const { check, tlp } = opts;
    const id = crypto.randomUUID();
    const at = Date.now();
    const item = this.db.prepare('INSERT INTO item VALUES (?, ?, ?, ?)');
    const task = this.db.prepare('INSERT INTO task (lookup, pos, source, asked, fresh) VALUES (?, ?, ?, ?, ?)');
    this.tx(() => {
      this.db.prepare('INSERT INTO lookup (id, at, person, tlp) VALUES (?, ?, ?, ?)').run(id, at, who, tlp ?? null);
      asks.forEach((a, pos) => {
        item.run(id, pos, a.type, a.value);
        for (const s of sourcesFor(a.type)) task.run(id, pos, s, at, check ? 1 : 0);
      });
      if (check) this.db.prepare('INSERT INTO check_run VALUES (?, ?, ?)').run(id, check, opts.auto ? 1 : 0);
    });
    return id;
  }
  /** Asks again. The earlier answer stays in the database and in any other lookup that used it. */
  again(lookup: string, pos: number, source?: string): number {
    return Number(this.db.prepare('UPDATE task SET answer = NULL, fresh = 1, reused = 0, asked = ? WHERE lookup = ? AND pos = ? AND (? IS NULL OR source = ?)').run(Date.now(), lookup, pos, source ?? null, source ?? null).changes);
  }
  waiting(lookup?: string): Task[] {
    return (this.db.prepare(`SELECT l.person, t.lookup, t.pos, t.source, t.fresh, t.asked, i.type, i.value, ${isRed('l', 'i.type', 'i.value')} AS red FROM task t JOIN item i USING (lookup, pos) JOIN lookup l ON l.id = t.lookup WHERE t.answer IS NULL AND (? IS NULL OR t.lookup = ?) ORDER BY l.at, t.pos`).all(lookup ?? null, lookup ?? null) as any[])
      .map((r) => ({ person: r.person, lookup: r.lookup, pos: r.pos, source: r.source, fresh: !!r.fresh, asked: r.asked, red: !!r.red, ioc: { type: r.type, value: r.value } }));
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
      .run(t.ioc.type, t.ioc.value, t.source, owner, Date.now(), a.status, JSON.stringify(body), raw === undefined || !this.keepRaw ? null : JSON.stringify(raw)).lastInsertRowid);
  }
  finish(t: Task, answer: number, reused: boolean) {
    this.tx(() => {
      const done = this.db.prepare('UPDATE task SET answer = ?, reused = ? WHERE lookup = ? AND pos = ? AND source = ? AND asked = ? AND answer IS NULL').run(answer, +reused, t.lookup, t.pos, t.source, t.asked);
      if (done.changes) this.settle(t.lookup, t.pos);
    });
  }
  read(lookup: string): { person: string; at: number; tlp: Tlp | null; items: { pos: number; ioc: Ioc; replies: { source: string; reused: boolean; stored: StoredAnswer | null }[] }[] } | null {
    const l = this.db.prepare('SELECT person, at, tlp FROM lookup WHERE id = ?').get(lookup) as any;
    if (!l) return null;
    const items = (this.db.prepare('SELECT pos, type, value FROM item WHERE lookup = ? ORDER BY pos').all(lookup) as any[])
      .map((i) => ({ pos: i.pos as number, ioc: { type: i.type, value: i.value } as Ioc, replies: [] as any[] }));
    const byPos = new Map(items.map((i) => [i.pos, i]));
    for (const r of this.db.prepare('SELECT t.pos, t.source, t.reused, a.id, a.at, a.owner, a.body FROM task t LEFT JOIN answer a ON a.id = t.answer WHERE t.lookup = ?').all(lookup) as any[])
      byPos.get(r.pos)!.replies.push({ source: r.source, reused: !!r.reused, stored: r.id === null ? null : { id: r.id, at: r.at, owner: r.owner, answer: JSON.parse(r.body) } });
    return { person: l.person, at: l.at, tlp: l.tlp, items };
  }
  /** Only for an answer that is in one of this person's lookups. */
  scanners(answer: number, who: string): unknown[] | null {
    const r = this.db.prepare('SELECT body FROM answer WHERE id = ? AND EXISTS (SELECT 1 FROM task t JOIN lookup l ON l.id = t.lookup WHERE t.answer = answer.id AND l.person = ?)').get(answer, who) as any;
    return r ? JSON.parse(r.body).scanners ?? [] : null;
  }
  recent(who: string, limit = 200): string[] {
    return (this.db.prepare('SELECT id FROM lookup WHERE person = ? ORDER BY at DESC LIMIT ?').all(who, limit) as any[]).map((r) => r.id);
  }
  /** Lookups that hold a value containing this text. LIKE wildcards in the text are taken literally. */
  withText(who: string, q: string, limit = 200): string[] {
    return (this.db.prepare("SELECT DISTINCT l.id, l.at FROM lookup l JOIN item i ON i.lookup = l.id WHERE l.person = ? AND lower(i.value) LIKE ? ESCAPE '\\' ORDER BY l.at DESC LIMIT ?").all(who, '%' + q.toLowerCase().replace(/[\\%_]/g, '\\$&') + '%', limit) as any[]).map((r) => r.id);
  }
  /** Lookups by the whole team, except someone else's that has to do with TLP:RED. */
  earlier(ioc: Ioc, before: number, who: string, limit = 5): { lookup: string; pos: number; at: number; person: string }[] {
    return this.db.prepare(`SELECT i.lookup, i.pos, l.at, l.person FROM item i JOIN lookup l ON l.id = i.lookup WHERE i.type = ? AND i.value = ? AND l.at < ? AND (l.person = ? OR NOT ${isRed('l', 'i.type', 'i.value')}) ORDER BY l.at DESC LIMIT ?`).all(ioc.type, ioc.value, before, who, limit) as any;
  }
  replies(lookup: string, pos: number): { source: string; answer: Answer | null }[] {
    return (this.db.prepare('SELECT t.source, a.body FROM task t LEFT JOIN answer a ON a.id = t.answer WHERE t.lookup = ? AND t.pos = ?').all(lookup, pos) as any[]).map((r) => ({ source: r.source, answer: r.body ? JSON.parse(r.body) : null }));
  }
  // ---- what people decided. Every change is a new row, so earlier ones are kept
  // One set in something with TLP:RED is seen and changed only there, and leaves everyone else's alone
  /** The TLP:RED place this is, or '' for anywhere else. */
  placeOf(where: Where | null, who: string): string {
    if (!where) return '';
    if ('collection' in where) return this.labelOf(where.collection) === 'TLP:RED' ? 'c:' + where.collection : '';
    const of = this.checkOf(where.lookup);
    if (of && this.labelOf(of) === 'TLP:RED') return 'c:' + of;
    return (this.db.prepare('SELECT tlp FROM lookup WHERE id = ?').get(where.lookup) as any)?.tlp === 'TLP:RED' ? 'p:' + who : '';
  }
  /** For whoever does not say where: the TLP:RED place they know it from, if there is one. */
  guess(ioc: Ioc, who: string): Where | null {
    const c = (this.db.prepare("SELECT c.id FROM saved_item s JOIN collection c ON c.id = s.collection WHERE s.value = ? AND s.type = ? AND c.tlp = 'TLP:RED'").all(ioc.value, ioc.type) as any[]).find((x) => this.access(x.id, who));
    if (c) return { collection: c.id };
    const l = this.db.prepare("SELECT l.id FROM item i JOIN lookup l ON l.id = i.lookup WHERE i.value = ? AND i.type = ? AND l.person = ? AND l.tlp = 'TLP:RED' LIMIT 1").get(ioc.value, ioc.type, who) as any;
    return l ? { lookup: l.id } : null;
  }
  team(ioc: Ioc, place = ''): TeamVerdict | null {
    const last = (more: string, ...v: string[]) => this.db.prepare(`SELECT id, verdict, why, at, person FROM team_verdict WHERE value = ? AND type = ? AND ${more} ORDER BY id DESC LIMIT 1`).get(ioc.value, ioc.type, ...v) as any;
    const all = last('red = 0');
    const own = place ? last('red = 1 AND place = ?', place) : null;
    // removing it here also hides the team's, until the team says something new
    const stays = own?.verdict && (place.startsWith('p:') || this.labelOf(place.slice(2)) === 'TLP:RED');
    const r = own && (stays || !all || own.id > all.id) ? own : all;
    return r?.verdict ? { verdict: r.verdict, why: r.why, at: r.at, by: this.name(r.person) } : null;
  }
  setTeam(who: string, ioc: Ioc, verdict: Decision | null, why: string, where: Where | null = null) {
    const red = this.placeOf(where, who);
    const place = red || (where && 'collection' in where ? 'c:' + where.collection : '');
    this.db.prepare('INSERT INTO team_verdict (type, value, verdict, why, at, person, saw, place, red) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)').run(ioc.type, ioc.value, verdict, why, Date.now(), who, verdict && JSON.stringify(this.evidence(ioc, who)), place, +!!red);
  }

  // ---- collections
  addCollection(who: string, name: string, tlp: Tlp | null): string {
    const id = crypto.randomUUID();
    this.db.prepare('INSERT INTO collection VALUES (?, ?, ?, ?, ?)').run(id, name, tlp, Date.now(), who);
    return id;
  }
  /** Names for the screens. There are none until there are accounts. */
  names: () => Map<string, string> = () => new Map();
  private name(person: string) { return this.names().get(person) ?? ''; }
  /** What someone may do with a collection, or null if it is not theirs to see. */
  access(id: string, who: string): Access | null {
    const c = this.db.prepare('SELECT person FROM collection WHERE id = ?').get(id) as any;
    if (!c) return null;
    if (c.person === who) return 'owner';
    const s = this.db.prepare("SELECT max(edit) AS edit FROM share WHERE collection = ? AND person IN (?, '*')").get(id, who) as any;
    return s.edit === null ? null : s.edit ? 'edit' : 'view';
  }
  /** `person` is '*' for everyone in the team. */
  share(id: string, person: string, way: 'edit' | 'view' | null) {
    if (way) this.db.prepare('INSERT INTO share VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET edit = excluded.edit').run(id, person, +(way === 'edit'));
    else this.db.prepare('DELETE FROM share WHERE collection = ? AND person = ?').run(id, person);
  }
  /** After someone is removed. */
  handOver(from: string, to: string) {
    this.db.prepare('UPDATE collection SET person = ? WHERE person = ?').run(to, from);
    this.db.prepare('DELETE FROM share WHERE person = ?').run(from);
    this.db.prepare('UPDATE case_file SET lead = ? WHERE lead = ?').run('', from);
    this.db.prepare('UPDATE case_task SET person = ? WHERE person = ? AND done IS NULL').run('', from);
    this.db.prepare("DELETE FROM source_key WHERE owner = ? AND owner <> 'shared'").run(from);
  }
  labelOf(id: string): Tlp | null { return (this.db.prepare('SELECT tlp FROM collection WHERE id = ?').get(id) as any)?.tlp ?? null; }
  /** Every change is kept, with who made it. */
  private setLabel(who: string, id: string, now: Tlp | null) {
    const was = this.labelOf(id);
    if (was === now) return;
    // TLP:RED is for named people only
    if (now === 'TLP:RED') {
      this.share(id, '*', null);
      this.db.prepare('UPDATE team_verdict SET red = 1 WHERE place = ?').run('c:' + id);
    }
    this.db.prepare('UPDATE collection SET tlp = ? WHERE id = ?').run(now, id);
    this.db.prepare('INSERT INTO label_change (collection, at, person, was, now) VALUES (?, ?, ?, ?, ?)').run(id, Date.now(), who, was, now);
  }
  editCollection(who: string, id: string, name: string, tlp: Tlp | null) {
    this.tx(() => {
      this.db.prepare('UPDATE collection SET name = ? WHERE id = ?').run(name, id);
      this.setLabel(who, id, tlp);
    });
  }
  dropCollection(id: string) {
    this.db.prepare('DELETE FROM collection WHERE id = ?').run(id);
    this.db.prepare('DELETE FROM team_verdict WHERE red = 1 AND place = ?').run('c:' + id);
  }
  editItem(id: string, note: string, tags: string[]) {
    this.db.prepare('UPDATE saved_item SET note = ?, tags = ? WHERE id = ?').run(note, JSON.stringify(tags), id);
  }
  dropItem(id: string) { this.db.prepare('DELETE FROM saved_item WHERE id = ?').run(id); }
  savedIn(ioc: Ioc, who: string): { id: string; name: string }[] {
    return (this.db.prepare('SELECT c.id, c.name FROM saved_item s JOIN collection c ON c.id = s.collection WHERE s.value = ? AND s.type = ? ORDER BY c.name').all(ioc.value, ioc.type) as any[]).filter((c) => this.access(c.id, who));
  }

  /** The team's rules, the current ones unless a version is asked for. */
  rules: (version?: number) => { version: number; policy: Policy } = () => ({ version: 0, policy: STANDARD });
  decide<T extends { source: string; answer: Answer | null }>(ioc: Ioc, replies: T[], version?: number, now?: number) {
    const r = this.rules(version);
    return judge(ioc, replies, r.policy, r.version, now);
  }
  /** What someone could see when they decided, without the long parts, so that it outlives the lookup. */
  evidence(ioc: Ioc, who: string): { source: string; answer: Answer | null }[] | null {
    const e = this.earlier(ioc, Date.now() + 1, who, 1)[0];
    const saved = e ? null : (this.db.prepare('SELECT s.collection, (SELECT body FROM verdict_record WHERE item = s.id ORDER BY id DESC LIMIT 1) AS body FROM saved_item s WHERE s.value = ? AND s.type = ?').all(ioc.value, ioc.type) as any[]).find((s) => this.access(s.collection, who));
    const all: { source: string; answer: Answer | null }[] = e ? this.replies(e.lookup, e.pos) : saved ? JSON.parse(saved.body).replies : [];
    const out = all.filter((r) => r.answer).map((r) => { const { status, summary, strong, weak, score, seen } = r.answer!; return { source: r.source, answer: { status, summary, strong, weak, score, seen } }; });
    return out.length ? out : null;
  }

  /** A full copy, scanners included, so it outlives the lookup it came from. Null while a source is still being asked. */
  private snapshot(lookup: string, pos: number): Snapshot | null {
    const replies = (this.db.prepare('SELECT t.source, a.id, a.at, a.body FROM task t LEFT JOIN answer a ON a.id = t.answer WHERE t.lookup = ? AND t.pos = ?').all(lookup, pos) as any[])
      .map((r) => ({ source: r.source as string, id: r.id as number, at: r.at as number, answer: r.body ? JSON.parse(r.body) as Answer : null }));
    if (replies.some((r) => !r.answer)) return null;
    const i = this.db.prepare('SELECT type, value FROM item WHERE lookup = ? AND pos = ?').get(lookup, pos) as any;
    // the answers are kept as they came, with the version of the rules that judged them
    const { version } = this.rules();
    return { ...this.decide(i, replies).ruling, version, replies: replies as Snapshot['replies'] };
  }
  private addRecord(who: string, item: string, kind: 'save' | 'check', lookup: string, body: Snapshot) {
    this.db.prepare('INSERT INTO verdict_record (item, at, kind, lookup, body, person) VALUES (?, ?, ?, ?, ?, ?)').run(item, Date.now(), kind, lookup, JSON.stringify(body), who);
  }
  /** Saves finished indicators with everything behind their verdict. One that is already there gets a new record. */
  save(who: string, collection: string, lookup: string, only: number[] | undefined, note: string): SaveResult | null {
    const from = this.db.prepare('SELECT tlp FROM lookup WHERE id = ? AND person = ?').get(lookup, who) as { tlp: Tlp | null } | undefined;
    if (!from) return null;
    const out = { saved: 0, updated: 0, waiting: 0 };
    const items = this.db.prepare('SELECT pos, type, value FROM item WHERE lookup = ? ORDER BY pos').all(lookup) as any[];
    this.tx(() => {
      for (const i of items) {
        if (only && !only.includes(i.pos)) continue;
        const body = this.snapshot(lookup, i.pos);
        if (!body) { out.waiting++; continue; }
        const old = this.db.prepare('SELECT id FROM saved_item WHERE collection = ? AND type = ? AND value = ?').get(collection, i.type, i.value) as any;
        const id = old?.id ?? crypto.randomUUID();
        if (!old) this.db.prepare('INSERT INTO saved_item (id, collection, type, value, note, at, person) VALUES (?, ?, ?, ?, ?, ?, ?)').run(id, collection, i.type, i.value, note, Date.now(), who);
        else if (note) this.db.prepare("UPDATE saved_item SET note = CASE note WHEN '' THEN ? ELSE note || char(10) || ? END WHERE id = ?").run(note, note, id);
        this.addRecord(who, id, 'save', lookup, body);
        out[old ? 'updated' : 'saved']++;
      }
      // a collection is never labelled more loosely than what is in it
      if (out.saved + out.updated && raises(from.tlp, this.labelOf(collection))) this.setLabel(who, collection, from.tlp);
      // what someone decided in a TLP:RED lookup goes along, to the people who can open the collection
      if (this.labelOf(collection) === 'TLP:RED') for (const i of items) if (!only || only.includes(i.pos)) this.db.prepare(`INSERT INTO team_verdict (type, value, verdict, why, at, person, saw, place, red)
        SELECT type, value, verdict, why, at, person, saw, ?, 1 FROM team_verdict WHERE id = (SELECT max(id) FROM team_verdict WHERE value = ? AND type = ? AND place = ?) AND verdict IS NOT NULL
        AND NOT EXISTS (SELECT 1 FROM team_verdict WHERE value = ? AND type = ? AND place = ?)`).run('c:' + collection, i.value, i.type, 'p:' + who, i.value, i.type, 'c:' + collection);
    });
    return out;
  }
  known(collection: string): Set<string> {
    return new Set((this.db.prepare('SELECT type, value FROM saved_item WHERE collection = ?').all(collection) as any[]).map((i) => i.type + ' ' + i.value));
  }
  /** Saves what another tool or file listed. It is kept as that tool's word, without a verdict, and what is already there stays as it is. */
  receive(who: string, collection: string, from: string, items: (Ioc & { about: string })[], tlp: Tlp | null): number {
    let added = 0;
    this.tx(() => {
      const has = this.known(collection);
      const now = Date.now();
      for (const i of items) {
        if (has.has(i.type + ' ' + i.value)) continue;
        has.add(i.type + ' ' + i.value);
        const id = crypto.randomUUID();
        this.db.prepare('INSERT INTO saved_item (id, collection, type, value, note, at, person) VALUES (?, ?, ?, ?, ?, ?, ?)').run(id, collection, i.type, i.value, '', now, who);
        this.addRecord(who, id, 'save', '', { verdict: 'No verdict', why: `Listed by ${from}. Not looked up yet.`, top: `Listed by ${from}`, rule: 'Received, not looked up', flagged: 0, answered: 0, replies: [{ source: from, id: 0, at: now, answer: { status: 'Info', summary: 'Listed', note: i.about || undefined } }] });
        added++;
      }
      if (items.length && raises(tlp, this.labelOf(collection))) this.setLabel(who, collection, tlp);
    });
    return added;
  }
  /** Marks what a feed took back. People decide what to do with it. */
  withdrawn(collection: string, from: string, gone: Ioc[]) {
    const tag = `withdrawn by ${from}`.slice(0, 50);
    for (const g of gone) {
      const i = this.db.prepare('SELECT id, tags FROM saved_item WHERE collection = ? AND type = ? AND value = ?').get(collection, g.type, g.value) as any;
      const tags: string[] = i ? JSON.parse(i.tags) : [tag];
      if (!tags.includes(tag)) this.db.prepare('UPDATE saved_item SET tags = ? WHERE id = ?').run(JSON.stringify([...tags, tag]), i.id);
    }
  }
  /** Asks every source again about everything in a collection. */
  check(who: string, collection: string, sourcesFor: (type: IocType) => string[], auto = false, only?: Ioc[]): string {
    const items = only ?? this.db.prepare('SELECT type, value FROM saved_item WHERE collection = ? ORDER BY at, rowid').all(collection) as unknown as Ioc[];
    return this.create(who, items, sourcesFor, { check: collection, auto, tlp: this.labelOf(collection) });
  }
  checkOf(lookup: string): string | null {
    return (this.db.prepare('SELECT collection FROM check_run WHERE lookup = ?').get(lookup) as any)?.collection ?? null;
  }
  /** Set by whoever wants to know about new records and finished checks. */
  onRecord: (e: RecordEvent) => void = () => {};
  onChecked: (lookup: string, collection: string) => void = () => {};
  /** What is known about a value without asking anyone. */
  care: (ioc: Ioc) => Care[] = () => [];
  /** Adds a record once every source has answered for one indicator in a check. */
  private settle(lookup: string, pos: number) {
    const s = this.db.prepare('SELECT s.id, s.type, s.value, l.person, c.collection, c.auto FROM check_run c JOIN lookup l ON l.id = c.lookup JOIN item i ON i.lookup = c.lookup AND i.pos = ? JOIN saved_item s ON s.collection = c.collection AND s.type = i.type AND s.value = i.value WHERE c.lookup = ?').get(pos, lookup) as any;
    const body = s && this.snapshot(lookup, pos);
    // a check that nobody answered says nothing about the indicator
    if (body && body.replies.some((r: { answer: Answer }) => r.answer.status !== 'No answer')) {
      const last = this.db.prepare('SELECT body FROM verdict_record WHERE item = ? ORDER BY id DESC LIMIT 1').get(s.id) as any;
      const before = last ? JSON.parse(last.body) as Snapshot : null;
      // judged by the same rules as now, so a change of rules is not reported as news about the indicator
      const was = before && { ...before, ...this.decide({ type: s.type, value: s.value }, before.replies).ruling };
      this.addRecord(s.person, s.id, 'check', lookup, body);
      const quiet = new Set(body.replies.filter((r: { answer: Answer }) => r.answer.status === 'No answer').map((r: { source: string }) => r.source));
      this.onRecord({ item: s.id, lookup, collection: s.collection, auto: !!s.auto, ioc: { type: s.type, value: s.value }, was, now: body, silent: !!was?.replies.some((r) => r.answer.status !== 'No answer' && quiet.has(r.source)) });
    }
    const run = this.db.prepare('SELECT collection FROM check_run WHERE lookup = ? AND NOT EXISTS (SELECT 1 FROM task t WHERE t.lookup = check_run.lookup AND t.answer IS NULL)').get(lookup) as any;
    if (run) this.onChecked(lookup, run.collection);
  }
  private records({ id: item, type, value }: Ioc & { id: string }): VerdictRecord[] {
    return (this.db.prepare('SELECT id, at, kind, body, person FROM verdict_record WHERE item = ? ORDER BY id DESC').all(item) as any[]).map((r) => {
      const { replies: stored, version = 0, ...body } = JSON.parse(r.body) as Snapshot;
      const { replies } = this.decide({ type, value }, stored, version, r.at);
      return { id: r.id, at: r.at, kind: r.kind, by: this.name(r.person), ...body, replies: replies.map((x) => ({ source: x.source, answer: slim(x.answer, { id: x.id, at: x.at, reused: false }) })) };
    });
  }
  recordScanners(record: number, source: string, who: string): unknown[] | null {
    const r = this.db.prepare('SELECT v.body, s.collection FROM verdict_record v JOIN saved_item s ON s.id = v.item WHERE v.id = ?').get(record) as any;
    return r && this.access(r.collection, who) ? (JSON.parse(r.body) as Snapshot).replies.find((x) => x.source === source)?.answer.scanners ?? [] : null;
  }
  collection(id: string, who: string): Omit<CollectionView, 'watch' | 'file'> | null {
    const access = this.access(id, who);
    if (!access) return null;
    const { person, ...c } = this.db.prepare('SELECT id, name, tlp, at, person FROM collection WHERE id = ?').get(id) as any;
    const shares = this.db.prepare('SELECT person, edit FROM share WHERE collection = ?').all(id) as any[];
    const all = shares.find((x) => x.person === '*');
    const items = (this.db.prepare('SELECT id, type, value, note, tags, at FROM saved_item WHERE collection = ? ORDER BY at, rowid').all(id) as any[])
      .map((i): SavedItem => ({ ...i, tags: JSON.parse(i.tags), team: this.team(i, 'c:' + id), care: this.care(i), records: this.records(i) }));
    const run = this.db.prepare('SELECT t.lookup, count(*) AS total, sum(t.answer IS NULL) AS waiting FROM check_run c JOIN task t ON t.lookup = c.lookup WHERE c.collection = ? GROUP BY t.lookup HAVING waiting > 0 LIMIT 1').get(id) as any;
    return { ...c, access, owner: this.name(person), everyone: all ? { edit: !!all.edit } : null, shares: shares.filter((x) => x !== all).map((x) => ({ person: x.person, name: this.name(x.person), edit: !!x.edit })), now: Date.now(), checking: run ? { ...run } : null, items,
      labels: (this.db.prepare('SELECT at, person, was, now FROM label_change WHERE collection = ? ORDER BY id DESC LIMIT 20').all(id) as any[]).map((l) => ({ at: l.at, by: this.name(l.person), was: l.was, now: l.now })) };
  }
  collections(q: string, who: string): Omit<CollectionRow, 'every' | 'file'>[] {
    const all = this.db.prepare('SELECT id, name, tlp, person FROM collection ORDER BY at DESC, rowid DESC').all() as any[];
    // only the verdict of the first and last record, without reading everything behind them
    const items = this.db.prepare(`SELECT s.value, s.note, s.tags,
      (SELECT json_extract(body, '$.verdict') FROM verdict_record WHERE item = s.id ORDER BY id LIMIT 1) AS was,
      (SELECT json_extract(body, '$.verdict') FROM verdict_record WHERE item = s.id ORDER BY id DESC LIMIT 1) AS now,
      (SELECT at FROM verdict_record WHERE item = s.id ORDER BY id DESC LIMIT 1) AS last
      FROM saved_item s WHERE s.collection = ? ORDER BY s.at, s.rowid`);
    return all.flatMap(({ person, ...c }) => {
      const access = this.access(c.id, who);
      if (!access) return [];
      const list = items.all(c.id) as any[];
      const has = (t: string) => t.toLowerCase().includes(q);
      const found = q ? list.find((i) => has(i.value) || has(i.note) || (JSON.parse(i.tags) as string[]).some(has)) : undefined;
      if (q && !has(c.name) && !found) return [];
      const to = this.db.prepare('SELECT person FROM share WHERE collection = ?').all(c.id) as { person: string }[];
      const shared = to.some((x) => x.person === '*') ? 'Everyone' : to.length ? `${to.length} ${to.length === 1 ? 'person' : 'people'}` : '';
      return [{ ...c, access, owner: this.name(person), shared, count: list.length, worst: worst(list.map((i) => i.now)), changed: list.filter((i) => i.was !== i.now).length, last: list.length ? Math.max(...list.map((i) => i.last)) : null, hit: found?.value ?? '' }];
    });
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
