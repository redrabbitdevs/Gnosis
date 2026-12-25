import type { Records as Store } from './records.ts';
import type { CaseFile, CaseStatus, Event, Task } from '../core/api.ts';

/** A case is a collection with a status, a lead, tasks and a timeline. Its indicators, sharing and label are the collection's own. */
export class Cases {
  private store: Store;
  constructor(store: Store) {
    this.store = store;
    store.db.exec(`
      CREATE TABLE IF NOT EXISTS case_file (collection TEXT PRIMARY KEY REFERENCES collection(id) ON DELETE CASCADE, status TEXT NOT NULL, lead TEXT NOT NULL, summary TEXT NOT NULL, opened INTEGER NOT NULL, closed INTEGER);
      CREATE TABLE IF NOT EXISTS case_entry (id TEXT PRIMARY KEY, collection TEXT NOT NULL REFERENCES case_file(collection) ON DELETE CASCADE, at INTEGER NOT NULL, added INTEGER NOT NULL, person TEXT NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL, link TEXT NOT NULL DEFAULT '', item TEXT REFERENCES saved_item(id) ON DELETE SET NULL);
      CREATE INDEX IF NOT EXISTS case_entry_for ON case_entry (collection, at);
      CREATE TABLE IF NOT EXISTS case_task (id TEXT PRIMARY KEY, collection TEXT NOT NULL REFERENCES case_file(collection) ON DELETE CASCADE, text TEXT NOT NULL, person TEXT NOT NULL, at INTEGER NOT NULL, done INTEGER, by TEXT);
      CREATE INDEX IF NOT EXISTS case_task_for ON case_task (collection);`);
  }
  private get db() { return this.store.db; }
  private name(id: string) { return this.store.names().get(id) ?? ''; }

  /** Everyone who can open it, so a task never goes to someone who cannot see it. */
  people(collection: string, inTeam: (id: string) => boolean): { id: string; name: string }[] {
    return [...this.store.names()].filter(([id]) => inTeam(id) && this.store.access(collection, id)).map(([id, name]) => ({ id, name })).sort((a, b) => a.name.localeCompare(b.name));
  }
  short(collection: string, who: string): { status: CaseStatus; lead: string; mine: number } | null {
    const c = this.db.prepare('SELECT status, lead FROM case_file WHERE collection = ?').get(collection) as any;
    if (!c) return null;
    const { n } = this.db.prepare('SELECT count(*) AS n FROM case_task WHERE collection = ? AND person = ? AND done IS NULL').get(collection, who) as any;
    return { status: c.status, lead: this.name(c.lead), mine: n + +(c.lead === who && c.status !== 'Closed') };
  }
  get(collection: string, inTeam: (id: string) => boolean): CaseFile | null {
    const c = this.db.prepare('SELECT status, lead, summary, opened, closed FROM case_file WHERE collection = ?').get(collection) as any;
    if (!c) return null;
    const tasks = (this.db.prepare('SELECT id, text, person, done FROM case_task WHERE collection = ? ORDER BY done IS NOT NULL, at, rowid').all(collection) as any[]).map((t): Task => ({ id: t.id, text: t.text, person: t.person, name: this.name(t.person), done: t.done }));
    return { ...c, leadName: this.name(c.lead), tasks, timeline: this.timeline(collection), people: this.people(collection, inTeam) };
  }
  set(who: string, collection: string, status: CaseStatus, lead: string, summary: string) {
    const was = this.db.prepare('SELECT status, lead FROM case_file WHERE collection = ?').get(collection) as any;
    const now = Date.now();
    this.store.tx(() => {
      this.db.prepare(`INSERT INTO case_file VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET status = excluded.status, lead = excluded.lead, summary = excluded.summary,
        closed = CASE excluded.status WHEN 'Closed' THEN coalesce(closed, excluded.closed) END`).run(collection, status, lead, summary, now, status === 'Closed' ? now : null);
      if (!was) this.entry(who, collection, now, 'step', 'Opened the case');
      if (was && was.status !== status) this.entry(who, collection, now, 'step', `Status changed from ${was.status} to ${status}`);
      if (was && was.lead !== lead) this.entry(who, collection, now, 'step', lead ? `Lead changed to ${this.name(lead) || 'you'}` : 'Lead removed');
    });
  }
  entry(who: string, collection: string, at: number, kind: 'event' | 'step', text: string, link = '', item: string | null = null) {
    this.db.prepare('INSERT INTO case_entry VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)').run(crypto.randomUUID(), collection, at, Date.now(), who, kind, text, link, item);
  }
  /** Steps are written by Gnosis and stay. */
  dropEntry(collection: string, id: string): boolean { return !!this.db.prepare("DELETE FROM case_entry WHERE collection = ? AND id = ? AND kind = 'event'").run(collection, id).changes; }
  addTask(collection: string, text: string, person: string) { this.db.prepare('INSERT INTO case_task (id, collection, text, person, at) VALUES (?, ?, ?, ?, ?)').run(crypto.randomUUID(), collection, text, person, Date.now()); }
  setTask(who: string, collection: string, id: string, person: string, done: boolean): boolean {
    return !!this.db.prepare('UPDATE case_task SET person = ?, done = CASE WHEN ? THEN coalesce(done, ?) END, by = ? WHERE collection = ? AND id = ?').run(person, +done, Date.now(), who, collection, id).changes;
  }
  dropTask(collection: string, id: string): boolean { return !!this.db.prepare('DELETE FROM case_task WHERE collection = ? AND id = ?').run(collection, id).changes; }

  /** What people wrote and what Gnosis saw, newest first. */
  private timeline(collection: string): Event[] {
    const out: Event[] = (this.db.prepare('SELECT e.id, e.at, e.person, e.kind, e.text, e.link, s.value FROM case_entry e LEFT JOIN saved_item s ON s.id = e.item WHERE e.collection = ?').all(collection) as any[])
      .map((e) => ({ id: e.id, at: e.at, by: this.name(e.person), kind: e.kind, text: e.text, link: e.link, about: e.value ?? '' }));
    const seen = (at: number, person: string, text: string, about = '') => out.push({ id: '', at, by: this.name(person), kind: 'step', text, link: '', about });
    // saved together, told together
    for (const r of this.db.prepare('SELECT min(at) AS at, person, count(*) AS n, min(value) AS value FROM saved_item WHERE collection = ? GROUP BY person, at / 60000').all(collection) as any[])
      seen(r.at, r.person, r.n === 1 ? 'Saved an indicator' : `Saved ${r.n} indicators`, r.n === 1 ? r.value : '');
    for (const r of this.db.prepare(`SELECT * FROM (SELECT v.at, v.person, s.value, json_extract(v.body, '$.verdict') AS now, lag(json_extract(v.body, '$.verdict')) OVER (PARTITION BY v.item ORDER BY v.id) AS was
      FROM verdict_record v JOIN saved_item s ON s.id = v.item WHERE s.collection = ?) WHERE was IS NOT NULL AND was <> now`).all(collection) as any[])
      seen(r.at, r.person, `Verdict changed from ${r.was} to ${r.now}`, r.value);
    for (const r of this.db.prepare('SELECT t.at, t.person, t.verdict, t.why, t.value FROM team_verdict t JOIN saved_item s ON s.value = t.value AND s.type = t.type WHERE s.collection = ? AND (t.red = 0 OR t.place = ?)').all(collection, 'c:' + collection) as any[])
      seen(r.at, r.person, r.verdict ? `Team verdict: ${r.verdict}. ${r.why}` : 'Removed the team verdict', r.value);
    for (const r of this.db.prepare('SELECT at, person, was, now FROM label_change WHERE collection = ?').all(collection) as any[])
      seen(r.at, r.person, `Sharing label changed from ${r.was ?? 'none'} to ${r.now ?? 'none'}`);
    for (const r of this.db.prepare('SELECT done AS at, by AS person, text FROM case_task WHERE collection = ? AND done IS NOT NULL').all(collection) as any[]) seen(r.at, r.person, `Finished: ${r.text}`);
    return out.sort((a, b) => b.at - a.at).slice(0, 500);
  }
}
