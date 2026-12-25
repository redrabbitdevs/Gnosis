import type { Alert, AlertSettings, Watch } from '../core/api.ts';
import { SERIOUS } from '../core/verdict.ts';
import { defang } from '../core/export.ts';
import type { Ioc, Verdict } from '../core/types.ts';
import type { Records as Store } from './records.ts';

const DAY = 86400_000;
interface Changed { ioc: Ioc; was: Verdict; now: Verdict }

/** Checks collections again on a schedule, and says what changed. */
export class Watcher {
  private store: Store;
  private http: typeof fetch;
  private found = new Map<string, Changed[]>();
  sending: Promise<unknown> = Promise.resolve();
  constructor(store: Store, http: typeof fetch = fetch) {
    this.store = store;
    this.http = http;
    store.db.exec(`
      CREATE TABLE IF NOT EXISTS watch (collection TEXT PRIMARY KEY REFERENCES collection(id) ON DELETE CASCADE, days INTEGER NOT NULL, until INTEGER NOT NULL, alert TEXT NOT NULL, next INTEGER NOT NULL, note TEXT NOT NULL DEFAULT '');
      CREATE TABLE IF NOT EXISTS alert (id INTEGER PRIMARY KEY, item TEXT NOT NULL REFERENCES saved_item(id) ON DELETE CASCADE, at INTEGER NOT NULL, was TEXT NOT NULL, now TEXT NOT NULL, why TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS alert_read (person TEXT PRIMARY KEY, upto INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS setting (name TEXT PRIMARY KEY, value TEXT NOT NULL);`);
    store.onRecord = (r) => this.compare(r);
    store.onChecked = (lookup, collection) => { this.sending = this.sending.then(() => this.tell(lookup, collection)).catch((e) => console.error('Alert not sent:', (e as Error).message)); };
  }
  private get db() { return this.store.db; }

  get(collection: string): Watch | null {
    return this.db.prepare('SELECT days, until, alert, next, note FROM watch WHERE collection = ?').get(collection) as any ?? null;
  }
  set(collection: string, days: number, keep: number, alert: 'verdict' | 'count') {
    if (!days) { this.db.prepare('DELETE FROM watch WHERE collection = ?').run(collection); return; }
    this.db.prepare("INSERT OR REPLACE INTO watch VALUES (?, ?, ?, ?, ?, '')").run(collection, days, Date.now() + keep * DAY, alert, this.later(days));
  }
  /** Overnight, at a different minute for each collection, so they do not all start together. */
  private later(days: number): number {
    const d = new Date(Date.now() + days * DAY);
    d.setHours(2, Math.floor(Math.random() * 180), 0, 0);
    return +d;
  }
  /** Starts every check that is due. `check` throws when it may not run, and the reason is shown on the collection. */
  run(check: (collection: string, owner: string) => void) {
    const now = Date.now();
    this.db.prepare('DELETE FROM watch WHERE until < ?').run(now);
    for (const w of this.db.prepare('SELECT w.collection, w.days, c.person FROM watch w JOIN collection c ON c.id = w.collection WHERE w.next <= ?').all(now) as any[]) {
      let note = '';
      try { check(w.collection, w.person); } catch (e) { note = (e as Error).message; }
      this.db.prepare('UPDATE watch SET next = ?, note = ? WHERE collection = ?').run(this.later(w.days), note, w.collection);
    }
  }

  private compare({ item, lookup, collection, auto, ioc, was, now, silent }: RecordEvent) {
    const w = auto ? this.get(collection) : null;
    if (!w || !was) return;
    const moved = was.verdict !== now.verdict;
    if (!moved && !(w.alert === 'count' && was.flagged !== now.flagged)) return;
    // a source that did not answer can make something look better than it is
    if (silent && (SERIOUS.indexOf(now.verdict) > SERIOUS.indexOf(was.verdict) || now.flagged < was.flagged)) return;
    this.db.prepare('INSERT INTO alert (item, at, was, now, why) VALUES (?, ?, ?, ?, ?)').run(item, Date.now(), was.verdict, now.verdict, now.why);
    this.found.set(lookup, [...this.found.get(lookup) ?? [], { ioc, was: was.verdict, now: now.verdict }]);
  }

  /** New ones, from every collection this person can open. */
  alerts(who: string): Alert[] {
    const upto = (this.db.prepare('SELECT upto FROM alert_read WHERE person = ?').get(who) as any)?.upto ?? 0;
    return (this.db.prepare('SELECT a.id, a.at, a.was, a.now, a.why, s.value, s.type, c.id AS collection, c.name FROM alert a JOIN saved_item s ON s.id = a.item JOIN collection c ON c.id = s.collection WHERE a.id > ? ORDER BY a.id DESC LIMIT 200').all(upto) as any[])
      .filter((a) => this.store.access(a.collection, who)).slice(0, 50);
  }
  read(who: string, upto: number) { this.db.prepare('INSERT INTO alert_read VALUES (?, ?) ON CONFLICT DO UPDATE SET upto = max(upto, excluded.upto)').run(who, upto); }

  // ---- messages
  private setting(n: string): string { return (this.db.prepare('SELECT value FROM setting WHERE name = ?').get(n) as any)?.value ?? ''; }
  settings(): AlertSettings {
    const hook = this.hook();
    return { host: hook ? new URL(hook).hostname : '', quiet: this.setting('alertQuiet') !== 'no' };
  }
  private hook(): string { const v = this.setting('alertHook'); return v ? this.store.unlock(Uint8Array.from(atob(v), (c) => c.charCodeAt(0)), 'alertHook') : ''; }
  /** The address is a secret: anyone who has it can post to the channel. */
  configure(hook: string | undefined, quiet: boolean) {
    const put = this.db.prepare('INSERT INTO setting VALUES (?, ?) ON CONFLICT DO UPDATE SET value = excluded.value');
    if (hook !== undefined) put.run('alertHook', hook ? btoa(String.fromCharCode(...this.store.lock(hook, 'alertHook'))) : '');
    put.run('alertQuiet', quiet ? 'yes' : 'no');
  }
  private async tell(lookup: string, collection: string) {
    const list = this.found.get(lookup);
    this.found.delete(lookup);
    const c = this.db.prepare('SELECT name, tlp FROM collection WHERE id = ?').get(collection) as any;
    if (!list || !c || !this.hook()) return;
    // TLP:RED never leaves Gnosis, whatever the setting says
    const quiet = this.settings().quiet || c.tlp === 'TLP:RED';
    const n = `${list.length} ${list.length === 1 ? 'verdict' : 'verdicts'} changed`;
    await this.send(c.tlp === 'TLP:RED' ? `Gnosis: ${n} in a restricted collection. Open Gnosis to see it.`
      : quiet ? `Gnosis: ${n} in ${c.name}. Open Gnosis to see it.`
      : `Gnosis: ${n} in ${c.name}${c.tlp ? ` (${c.tlp})` : ''}.\n` + list.slice(0, 10).map((x) => `${defang(x.ioc)}: ${x.was === x.now ? `${x.now}, with a different count` : `${x.was} to ${x.now}`}`).join('\n') + (list.length > 10 ? `\nand ${list.length - 10} more` : ''));
  }
  async send(text: string): Promise<void> {
    const url = this.hook();
    if (!url) throw new Error('Add a webhook address first.');
    const slack = /(^|\.)slack(-gov)?\.com$/.test(new URL(url).hostname);
    const body = slack ? { text: text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;') }
      : { type: 'message', attachments: [{ contentType: 'application/vnd.microsoft.card.adaptive', content: { $schema: 'http://adaptivecards.io/schemas/adaptive-card.json', type: 'AdaptiveCard', version: '1.4', body: text.split('\n').map((t) => ({ type: 'TextBlock', wrap: true, text: t.replace(/([\\*_[\]()#`~])/g, '\\$1') })) } }] };
    for (let i = 1; ; i++) {
      const r = await this.http(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), redirect: 'error', signal: AbortSignal.timeout(15_000) }).catch(() => null);
      if (r?.ok) return;
      if (i === 3 || (r && r.status < 500 && r.status !== 429)) throw new Error(r ? `The webhook refused the message (${r.status}).` : 'The webhook could not be reached.');
      await new Promise((ok) => setTimeout(ok, this.wait * i));
    }
  }
  wait = 5000;
}
export interface RecordEvent { item: string; lookup: string; collection: string; auto: boolean; ioc: Ioc; was: { verdict: Verdict; flagged: number } | null; now: { verdict: Verdict; flagged: number; why: string }; silent: boolean }
