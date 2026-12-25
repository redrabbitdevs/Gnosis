import { createHash, randomBytes } from 'node:crypto';
import { hostname } from 'node:os';
import { isLocal, one } from '../core/detect.ts';
import { heldBy } from '../core/net.ts';
import { rowsOf } from '../core/rows.ts';
import { sendable, stixObjects, type ExportRow } from '../core/export.ts';
import { MOST, readStix, type Listed } from '../core/stix.ts';
import { findLabel, pull } from '../core/report.ts';
import { readText, TooLong } from '../core/body.ts';
import { isTlp, raises, stricter, tlpOf, type Tlp } from '../core/tlp.ts';
import type { Connector, ConnectorKind, Outlet, TokenRow } from '../core/api.ts';
import type { Records as Store } from './records.ts';

type Http = typeof fetch;
interface Conf { url: string; user: string; index: string; tenant: string; client: string; workspace: string }
interface Row { id: string; kind: ConnectorKind; name: string; conf: Conf; secret: string; limit: Tlp; collection: string | null; cursor: string }
const HOUR = 3600_000;
const MAX_ANSWER = 10_000_000;
const TAXII = 'application/taxii+json;version=2.1';
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const STOPPED = 'Stopped, because whoever connected it can no longer change the collection. Remove it, and connect it again.';
export class LinkError extends Error { name = 'LinkError'; }
const hash = (t: string) => createHash('sha256').update(t).digest('hex');

/** Whether something with this label may go to a place that takes up to that label. TLP:RED never goes anywhere. */
export const mayGo = (tlp: Tlp | null, limit: Tlp) => tlp !== 'TLP:RED' && (tlp ? tlp === limit || !raises(tlp, limit) : limit !== 'TLP:CLEAR');

/** Feeds that are read, tools that are told, and keys that let other tools write here. */
export class Connect {
  private store: Store;
  private http: Http;
  private busy = new Map<string, Promise<unknown>>();
  private canWrite: (person: string) => boolean;
  constructor(store: Store, http: Http = fetch, /** Whether someone is still in the team, and may change things. */ canWrite: (person: string) => boolean = () => true) {
    this.store = store;
    this.canWrite = canWrite;
    this.http = http;
    store.db.exec(`
      CREATE TABLE IF NOT EXISTS connector (id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, conf TEXT NOT NULL, secret BLOB, tlp TEXT NOT NULL, collection TEXT REFERENCES collection(id) ON DELETE SET NULL, cursor TEXT NOT NULL DEFAULT '', next INTEGER NOT NULL DEFAULT 0, last INTEGER, note TEXT NOT NULL DEFAULT '', failed INTEGER NOT NULL DEFAULT 0);
      CREATE TABLE IF NOT EXISTS outlet (connector TEXT NOT NULL REFERENCES connector(id) ON DELETE CASCADE, collection TEXT NOT NULL, auto INTEGER NOT NULL, at INTEGER, note TEXT NOT NULL DEFAULT '', failed INTEGER NOT NULL DEFAULT 0, next INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (connector, collection));
      CREATE TABLE IF NOT EXISTS sent (connector TEXT NOT NULL REFERENCES connector(id) ON DELETE CASCADE, collection TEXT NOT NULL, item TEXT NOT NULL, mark TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY (connector, collection, item)) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS ingest_key (id TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, name TEXT NOT NULL, collection TEXT NOT NULL REFERENCES collection(id) ON DELETE CASCADE, look INTEGER NOT NULL, person TEXT NOT NULL, at INTEGER NOT NULL, used INTEGER);`);
    store.addColumn('connector', 'person', "TEXT NOT NULL DEFAULT ''");
  }
  private get db() { return this.store.db; }
  /** A feed or key writes for whoever set it up, so it can do no more than they can now. */
  private may(person: string, collection: string | null): boolean {
    const a = collection && this.store.access(collection, person);
    return (a === 'owner' || a === 'edit') && this.canWrite(person);
  }

  // ---- set up by an admin
  list(who: string): Connector[] {
    return (this.db.prepare('SELECT k.*, c.name AS cname FROM connector k LEFT JOIN collection c ON c.id = k.collection ORDER BY k.name').all() as any[]).map((k) => {
      const conf = JSON.parse(k.conf) as Conf;
      return { id: k.id, kind: k.kind, name: k.name, place: conf.url ? new URL(conf.url).host : 'Workspace ' + conf.workspace, tlp: k.tlp, collection: k.collection, into: !k.cname ? '' : this.store.access(k.collection, who) ? k.cname : 'A collection you cannot open', last: k.last, note: k.note, failed: !!k.failed };
    });
  }
  private get(id: string): Row | null {
    const k = this.db.prepare('SELECT * FROM connector WHERE id = ?').get(id) as any;
    return k ? { id: k.id, kind: k.kind, name: k.name, conf: JSON.parse(k.conf), secret: k.secret ? this.store.unlock(k.secret, 'connector ' + id) : '', limit: k.tlp, collection: k.collection, cursor: k.cursor } : null;
  }
  private read(b: any): Omit<Row, 'id' | 'cursor'> {
    const say = (v: unknown, max = 500) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
    const no = (m: string): never => { throw new LinkError(m); };
    const kind = (['taxii-in', 'taxii-out', 'sentinel', 'splunk', 'elastic'] as const).find((k) => k === b.kind) ?? no('Choose what to connect.');
    const conf: Conf = { url: '', user: say(b.user), index: say(b.index, 200), tenant: say(b.tenant, 100), client: say(b.client, 100), workspace: say(b.workspace, 100) };
    if (kind === 'sentinel') {
      if (!uuid.test(conf.tenant) && !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(conf.tenant)) no('Enter the tenant ID from Microsoft Entra.');
      if (!uuid.test(conf.client)) no('Enter the application (client) ID.');
      if (!uuid.test(conf.workspace)) no('Enter the workspace ID, not its name.');
    } else {
      const u = URL.parse(say(b.url, 2000));
      if (u?.protocol !== 'https:' || u.username || u.password) no('The address must start with https:// and hold no password.');
      u!.hash = ''; u!.search = '';
      conf.url = u!.href.replace(/\/*$/, '');
      if (/^taxii/.test(kind)) { conf.url = conf.url.replace(/\/objects$/, ''); if (!/\/collections\/[^/]+$/.test(conf.url)) no('Enter the address of one TAXII collection. It ends in /collections/ and an ID.'); }
      if (kind === 'elastic' && !/^[a-z0-9][a-z0-9._-]*$/.test(conf.index)) no('Enter an index name in lower case, such as gnosis-indicators.');
    }
    const secret = say(b.secret, 4000);
    if (!secret && kind !== 'taxii-in') no('Enter the key or password.');
    if (/[\r\n]/.test(secret + conf.user)) no('A key cannot hold a line break.');
    const limit = kind === 'taxii-in' ? 'TLP:RED' : isTlp(b.tlp) && b.tlp !== 'TLP:RED' ? b.tlp : no('Choose the strictest sharing label that may go there.');
    return { kind, name: say(b.name, 100) || no('Give it a name.'), conf, secret, limit, collection: null };
  }
  async add(b: any, collection: string | null, who: string): Promise<string> {
    const id = crypto.randomUUID();
    const r = { ...this.read(b), id, collection, cursor: '' };
    if (r.kind === 'taxii-in') {
      if (!collection) throw new LinkError('Choose the collection it goes into.');
      const days = [1, 30, 90, 365].includes(b.days) ? b.days : 30;
      r.cursor = new Date(Date.now() - days * 24 * HOUR).toISOString();
    }
    await this.test(r);
    this.db.prepare('INSERT INTO connector (id, kind, name, conf, secret, tlp, collection, cursor, person) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)').run(id, r.kind, r.name, JSON.stringify(r.conf), r.secret ? this.store.lock(r.secret, 'connector ' + id) : null, r.limit, collection, r.cursor, who);
    return id;
  }
  drop(id: string) { this.db.prepare('DELETE FROM connector WHERE id = ?').run(id); }
  exists(id: string) { return !!this.get(id); }

  // ---- talking to them
  private async ask(url: string, init: RequestInit, who: string): Promise<{ body: any; headers: Headers }> {
    const r = await this.http(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(60_000) }).catch((e) => { throw new LinkError(`${who} could not be reached${/certificate|self.signed/i.test(String(e?.cause?.message)) ? ', because its certificate is not trusted here' : ''}.`); });
    const text = await readText(r, MAX_ANSWER).catch((e) => { throw new LinkError(e instanceof TooLong ? `${who} sent too much at once.` : `${who} stopped before it was done.`); });
    if (!r.ok) throw new LinkError(r.status === 401 || r.status === 403 ? `${who} refused the key (${r.status}).` : r.status === 429 ? `${who} is busy. Trying again later.` : `${who} refused the request (${r.status}).`);
    let body: any = null;
    if (text) try { body = JSON.parse(text); } catch { throw new LinkError(`${who} sent something unreadable.`); }
    return { body, headers: r.headers };
  }
  private auth = ({ kind, conf, secret }: Pick<Row, 'kind' | 'conf' | 'secret'>): Record<string, string> => kind === 'splunk' ? { Authorization: 'Splunk ' + secret } : kind === 'elastic' ? { Authorization: 'ApiKey ' + secret }
    : conf.user ? { Authorization: 'Basic ' + Buffer.from(`${conf.user}:${secret}`).toString('base64') } : secret ? { Authorization: 'Bearer ' + secret } : {};
  private async azure({ conf, secret }: Row): Promise<string> {
    const { body } = await this.ask(`https://login.microsoftonline.com/${encodeURIComponent(conf.tenant)}/oauth2/v2.0/token`, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'client_credentials', client_id: conf.client, client_secret: secret, scope: 'https://management.azure.com/.default' }) }, 'Microsoft Entra');
    if (typeof body?.access_token !== 'string') throw new LinkError('Microsoft Entra gave no token.');
    return body.access_token;
  }
  /** Finds out whether the key works, as far as that can be told without sending an indicator. */
  private async test(r: Row): Promise<void> {
    if (r.kind === 'sentinel') { await this.azure(r); return; }
    if (r.kind === 'splunk') { await this.ask(r.conf.url + '/services/collector/health', { headers: this.auth(r) }, r.name); return; }
    if (r.kind === 'elastic') { await this.ask(r.conf.url + '/_security/_authenticate', { headers: this.auth(r) }, r.name); return; }
    const { body } = await this.ask(r.conf.url + '/', { headers: { ...this.auth(r), Accept: TAXII } }, r.name);
    if (r.kind === 'taxii-in' ? body?.can_read === false : body?.can_write !== true) throw new LinkError(`This account may not ${r.kind === 'taxii-in' ? 'read' : 'write to'} that TAXII collection.`);
  }

  // ---- reading a feed
  private async pull(r: Row): Promise<string> {
    const owner = r.collection && (this.db.prepare('SELECT person FROM collection WHERE id = ?').get(r.collection) as any)?.person;
    if (!owner) throw new LinkError('Its collection was deleted. Remove this feed, or add it again.');
    const by = (this.db.prepare('SELECT person FROM connector WHERE id = ?').get(r.id) as any)?.person ?? '';
    let next = '';
    let since = r.cursor;
    let added = 0;
    let full = false;
    if (!this.may(by, r.collection)) throw new LinkError(STOPPED);
    for (let page = 0; page < 20 && !full; page++) {
      const q = new URLSearchParams({ limit: '500', ...(r.cursor ? { added_after: r.cursor } : {}), ...(next ? { next } : {}) });
      const { body, headers } = await this.ask(`${r.conf.url}/objects/?${q}`, { headers: { ...this.auth(r), Accept: TAXII } }, r.name);
      if (!this.may(by, r.collection)) throw new LinkError(STOPPED);
      const got = readStix(body, { hold: this.store.hold().map((h) => h.value) });
      const room = MOST - (this.db.prepare('SELECT count(*) AS n FROM saved_item WHERE collection = ?').get(r.collection!) as any).n;
      const known = this.store.known(r.collection!);
      const fresh = got.items.filter((i) => !known.has(i.type + ' ' + i.value));
      full = fresh.length > room;
      // when it is full nothing more is taken, and the feed goes on from here once there is room
      if (full) break;
      added += this.store.receive(owner, r.collection!, r.name, got.items, got.tlp);
      this.store.withdrawn(r.collection!, r.name, got.gone);
      const last = headers.get('x-taxii-date-added-last');
      if (last && !Number.isNaN(Date.parse(last))) since = last;
      if (since !== r.cursor) this.db.prepare('UPDATE connector SET cursor = ? WHERE id = ?').run(since, r.id);
      next = body?.more === true && typeof body.next === 'string' ? body.next : '';
      if (!next) break;
    }
    if (full) throw new LinkError(`The collection is full. A feed fills it up to ${MOST.toLocaleString('en-US')} indicators.`);
    return added ? `Added ${added}.` : 'Nothing new.';
  }

  // ---- telling a tool
  outlets(collection: string): Outlet[] {
    const tlp = this.store.labelOf(collection);
    return (this.db.prepare("SELECT k.id, k.name, k.kind, k.tlp, o.auto, o.at, o.note, o.failed, (SELECT count(*) FROM sent s WHERE s.connector = k.id AND s.collection = ?) AS there FROM connector k LEFT JOIN outlet o ON o.connector = k.id AND o.collection = ? WHERE k.kind <> 'taxii-in' ORDER BY k.name").all(collection, collection) as any[])
      .map((o) => ({ id: o.id, name: o.name, kind: o.kind, tlp: o.tlp, allowed: mayGo(tlp, o.tlp), auto: !!o.auto, at: o.at, note: o.note, failed: !!o.failed, there: o.there }));
  }
  keep(connector: string, collection: string, auto: boolean) {
    this.db.prepare('INSERT INTO outlet (connector, collection, auto) VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET auto = excluded.auto, next = 0').run(connector, collection, +auto);
  }
  private eligible(r: Row, collection: string): ExportRow[] {
    const who = (this.db.prepare('SELECT person FROM collection WHERE id = ?').get(collection) as any)?.person;
    if (!who || !mayGo(this.store.labelOf(collection), r.limit)) return [];
    const hold = this.store.hold().map((h) => h.value);
    return sendable(rowsOf(this.store.collection(collection, who)!.items)).filter((x) => !heldBy(hold, x.value) && !isLocal(x.value) && (r.kind !== 'elastic' || ecsType(x)));
  }
  /** Brings a tool in step with a collection: sends what is new or changed, and takes back what no longer belongs. */
  private async push(r: Row, collection: string): Promise<string> {
    const c = this.db.prepare('SELECT name, tlp FROM collection WHERE id = ?').get(collection) as { name: string; tlp: Tlp | null } | undefined;
    const was = new Map((this.db.prepare('SELECT item, mark, body FROM sent WHERE connector = ? AND collection = ?').all(r.id, collection) as any[]).map((s) => [s.item as string, s]));
    const rows = this.eligible(r, collection);
    const here = new Set(rows.map((x) => x.id));
    const now = Date.now();
    const objects = new Map(stixObjects(rows, { title: '', tlp: c?.tlp ?? null, evidence: true, notes: false, defang: false, now }).filter((o) => o.type !== 'marking-definition').map((o: any) => [String(o.id).split('--')[1], o]));
    const markOf = (x: ExportRow) => hash([x.verdict, x.flagged, x.why, x.team?.verdict ?? '', c?.tlp ?? ''].join('|'));
    const news = rows.filter((x) => was.get(x.id)?.mark !== markOf(x)).map((x) => ({ item: x.id, mark: markOf(x), gone: false, body: body(r, x, { ...objects.get(x.id), modified: new Date(now).toISOString() }, c!, now) }));
    const back = [...was.values()].filter((s) => !here.has(s.item)).map((s) => ({ item: s.item as string, mark: '', gone: true, body: withdraw(r, JSON.parse(s.body), now) }));
    const all = [...news, ...back];
    const token = r.kind === 'sentinel' && all.length ? await this.azure(r) : '';
    for (let i = 0; i < all.length; i += 100) {
      const some = all.slice(i, i + 100);
      // someone may have made the label stricter while the last batch was on its way
      if (some.some((s) => !s.gone) && !mayGo(this.store.labelOf(collection), r.limit)) throw new LinkError('The sharing label no longer allows this. The next round takes back what was sent.');
      const bad = await this.deliver(r, some, token);
      this.store.tx(() => { some.forEach((s, n) => {
        if (bad.has(n)) return;
        if (s.gone) this.db.prepare('DELETE FROM sent WHERE connector = ? AND collection = ? AND item = ?').run(r.id, collection, s.item);
        else this.db.prepare('INSERT OR REPLACE INTO sent VALUES (?, ?, ?, ?, ?)').run(r.id, collection, s.item, s.mark, JSON.stringify(withdraw(r, s.body, now)));
      }); });
      if (bad.size) throw new LinkError(`${r.name} did not accept ${bad.size} of ${some.length}: ${[...bad.values()][0].slice(0, 200)}`);
    }
    return all.length ? [news.length && `Sent ${news.length}.`, back.length && `Took back ${back.length}.`].filter(Boolean).join(' ') : 'Already in step.';
  }
  /** Returns the ones that were not accepted, with the reason. */
  private async deliver(r: Row, some: { item: string; gone: boolean; body: any }[], token: string): Promise<Map<number, string>> {
    const bad = new Map<number, string>();
    if (r.kind === 'splunk') {
      const { body } = await this.ask(r.conf.url + '/services/collector/event', { method: 'POST', headers: { ...this.auth(r), 'Content-Type': 'application/json' }, body: some.map((s) => JSON.stringify(s.body)).join('\n') }, r.name);
      if (body?.code !== 0) throw new LinkError(`${r.name} did not accept them: ${String(body?.text ?? 'no reason given').slice(0, 200)}`);
    } else if (r.kind === 'elastic') {
      const lines = some.flatMap((s) => (s.gone ? [{ delete: { _index: r.conf.index, _id: s.item } }] : [{ index: { _index: r.conf.index, _id: s.item } }, s.body]));
      const { body } = await this.ask(r.conf.url + '/_bulk', { method: 'POST', headers: { ...this.auth(r), 'Content-Type': 'application/x-ndjson' }, body: lines.map((l) => JSON.stringify(l) + '\n').join('') }, r.name);
      if (!Array.isArray(body?.items)) throw new LinkError(`${r.name} sent something unreadable.`);
      // it answers 200 even when some were refused
      body.items.forEach((x: any, n: number) => { const a = x.index ?? x.delete ?? {}; if (!(a.status >= 200 && a.status < 300) && !(x.delete && a.status === 404)) bad.set(n, String(a.error?.reason ?? a.status)); });
    } else if (r.kind === 'sentinel') {
      const { body } = await this.ask(`https://api.ti.sentinel.azure.com/workspaces/${encodeURIComponent(r.conf.workspace)}/threat-intelligence-stix-objects:upload?api-version=2024-02-01-preview`, { method: 'POST', headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' }, body: JSON.stringify({ sourcesystem: 'Gnosis', stixobjects: some.map((s) => s.body) }) }, r.name);
      for (const e of Array.isArray(body?.errors) ? body.errors : []) if (Number.isInteger(e?.recordIndex)) bad.set(e.recordIndex, String([e.validationErrorMessages ?? e.errorMessages ?? 'refused'].flat()[0]));
    } else {
      const { body } = await this.ask(r.conf.url + '/objects/', { method: 'POST', headers: { ...this.auth(r), Accept: TAXII, 'Content-Type': TAXII }, body: JSON.stringify({ objects: some.map((s) => s.body) }) }, r.name);
      for (const f of Array.isArray(body?.failures) ? body.failures : []) { const n = some.findIndex((s) => s.body.id === f?.id); if (n >= 0) bad.set(n, String(f.message ?? 'refused')); }
    }
    return bad;
  }

  /** One thing at a time for each connector, so nothing is sent twice. */
  private once<T>(id: string, fn: () => Promise<T>): Promise<T> {
    const p = (this.busy.get(id) ?? Promise.resolve()).catch(() => {}).then(fn);
    this.busy.set(id, p);
    p.catch(() => {}).finally(() => { if (this.busy.get(id) === p) this.busy.delete(id); });
    return p;
  }
  async readNow(id: string): Promise<void> {
    await this.once(id, async () => {
      const r = this.get(id);
      if (r?.kind !== 'taxii-in') return;
      let note = '', failed = 0;
      try { note = await this.pull(r); } catch (e) { failed = 1; note = this.reason(e); }
      this.db.prepare('UPDATE connector SET next = ?, last = ?, note = ?, failed = ? WHERE id = ?').run(Date.now() + HOUR, Date.now(), note, failed, id);
    });
  }
  async sendNow(id: string, collection: string): Promise<void> {
    await this.once(id, async () => {
      const r = this.get(id);
      if (!r || r.kind === 'taxii-in') return;
      let note = '', failed = 0;
      try { note = await this.push(r, collection); } catch (e) { failed = 1; note = this.reason(e); }
      this.db.prepare('INSERT INTO outlet (connector, collection, auto, at, note, failed, next) VALUES (?, ?, 0, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET at = CASE WHEN excluded.failed THEN at ELSE excluded.at END, note = excluded.note, failed = excluded.failed, next = excluded.next').run(id, collection, failed ? null : Date.now(), note, failed, failed ? Date.now() + HOUR : 0);
      // nothing is left there, and nothing here to keep in step
      if (!failed) this.db.prepare('DELETE FROM outlet WHERE connector = ? AND collection = ? AND NOT EXISTS (SELECT 1 FROM collection WHERE id = ?)').run(id, collection, collection);
    });
  }
  private reason(e: unknown): string { if (e instanceof LinkError) return e.message; console.error('Connector:', e); return 'Something went wrong here. The server log has the details.'; }
  /** Every few minutes: feeds that are due, and collections that are kept in step or were deleted. */
  async due(): Promise<void> {
    const now = Date.now();
    const jobs = [...(this.db.prepare("SELECT id FROM connector WHERE kind = 'taxii-in' AND next <= ?").all(now) as any[]).map((k) => this.readNow(k.id)),
      ...(this.db.prepare('SELECT connector, collection FROM outlet o WHERE next <= ? AND (auto = 1 OR NOT EXISTS (SELECT 1 FROM collection WHERE id = o.collection))').all(now) as any[]).map((o) => this.sendNow(o.connector, o.collection))];
    await Promise.all(jobs);
  }

  // ---- keys for tools that write here
  tokens(who: string): TokenRow[] {
    return (this.db.prepare('SELECT t.id, t.name, t.look, t.at, t.used, t.collection, t.person, c.name AS cname FROM ingest_key t JOIN collection c ON c.id = t.collection ORDER BY t.at DESC').all() as any[]).map((t) => ({ id: t.id, name: t.name, look: !!t.look, at: t.at, used: t.used, stopped: !this.may(t.person, t.collection), into: this.store.access(t.collection, who) ? t.cname : 'A collection you cannot open' }));
  }
  addToken(who: string, name: string, collection: string, look: boolean): string {
    const token = 'gn_' + randomBytes(32).toString('base64url');
    this.db.prepare('INSERT INTO ingest_key (id, hash, name, collection, look, person, at) VALUES (?, ?, ?, ?, ?, ?, ?)').run(crypto.randomUUID(), hash(token), name, collection, +look, who, Date.now());
    return token;
  }
  dropToken(id: string) { this.db.prepare('DELETE FROM ingest_key WHERE id = ?').run(id); }
  bearer(header: string | undefined): { id: string; name: string; collection: string; look: boolean; owner: string } | null {
    const t = /^Bearer (gn_[\w-]{43})$/.exec(header ?? '')?.[1];
    const k = t && this.db.prepare('SELECT t.id, t.name, t.collection, t.look, t.person, c.person AS owner FROM ingest_key t JOIN collection c ON c.id = t.collection WHERE t.hash = ?').get(hash(t)) as any;
    if (!k || !this.may(k.person, k.collection)) return null;
    this.db.prepare('UPDATE ingest_key SET used = ? WHERE id = ?').run(Date.now(), k.id);
    return { ...k, look: !!k.look };
  }
}

/** Every plain value in an alert, with the names above it. Goes as deep as the alert does. */
function* leaves(b: unknown): Generator<[string, unknown]> {
  const todo: [string, unknown][] = [['', b]];
  for (let at = 0; at < todo.length; at++) {
    const [name, v] = todo[at];
    if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) todo.push([Array.isArray(v) ? name : k, x]);
    else yield [name, v];
  }
}
/** The strictest label anywhere in an alert, whether in a field of its own, a tag or the text. */
function labelIn(b: unknown): Tlp | null {
  let out: Tlp | null = null;
  for (const [name, v] of leaves(b)) {
    if (typeof v === 'string') out = stricter(findLabel(v), out);
    if (/tlp|traffic.?light/i.test(name) || (typeof v === 'string' && /marking|classification|sensitivity|sharing/i.test(name))) out = stricter(tlpOf(v), out);
  }
  return out;
}
/** What a tool sent: a STIX bundle, a list, or any other alert, which is searched like a report. */
export function incoming(b: any, hold: string[]): { items: Listed[]; tlp: Tlp | null; left: number } {
  const said = labelIn(Array.isArray(b.objects) ? { ...b, objects: null } : b);
  if (b.tlp !== undefined && b.tlp !== null && b.tlp !== '' && !tlpOf(b.tlp)) throw new LinkError('The sharing label is not one Gnosis knows. Use TLP:RED, TLP:AMBER+STRICT, TLP:AMBER, TLP:GREEN or TLP:CLEAR.');
  if (Array.isArray(b.objects)) { const s = readStix(b, { hold }); return { items: s.items, tlp: stricter(s.tlp, said), left: s.left.held + s.left.unknown + s.left.complex + s.left.expired }; }
  const about = typeof b.title === 'string' ? b.title.replace(/\s+/g, ' ').trim().slice(0, 200) : '';
  let values: string[];
  if (Array.isArray(b.indicators)) values = b.indicators.map((x: any) => (typeof x === 'string' ? x : typeof x?.value === 'string' ? x.value : ''));
  else {
    const all = [...leaves(b)].flatMap(([, v]) => (typeof v === 'string' ? [v] : []));
    // each field by itself, so that how one is written says nothing about the others
    values = all.flatMap((t) => pull(t, { hold, blocked: () => '' }).filter((f) => !f.out).map((f) => f.value));
  }
  const items = new Map<string, Listed>();
  let left = 0;
  for (const v of values) { const x = one(v, { hold, blocked: () => '' }); if (x && x !== 'held') items.set(x.type + ' ' + x.value, { ...x, about }); else left++; }
  return { items: [...items.values()], tlp: said, left };
}

const ecsType = (x: ExportRow): Record<string, unknown> | null => {
  const file = (k: string) => ({ type: 'file', file: { hash: { [k]: x.value.replace(/^\w+:/, '') } } });
  switch (x.type) {
    case 'IPv4': return { type: 'ipv4-addr', ip: x.value };
    case 'IPv6': return { type: 'ipv6-addr', ip: x.value };
    case 'Domain': return { type: 'domain-name', url: { domain: x.value } };
    case 'URL': return { type: 'url', url: { full: x.value, original: x.value } };
    case 'MD5': return file('md5');
    case 'SHA-1': return file('sha1');
    case 'SHA-256': return file('sha256');
    default: return null;
  }
};
function body(r: Row, x: ExportRow, stix: any, c: { name: string; tlp: Tlp | null }, now: number): any {
  if (r.kind === 'splunk') return { time: Math.floor(now / 1000), host: hostname(), source: 'gnosis', sourcetype: 'gnosis:indicator', ...(r.conf.index ? { index: r.conf.index } : {}), event: { action: 'listed', id: x.id, indicator: x.value, type: x.type, verdict: x.verdict, why: x.why, flagged_by: x.flagged, team_verdict: x.team?.verdict ?? '', tlp: c.tlp ?? '', collection: c.name, checked: new Date(x.checked).toISOString() } };
  if (r.kind === 'elastic') return {
    '@timestamp': new Date(now).toISOString(), event: { kind: 'enrichment', category: ['threat'], type: ['indicator'], module: 'gnosis' },
    threat: { indicator: { ...ecsType(x), description: x.why, provider: 'Gnosis', confidence: x.team || x.verdict === 'Malicious' ? 'High' : 'Medium', first_seen: new Date(x.saved).toISOString(), modified_at: new Date(now).toISOString(), scanner_stats: x.flagged, ...(c.tlp ? { marking: { tlp: c.tlp.slice(4), tlp_version: '2.0' } } : {}) } },
    tags: ['gnosis', x.team ? 'team-confirmed' : x.verdict.toLowerCase()],
  };
  return stix;
}
/** Only what it takes to find the earlier one again. Whatever was said about it is not said twice. */
function withdraw(r: Row, was: any, now: number): any {
  if (r.kind === 'splunk') return { time: Math.floor(now / 1000), host: was.host, source: was.source, sourcetype: was.sourcetype, ...(was.index ? { index: was.index } : {}), event: { action: 'withdrawn', id: was.event.id } };
  if (r.kind === 'elastic') return {};
  // STIX has no withdrawal without a pattern
  const { type, spec_version, id, created, pattern, pattern_type, valid_from, name, object_marking_refs } = was;
  return { type, spec_version, id, created, modified: new Date(now).toISOString(), ...(type === 'vulnerability' ? { name } : { pattern, pattern_type, valid_from }), ...(object_marking_refs ? { object_marking_refs } : {}), revoked: true };
}
