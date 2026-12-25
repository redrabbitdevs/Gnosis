import { createHash, randomBytes, randomUUID, scrypt, timingSafeEqual } from 'node:crypto';
import type { Activity, Invite, Me, Person, Role, TeamSettings } from '../core/api.ts';
import type { Store } from './store.ts';

export const ROLES: Role[] = ['Admin', 'Member', 'Viewer'];
const DAY = 86400_000;
const IDLE = 7 * DAY;
const LONGEST = 30 * DAY;
const INVITE = 7 * DAY;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS person (id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, role TEXT NOT NULL, pass TEXT, sso TEXT, at INTEGER NOT NULL, removed INTEGER);
CREATE UNIQUE INDEX IF NOT EXISTS person_email ON person (email) WHERE removed IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS person_sso ON person (sso) WHERE removed IS NULL AND sso IS NOT NULL;
CREATE TABLE IF NOT EXISTS session (hash TEXT PRIMARY KEY, person TEXT NOT NULL REFERENCES person(id) ON DELETE CASCADE, at INTEGER NOT NULL, seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS invite (id TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, email TEXT NOT NULL, role TEXT NOT NULL, person TEXT REFERENCES person(id) ON DELETE CASCADE, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS setting (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS activity (id INTEGER PRIMARY KEY, at INTEGER NOT NULL, person TEXT NOT NULL, what TEXT NOT NULL);
`;

/** Until someone creates the first account there is one person, who may do everything. */
export const ALONE: Me = { id: 'me', name: '', email: '', role: 'Admin', password: false, sso: false };

const hash = (token: string) => createHash('sha256').update(token).digest('hex');
const token = () => randomBytes(32).toString('base64url');

// OWASP's settings for scrypt. Each one takes 128 MB, so only two run at a time
const COST = { N: 2 ** 17, r: 8, p: 1, maxmem: 200 * 1024 * 1024 };
let running = 0;
const queue: (() => void)[] = [];
async function derive(password: string, salt: Buffer): Promise<Buffer> {
  if (running >= 2) await new Promise<void>((ok) => queue.push(ok)); else running++;
  try {
    return await new Promise((ok, no) => scrypt(password.normalize('NFKC'), salt, 32, COST, (e, k) => (e ? no(e) : ok(k))));
  } finally { const next = queue.shift(); if (next) next(); else running--; }
}
async function seal(password: string): Promise<string> {
  const salt = randomBytes(16);
  return `scrypt$17$8$1$${salt.toString('base64')}$${(await derive(password, salt)).toString('base64')}`;
}
async function matches(password: string, stored: string | null | undefined): Promise<boolean> {
  const [, , , , salt, want] = (stored ?? `x$x$x$x$${randomBytes(16).toString('base64')}$${randomBytes(32).toString('base64')}`).split('$');
  // takes as long for an unknown account, so timing does not tell who has one
  return timingSafeEqual(await derive(password, Buffer.from(salt, 'base64')), Buffer.from(want, 'base64')) && !!stored;
}

export function passwordProblem(p: unknown, person: { name: string; email: string }): string {
  if (typeof p !== 'string' || [...p].length < 15) return 'The password needs at least 15 characters.';
  if (p.length > 256) return 'The password can have up to 256 characters.';
  if (new Set(p.toLowerCase()).size < 5 || [person.email, person.name].includes(p.toLowerCase())) return 'That password is too easy to guess. A few unrelated words work well.';
  return '';
}

export class People {
  private store: Store;
  constructor(store: Store) { this.store = store; store.db.exec(SCHEMA); store.names = () => this.names(); }
  private get db() { return this.store.db; }

  /** Sign-in is needed once anybody has an account. */
  on(): boolean { return !!this.db.prepare('SELECT 1 FROM person LIMIT 1').get(); }
  private me(r: any): Me { return { id: r.id, name: r.name, email: r.email, role: r.role, password: !!r.pass, sso: !!r.sso }; }
  get(id: string): Me | null { const r = this.db.prepare('SELECT * FROM person WHERE id = ? AND removed IS NULL').get(id); return r ? this.me(r) : null; }
  byEmail(email: string): Me | null { const r = this.db.prepare('SELECT * FROM person WHERE email = ? AND removed IS NULL').get(email); return r ? this.me(r) : null; }
  bySso(sso: string): Me | null { const r = this.db.prepare('SELECT * FROM person WHERE sso = ? AND removed IS NULL').get(sso); return r ? this.me(r) : null; }
  /** Names stay readable after someone is removed. */
  private cached: Map<string, string> | null = null;
  names(): Map<string, string> { return this.cached ??= new Map((this.db.prepare('SELECT id, name FROM person').all() as any[]).map((r) => [r.id, r.name])); }

  // ---- accounts
  async first(name: string, email: string, password: string): Promise<Me | null> {
    const pass = await seal(password);
    return this.store.tx(() => {
      if (this.on()) return null;
      // takes over everything saved before there were accounts
      this.db.prepare("INSERT INTO person VALUES ('me', ?, ?, 'Admin', ?, NULL, ?, NULL)").run(name, email, pass, Date.now());
      this.cached = null;
      this.log('me', 'Turned on sign-in');
      return this.get('me');
    });
  }
  async check(email: string, password: string): Promise<Me | null> {
    const r = this.db.prepare('SELECT * FROM person WHERE email = ? AND removed IS NULL').get(email) as any;
    return await matches(password, r?.pass) ? this.get(r.id) : null;
  }
  async setPassword(id: string, password: string) {
    this.db.prepare('UPDATE person SET pass = ? WHERE id = ?').run(await seal(password), id);
  }
  rename(id: string, name: string) { this.cached = null; this.db.prepare('UPDATE person SET name = ? WHERE id = ?').run(name, id); }
  link(id: string, sso: string) { this.db.prepare('UPDATE person SET sso = ? WHERE id = ?').run(sso, id); }

  // ---- sessions: only a hash is stored, so a copy of the database cannot be used to sign in
  open(person: string): string {
    const t = token();
    this.db.prepare('INSERT INTO session VALUES (?, ?, ?, ?)').run(hash(t), person, Date.now(), Date.now());
    return t;
  }
  who(t: string | undefined): Me | null {
    if (!t) return null;
    const now = Date.now();
    const s = this.db.prepare('SELECT person, at, seen FROM session WHERE hash = ?').get(hash(t)) as any;
    if (!s || s.seen < now - IDLE || s.at < now - LONGEST) return null;
    if (s.seen < now - 60_000) this.db.prepare('UPDATE session SET seen = ? WHERE hash = ?').run(now, hash(t));
    return this.get(s.person);
  }
  close(t: string) { this.db.prepare('DELETE FROM session WHERE hash = ?').run(hash(t)); }
  closeAll(person: string, except = '') { this.db.prepare('DELETE FROM session WHERE person = ? AND hash <> ?').run(person, except && hash(except)); }

  // ---- invites and new sign-in links: each works once, for 7 days
  invite(email: string, role: Role, person: string | null = null): string {
    const t = token();
    this.db.prepare('DELETE FROM invite WHERE email = ?').run(email);
    this.db.prepare('INSERT INTO invite VALUES (?, ?, ?, ?, ?, ?)').run(randomUUID(), hash(t), email, role, person, Date.now());
    return t;
  }
  invited(t: string): { id: string; email: string; role: Role; person: string | null } | null {
    return this.db.prepare('SELECT id, email, role, person FROM invite WHERE hash = ? AND at > ?').get(hash(t), Date.now() - INVITE) as any ?? null;
  }
  dropInvite(id: string) { this.db.prepare('DELETE FROM invite WHERE id = ?').run(id); }
  /** Uses up a link, with a password or a company account. */
  async join(t: string, name: string, way: { password: string } | { sso: string }): Promise<Me | null> {
    const pass = 'password' in way ? await seal(way.password) : null;
    const sso = 'sso' in way ? way.sso : null;
    return this.store.tx(() => {
      const i = this.invited(t);
      if (!i) return null;
      this.dropInvite(i.id);
      if (i.person) {
        // a new link replaces how someone signs in, in case the old way was lost or stolen
        this.db.prepare('UPDATE person SET pass = ?, sso = coalesce(?, sso) WHERE id = ?').run(pass, sso, i.person);
        this.closeAll(i.person);
        this.log(i.person, 'Used a new sign-in link');
        return this.get(i.person);
      }
      const id = randomUUID();
      this.db.prepare('INSERT INTO person VALUES (?, ?, ?, ?, ?, ?, ?, NULL)').run(id, name || i.email.split('@')[0], i.email, i.role, pass, sso, Date.now());
      this.cached = null;
      this.log(id, `Joined as ${i.role}`);
      return this.get(id);
    });
  }

  // ---- the team
  list(): Person[] {
    const used = new Map(this.store.lookupsToday().map((u) => [u.person, u.n]));
    return (this.db.prepare('SELECT * FROM person WHERE removed IS NULL ORDER BY at').all() as any[]).map((r) => ({ ...this.me(r), used: used.get(r.id) ?? 0 }));
  }
  invites(): Invite[] { return this.db.prepare('SELECT id, email, role, at, person IS NOT NULL AS again FROM invite WHERE at > ? ORDER BY at DESC').all(Date.now() - INVITE).map((r: any) => ({ ...r, again: !!r.again })); }
  lastAdmin(id: string): boolean {
    return this.get(id)?.role === 'Admin' && (this.db.prepare("SELECT count(*) AS n FROM person WHERE role = 'Admin' AND removed IS NULL").get() as any).n === 1;
  }
  setRole(id: string, role: Role) { this.db.prepare('UPDATE person SET role = ? WHERE id = ?').run(role, id); }
  /** Their name stays on what they did. Their own keys go, and their collections move to whoever removed them. */
  remove(id: string, to: string) {
    this.store.tx(() => {
      this.db.prepare('UPDATE person SET removed = ?, pass = NULL, sso = NULL WHERE id = ?').run(Date.now(), id);
      this.closeAll(id);
      this.db.prepare('DELETE FROM invite WHERE person = ?').run(id);
      this.store.handOver(id, to);
    });
  }

  // ---- settings
  private setting(name: string): string { return (this.db.prepare('SELECT value FROM setting WHERE name = ?').get(name) as any)?.value ?? ''; }
  set(name: string, value: string) { this.db.prepare('INSERT INTO setting VALUES (?, ?) ON CONFLICT DO UPDATE SET value = excluded.value').run(name, value); }
  settings(): TeamSettings {
    return { cap: Number(this.setting('cap')) || 150, issuer: this.setting('issuer'), clientId: this.setting('clientId'), hasSecret: !!this.setting('clientSecret'), only: !!this.setting('only') };
  }
  /** The one admin who can still use a password while passwords are off. */
  emergency(): string { return this.setting('only'); }
  setSecret(v: string) { this.set('clientSecret', v ? this.store.lock(v, 'clientSecret').toString('base64') : ''); }
  secret(): string { const v = this.setting('clientSecret'); return v ? this.store.unlock(Buffer.from(v, 'base64'), 'clientSecret') : ''; }

  // ---- what happened. Never holds keys, passwords or indicators
  log(person: string, what: string) { if (this.on()) this.db.prepare('INSERT INTO activity (at, person, what) VALUES (?, ?, ?)').run(Date.now(), person, what); }
  activity(limit = 200): Activity[] {
    return this.db.prepare('SELECT a.id, a.at, coalesce(p.name, ?) AS who, a.what FROM activity a LEFT JOIN person p ON p.id = a.person ORDER BY a.id DESC LIMIT ?').all('', limit) as any;
  }
  tidy() {
    const now = Date.now();
    this.db.prepare('DELETE FROM session WHERE seen < ? OR at < ?').run(now - IDLE, now - LONGEST);
    this.db.prepare('DELETE FROM invite WHERE at < ?').run(now - INVITE);
    this.db.prepare('DELETE FROM activity WHERE at < ?').run(now - 365 * DAY);
  }
}
