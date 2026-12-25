import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createReadStream, statSync } from 'node:fs';
import { extname, join, normalize, sep } from 'node:path';
import { holdEntry, parse, refang, shape, type Choices } from '../core/detect.ts';
import { blocked, isKeyId, judge, KEYS, sourceById, SOURCES } from '../core/sources/index.ts';
import { isTlp } from '../core/tlp.ts';
import { heldBy, hostOf } from '../core/net.ts';
import type { Config, HistoryRow, Link, LinksView, LookupView, Me, Role, Row, SessionView, TeamView } from '../core/api.ts';
import type { Answer, Ioc, IocType, KeyId, Verdict } from '../core/types.ts';
import { slim, type Owner, type Store } from './store.ts';
import { ALONE, passwordProblem, People, ROLES } from './people.ts';
import { issuerProblem, Oidc, SsoError, type Flow } from './oidc.ts';
import type { Runner } from './runner.ts';
import { Safe } from './safe.ts';
import { Watcher } from './watch.ts';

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

/** The sources one person can use, with their own keys and the shared ones. */
const have = (store: Store, who: string): KeyId[] => [...new Set(store.slots().filter((s) => s.owner === who || s.owner === 'shared').map((s) => s.id))];
/** What the answers mention besides the indicator itself. Private addresses and unreadable values are left out. */
function links(ioc: Ioc, replies: { source: string; answer: Answer | null }[]): Omit<Link, 'verdict' | 'held'>[] {
  const all = new Map<string, Omit<Link, 'verdict' | 'held'>>();
  const add = (value: string, how: string, by: string) => {
    const c = shape(value.trim());
    if (c.type === 'Unknown' || c.locked || c.value === ioc.value) return;
    const key = c.type + ' ' + c.value;
    const seen = all.get(key);
    if (!seen) all.set(key, { type: c.type, value: c.value, how, by: [by] });
    else if (!seen.by.includes(by)) seen.by.push(by);
  };
  if (ioc.type === 'URL') add(hostOf(ioc.value), 'Host of the link', 'Gnosis');
  for (const r of replies) for (const x of r.answer?.related ?? []) add(x.value, x.how, sourceById(r.source)?.name ?? r.source);
  return [...all.values()].slice(0, 200);
}
function linksOf(store: Store, id: string, pos: number, who: string): LinksView | null {
  const l = store.read(id);
  const item = l?.person === who ? l.items.find((i) => i.pos === pos) : null;
  if (!item) return null;
  const hold = store.hold().map((h) => h.value);
  return { ...item.ioc, links: links(item.ioc, item.replies.map((r) => ({ source: r.source, answer: r.stored?.answer ?? null }))).map((x) => {
    const e = store.earlier(x, Date.now() + 1, who, 1)[0];
    return { ...x, verdict: e ? judge(store.replies(e.lookup, e.pos)).verdict : null, held: !!heldBy(hold, x.value) };
  }) };
}
export function view(store: Store, id: string, who: string): LookupView | null {
  const l = store.read(id);
  if (!l || l.person !== who) return null;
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
      ...ioc, pos, verdict, why, top, flagged, answered, team, care: store.care(ioc), links: links(ioc, replies.map((r) => ({ source: r.source, answer: r.stored?.answer ?? null }))).length, savedIn: store.savedIn(ioc, who),
      replies: replies.map(({ source, reused, stored }) => {
        if (!stored) return { source, answer: null };
        return { source, answer: slim(stored.answer, { id: stored.id, at: stored.at, reused }) };
      }),
      seen: store.earlier(ioc, l.at, who).map((e) => ({ lookup: e.person === who ? e.lookup : '', by: store.names().get(e.person) ?? '', at: e.at, verdict: judge(store.replies(e.lookup, e.pos)).verdict })),
    };
  });
  return { id, at: l.at, tlp: l.tlp, now: Date.now(), waiting, total, rows };
}

function history(store: Store, text: string, who: string): HistoryRow[] {
  const q = refang(text.trim()).toLowerCase();
  return (q ? store.withText(who, q) : store.recent(who)).map((id) => {
    const l = store.read(id)!;
    const ruled = l.items.map((i) => ({ value: i.ioc.value, verdict: judge(i.replies.map((r) => ({ source: r.source, answer: r.stored?.answer ?? null }))).verdict }));
    const tally: Partial<Record<Verdict, number>> = {};
    for (const r of ruled) tally[r.verdict] = (tally[r.verdict] ?? 0) + 1;
    const hits = q ? ruled.filter((r) => r.value.toLowerCase().includes(q)).slice(0, 5) : [];
    return { id, at: l.at, count: l.items.length, first: hits[0]?.value ?? ruled[0]?.value ?? '', tally, hits };
  });
}

function config(store: Store, who: string): Config {
  const slots = store.slots();
  const slot = (id: KeyId, owner: Owner) => {
    const s = slots.find((x) => x.id === id && x.owner === owner);
    return s ? { last4: s.last4, perDay: s.perDay, used: s.used } : null;
  };
  return { keys: Object.fromEntries((Object.keys(KEYS) as KeyId[]).map((id) => [id, { shared: slot(id, 'shared'), mine: slot(id, who) }])) as Config['keys'], hold: store.hold() };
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
const LOST = 'This lookup does not exist, or it is someone else\u2019s. Lookups are deleted after 90 days.';
const email = (v: unknown) => { const e = words(v, 200).toLowerCase(); return /^[^\s@]+@[^\s@]+$/.test(e) ? e : refuse('Enter an email address, such as sam@example.com.'); };
const strong = (v: unknown, p: { name: string; email: string }): string => { const why = passwordProblem(v, p); return why ? refuse(why) : v as string; };
function refuse(message: string): never { throw new Bad(400, message); }

export function createApp(store: Store, runner: Runner, opts: { web?: string; hosts?: string[]; url?: string; people?: People; safe?: Safe; watcher?: Watcher; http?: typeof fetch } = {}) {
  const home = opts.url ? new URL(opts.url) : null;
  const hosts = new Set(['localhost', '127.0.0.1', '[::1]', ...(home ? [home.hostname] : []), ...(opts.hosts ?? [])]);
  const https = home?.protocol === 'https:';
  const people = opts.people ?? new People(store);
  const safe = opts.safe ?? new Safe(store);
  store.care = (ioc) => safe.check(ioc);
  const watcher = opts.watcher ?? new Watcher(store, opts.http);
  const oidc = new Oidc(opts.http);
  // the browser sends a __Host- cookie only over https and only to this exact address
  const COOKIE = https ? '__Host-gnosis' : 'gnosis';
  const FLOW = COOKIE + '-flow';
  const cookie = (name: string, value: string, age: number, same = 'Strict') => `${name}=${value}; Path=/; HttpOnly; SameSite=${same}; Max-Age=${age}${https ? '; Secure' : ''}`;
  const read = (req: IncomingMessage, name: string) => (req.headers.cookie ?? '').split(/;\s*/).find((c) => c.startsWith(name + '='))?.slice(name.length + 1);
  const base = (req: IncomingMessage) => home?.origin ?? 'http://' + req.headers.host;
  const signIn = (res: ServerResponse, me: Me) => { res.appendHeader('Set-Cookie', cookie(COOKIE, people.open(me.id), 30 * 86400)); };
  const provider = () => { const s = people.settings(); return s.issuer && s.clientId ? { issuer: s.issuer, clientId: s.clientId, secret: people.secret() } : null; };

  // five wrong passwords for one address, then a wait
  const wrong = new Map<string, { n: number; until: number }>();
  function slowDown(key: string) {
    const now = Date.now();
    for (const [k, w] of wrong) if (w.until < now) wrong.delete(k);
    if ((wrong.get(key)?.n ?? 0) >= 5) throw new Bad(429, 'Too many tries. Wait 15 minutes, then try again.');
    wrong.set(key, { n: (wrong.get(key)?.n ?? 0) + 1, until: now + 15 * 60_000 });
  }

  /** The only part that answers before someone has signed in. */
  async function session(req: IncomingMessage, res: ServerResponse, act: string | undefined, me: Me | null): Promise<unknown> {
    const m = req.method;
    const set = people.settings();
    if (!act && m === 'GET') return { on: people.on(), me, sso: !!provider(), passwords: !set.only } satisfies SessionView;
    if (m !== 'POST') return fail();
    const b = await readBody(req);
    if (act === 'first') {
      if (people.on()) throw new Bad(409, 'The first account already exists. Sign in instead.');
      const p = { name: words(b.name, 100) || refuse('Enter your name.'), email: email(b.email) };
      const made = await people.first(p.name, p.email, strong(b.password, p)) ?? refuse('The first account already exists. Sign in instead.');
      signIn(res, made);
      return {};
    }
    if (act === 'in') {
      if (typeof b.email !== 'string' || typeof b.password !== 'string' || !b.email.trim() || !b.password || b.password.length > 256) refuse('Enter your email and password.');
      const mail = b.email.trim().toLowerCase().slice(0, 200);
      slowDown(mail);
      const found = await people.check(mail, b.password);
      if (!found) throw new Bad(400, 'That email and password do not match an account.');
      if (set.only && people.emergency() !== found.id) throw new Bad(400, 'Passwords are turned off. Use company sign-in.');
      wrong.delete(mail);
      signIn(res, found);
      return {};
    }
    if (act === 'out') {
      const t = read(req, COOKIE);
      if (t) people.close(t);
      res.appendHeader('Set-Cookie', cookie(COOKIE, '', 0));
      return {};
    }
    const invite = typeof b.token === 'string' ? people.invited(b.token) : null;
    if (act === 'invite') return invite ? { email: invite.email, role: invite.role, again: !!invite.person } : fail('This link has been used or is more than 7 days old. Ask an admin for a new one.');
    if (act === 'join') {
      if (!invite) return fail('This link has been used or is more than 7 days old. Ask an admin for a new one.');
      if (set.only) refuse('Passwords are turned off. Use company sign-in.');
      const name = words(b.name, 100) || (invite.person ? '' : refuse('Enter your name.'));
      const joined = await people.join(b.token, name, { password: strong(b.password, { name, email: invite.email }) });
      if (!joined) return fail('This link has already been used.');
      signIn(res, joined);
      return {};
    }
    return fail();
  }

  /** Company sign-in. These are pages the browser visits, so problems are shown on the sign-in screen. */
  async function sso(req: IncomingMessage, res: ServerResponse, url: URL) {
    const go = (to: string) => { res.writeHead(302, { ...SAFE, Location: to, 'Cache-Control': 'no-store' }); res.end(); };
    const me = people.who(read(req, COOKIE));
    try {
      const p = provider();
      if (!p || req.method !== 'GET') return go('/');
      if (url.pathname === '/auth/start') {
        const flow: Flow = url.searchParams.has('join') ? { join: url.searchParams.get('join')! } : url.searchParams.has('link') && me ? { person: me.id } : {};
        const { url: to, state } = await oidc.start(p, base(req) + '/auth/back', flow);
        res.appendHeader('Set-Cookie', cookie(FLOW, state, 600, 'Lax'));
        return go(to);
      }
      res.appendHeader('Set-Cookie', cookie(FLOW, '', 0, 'Lax'));
      const who = await oidc.finish(p, url.searchParams, read(req, FLOW));
      const known = people.bySso(who.sso);
      if (who.person) {
        // the cookie is Strict, so it is not sent on the way back. The flow remembers who started it
        if (known && known.id !== who.person) throw new SsoError('That company account belongs to someone else here.');
        people.link(who.person, who.sso);
        people.log(who.person, 'Connected company sign-in');
        return go('/#/account');
      }
      if (who.join) {
        if (known && known.id !== people.invited(who.join)?.person) throw new SsoError('That company account belongs to someone else here.');
        const joined = await people.join(who.join, who.name, { sso: who.sso });
        if (!joined) throw new SsoError('This link has been used or is more than 7 days old. Ask an admin for a new one.');
        signIn(res, joined);
        return go('/');
      }
      if (!known) throw new SsoError('Your company account is not connected to Gnosis yet. Open your invite link, or ask an admin for a new one.');
      signIn(res, known);
      return go('/');
    } catch (e) {
      if (!(e instanceof SsoError)) console.error(e);
      return go('/#/sign-in/' + encodeURIComponent(e instanceof SsoError ? e.message : 'Company sign-in did not work. Try again.'));
    }
  }

  const team = (req: IncomingMessage): TeamView => ({ people: people.list(), invites: people.invites(), settings: people.settings(), activity: people.activity(), callback: base(req) + '/auth/back', secure: https || /^(localhost|127\.0\.0\.1|\[::1\])(:|$)/.test(req.headers.host ?? '') });
  async function manage(req: IncomingMessage, me: Me, id: string | undefined, act: string | undefined, sub: string | undefined): Promise<unknown> {
    const m = req.method;
    if (!people.on()) return fail();
    if (!id && m === 'GET') return team(req);
    if (id === 'invites' && !act && m === 'POST') {
      const b = await readBody(req);
      const mail = email(b.email);
      const role: Role = ROLES.includes(b.role) ? b.role : refuse('Choose a role.');
      if (people.byEmail(mail)) refuse(`${mail} is already in the team.`);
      const token = people.invite(mail, role);
      people.log(me.id, `Invited ${mail} as ${role}`);
      return { token };
    }
    if (id === 'invites' && act && m === 'DELETE') { people.dropInvite(act); return team(req); }
    if (id === 'settings' && m === 'PUT') {
      const b = await readBody(req);
      const old = people.settings();
      if (!Number.isInteger(b.cap) || b.cap < 1 || b.cap > 1_000_000) refuse('The daily number must be a whole number above 0.');
      const issuer = words(b.issuer, 500);
      const clientId = words(b.clientId, 500);
      if (issuer || clientId) {
        const why = issuerProblem(issuer) || (clientId ? '' : 'Enter the client ID your provider gave you.');
        if (why) refuse(why);
        if (issuer !== old.issuer) try { await oidc.discover(issuer); } catch (e) { throw e instanceof SsoError ? new Bad(400, e.message) : e; }
      }
      if (b.only === true && !issuer) refuse('Set up company sign-in before turning off passwords.');
      if (b.only === true && !me.password) refuse('Set a password for yourself first. You will be the emergency admin.');
      people.set('cap', String(b.cap)); people.set('issuer', issuer); people.set('clientId', clientId);
      if (typeof b.clientSecret === 'string' && b.clientSecret.trim()) people.setSecret(b.clientSecret.trim().slice(0, 500));
      else if (!issuer) people.setSecret('');
      if ((b.only === true) !== old.only) people.set('only', b.only === true ? me.id : '');
      people.log(me.id, 'Changed the team settings');
      return team(req);
    }
    const who = id === 'people' && act ? people.get(act) ?? fail('That person is no longer in the team.') : fail();
    if (sub === 'link' && m === 'POST') {
      await readBody(req);
      people.log(me.id, `Made a new sign-in link for ${who.name}`);
      return { token: people.invite(who.email, who.role, who.id) };
    }
    if (sub) return fail();
    const last = () => { if (people.lastAdmin(who.id)) refuse('There must be at least one admin. Make someone else an admin first.'); if (people.emergency() === who.id) refuse(`${who.name} is the emergency admin. Turn passwords back on first.`); };
    if (m === 'PUT') {
      const b = await readBody(req);
      const role: Role = ROLES.includes(b.role) ? b.role : refuse('Choose a role.');
      if (role !== who.role) { if (who.role === 'Admin') last(); people.setRole(who.id, role); people.log(me.id, `Changed ${who.name} from ${who.role} to ${role}`); }
      return team(req);
    }
    if (m === 'DELETE') {
      last();
      if (who.id === me.id) refuse('You cannot remove yourself. Ask another admin.');
      for (const l of new Set(store.waiting().filter((t) => t.person === who.id).map((t) => t.lookup))) runner.stop(l);
      people.remove(who.id, me.id);
      for (const k of Object.keys(KEYS) as KeyId[]) runner.keyChanged(k);
      people.log(me.id, `Removed ${who.name}`);
      return team(req);
    }
    return fail();
  }
  async function account(req: IncomingMessage, me: Me, act: string | undefined): Promise<unknown> {
    if (!people.on() || req.method !== 'PUT') return fail();
    const b = await readBody(req);
    if (act === 'name') { people.rename(me.id, words(b.name, 100) || refuse('Enter your name.')); return {}; }
    if (act === 'password') {
      if (people.settings().only && people.emergency() !== me.id) refuse('Passwords are turned off. Use company sign-in.');
      if (me.password) {
        slowDown('change ' + me.id);
        if (typeof b.old !== 'string' || !await people.check(me.email, b.old.slice(0, 256))) refuse('Your current password is not right.');
        wrong.delete('change ' + me.id);
      }
      await people.setPassword(me.id, strong(b.password, me));
      people.closeAll(me.id, read(req, COOKIE));
      people.log(me.id, 'Changed their password');
      return {};
    }
    return fail();
  }

  /** Counts what would use a shared key, and refuses before anything is sent if a member has too few left. */
  function charge(me: Me, asks: { type: IocType }[]) {
    if (!people.on() || !asks.length) return;
    const slots = store.slots();
    const own = new Set(slots.filter((s) => s.owner === me.id).map((s) => s.id));
    const shared = new Set(slots.filter((s) => s.owner === 'shared' && !own.has(s.id)).map((s) => s.id));
    const n = asks.filter((a) => SOURCES.some((s) => s.key && shared.has(s.key) && s.types.includes(a.type))).length;
    if (!n) return;
    if (me.role !== 'Admin') {
      const { cap } = people.settings();
      const left = Math.max(0, cap - (store.lookupsToday().find((u) => u.person === me.id)?.n ?? 0));
      if (n > left) throw new Bad(429, `This needs ${n} lookups with shared keys, and you have ${left} of ${cap} left today. Look up fewer, add your own key, or continue after 00:00 UTC.`);
    }
    store.countUse('lookup', me.id, n);
  }
  /** Asks again about a whole collection, with its rules and limits. Scheduled checks run as the collection's owner. */
  function checkAgain(me: Me, id: string, auto = false) {
    const c = store.collection(id, me.id) ?? fail(GONE);
    if (c.checking || !c.items.length) return;
    charge(me, c.items);
    runner.add(store.waiting(store.check(me.id, id, sources(me), auto)));
  }
  const due = () => watcher.run((id, owner) => checkAgain(people.on() ? people.get(owner) ?? fail(GONE) : ALONE, id, true));
  const sources = (me: Me) => { const keys = have(store, me.id); return (t: IocType) => SOURCES.filter((s) => s.types.includes(t) && (!s.key || s.optional || keys.includes(s.key))).map((s) => s.id); };

  async function api(req: IncomingMessage, res: ServerResponse, url: URL): Promise<unknown> {
    const [, , what, id, act, sub] = url.pathname.split('/').map(decodeURIComponent);
    const m = req.method;
    const found = people.on() ? people.who(read(req, COOKIE)) : ALONE;
    if (what === 'session') return session(req, res, id, people.on() ? found : null);
    if (!found) throw new Bad(401, 'Sign in to continue.');
    const me = found;
    // checked here for every request, not only by hiding buttons
    const atLeast = (role: Role) => { if (ROLES.indexOf(me.role) > ROLES.indexOf(role)) throw new Bad(403, role === 'Admin' ? 'Only an admin can do this.' : 'Viewers can only read. Ask an admin to make you a member.'); };
    if (what === 'account') return account(req, me, id);
    if (what === 'team-names' && m === 'GET') { atLeast('Member'); return people.on() ? people.list().filter((p) => p.id !== me.id).map((p) => ({ id: p.id, name: p.name, role: p.role })) : []; }
    if (what === 'people') { atLeast('Admin'); return manage(req, me, id, act, sub); }
    if (what === 'config' && m === 'GET') return config(store, me.id);
    if (what === 'alerts' && m === 'GET') return watcher.alerts(me.id);
    if (what === 'alerts' && id === 'read' && m === 'POST') { const b = await readBody(req); if (Number.isInteger(b.upto)) watcher.read(me.id, b.upto); return watcher.alerts(me.id); }
    if (what === 'safety') {
      if (m !== 'GET') {
        atLeast('Admin');
        const b = await readBody(req);
        if (id === 'list' && m === 'PUT' && typeof b.id === 'string') { safe.set(b.id, b.on === true); people.log(me.id, 'Changed the known-safe warnings'); }
        else if (id === 'messages' && m === 'PUT') {
          const hook = b.hook === undefined ? undefined : words(b.hook, 2000);
          if (hook && URL.parse(hook)?.protocol !== 'https:') refuse('The webhook address must start with https://.');
          watcher.configure(hook, b.quiet !== false);
          people.log(me.id, 'Changed where alerts are sent');
        } else if (id === 'test' && m === 'POST') { try { await watcher.send('Gnosis: this is a test. Alerts will look like this.'); } catch (e) { refuse((e as Error).message); } }
        else fail();
      }
      return { lists: safe.lists(), alerts: watcher.settings() };
    }
    if (m !== 'GET' && what !== 'collections') atLeast(what === 'keys' && act === 'shared' || what === 'hold' && m === 'DELETE' ? 'Admin' : 'Member');
    if (what === 'history' && m === 'GET') return history(store, url.searchParams.get('q') ?? '', me.id);
    if (what === 'related' && m === 'GET') return linksOf(store, id ?? '', Number(act), me.id) ?? fail(LOST);
    if (what === 'scanners' && m === 'GET') return store.scanners(Number(id), me.id) ?? fail();
    if (what === 'lookups' && !id && m === 'POST') {
      const b = await readBody(req);
      if (typeof b.text !== 'string') throw new Bad(400, 'Nothing to look up');
      // the preview is only a preview: what gets sent is worked out again here
      const choices: Choices = { flip: flags(b.flip), full: flags(b.full), read: flags(b.read) };
      const keys = have(store, me.id);
      const { asks } = parse(b.text, choices, { hold: store.hold().map((h) => h.value), blocked: (t) => blocked(t, keys) });
      if (!asks.length) throw new Bad(400, 'Nothing to look up');
      if (asks.length > MAX_ITEMS) throw new Bad(400, `Up to ${MAX_ITEMS} indicators at a time. This has ${asks.length}.`);
      const tlp = label(b.tlp);
      charge(me, asks);
      const lookup = store.create(me.id, asks, sources(me), { tlp });
      people.log(me.id, `Looked up ${asks.length} ${asks.length === 1 ? 'indicator' : 'indicators'}`);
      runner.add(store.waiting(lookup));
      return { id: lookup };
    }
    if (what === 'lookups' && id) {
      const l = store.read(id);
      // a check belongs to the collection, so anyone who can edit that may stop it
      const run = act === 'stop' ? store.checkOf(id) : null;
      if (!l || (l.person !== me.id && !(run && store.access(run, me.id) && store.access(run, me.id) !== 'view'))) return fail(LOST);
      if (!act && m === 'GET') return view(store, id, me.id) ?? fail(LOST);
      if (act === 'stop' && m === 'POST') { await readBody(req); runner.stop(id); return view(store, id, me.id) ?? {}; }
      if (act === 'again' && m === 'POST') {
        const b = await readBody(req);
        if (!Number.isInteger(b.pos) || (b.source !== undefined && typeof b.source !== 'string')) throw new Bad(400, 'Could not read that request');
        const item = l.items.find((i) => i.pos === b.pos);
        if (item) charge(me, [item.ioc]);
        if (!store.again(id, b.pos, b.source)) fail();
        // asking by hand gives a refused key another chance
        for (const k of have(store, me.id)) if (b.source === undefined || sourceById(b.source)?.key === k) runner.keyChanged(k);
        runner.add(store.waiting(id).filter((t) => t.pos === b.pos && (b.source === undefined || t.source === b.source)));
        return view(store, id, me.id);
      }
    }
    if (what === 'collections') return collections(req, me, id, act, sub, url);
    if (what === 'records' && id && m === 'GET') return store.recordScanners(Number(id), url.searchParams.get('source') ?? '', me.id) ?? fail();
    if (what === 'team' && m === 'PUT') {
      const b = await readBody(req);
      if (typeof b.type !== 'string' || typeof b.value !== 'string') throw new Bad(400, 'Could not read that request');
      const ioc = { type: b.type as IocType, value: b.value };
      if (b.verdict === null) store.setTeam(me.id, ioc, null, '');
      else {
        if (b.verdict !== 'Confirmed malicious' && b.verdict !== 'False positive') throw new Bad(400, 'Choose one of the two.');
        const why = words(b.why, 500);
        if (!why) throw new Bad(400, 'Add a reason, so others can trust it.');
        store.setTeam(me.id, ioc, b.verdict, why);
      }
      people.log(me.id, b.verdict === null ? 'Removed a team verdict' : `Set a team verdict: ${b.verdict}`);
      return { team: store.team(ioc) };
    }
    if (what === 'keys' && id && (act === 'shared' || act === 'mine')) {
      if (!isKeyId(id)) fail();
      const owner: Owner = act === 'shared' ? 'shared' : me.id;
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
      if (act === 'shared') people.log(me.id, `${m === 'DELETE' ? 'Removed' : 'Changed'} the shared ${KEYS[id as KeyId].name} key`);
      return config(store, me.id);
    }
    if (what === 'hold' && m === 'POST') {
      const b = await readBody(req);
      const value = typeof b.value === 'string' ? holdEntry(b.value) : null;
      if (!value) throw new Bad(400, 'Enter a domain, address, range or exact value.');
      store.addHold(value, typeof b.why === 'string' ? b.why.trim().slice(0, 200) : '');
      people.log(me.id, `Added ${value} to the never look up list`);
      return config(store, me.id);
    }
    if (what === 'hold' && m === 'DELETE') { store.dropHold(url.searchParams.get('value') ?? ''); people.log(me.id, `Took ${words(url.searchParams.get('value'), 200)} off the never look up list`); return config(store, me.id); }
    return fail();
  }
  async function collections(req: IncomingMessage, me: Me, id: string | undefined, act: string | undefined, item: string | undefined, url: URL): Promise<unknown> {
    const m = req.method;
    const cap = <T extends { access: string }>(c: T): T => (me.role === 'Viewer' ? { ...c, access: 'view' } : c);
    if (!id) {
      if (m === 'GET') return store.collections(refang((url.searchParams.get('q') ?? '').trim()).toLowerCase(), me.id).map((c) => ({ ...cap(c), every: watcher.get(c.id)?.days ?? 0 }));
      if (m !== 'POST') return fail();
      if (me.role === 'Viewer') throw new Bad(403, 'Viewers can only read. Ask an admin to make you a member.');
      const b = await readBody(req);
      return { id: store.addCollection(me.id, named(b.name), label(b.tlp)) };
    }
    const c = cap(store.collection(id, me.id) ?? fail(GONE));
    const now = () => ({ ...cap(store.collection(id, me.id)!), watch: watcher.get(id) });
    if (m !== 'GET' && c.access === 'view') throw new Bad(403, 'You can read this collection but not change it.');
    if (act === 'share' && m === 'PUT') {
      if (c.access !== 'owner') throw new Bad(403, 'Only its owner can share this collection.');
      if (!people.on()) return fail();
      const b = await readBody(req);
      const way = b.way === 'edit' || b.way === 'view' ? b.way : b.way === null ? null : refuse('Choose view or edit.');
      const who = b.person === '*' ? null : typeof b.person === 'string' && b.person !== me.id ? people.get(b.person) ?? fail('That person is no longer in the team.') : fail();
      if (!who && way && c.tlp === 'TLP:RED') refuse('TLP:RED is for named people only. Share it with each person instead.');
      store.share(id, who?.id ?? '*', way);
      people.log(me.id, way ? `Shared ${c.name} with ${who?.name ?? 'everyone'}, ${way === 'edit' ? 'can edit' : 'view only'}` : `Stopped sharing ${c.name} with ${who?.name ?? 'everyone'}`);
      return now();
    }
    if (!act) {
      if (m === 'PUT') { const b = await readBody(req); store.editCollection(id, named(b.name), label(b.tlp)); return now(); }
      if (m === 'DELETE') { if (c.access !== 'owner') throw new Bad(403, 'Only its owner can delete this collection.'); store.dropCollection(id); return {}; }
      return m === 'GET' ? now() : fail();
    }
    if (act === 'watch' && m === 'PUT') {
      // it runs with the owner's keys, so only the owner decides
      if (c.access !== 'owner') throw new Bad(403, 'Only its owner can change automatic rechecks.');
      const b = await readBody(req);
      if (![0, 1, 7].includes(b.days) || ![30, 90, 365].includes(b.keep) || !['verdict', 'count'].includes(b.alert)) refuse('Could not read that request');
      watcher.set(id, b.days, b.keep, b.alert);
      return now();
    }
    if (act === 'items' && !item && m === 'POST') {
      const b = await readBody(req);
      if (typeof b.lookup !== 'string' || (b.pos !== undefined && !(Array.isArray(b.pos) && b.pos.every(Number.isInteger)))) throw new Bad(400, 'Could not read that request');
      return store.save(me.id, id, b.lookup, b.pos, words(b.note, 5000)) ?? fail(LOST);
    }
    if (act === 'items' && item) {
      if (!c.items.some((i) => i.id === item)) fail();
      if (m === 'PUT') {
        const b = await readBody(req);
        const tags = Array.isArray(b.tags) ? [...new Set(b.tags.map((t: unknown) => words(t, 50)).filter(Boolean))].slice(0, 30) as string[] : [];
        store.editItem(item, words(b.note, 5000), tags);
      } else if (m === 'DELETE') store.dropItem(item);
      else fail();
      return now();
    }
    if (act === 'check' && m === 'POST') {
      await readBody(req);
      checkAgain(me, id);
      return now();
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

  const server = createServer(async (req, res) => {
    const send = (status: number, body: unknown) => { if (!res.headersSent) res.writeHead(status, { ...SAFE, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(body)); };
    try {
      // other websites must not be able to reach this through the browser
      const host = req.headers.host ?? '';
      if (!hosts.has(host.replace(/:\d+$/, '').toLowerCase())) throw new Bad(403, 'This address is not allowed. Add it to GNOSIS_HOSTS.');
      if (req.headers.origin && URL.parse(req.headers.origin)?.host !== host) throw new Bad(403, 'Requests from other sites are not allowed.');
      const site = req.headers['sec-fetch-site'];
      const url = new URL(req.url ?? '/', 'http://gnosis');
      if (url.pathname === '/auth/start' || url.pathname === '/auth/back') return await sso(req, res, url);
      if (!url.pathname.startsWith('/api/')) return file(req, res, url);
      if (site && site !== 'same-origin' && site !== 'none') throw new Bad(403, 'Requests from other sites are not allowed.');
      send(200, await api(req, res, url));
    } catch (e) {
      if (e instanceof Bad) return send(e.status, { error: e.message });
      if (e instanceof URIError || e instanceof TypeError && (e as any).code === 'ERR_INVALID_URL') return send(400, { error: 'Bad address' });
      console.error(e);
      send(500, { error: 'Something went wrong on the server. Its log has the details.' });
    }
  });
  return Object.assign(server, { due });
}
