import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createReadStream, statSync } from 'node:fs';
import { extname, join, normalize, sep } from 'node:path';
import { KEYS } from '../core/sources/index.ts';
import { ROLES, type Me, type Role, type SessionView, type TeamView } from '../core/api.ts';
import type { KeyId } from '../core/types.ts';
import { ALONE, Bad, refuse, routes, words } from './routes.ts';
import type { Store } from './store.ts';
import { Busy, passwordProblem, People } from './people.ts';
import { clientOf, Tries } from './limit.ts';
import { issuerProblem, Oidc, SsoError, type Flow } from './oidc.ts';
import type { Runner } from './runner.ts';
import { Safe } from './safe.ts';
import { Watcher } from './watch.ts';
import { Connect, incoming, LinkError } from './connect.ts';

const MAX_BODY = 1_000_000;
const MIME: Record<string, string> = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.woff': 'font/woff' };
const SAFE = {
  'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cross-Origin-Opener-Policy': 'same-origin',
};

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
const email = (v: unknown) => { const e = words(v, 200).toLowerCase(); return /^[^\s@]+@[^\s@]+$/.test(e) ? e : refuse('Enter an email address, such as sam@example.com.'); };
const strong = (v: unknown, p: { name: string; email: string }): string => { const why = passwordProblem(v, p); return why ? refuse(why) : v as string; };
export function createApp(store: Store, runner: Runner, opts: { web?: string; hosts?: string[]; url?: string; people?: People; safe?: Safe; watcher?: Watcher; connect?: Connect; http?: typeof fetch; /** Trusted web servers in front of this one. */ proxies?: number } = {}) {
  const home = opts.url ? new URL(opts.url) : null;
  const hosts = new Set(['localhost', '127.0.0.1', '[::1]', ...(home ? [home.hostname] : []), ...(opts.hosts ?? [])]);
  const https = home?.protocol === 'https:';
  const people = opts.people ?? new People(store);
  const safe = opts.safe ?? new Safe(store);
  const watcher = opts.watcher ?? new Watcher(store, opts.http);
  const connect = opts.connect ?? new Connect(store, opts.http, (id) => { const p = people.on() ? people.get(id) : ALONE; return !!p && p.role !== 'Viewer'; });
  const book = routes(store, runner, safe, watcher, { on: () => people.on(), get: (id) => people.get(id), log: (who, what) => people.log(who, what), cap: () => people.settings().cap }, connect);
  const oidc = new Oidc(opts.http);
  // the browser sends a __Host- cookie only over https and only to this exact address
  const COOKIE = https ? '__Host-gnosis' : 'gnosis';
  const FLOW = COOKIE + '-flow';
  const cookie = (name: string, value: string, age: number, same = 'Strict') => `${name}=${value}; Path=/; HttpOnly; SameSite=${same}; Max-Age=${age}${https ? '; Secure' : ''}`;
  const read = (req: IncomingMessage, name: string) => (req.headers.cookie ?? '').split(/;\s*/).find((c) => c.startsWith(name + '='))?.slice(name.length + 1);
  const base = (req: IncomingMessage) => home?.origin ?? 'http://' + req.headers.host;
  const signIn = (res: ServerResponse, me: Me) => { res.appendHeader('Set-Cookie', cookie(COOKIE, people.open(me.id), 30 * 86400)); };
  const provider = () => { const s = people.settings(); return s.issuer && s.clientId ? { issuer: s.issuer, clientId: s.clientId, secret: people.secret() } : null; };

  // wrong passwords: five for one account and thirty from one address, then a wait. The rest keeps a flood from using up the memory
  const wrong = new Tries(5, 15 * 60_000);
  const from = new Tries(30, 15 * 60_000);
  const all = new Tries(120, 60_000);
  const atOnce = new Map<string, number>();
  /** Runs something that hashes a password, and says so when there is too much of it. */
  async function hashing<T>(req: IncomingMessage, fn: () => Promise<T>): Promise<T> {
    const ip = clientOf(req, opts.proxies ?? 0);
    const n = atOnce.get(ip) ?? 0;
    if (n >= 4 || !all.take('')) throw new Busy();
    atOnce.set(ip, n + 1);
    try { return await fn(); } finally { const left = atOnce.get(ip)! - 1; if (left) atOnce.set(ip, left); else atOnce.delete(ip); }
  }
  /** Checks a password. `key` is the account it is for. */
  async function check(req: IncomingMessage, key: string, mail: string, password: string): Promise<Me | null> {
    const ip = clientOf(req, opts.proxies ?? 0);
    const wait = () => { throw new Bad(429, 'Too many tries. Wait 15 minutes, then try again.'); };
    if (!from.take(ip)) wait();
    if (!wrong.take(key)) { from.undo(ip); wait(); }
    try {
      const found = await hashing(req, () => people.check(mail, password));
      if (found) { from.undo(ip); wrong.clear(key); }
      return found;
    } catch (e) { from.undo(ip); wrong.undo(key); throw e; }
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
      const made = await hashing(req, () => people.first(p.name, p.email, strong(b.password, p))) ?? refuse('The first account already exists. Sign in instead.');
      signIn(res, made);
      return {};
    }
    if (act === 'in') {
      if (typeof b.email !== 'string' || typeof b.password !== 'string' || !b.email.trim() || !b.password || b.password.length > 256) refuse('Enter your email and password.');
      const mail = b.email.trim().toLowerCase().slice(0, 200);
      const found = await check(req, mail, mail, b.password);
      if (!found) throw new Bad(400, 'That email and password do not match an account.');
      if (set.only && people.emergency() !== found.id) throw new Bad(400, 'Passwords are turned off. Use company sign-in.');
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
      const joined = await hashing(req, () => people.join(b.token, name, { password: strong(b.password, { name, email: invite.email }) }));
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
      if (me.password && (typeof b.old !== 'string' || !await check(req, 'change ' + me.id, me.email, b.old.slice(0, 256)))) refuse('Your current password is not right.');
      await hashing(req, () => people.setPassword(me.id, strong(b.password, me)));
      people.closeAll(me.id, read(req, COOKIE));
      people.log(me.id, 'Changed their password');
      return {};
    }
    return fail();
  }

  const guesses = new Tries(30, 15 * 60_000);
  const sends = new Tries(60, 60_000);
  /** For other tools, which have a key and no account. */
  async function receive(req: IncomingMessage, res: ServerResponse): Promise<unknown> {
    if (req.method !== 'POST') return fail();
    const ip = clientOf(req, opts.proxies ?? 0);
    const slow = (s: string) => { res.setHeader('Retry-After', s); throw new Bad(429, 'Too many requests. Wait, then try again.'); };
    if (!guesses.take(ip)) slow('900');
    const key = connect.bearer(req.headers.authorization);
    if (!key) throw new Bad(401, 'This needs a key from the Integrations page, as Authorization: Bearer.');
    guesses.undo(ip);
    if (!sends.take(key.id)) slow('60');
    const b = await readBody(req);
    // it may have been removed while the request came in
    if (!connect.bearer(req.headers.authorization)) throw new Bad(401, 'This key no longer works.');
    try { return book.ingest(key, incoming(b, store.hold().map((h) => h.value))); } catch (e) { if (e instanceof LinkError) refuse(e.message); throw e; }
  }

  /** Counts what would use a shared key, and refuses before anything is sent if a member has too few left. */
  async function api(req: IncomingMessage, res: ServerResponse, url: URL): Promise<unknown> {
    const [, , what, id, act, sub, more] = url.pathname.split('/').map(decodeURIComponent);
    const m = req.method;
    if (what === 'ingest' && !id) return receive(req, res);
    const found = people.on() ? people.who(read(req, COOKIE)) : ALONE;
    if (what === 'session') return session(req, res, id, people.on() ? found : null);
    if (!found) throw new Bad(401, 'Sign in to continue.');
    const me = found;
    // checked here for every request, not only by hiding buttons
    const atLeast = (role: Role) => { if (ROLES.indexOf(me.role) > ROLES.indexOf(role)) throw new Bad(403, role === 'Admin' ? 'Only an admin can do this.' : 'Viewers can only read. Ask an admin to make you a member.'); };
    if (what === 'account') return account(req, me, id);
    if (what === 'team-names' && m === 'GET') { atLeast('Member'); return people.on() ? people.list().filter((p) => p.id !== me.id).map((p) => ({ id: p.id, name: p.name, role: p.role })) : []; }
    if (what === 'people') { atLeast('Admin'); return manage(req, me, id, act, sub); }
    return book.handle(me, m ?? 'GET', [what, id, act, sub, more], url.searchParams, () => readBody(req));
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

  let warned = !!opts.proxies;
  const server = createServer(async (req, res) => {
    if (!warned && req.headers['x-forwarded-for']) { warned = true; console.warn('Gnosis seems to be behind another web server. Set GNOSIS_PROXIES, or wrong passwords from one person can lock everyone out for a while.'); }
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
      if (e instanceof Busy) { res.setHeader('Retry-After', '5'); return send(503, { error: 'Too many people are signing in right now. Wait a few seconds, then try again.' }); }
      if (e instanceof Bad) return send(e.status, { error: e.message });
      if (e instanceof URIError || e instanceof TypeError && (e as any).code === 'ERR_INVALID_URL') return send(400, { error: 'Bad address' });
      console.error(e);
      send(500, { error: 'Something went wrong on the server. Its log has the details.' });
    }
  });
  return Object.assign(server, { due: () => { book.due(); connect.due().catch((e) => console.error('Connectors:', e)); } });
}
