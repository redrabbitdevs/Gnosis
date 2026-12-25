import { holdEntry, parse, refang, shape, type Choices } from '../core/detect.ts';
import { blocked, isKeyId, judge, KEYS, sourceById, SOURCES } from '../core/sources/index.ts';
import { isTlp, loosens } from '../core/tlp.ts';
import { covers, heldBy, hostOf } from '../core/net.ts';
import { ROLES, STATUSES, type Config, type HistoryRow, type Link, type LinksView, type LookupView, type Me, type Role, type Row } from '../core/api.ts';
import type { Answer, Ioc, IocType, KeyId, Verdict } from '../core/types.ts';
import { slim, type Owner, type Records as Store } from './records.ts';
import type { Runner } from './runner.ts';
import type { Safe } from './safe.ts';
import type { Watcher } from './watch.ts';
import { Cases } from './cases.ts';

// everything a signed-in person can ask for, whether it comes over http or from the same browser tab

const MAX_ITEMS = 1000;
export class Bad extends Error {
  status: number;
  constructor(status: number, message: string) { super(message); this.status = status; }
}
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
  return { ...item.ioc, tlp: l!.tlp, links: links(item.ioc, item.replies.map((r) => ({ source: r.source, answer: r.stored?.answer ?? null }))).map((x) => {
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

const flags = (v: unknown): Record<string, boolean> =>
  v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).filter(([, x]) => x === true)) : {};
const perDay = (v: unknown): number => {
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 1 || v > 10_000_000) throw new Bad(400, 'The daily limit must be a whole number above 0.');
  return v;
};

const GONE = 'This collection does not exist. It may have been deleted.';
export const words = (v: unknown, max: number) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
const named = (v: unknown) => words(v, 100) || refuse('Give the collection a name.');
const label = (v: unknown) => (v === null || v === undefined ? null : isTlp(v) ? v : refuse('That is not a sharing label.'));
const LOST = 'This lookup does not exist, or it is someone else\u2019s. Lookups are deleted after 90 days.';
export function refuse(message: string): never { throw new Bad(400, message); }

function fail(message = 'Not found'): never { throw new Bad(404, message); }

/** What this needs to know about the team. Alone, there is only one person. */
export interface Team { on(): boolean; get(id: string): Me | null; log(who: string, what: string): void; cap(): number }
/** Until someone creates the first account there is one person, who may do everything. */
export const ALONE: Me = { id: 'me', name: '', email: '', role: 'Admin', password: false, sso: false };
export const NO_TEAM: Team = { on: () => false, get: () => null, log: () => {}, cap: () => 0 };
type Path = (string | undefined)[];
type Body = () => Promise<any>;

export function routes(store: Store, runner: Runner, safe: Safe, watcher: Watcher, people: Team = NO_TEAM) {
  store.care = (ioc) => safe.check(ioc);
  const cases = new Cases(store);
  const inTeam = (id: string) => !!people.get(id);
  function charge(me: Me, asks: { type: IocType }[]) {
    if (!people.on() || !asks.length) return;
    const slots = store.slots();
    const own = new Set(slots.filter((s) => s.owner === me.id).map((s) => s.id));
    const shared = new Set(slots.filter((s) => s.owner === 'shared' && !own.has(s.id)).map((s) => s.id));
    const n = asks.filter((a) => SOURCES.some((s) => s.key && shared.has(s.key) && s.types.includes(a.type))).length;
    if (!n) return;
    if (me.role !== 'Admin') {
      const cap = people.cap();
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

  async function handle(me: Me, m: string, path: Path, q: URLSearchParams, body: Body): Promise<unknown> {
    const [what, id, act] = path;
    // checked here for every request, not only by hiding buttons
    const atLeast = (role: Role) => { if (ROLES.indexOf(me.role) > ROLES.indexOf(role)) throw new Bad(403, role === 'Admin' ? 'Only an admin can do this.' : 'Viewers can only read. Ask an admin to make you a member.'); };
    if (what === 'config' && m === 'GET') return config(store, me.id);
    if (what === 'alerts' && m === 'GET') return watcher.alerts(me.id);
    if (what === 'alerts' && id === 'read' && m === 'POST') { const b = await body(); if (Number.isInteger(b.upto)) watcher.read(me.id, b.upto); return watcher.alerts(me.id); }
    if (what === 'safety') {
      if (m !== 'GET') {
        atLeast('Admin');
        const b = await body();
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
    if (what === 'history' && m === 'GET') return history(store, q.get('q') ?? '', me.id);
    if (what === 'related' && m === 'GET') return linksOf(store, id ?? '', Number(act), me.id) ?? fail(LOST);
    if (what === 'scanners' && m === 'GET') return store.scanners(Number(id), me.id) ?? fail();
    if (what === 'lookups' && !id && m === 'POST') {
      const b = await body();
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
      if (act === 'stop' && m === 'POST') { await body(); runner.stop(id); return view(store, id, me.id) ?? {}; }
      if (act === 'again' && m === 'POST') {
        const b = await body();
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
    if (what === 'collections') return collections(me, m, path, q, body);
    if (what === 'records' && id && m === 'GET') return store.recordScanners(Number(id), q.get('source') ?? '', me.id) ?? fail();
    if (what === 'team' && m === 'PUT') {
      const b = await body();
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
        const b = await body();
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
      const b = await body();
      const value = typeof b.value === 'string' ? holdEntry(b.value) : null;
      if (!value) throw new Bad(400, 'Enter a domain, address, range or exact value.');
      const bits = value.match(/^[0-9a-f.:]+\/(\d+)$/);
      if (bits && +bits[1] < (value.includes(':') ? 16 : 8)) refuse(`That range is too wide and would hold back most of the internet. Use /${value.includes(':') ? 16 : 8} or narrower.`);
      const by = heldBy(store.hold().map((h) => h.value).filter((v) => v !== value && !(v.includes('/') && value.includes('/') && !covers(v, value))), value);
      if (by) refuse(`Already covered by ${by}.`);
      store.addHold(value, typeof b.why === 'string' ? b.why.trim().slice(0, 200) : '');
      people.log(me.id, `Added ${value} to the never look up list`);
      return config(store, me.id);
    }
    if (what === 'hold' && m === 'DELETE') { store.dropHold(q.get('value') ?? ''); people.log(me.id, `Took ${words(q.get('value'), 200)} off the never look up list`); return config(store, me.id); }
    return fail();
  }
  async function collections(me: Me, m: string, [, id, act, item, more]: Path, q: URLSearchParams, body: Body): Promise<unknown> {
    const cap = <T extends { access: string }>(c: T): T => (me.role === 'Viewer' ? { ...c, access: 'view' } : c);
    if (!id) {
      if (m === 'GET') return store.collections(refang((q.get('q') ?? '').trim()).toLowerCase(), me.id).map((c) => ({ ...cap(c), every: watcher.get(c.id)?.days ?? 0, file: cases.short(c.id, me.id) }));
      if (m !== 'POST') return fail();
      if (me.role === 'Viewer') throw new Bad(403, 'Viewers can only read. Ask an admin to make you a member.');
      const b = await body();
      return { id: store.addCollection(me.id, named(b.name), label(b.tlp)) };
    }
    const c = cap(store.collection(id, me.id) ?? fail(GONE));
    const now = () => ({ ...cap(store.collection(id, me.id)!), watch: watcher.get(id), file: cases.get(id, inTeam) });
    if (m !== 'GET' && c.access === 'view') throw new Bad(403, 'You can read this collection but not change it.');
    if (act === 'share' && m === 'PUT') {
      if (c.access !== 'owner') throw new Bad(403, 'Only its owner can share this collection.');
      if (!people.on()) return fail();
      const b = await body();
      const way = b.way === 'edit' || b.way === 'view' ? b.way : b.way === null ? null : refuse('Choose view or edit.');
      const who = b.person === '*' ? null : typeof b.person === 'string' && b.person !== me.id ? people.get(b.person) ?? fail('That person is no longer in the team.') : fail();
      if (!who && way && store.labelOf(id) === 'TLP:RED') refuse('TLP:RED is for named people only. Share it with each person instead.');
      store.share(id, who?.id ?? '*', way);
      const known = store.labelOf(id) === 'TLP:RED' ? 'a restricted collection' : c.name;
      people.log(me.id, way ? `Shared ${known} with ${who?.name ?? 'everyone'}, ${way === 'edit' ? 'can edit' : 'view only'}` : `Stopped sharing ${known} with ${who?.name ?? 'everyone'}`);
      return now();
    }
    if (!act) {
      if (m === 'PUT') { 
        const b = await body();
        // read again, because it may have changed while the request came in
        const was = store.labelOf(id);
        const tlp = b.tlp === undefined ? was : label(b.tlp);
        if (c.access !== 'owner' && loosens(was, tlp)) throw new Bad(403, 'Only its owner can loosen the sharing label.');
        store.editCollection(me.id, id, named(b.name), tlp);
        if (was !== tlp) people.log(me.id, `Changed the sharing label of ${[was, tlp].includes('TLP:RED') ? 'a restricted collection' : words(b.name, 100)} from ${was ?? 'none'} to ${tlp ?? 'none'}`);
        return now();
      }
      if (m === 'DELETE') { if (c.access !== 'owner') throw new Bad(403, 'Only its owner can delete this collection.'); store.dropCollection(id); return {}; }
      return m === 'GET' ? now() : fail();
    }
    if (act === 'watch' && m === 'PUT') {
      // it runs with the owner's keys, so only the owner decides
      if (c.access !== 'owner') throw new Bad(403, 'Only its owner can change automatic rechecks.');
      const b = await body();
      if (![0, 1, 7].includes(b.days) || ![30, 90, 365].includes(b.keep) || !['verdict', 'count'].includes(b.alert)) refuse('Could not read that request');
      watcher.set(id, b.days, b.keep, b.alert);
      return now();
    }
    if (act === 'items' && !item && m === 'POST') {
      const b = await body();
      if (typeof b.lookup !== 'string' || (b.pos !== undefined && !(Array.isArray(b.pos) && b.pos.every(Number.isInteger)))) throw new Bad(400, 'Could not read that request');
      return store.save(me.id, id, b.lookup, b.pos, words(b.note, 5000)) ?? fail(LOST);
    }
    if (act === 'items' && item) {
      if (!c.items.some((i) => i.id === item)) fail();
      if (m === 'PUT') {
        const b = await body();
        const tags = Array.isArray(b.tags) ? [...new Set(b.tags.map((t: unknown) => words(t, 50)).filter(Boolean))].slice(0, 30) as string[] : [];
        store.editItem(item, words(b.note, 5000), tags);
      } else if (m === 'DELETE') store.dropItem(item);
      else fail();
      return now();
    }
    if (act === 'case') {
      const b = m === 'DELETE' ? {} : await body();
      const file = cases.get(id, inTeam);
      const who = (v: unknown, was = ''): string => { if (v === '' || v === undefined) return ''; if (v === was) return was; return !people.on() ? '' : typeof v === 'string' && file?.people.some((p) => p.id === v) || v === me.id ? v as string : refuse('That person cannot open this collection. Share it with them first.'); };
      if (!item && m === 'PUT') {
        cases.set(me.id, id, STATUSES.includes(b.status) ? b.status : refuse('Choose a status.'), who(b.lead, file?.lead), words(b.summary, 5000));
        return now();
      }
      if (!file) return fail('This collection is not a case yet.');
      if (item === 'events' && m === 'POST') {
        const link = words(b.link, 2000);
        if (link && !/^https?:$/.test(URL.parse(link)?.protocol ?? '')) refuse('A link must start with https:// or http://.');
        const at = Number(b.at);
        // half an hour ahead allows for a clock that is a little off
        if (!Number.isFinite(at) || at < 0 || at > Date.now() + 1800_000) refuse('Enter when it happened. It cannot be in the future.');
        const about = b.item ? c.items.find((i) => i.id === b.item)?.id ?? fail() : null;
        cases.entry(me.id, id, at, 'event', words(b.text, 5000) || refuse('Say what happened.'), link, about);
      } else if (item === 'events' && more && m === 'DELETE') { if (!cases.dropEntry(id, more)) fail(); }
      else if (item === 'tasks' && !more && m === 'POST') cases.addTask(id, words(b.text, 500) || refuse('Say what needs doing.'), who(b.person));
      else if (item === 'tasks' && more && m === 'PUT') { if (!cases.setTask(me.id, id, more, who(b.person, file.tasks.find((t) => t.id === more)?.person), b.done === true)) fail(); }
      else if (item === 'tasks' && more && m === 'DELETE') { if (!cases.dropTask(id, more)) fail(); }
      else fail();
      return now();
    }
    if (act === 'check' && m === 'POST') {
      await body();
      checkAgain(me, id);
      return now();
    }
    return fail();
  }
  return { handle, due };
}
