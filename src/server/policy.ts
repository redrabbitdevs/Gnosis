import { STANDARD, type Policy } from '../core/policy.ts';
import { judge, sourceById, SOURCES } from '../core/sources/index.ts';
import { SERIOUS } from '../core/verdict.ts';
import type { Agreement, Preview, RulesView } from '../core/api.ts';
import type { Answer, Ioc, Verdict } from '../core/types.ts';
import type { Records as Store } from './records.ts';

export const JUDGES = SOURCES.filter((s) => s.judges).map((s) => s.id);
const isBad = (v: Verdict) => SERIOUS.indexOf(v) < 3;
type Seen = { source: string; answer: Answer | null }[];

/** The team's verdict rules. Every version is kept, so an old verdict can always be explained. */
export class Policies {
  private store: Store;
  private known = new Map<number, Policy>([[0, STANDARD]]);
  private now = 0;
  constructor(store: Store) {
    this.store = store;
    store.db.exec('CREATE TABLE IF NOT EXISTS policy (version INTEGER PRIMARY KEY, at INTEGER NOT NULL, person TEXT NOT NULL, why TEXT NOT NULL, body TEXT NOT NULL)');
    this.now = (store.db.prepare('SELECT max(version) AS v FROM policy').get() as any).v ?? 0;
    store.rules = (version = this.now) => ({ version, policy: this.at(version) ?? STANDARD });
  }
  at(version: number): Policy | null {
    if (!this.known.has(version)) {
      const r = this.store.db.prepare('SELECT body FROM policy WHERE version = ?').get(version) as any;
      if (!r) return null;
      this.known.set(version, JSON.parse(r.body));
    }
    return this.known.get(version)!;
  }
  view(): RulesView {
    const history = (this.store.db.prepare('SELECT version, at, person, why FROM policy ORDER BY version DESC LIMIT 100').all() as any[]).map((h) => ({ version: h.version, at: h.at, why: h.why, by: this.store.names().get(h.person) ?? '' }));
    return { version: this.now, policy: this.at(this.now)!, history };
  }
  save(who: string, p: Policy, why: string) {
    this.store.db.prepare('INSERT INTO policy (version, at, person, why, body) VALUES (?, ?, ?, ?, ?)').run(this.now + 1, Date.now(), who, why, JSON.stringify(p));
    this.now++;
  }

  /** What every team verdict was based on, as far as it is still known. */
  private decisions(who: string) {
    return (this.store.db.prepare('SELECT type, value, verdict, why, at, person, saw, place, red FROM team_verdict WHERE id IN (SELECT max(id) FROM team_verdict GROUP BY value, type, CASE red WHEN 1 THEN place END) AND verdict IS NOT NULL ORDER BY id DESC LIMIT 5000').all() as any[]).map((t) => {
      const ioc: Ioc = { type: t.type, value: t.value };
      const saw: Seen | null = t.saw ? JSON.parse(t.saw) : this.store.evidence(ioc, t.person);
      // someone else's TLP:RED work is counted, but never named
      const open = t.red ? t.place === 'p:' + who || (t.place.startsWith('c:') && !!this.store.access(t.place.slice(2), who)) : t.person === who || !!this.store.savedIn(ioc, who).length || !!this.store.earlier(ioc, Date.now() + 1, who, 1).length;
      return { ioc, bad: t.verdict === 'Confirmed malicious', saw, open, why: t.why as string, at: t.at as number, by: this.store.names().get(t.person) ?? '' };
    });
  }
  agreement(who: string): Agreement {
    const p = this.at(this.now)!;
    // how a source does by itself, whatever the rules now make of it
    const plain: Policy = { ...p, trust: {}, exceptions: [], expiry: STANDARD.expiry };
    const out: Agreement = { decided: 0, unknown: 0, right: 0, missed: 0, alarms: 0, sources: [], differ: [] };
    const per = new Map<string, { right: number; missed: number; alarms: number }>();
    for (const d of this.decisions(who)) {
      out.decided++;
      if (!d.saw?.length) { out.unknown++; continue; }
      const v = judge(d.ioc, d.saw, p, this.now, d.at).ruling.verdict;
      if (isBad(v) === d.bad) out.right++; else {
        out[d.bad ? 'missed' : 'alarms']++;
        if (d.open && out.differ.length < 50) out.differ.push({ ...d.ioc, verdict: v, team: d.bad ? 'Confirmed malicious' : 'False positive', why: d.why, at: d.at, by: d.by });
      }
      for (const r of judge(d.ioc, d.saw, plain, 0, d.at).replies) {
        if (!sourceById(r.source)?.judges || !r.answer || !/^(Flagged|Not flagged|No record)$/.test(r.answer.status)) continue;
        const flagged = r.answer.status === 'Flagged';
        // not knowing something harmless says nothing about the source
        if (!d.bad && r.answer.status === 'No record') continue;
        const s = per.get(r.source) ?? { right: 0, missed: 0, alarms: 0 };
        s[flagged === d.bad ? 'right' : d.bad ? 'missed' : 'alarms']++;
        per.set(r.source, s);
      }
    }
    out.sources = [...per].map(([id, s]) => ({ id, ...s })).sort((a, b) => b.right + b.missed + b.alarms - (a.right + a.missed + a.alarms));
    return out;
  }
  /** What other rules would make of everything this person has saved, without changing anything. */
  preview(who: string, p: Policy): Preview {
    const out: Preview = { looked: 0, changed: 0, examples: [], decided: 0, before: 0, after: 0 };
    const now = Date.now();
    const seen = new Set<string>();
    for (const i of this.store.db.prepare('SELECT s.type, s.value, s.collection, (SELECT body FROM verdict_record WHERE item = s.id ORDER BY id DESC LIMIT 1) AS body FROM saved_item s ORDER BY s.at DESC').all() as any[]) {
      if (seen.has(i.type + i.value) || !this.store.access(i.collection, who)) continue;
      seen.add(i.type + i.value);
      const { replies } = JSON.parse(i.body) as { replies: Seen };
      const was = judge(i, replies, this.at(this.now)!, 0, now).ruling.verdict;
      const is = judge(i, replies, p, 0, now).ruling.verdict;
      out.looked++;
      if (was === is) continue;
      out.changed++;
      if (out.examples.length < 10) out.examples.push({ value: i.value, was, now: is });
    }
    for (const d of this.decisions(who)) if (d.saw?.length) {
      out.decided++;
      out.before += +(isBad(judge(d.ioc, d.saw, this.at(this.now)!, 0, d.at).ruling.verdict) === d.bad);
      out.after += +(isBad(judge(d.ioc, d.saw, p, 0, d.at).ruling.verdict) === d.bad);
    }
    return out;
  }
}
