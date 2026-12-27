import { SourceError, type Answer, type Http, type Ioc, type KeyId, type Source } from '../core/types.ts';
import { heldBy } from '../core/net.ts';
import { isLocal } from '../core/detect.ts';
import { named } from '../core/sources/http.ts';
import { KEYS, sourceById } from '../core/sources/index.ts';
import type { Records as Store, Task } from './records.ts';

const MINUTE = 60_000;
const TRIES = 3;
const silent = (summary: string): Answer => ({ status: 'No answer', summary });

interface Lane { queue: Task[]; busy: number; sent: number[]; pausedUntil: number; timer?: NodeJS.Timeout }

/** One queue per key, each at its own pace, so a slow source never holds up the others. */
export class Runner {
  private lanes = new Map<string, Lane>();
  private refused = new Set<string>();
  private closed = false;
  /** Told how each question went, but not what it was. */
  note: (source: string, what: 'ok' | 'failed' | 'limit' | 'key' | 'reused', ms?: number, why?: string) => void = () => {};
  private store: Store;
  private retryMs: number;

  private ask: (source: Source, ioc: Ioc, key: string) => Promise<Answer>;

  constructor(store: Store, http: Http = named, retryMs = 2000, ask?: Runner['ask']) {
    this.store = store;
    this.ask = ask ?? ((source, ioc, key) => source.ask(ioc, key, http));
    this.retryMs = retryMs;
  }

  /** Also picks up whatever was waiting when the server last stopped. */
  add(tasks: Task[]) {
    const touched = new Set<string>();
    for (const t of tasks) {
      const name = this.lane(t);
      if (!this.lanes.has(name)) this.lanes.set(name, { queue: [], busy: 0, sent: [], pausedUntil: 0 });
      this.lanes.get(name)!.queue.push(t);
      touched.add(name);
    }
    touched.forEach((n) => this.pump(n));
  }
  /** Each key has its own lane, so one person's limit never slows down another's. */
  private lane(t: Task): string {
    const key = sourceById(t.source)?.key;
    const slot = key && this.store.pickKey(key, t.person);
    return key && (slot || !sourceById(t.source)?.optional) ? `${key} ${slot?.owner ?? ''}` : t.source;
  }
  /** After a key changes, give it a clean start. */
  keyChanged(id: KeyId) {
    for (const [name, lane] of [...this.lanes]) if (name.startsWith(id + ' ')) { this.refused.delete(name); lane.pausedUntil = 0; this.pump(name); }
  }
  stop(lookup: string) {
    for (const t of this.store.waiting(lookup)) this.end(t, silent('Stopped before it was asked'));
    for (const lane of this.lanes.values()) lane.queue = lane.queue.filter((t) => t.lookup !== lookup);
  }
  close() {
    this.closed = true;
    for (const l of this.lanes.values()) clearTimeout(l.timer);
  }

  private end(t: Task, a: Answer) {
    if (this.store.isWaiting(t)) this.store.finish(t, this.store.addAnswer(t, 'shared', a), false);
  }

  private pump(name: string) {
    const lane = this.lanes.get(name)!;
    clearTimeout(lane.timer);
    while (!this.closed && lane.queue.length && lane.busy < 4) {
      const t = lane.queue[0];
      const source = sourceById(t.source);
      if (!this.store.isWaiting(t)) { lane.queue.shift(); continue; }
      if (!source) { lane.queue.shift(); this.end(t, silent('This source was removed')); continue; }
      // the list may have changed since the lookup started, so it is checked again right before asking
      if (heldBy(this.store.hold().map((h) => h.value), t.ioc.value)) { lane.queue.shift(); this.end(t, silent('Held back by your never look up list')); continue; }
      if (isLocal(t.ioc.value)) { lane.queue.shift(); this.end(t, silent('Internal address, never sent')); continue; }
      const slot = source.key ? this.store.pickKey(source.key, t.person) : null;
      if (source.key && !slot && !source.optional) { lane.queue.shift(); this.end(t, silent('Its key was removed')); continue; }
      // a key was added or removed since this was queued
      if (this.lane(t) !== name) { lane.queue.shift(); this.add([t]); continue; }
      const owner = slot?.owner ?? 'shared';
      const ready = this.store.reuse(t, t.person);
      if (ready !== null) { lane.queue.shift(); this.store.finish(t, ready, true); this.note(t.source, 'reused'); continue; }
      const pace = slot && source.key ? KEYS[source.key].perMinute : source.perMinute;
      if (source.key && slot) {
        if (this.refused.has(name)) { lane.queue.shift(); this.end(t, silent('The API key was refused')); continue; }
        if (slot.used >= slot.perDay) { lane.queue.shift(); this.note(t.source, 'limit', 0, 'Daily limit reached'); this.end(t, silent('Daily limit reached')); continue; }
      }
      if (pace) {
        const now = Date.now();
        lane.sent = lane.sent.filter((s) => s > now - MINUTE);
        const wait = Math.max(lane.pausedUntil - now, lane.sent.length >= pace ? lane.sent[0] + MINUTE - now : 0);
        if (wait > 0) { lane.timer = setTimeout(() => this.pump(name), wait + 50); return; }
        lane.sent.push(now);
        if (source.key && slot) this.store.countUse(source.key, owner);
      }
      lane.queue.shift();
      lane.busy++;
      const began = Date.now();
      this.ask(source, t.ioc, slot?.key ?? '').then(
        (a) => { this.note(t.source, 'ok', Date.now() - began); if (this.store.isWaiting(t)) this.store.finish(t, this.store.addAnswer(t, t.red ? t.person : owner, a), false); },
        (e) => { const s = e instanceof SourceError ? e : null; this.note(t.source, s?.kind === 'key' && slot ? 'key' : s?.kind === 'limit' ? 'limit' : 'failed', Date.now() - began, s?.message ?? 'Sent something unexpected'); this.failed(name, t, e instanceof SourceError && e.kind === 'key' && !slot ? new SourceError('down', 'Refused the request') : e); },
      ).catch((e) => console.error('Could not store an answer:', (e as Error).message)).finally(() => {
        lane.busy--;
        this.pump(name);
      });
    }
  }

  private tries = new Map<string, number>();
  private failed(name: string, t: Task, e: unknown) {
    const err = e instanceof SourceError ? e : new SourceError('down', 'Sent something unexpected');
    if (!(e instanceof SourceError)) console.error(`${t.source}:`, e);
    const lane = this.lanes.get(name)!;
    const id = [t.lookup, t.pos, t.source, t.asked].join();
    const n = (this.tries.get(id) ?? 0) + 1;
    if ((err.kind === 'busy' || err.kind === 'down') && n < TRIES && this.store.isWaiting(t)) {
      this.tries.set(id, n);
      if (err.kind === 'busy') { lane.pausedUntil = Date.now() + this.retryMs * 30; lane.queue.unshift(t); return; }
      const timer = setTimeout(() => { if (!this.closed) { lane.queue.push(t); this.pump(name); } }, this.retryMs * n);
      // a browser's timers have no unref
      timer.unref?.();
      return;
    }
    this.tries.delete(id);
    if (err.kind === 'key') this.refused.add(name);
    this.end(t, silent(err.message));
  }
}
