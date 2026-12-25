import type { IncomingMessage } from 'node:http';
import { v4, v6 } from '../core/net.ts';

/** Counts tries per key for a while. When it is full, it forgets whoever is due to be let in soonest. */
export class Tries {
  private seen = new Map<string, { n: number; until: number }>();
  private max: number;
  private ms: number;
  private size: number;
  constructor(max: number, ms: number, size = 10_000) { this.max = max; this.ms = ms; this.size = size; }
  /** False when there are none left. */
  take(key: string): boolean {
    const now = Date.now();
    const s = this.seen.get(key);
    if (s && s.until > now) { if (s.n >= this.max) return false; s.n++; return true; }
    this.seen.delete(key);
    if (this.seen.size >= this.size) this.seen.delete(this.seen.keys().next().value!);
    this.seen.set(key, { n: 1, until: now + this.ms });
    return true;
  }
  /** Gives one try back. */
  undo(key: string) { const s = this.seen.get(key); if (s && --s.n <= 0) this.seen.delete(key); }
  clear(key: string) { this.seen.delete(key); }
}

/**
 * Who is asking. Headers are only believed for as many proxies as the settings name, because anyone can send them.
 * An IPv6 customer usually has a whole /64, so that counts as one.
 */
export function clientOf(req: IncomingMessage, proxies: number): string {
  const chain = [...String(req.headers['x-forwarded-for'] ?? '').split(',').map((s) => s.trim()).filter(Boolean), req.socket.remoteAddress ?? ''];
  const ip = (proxies ? chain.at(-1 - proxies) ?? chain[0] : chain.at(-1)!).replace(/^::ffff:(?=\d+\.)/i, '').replace(/^\[|\](:\d+)?$/g, '');
  const n = v4(ip) === null ? v6(ip) : null;
  return n === null ? ip : (n >> 64n).toString(16);
}
