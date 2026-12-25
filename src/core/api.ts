import type { Answer, Ioc, KeyId, Verdict } from './types.ts';

/** What the local server sends to the screens. */
export interface KeySlot { last4: string; perDay: number; used: number }
export interface Config {
  keys: Record<KeyId, { shared: KeySlot | null; mine: KeySlot | null }>;
  hold: HoldEntry[];
}
export interface HoldEntry { value: string; why: string; at: number }
export interface SourceReply {
  source: string;
  /** null while waiting. */
  answer: (Omit<Answer, 'scanners' | 'raw' | 'strong'> & { id: number; at: number; hasScanners: boolean; reused: boolean }) | null;
}
export interface Row extends Ioc {
  pos: number;
  verdict: Verdict;
  why: string;
  top: string;
  replies: SourceReply[];
  seen: { lookup: string; at: number; verdict: Verdict }[];
}
export interface LookupView { id: string; at: number; now: number; waiting: number; total: number; rows: Row[] }
export interface HistoryRow { id: string; at: number; count: number; first: string; tally: Partial<Record<Verdict, number>>; hits: { value: string; verdict: Verdict }[] }
