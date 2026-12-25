import type { Answer, Ioc, KeyId, Verdict } from './types.ts';
import type { Tlp } from './tlp.ts';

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
  answer: SentAnswer | null;
}
export type SentAnswer = (Omit<Answer, 'scanners' | 'raw' | 'strong'> & { id: number; at: number; hasScanners: boolean; reused: boolean });
export interface Row extends Ioc {
  pos: number;
  verdict: Verdict;
  why: string;
  top: string;
  flagged: number;
  answered: number;
  replies: SourceReply[];
  team: TeamVerdict | null;
  savedIn: { id: string; name: string }[];
  seen: { lookup: string; at: number; verdict: Verdict }[];
}
export interface LookupView { id: string; at: number; tlp: Tlp | null; now: number; waiting: number; total: number; rows: Row[] }
export interface HistoryRow { id: string; at: number; count: number; first: string; tally: Partial<Record<Verdict, number>>; hits: { value: string; verdict: Verdict }[] }

/** What people decided. It sits beside the sources' verdict and never replaces it. */
export type Decision = 'Confirmed malicious' | 'False positive';
export interface TeamVerdict { verdict: Decision; why: string; at: number }

/** A copy of one verdict and everything behind it. Never edited, so an old verdict can always be explained. */
export interface VerdictRecord {
  id: number;
  at: number;
  kind: 'save' | 'check';
  verdict: Verdict;
  why: string;
  rule: string;
  top: string;
  flagged: number;
  answered: number;
  replies: { source: string; answer: SentAnswer }[];
}
export interface SavedItem extends Ioc {
  id: string;
  at: number;
  note: string;
  tags: string[];
  team: TeamVerdict | null;
  /** Newest first. The last one is how it was when saved. */
  records: VerdictRecord[];
}
export interface CollectionView { id: string; name: string; tlp: Tlp | null; at: number; now: number; checking: { lookup: string; waiting: number; total: number } | null; items: SavedItem[] }
export interface CollectionRow { id: string; name: string; tlp: Tlp | null; count: number; worst: Verdict | null; changed: number; last: number | null; hit: string }
export interface SaveResult { saved: number; updated: number; waiting: number }
