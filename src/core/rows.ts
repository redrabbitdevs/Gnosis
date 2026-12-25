import type { CollectionView } from './api.ts';
import type { ExportRow } from './export.ts';
import { sourceById } from './sources/index.ts';

export const flags = (replies: { source: string; answer: { status: string; summary: string } | null }[]) =>
  replies.filter((r) => r.answer?.status === 'Flagged').map((r) => ({ source: sourceById(r.source)?.name ?? r.source, summary: r.answer!.summary }));
/** A collection's indicators as every export writes them. */
export const rowsOf = (items: CollectionView['items']): ExportRow[] => items.map((i) => {
  const { verdict, why, flagged, answered, replies, at } = i.records[0];
  const was = i.records.at(-1)!;
  return { id: i.id, type: i.type, value: i.value, verdict, why, flagged, answered, evidence: flags(replies), team: i.team, care: i.care.map((c) => c.name), note: i.note, tags: i.tags, saved: i.at, checked: at, changed: was.verdict !== verdict || was.flagged !== flagged };
});
