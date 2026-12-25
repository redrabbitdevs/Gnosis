import type { Answer, Verdict } from './types.ts';

export interface Reply {
  source: string;
  judges: boolean;
  family?: string;
  /** null while the source has not answered yet. */
  answer: Pick<Answer, 'status' | 'summary' | 'strong'> | null;
}
export interface Ruling { verdict: Verdict; why: string; top: string; flagged: number; answered: number }

const list = (names: string[]) => names.length < 2 ? names.join('') : names.slice(0, -1).join(', ') + ' and ' + names.at(-1);

/** One rule set for every type. It counts sources and never averages their measures. */
export function rule(replies: Reply[]): Ruling {
  const judges = replies.filter((r) => r.judges);
  const waiting = replies.filter((r) => !r.answer);
  const silent = judges.filter((r) => r.answer?.status === 'No answer');
  const heard = judges.filter((r) => r.answer && r.answer.status !== 'No answer');
  const flagged = judges.filter((r) => r.answer?.status === 'Flagged');
  const strong = flagged.filter((r) => r.answer!.strong);
  const best = strong[0] ?? flagged[0];
  const counts = { flagged: flagged.length, answered: heard.length };
  const gap = silent.length ? ` ${list(silent.map((r) => r.source))} did not answer, so this may be incomplete.` : '';
  const evidence = best ? `${best.source}: ${best.answer!.summary}` : '';

  if (flagged.some((r) => r.source === 'CISA KEV'))
    return { ...counts, verdict: 'Exploited', top: evidence, why: 'Listed by CISA as exploited in real attacks.' + gap };
  if (strong.length)
    return { ...counts, verdict: 'Malicious', top: evidence, why: `${strong[0].source} is enough on its own: ${strong[0].answer!.summary}.` + gap };
  if (new Set(flagged.map((r) => r.family ?? r.source)).size > 1)
    return { ...counts, verdict: 'Malicious', top: evidence, why: `${list(flagged.map((r) => r.source))} flag it independently.` + gap };
  if (waiting.length)
    return { ...counts, verdict: 'Waiting', top: evidence || `Waiting for ${waiting[0].source}`, why: `Waiting for ${list(waiting.map((r) => r.source))}.` };
  if (flagged.length)
    return { ...counts, verdict: 'Suspicious', top: evidence, why: `Only ${list(flagged.map((r) => r.source))} ${flagged.length > 1 ? 'flag' : 'flags'} it, and no unrelated source agrees.` + gap };
  if (!judges.length) return { ...counts, verdict: 'No verdict', top: 'Background only', why: 'No source that is turned on judges this type.' };
  if (!heard.length) return { ...counts, verdict: 'No verdict', top: 'No source answered', why: `${list(silent.map((r) => r.source))} did not answer.` };
  if (heard.some((r) => r.answer!.status === 'Not flagged'))
    return { ...counts, verdict: 'No detections', top: 'Nothing flagged', why: 'At least one source knows it and none flag it. That is not proof that it is safe.' + gap };
  return { ...counts, verdict: 'Unknown', top: 'No source has a record', why: 'No source that answered has a record of it. That is not proof that it is safe.' + gap };
}
