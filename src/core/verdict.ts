import type { Answer, Verdict } from './types.ts';

export interface Reply {
  source: string;
  judges: boolean;
  family?: string;
  /** null while the source has not answered yet. */
  answer: Pick<Answer, 'status' | 'summary' | 'strong' | 'weak'> | null;
}
export interface Ruling { verdict: Verdict; why: string; top: string; rule: string; flagged: number; answered: number }

const list = (names: string[]) => names.length < 2 ? names.join('') : names.slice(0, -1).join(', ') + ' and ' + names.at(-1);

/** One rule set for every type. It counts sources and never averages their measures. */
export function rule(replies: Reply[]): Ruling {
  // a source that only describes something has not judged it
  const judges = replies.filter((r) => r.judges && r.answer?.status !== 'Info');
  const waiting = replies.filter((r) => !r.answer);
  const silent = judges.filter((r) => r.answer?.status === 'No answer');
  const heard = judges.filter((r) => r.answer && r.answer.status !== 'No answer');
  const flagged = judges.filter((r) => r.answer?.status === 'Flagged');
  const strong = flagged.filter((r) => r.answer!.strong);
  const firm = flagged.filter((r) => !r.answer!.weak);
  const best = strong[0] ?? firm[0] ?? flagged[0];
  const counts = { flagged: flagged.length, answered: heard.length };
  const gap = silent.length ? ` ${list(silent.map((r) => r.source))} did not answer, so this may be incomplete.` : '';
  const evidence = best ? `${best.source}: ${best.answer!.summary}` : '';

  const kev = flagged.filter((r) => r.source.endsWith(' KEV'));
  if (kev.length)
    return { ...counts, verdict: 'Exploited', rule: 'Listed in CISA KEV or VulnCheck KEV', top: evidence, why: `Listed by ${list(kev.map((r) => r.source.replace(' KEV', '')))} as exploited in real attacks.` + gap };
  if (strong.length)
    return { ...counts, verdict: 'Malicious', rule: 'An exact listing, or 20 or more VirusTotal scanners', top: evidence, why: `${strong[0].source} is enough on its own: ${strong[0].answer!.summary}.` + gap };
  if (new Set(firm.map((r) => r.family ?? r.source)).size > 1)
    return { ...counts, verdict: 'Malicious', rule: 'Two unrelated sources flag it. VirusTotal counts from 5 scanners, AbuseIPDB from 50% confidence', top: evidence, why: `${list(firm.map((r) => r.source))} flag it independently.` + gap };
  if (waiting.length)
    return { ...counts, verdict: 'Waiting', rule: 'Not decided yet', top: evidence || `Waiting for ${waiting[0].source}`, why: `Waiting for ${list(waiting.map((r) => r.source))}.` };
  if (flagged.length)
    return { ...counts, verdict: 'Suspicious', rule: 'One source flags it. VirusTotal counts from 5 scanners, AbuseIPDB from 50% confidence', top: evidence, why: (firm.length ? `Only ${list(firm.map((r) => r.source))} ${firm.length > 1 ? 'flag' : 'flags'} it, and no unrelated source agrees.` : '') + (firm.length < flagged.length ? `${firm.length ? ' ' : ''}${list(flagged.filter((r) => r.answer!.weak).map((r) => r.source))} found a lesser problem, which is never enough for malicious.` : '') + gap };
  if (!judges.length) return { ...counts, verdict: 'No verdict', rule: 'No source judges it', top: 'Background only', why: 'No source that is turned on judges this type.' };
  if (!heard.length) return { ...counts, verdict: 'No verdict', rule: 'No source answered', top: 'No source answered', why: `${list(silent.map((r) => r.source))} did not answer.` };
  if (heard.some((r) => r.answer!.status === 'Not flagged'))
    return { ...counts, verdict: 'No detections', rule: 'At least one source knows it and none flag it', top: 'Nothing flagged', why: 'At least one source knows it and none flag it. That is not proof that it is safe.' + gap };
  return { ...counts, verdict: 'Unknown', rule: 'No source that answered has a record', top: 'No source has a record', why: 'No source that answered has a record of it. That is not proof that it is safe.' + gap };
}

/** Most serious first. */
export const SERIOUS: Verdict[] = ['Malicious', 'Exploited', 'Suspicious', 'No detections', 'Unknown', 'No verdict', 'Waiting'];
export const worst = (all: Verdict[]): Verdict | null => SERIOUS.find((v) => all.includes(v)) ?? null;
