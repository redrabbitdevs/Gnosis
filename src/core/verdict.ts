import type { Answer, Verdict } from './types.ts';
import { STANDARD, type Policy } from './policy.ts';

export interface Reply {
  source: string;
  judges: boolean;
  family?: string;
  /** null while the source has not answered yet. */
  answer: Pick<Answer, 'status' | 'summary' | 'strong' | 'weak' | 'aside'> | null;
}
export interface Ruling { verdict: Verdict; why: string; top: string; rule: string; flagged: number; answered: number }

const list = (names: string[]) => names.length < 2 ? names.join('') : names.slice(0, -1).join(', ') + ' and ' + names.at(-1);

/** One rule set for every type. It counts sources and never averages their measures. */
export function rule(replies: Reply[], p: Policy = STANDARD, version = 0): Ruling {
  const by = version ? `. Your rules, version ${version}` : '';
  const from = `VirusTotal counts from ${p.scanners} ${p.scanners === 1 ? 'scanner' : 'scanners'}, AbuseIPDB from ${p.reports}% confidence${by}`;
  // a source that only describes something has not judged it
  const judges = replies.filter((r) => r.judges && r.answer?.status !== 'Info');
  const set = replies.filter((r) => r.judges && r.answer?.status === 'Info' && r.answer.aside);
  const waiting = replies.filter((r) => !r.answer);
  const silent = judges.filter((r) => r.answer?.status === 'No answer');
  const heard = judges.filter((r) => r.answer && r.answer.status !== 'No answer');
  const flagged = judges.filter((r) => r.answer?.status === 'Flagged');
  const strong = flagged.filter((r) => r.answer!.strong);
  const firm = flagged.filter((r) => !r.answer!.weak);
  const lesser = flagged.filter((r) => r.answer!.weak && !r.answer!.aside);
  const aside = flagged.filter((r) => r.answer!.weak && r.answer!.aside);
  const best = strong[0] ?? firm[0] ?? flagged[0];
  const counts = { flagged: flagged.length, answered: heard.length };
  const gap = (silent.length ? ` ${list(silent.map((r) => r.source))} did not answer, so this may be incomplete.` : '') + (set.length && judges.length ? ` Not counted, by your rules: ${list(set.map((r) => r.source))}.` : '');
  const evidence = best ? `${best.source}: ${best.answer!.summary}` : '';

  const kev = firm.filter((r) => r.source.endsWith(' KEV'));
  if (kev.length)
    return { ...counts, verdict: 'Exploited', rule: 'Listed in CISA KEV or VulnCheck KEV', top: evidence, why: `Listed by ${list(kev.map((r) => r.source.replace(' KEV', '')))} as exploited in real attacks.` + gap };
  if (strong.length)
    return { ...counts, verdict: 'Malicious', rule: `An exact listing, or ${p.many} or more VirusTotal scanners${by}`, top: evidence, why: `${strong[0].source} is enough on its own: ${strong[0].answer!.summary}.` + gap };
  if (new Set(firm.map((r) => r.family ?? r.source)).size >= p.need)
    return { ...counts, verdict: 'Malicious', rule: `${['', 'One source flags it', 'Two unrelated sources flag it'][p.need] ?? `${p.need} unrelated sources flag it`}. ${from}`, top: evidence, why: (firm.length > 1 ? `${list(firm.map((r) => r.source))} flag it independently.` : `${firm[0].source} flags it, and your rules ask for one source.`) + gap };
  if (waiting.length)
    return { ...counts, verdict: 'Waiting', rule: 'Not decided yet', top: evidence || `Waiting for ${waiting[0].source}`, why: `Waiting for ${list(waiting.map((r) => r.source))}.` };
  if (flagged.length)
    return { ...counts, verdict: 'Suspicious', rule: `${p.need > 2 ? `Fewer than ${p.need} unrelated sources flag it` : 'One source flags it'}. ${from}`, top: evidence, why: (firm.length ? `Only ${list(firm.map((r) => r.source))} ${firm.length > 1 ? 'flag' : 'flags'} it, and ${p.need > 2 ? `your rules ask for ${p.need} unrelated sources` : 'no unrelated source agrees'}.` : '') + (lesser.length ? `${firm.length ? ' ' : ''}${list(lesser.map((r) => r.source))} found a lesser problem, which is never enough for malicious.` : '') + aside.map((r, i) => `${i || firm.length || lesser.length ? ' ' : ''}${r.source} flags it. ${r.answer!.aside}.`).join('') + gap };
  if (!judges.length && set.length) return { ...counts, verdict: 'No verdict', rule: `Your rules count no answer${by}`, top: 'Not counted by your rules', why: `${list(set.map((r) => r.source))} answered, but your rules do not count ${set.length > 1 ? 'them' : 'it'} here.` };
  if (!judges.length) return { ...counts, verdict: 'No verdict', rule: 'No source judges it', top: 'Background only', why: 'No source that is turned on judges this type.' };
  if (!heard.length) return { ...counts, verdict: 'No verdict', rule: 'No source answered', top: 'No source answered', why: `${list(silent.map((r) => r.source))} did not answer.` };
  if (heard.some((r) => r.answer!.status === 'Not flagged'))
    return { ...counts, verdict: 'No detections', rule: 'At least one source knows it and none flag it', top: 'Nothing flagged', why: 'At least one source knows it and none flag it. That is not proof that it is safe.' + gap };
  return { ...counts, verdict: 'Unknown', rule: 'No source that answered has a record', top: 'No source has a record', why: 'No source that answered has a record of it. That is not proof that it is safe.' + gap };
}

/** Most serious first. */
export const SERIOUS: Verdict[] = ['Malicious', 'Exploited', 'Suspicious', 'No detections', 'Unknown', 'No verdict', 'Waiting'];
export const worst = (all: Verdict[]): Verdict | null => SERIOUS.find((v) => all.includes(v)) ?? null;
