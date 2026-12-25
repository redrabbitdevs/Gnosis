import { useEffect, useState, type FormEvent } from 'react';
import type { Care, Decision, SentAnswer, TeamVerdict, Where } from '../core/api.ts';
import { sourceById } from '../core/sources/index.ts';
import type { Ioc, Scanner, ScannerKind, Verdict } from '../core/types.ts';
import { ago, call, dateTime } from './data.ts';
import { useMe } from './me.ts';
import { Chevron, Drop, Failed, Shield, tone } from './ui.tsx';

export const sourceName = (id: string) => sourceById(id)?.name ?? id;
export const isJudge = (id: string) => !!sourceById(id)?.judges;

/** One source's answer, with anything long behind it. The same on Results and in a collection. */
export function SourceAnswer({ source, answer: a, verdict, now, scanners, again }: { source: string; answer: SentAnswer | null; verdict: Verdict; now: number; scanners: string; again?: () => void }) {
  const [open, setOpen] = useState(false);
  const title = sourceName(source);
  if (!a) return <li className="src"><p style={{ padding: '12px 0' }}>{title}</p></li>;
  return (
    <li className="src">
      <button type="button" className="drop" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span><span style={{ fontWeight: 500 }}>{title}</span><span className="small soft">{a.summary}</span>{a.aside && <span className="tiny" style={{ color: 'var(--care)' }}>{a.aside}</span>}{a.reused && <span className="tiny mute">Answer from {ago(a.at, now)}</span>}</span>
        <span className={`said ${a.status === 'Flagged' ? 'hit ' + tone(verdict) : ''}`}>{a.aside && a.status === 'Info' ? 'Not counted' : a.status}</span>
        <Chevron open={open} />
      </button>
      {open && <div className="more">
        {a.note && <p>{a.note}</p>}
        {!!a.facts?.length && <dl>{a.facts.map(([k, v]) => [<dt key={k}>{k}</dt>, <dd key={k + 'v'}>{v}</dd>])}</dl>}
        {a.hasScanners && <Scanners path={scanners} />}
        <p className="soft">{again ? `${a.status === 'No answer' ? 'Asked' : 'Answered'} ${ago(a.at, now)}${a.reused ? '. Reused to save your daily limit.' : '.'}` : `Answered ${dateTime(a.at)}.`}</p>
        <div className="row">
          {again && <button type="button" className="btn" aria-label={'Ask again: ' + title} onClick={again}>Ask again</button>}
          {a.link && /^https:\/\//.test(a.link) && <a className="btn" href={a.link} target="_blank" rel="noopener noreferrer" aria-label={`Open in ${title}, new tab`}>Open in {title}</a>}
        </div>
      </div>}
    </li>
  );
}

const KINDS: ScannerKind[] = ['Malicious', 'Suspicious', 'Clean', 'No opinion'];
function Scanners({ path }: { path: string }) {
  const [all, setAll] = useState<Scanner[] | null>(null);
  const [error, setError] = useState('');
  const [kind, setKind] = useState<ScannerKind | null>(null);
  const [q, setQ] = useState('');
  const [more, setMore] = useState(false);
  useEffect(() => { call<Scanner[]>('GET', path).then(setAll, (e) => setError(e.message)); }, [path]);
  if (error) return <Failed text={error} />;
  if (!all) return <p role="status">Loading scanners</p>;
  const hits = all.filter((s) => (!kind || s.kind === kind) && s.name.toLowerCase().includes(q.trim().toLowerCase()));
  const shown = more ? hits : hits.slice(0, 8);
  return (
    <div className="stack" style={{ gap: 12 }}>
      <div role="group" aria-label="Filter scanners" className="row">
        {KINDS.map((k) => <button type="button" key={k} className="chip" aria-pressed={kind === k} onClick={() => setKind(kind === k ? null : k)}><span>{k}</span><b className={'k-' + k.split(' ')[0]}>{all.filter((s) => s.kind === k).length}</b></button>)}
      </div>
      <label className="field">Find a scanner<input type="search" className="input" value={q} onChange={(e) => setQ(e.target.value)} /></label>
      {hits.length ? <ul className="scan">{shown.map((s) => <li key={s.name}><span>{s.name}</span><span className={'k-' + s.kind.split(' ')[0]}>{s.result}</span></li>)}</ul> : <p className="soft">No scanner matches.</p>}
      {hits.length > 8 && <button type="button" className="btn" onClick={() => setMore(!more)}>{more ? 'Show fewer' : `Show all ${hits.length}`}</button>}
    </div>
  );
}

/** On a known-safe list. Said beside the verdict, never instead of it. */
export const CareNote = ({ care }: { care: Care[] }) => care.length ? (
  <ul className="stack" style={{ gap: 8 }}>{care.map((c) => <li className="note" key={c.name}><Shield /><span><b>{c.name}{c.match && ` (${c.match})`}.</b> {c.means}. Check before blocking.</span></li>)}</ul>
) : null;

const CHOICES: Decision[] = ['Confirmed malicious', 'False positive'];
/** What people decided. It never changes the sources' verdict. */
export function TeamDrop({ ioc, team, where, red, locked = false, onSaved }: { ioc: Ioc; team: TeamVerdict | null; where: Where; red: boolean; locked?: boolean; onSaved: () => void }) {
  const [error, setError] = useState('');
  const canWrite = useMe().canWrite && !locked;
  const put = (verdict: Decision | null, why = '') => call('PUT', 'team', { type: ioc.type, value: ioc.value, verdict, why, ...where }).then(() => { setError(''); onSaved(); }, (e) => setError(e.message));
  function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    put((f.get('verdict') ?? '') as Decision, String(f.get('why')));
  }
  return (
    <Drop title="Team verdict" n={team?.verdict ?? 'None yet'}>
      {team && <p style={{ marginBottom: 12 }}>{team.why}<span className="small mute" style={{ display: 'block' }}>{team.by && team.by + ', '}{dateTime(team.at)}</span></p>}
      {!canWrite && !team && <p className="soft">Nobody has set one.</p>}
      {canWrite && <form className="stack" style={{ gap: 12 }} onSubmit={save} key={team?.at}>
        <fieldset><legend className="small soft">What did you find?</legend>{CHOICES.map((c) => <label className="tick" key={c}><input type="radio" name="verdict" value={c} defaultChecked={team?.verdict === c} />{c}</label>)}</fieldset>
        <label className="field">Reason<input name="why" className="input" maxLength={500} autoComplete="off" /></label>
        {error ? <Failed text={error} /> : <p className="small soft">{red ? 'TLP:RED, so it stays in this ' + ('lookup' in where ? 'lookup, and in a collection you save it to.' : 'collection.') : 'Shown wherever this indicator appears.'} The sources’ verdict stays as it is.</p>}
        <div className="row"><button className="btn cta">Save team verdict</button>{team && <button type="button" className="btn" onClick={() => put(null)}>Remove</button>}</div>
      </form>}
    </Drop>
  );
}
