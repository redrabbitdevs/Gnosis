import { useEffect, useRef, useState } from 'react';
import type { LookupView, Row, SourceReply } from '../core/api.ts';
import { sourceById } from '../core/sources/index.ts';
import type { Scanner, ScannerKind, Verdict } from '../core/types.ts';
import { ago, call, dateTime } from './data.ts';
import { Chevron, Drop, Failed, Pill, plural, tone, VerdictIcon, VERDICTS } from './ui.tsx';

type Done = SourceReply & { answer: NonNullable<SourceReply['answer']> };
const name = (id: string) => sourceById(id)?.name ?? id;
const judges = (r: SourceReply) => !!sourceById(r.source)?.judges;
const short = (v: string) => (v.length > 48 && !/[/.]/.test(v) ? v.slice(0, 10) + '\u2026' + v.slice(-8) : v);

export function Results({ id }: { id: string }) {
  const [data, setData] = useState<LookupView | null>(null);
  const [error, setError] = useState('');
  const [picked, setPicked] = useState(0);
  const [filter, setFilter] = useState<Verdict | 'All'>('All');
  const detail = useRef<HTMLElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const waiting = data?.waiting;

  useEffect(() => {
    let live = true;
    let timer = 0;
    const load = () => call<LookupView>('GET', 'lookups/' + id).then(
      (d) => { if (!live) return; setData(d); setError(''); if (d.waiting) timer = window.setTimeout(load, 1500); },
      (e) => { if (!live) return; setError(e.message); if (/not answering/.test(e.message)) timer = window.setTimeout(load, 5000); },
    );
    if (waiting !== 0) load();
    return () => { live = false; clearTimeout(timer); };
    // runs again when "Ask again" puts something back in the queue
  }, [id, waiting === 0]);

  if (!data) return <><h1>Results</h1>{error ? <Failed text={error} /> : <p role="status">Loading</p>}</>;
  const act = (path: string, body: unknown = {}) => call<LookupView>('POST', `lookups/${id}/${path}`, body).then(setData, (e) => setError(e.message));
  const count = (v: Verdict) => data.rows.filter((r) => r.verdict === v).length;
  const rows = filter === 'All' ? data.rows : data.rows.filter((r) => r.verdict === filter);
  const row = rows.find((r) => r.pos === picked) ?? rows[0];
  const pick = (pos: number) => {
    setPicked(pos);
    if (matchMedia('(max-width: 1320px)').matches) requestAnimationFrame(() => { detail.current?.focus(); detail.current?.scrollIntoView(); });
  };
  const missing = data.rows.flatMap((r) => r.replies).filter((r) => r.answer?.status === 'No answer').length;

  return (
    <>
      <div className="head">
        <div>
          <h1>{plural(data.rows.length, 'indicator')}</h1>
          <p role="status" className="soft">{data.waiting ? `${data.total - data.waiting} of ${plural(data.total, 'answer')} in. The rest are still being asked.` : `Looked up ${dateTime(data.at)}. ${missing ? plural(missing, 'answer') + ' missing.' : 'Every source answered.'}`}</p>
        </div>
        <div className="row">
          {data.waiting > 0 && <button type="button" className="btn" onClick={() => act('stop')}>Stop</button>}
          <a className="btn" href="#/">New lookup</a>
        </div>
      </div>
      {error && <Failed text={error} />}
      <div role="group" aria-label="Filter by verdict" className="row">
        {(['All', ...VERDICTS.filter(count)] as const).map((v) => (
          <button type="button" key={v} className="chip" aria-pressed={filter === v} onClick={() => setFilter(v)}>
            <span className={v === 'All' ? '' : tone(v)} style={{ display: 'flex' }}><VerdictIcon v={v} /></span>{v}<b>{v === 'All' ? data.rows.length : count(v)}</b>
          </button>
        ))}
      </div>
      <div className="cols">
        <div className="panel tpanel list" ref={list} tabIndex={-1} style={{ alignSelf: 'flex-start' }}>
          <table role="table">
            <thead role="rowgroup"><tr role="row">{[['Indicator', 29], ['Type', 14], ['Verdict', 17], ['Sources', 17], ['Strongest evidence', 23]].map(([h, w]) => <th key={h} role="columnheader" scope="col" style={{ width: w + '%' }}>{h}</th>)}</tr></thead>
            <tbody role="rowgroup">{rows.map((r) => (
              <tr role="row" key={r.pos} className={r === row ? 'on' : ''}>
                <th role="rowheader" scope="row"><button type="button" className="pick" aria-pressed={r === row} onClick={() => pick(r.pos)}>{short(r.value)}</button></th>
                <td role="cell" data-label="Type">{r.type}</td>
                <td role="cell" data-label="Verdict"><Pill v={r.verdict} /></td>
                <td role="cell" data-label="Sources"><Meter row={r} /></td>
                <td role="cell" data-label="Strongest evidence">{r.top}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
        {row && <aside ref={detail} tabIndex={-1} className="target detail" aria-label="Selected indicator">
          <Detail key={row.pos} row={row} now={data.now} again={(source) => act('again', { pos: row.pos, source })} back={() => { list.current?.focus(); list.current?.scrollIntoView(); }} />
        </aside>}
      </div>
    </>
  );
}

function Meter({ row }: { row: Row }) {
  const js = row.replies.filter(judges);
  if (!js.length) return <span className="meter">No source judges it</span>;
  const heard = js.filter((r) => r.answer && r.answer.status !== 'No answer');
  return (
    <span className="meter">
      <span className={`segs ${tone(row.verdict)}`} aria-hidden="true">{js.map((r) => <i key={r.source} className={r.answer?.status === 'Flagged' ? 'hit' : !r.answer || r.answer.status === 'No answer' ? 'gap' : ''} />)}</span>
      {heard.filter((r) => r.answer!.status === 'Flagged').length} of {heard.length} flag it
    </span>
  );
}

function Detail({ row, now, again, back }: { row: Row; now: number; again: (source?: string) => void; back: () => void }) {
  const done = row.replies.filter((r): r is Done => !!r.answer);
  const groups: [string, SourceReply[], boolean][] = [
    ['Flagged by', done.filter((r) => judges(r) && r.answer.status === 'Flagged'), true],
    ['Waiting', row.replies.filter((r) => !r.answer), false],
    ['Did not flag it', done.filter((r) => judges(r) && /^No(t flagged| record)$/.test(r.answer.status)), false],
    ['Did not answer', done.filter((r) => r.answer.status === 'No answer'), false],
    ['Background', done.filter((r) => !judges(r) && r.answer.status !== 'No answer'), false],
  ];
  const reused = done.filter((r) => r.answer.reused).map((r) => r.answer.at);
  return (
    <>
      <button type="button" className="link back" onClick={back}>Back to the list</button>
      <div className="stack" style={{ gap: 12, alignItems: 'flex-start' }}>
        <span className="small mute">{row.type}</span>
        <h2>{row.value}</h2>
        <Pill v={row.verdict} />
        <p>{row.why}</p>
      </div>
      {done.length > 0 && <div className="between small soft">
        <span>{reused.length ? 'Oldest answer: ' + ago(Math.min(...reused), now) : 'All asked for this lookup'}</span>
        <button type="button" className="link" onClick={() => again()}>Ask all again</button>
      </div>}
      <div className="drops">
        {groups.filter(([, l]) => l.length).map(([title, l, open]) => (
          <Drop key={title} title={title} n={plural(l.length, 'source')} start={open}>
            <ul>{l.map((r) => <Source key={r.source + (r.answer?.id ?? '')} reply={r} row={row} now={now} again={() => again(r.source)} />)}</ul>
          </Drop>
        ))}
        {row.seen.length > 0 && <Drop title="Seen before" n={plural(row.seen.length, 'time')}>
          <ul className="scan">{row.seen.map((s) => <li key={s.lookup} style={{ alignItems: 'center' }}><a href={'#/lookup/' + s.lookup}>{dateTime(s.at)}</a><Pill v={s.verdict} /></li>)}</ul>
        </Drop>}
      </div>
    </>
  );
}

function Source({ reply, row, now, again }: { reply: SourceReply; row: Row; now: number; again: () => void }) {
  const [open, setOpen] = useState(false);
  const a = reply.answer;
  const title = name(reply.source);
  if (!a) return <li className="src"><p style={{ padding: '12px 0' }}>{title}</p></li>;
  return (
    <li className="src">
      <button type="button" className="drop" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span><span style={{ fontWeight: 500 }}>{title}</span><span className="small soft">{a.summary}</span>{a.reused && <span className="tiny mute">Answer from {ago(a.at, now)}</span>}</span>
        <span className={`said ${a.status === 'Flagged' ? 'hit ' + tone(row.verdict) : ''}`}>{a.status}</span>
        <Chevron open={open} />
      </button>
      {open && <div className="more">
        {a.note && <p>{a.note}</p>}
        {!!a.facts?.length && <dl>{a.facts.map(([k, v]) => [<dt key={k}>{k}</dt>, <dd key={k + 'v'}>{v}</dd>])}</dl>}
        {a.hasScanners && <Scanners answer={a.id} />}
        <p className="soft">{a.status === 'No answer' ? 'Asked' : 'Answered'} {ago(a.at, now)}{a.reused ? '. Reused to save your daily limit.' : '.'}</p>
        <div className="row">
          <button type="button" className="btn" aria-label={'Ask again: ' + title} onClick={again}>Ask again</button>
          {a.link && /^https:\/\//.test(a.link) && <a className="btn" href={a.link} target="_blank" rel="noopener noreferrer" aria-label={`Open in ${title}, new tab`}>Open in {title}</a>}
        </div>
      </div>}
    </li>
  );
}

const KINDS: ScannerKind[] = ['Malicious', 'Suspicious', 'Clean', 'No opinion'];
function Scanners({ answer }: { answer: number }) {
  const [all, setAll] = useState<Scanner[] | null>(null);
  const [error, setError] = useState('');
  const [kind, setKind] = useState<ScannerKind | null>(null);
  const [q, setQ] = useState('');
  const [more, setMore] = useState(false);
  useEffect(() => { call<Scanner[]>('GET', 'scanners/' + answer).then(setAll, (e) => setError(e.message)); }, [answer]);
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
