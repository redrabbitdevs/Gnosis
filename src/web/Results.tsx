import { useEffect, useRef, useState } from 'react';
import type { LookupView, Row, SourceReply } from '../core/api.ts';
import type { Verdict } from '../core/types.ts';
import { ago, call, dateTime } from './data.ts';
import { CareNote, isJudge, SourceAnswer, TeamDrop } from './answers.tsx';
import { SaveForm } from './SaveForm.tsx';
import { Drop, Failed, Pill, plural, Tag, tone, VerdictIcon, VERDICTS } from './ui.tsx';

type Done = SourceReply & { answer: NonNullable<SourceReply['answer']> };
const judges = (r: SourceReply) => isJudge(r.source) && r.answer?.status !== 'Info';
const short = (v: string) => (v.length > 48 && !/[/.]/.test(v) ? v.slice(0, 10) + '\u2026' + v.slice(-8) : v);

export function Results({ id }: { id: string }) {
  const [data, setData] = useState<LookupView | null>(null);
  const [error, setError] = useState('');
  const [picked, setPicked] = useState(0);
  const [saving, setSaving] = useState<'all' | 'one' | null>(null);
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
  const reload = () => call<LookupView>('GET', 'lookups/' + id).then(setData, (e) => setError(e.message));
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
          {data.tlp && <Tag tlp={data.tlp} />}
          <p role="status" className="soft">{data.waiting ? `${data.total - data.waiting} of ${plural(data.total, 'answer')} in. The rest are still being asked.` : `Looked up ${dateTime(data.at)}. ${missing ? plural(missing, 'answer') + ' missing.' : 'Every source answered.'}`}</p>
        </div>
        <div className="row">
          {data.waiting > 0 && <button type="button" className="btn" onClick={() => act('stop')}>Stop</button>}
          <a className="btn" href="#/">New lookup</a>
          <a className="btn" href={'#/export/lookup/' + id}>Export</a>
          <button type="button" className="btn cta" onClick={() => setSaving('all')}>Save to collection</button>
        </div>
      </div>
      {error && <Failed text={error} />}
      {saving && <SaveForm key={saving + picked} lookup={id} rows={data.rows} one={row} start={saving} from={data.tlp} onClose={(saved) => { setSaving(null); if (saved) reload(); }} />}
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
                <td role="cell" data-label="Verdict"><Pill v={r.verdict} />{r.team && <span className="tiny" style={{ display: 'block', marginTop: 6 }}>Team: {r.team.verdict}</span>}</td>
                <td role="cell" data-label="Sources"><Meter row={r} /></td>
                <td role="cell" data-label="Strongest evidence">{r.top}{r.care.length > 0 && <span className="tiny mute" style={{ display: 'block' }}>{r.care[0].name}</span>}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
        {row && <aside ref={detail} tabIndex={-1} className="target detail" aria-label="Selected indicator">
          <Detail red={data.tlp === 'TLP:RED'} id={id} key={row.pos} row={row} now={data.now} save={() => { setSaving('one'); scrollTo(0, 0); }} reload={reload} again={(source) => act('again', { pos: row.pos, source })} back={() => { list.current?.focus(); list.current?.scrollIntoView(); }} />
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

function Detail({ id, red, row, now, save, reload, again, back }: { id: string; red: boolean; row: Row; now: number; save: () => void; reload: () => void; again: (source?: string) => void; back: () => void }) {
  const done = row.replies.filter((r): r is Done => !!r.answer);
  const groups: [string, SourceReply[], boolean][] = [
    ['Flagged by', done.filter((r) => judges(r) && r.answer.status === 'Flagged'), true],
    ['Waiting', row.replies.filter((r) => !r.answer), false],
    ['Did not flag it', done.filter((r) => judges(r) && /^No(t flagged| record)$/.test(r.answer.status)), false],
    ['Did not answer', done.filter((r) => r.answer.status === 'No answer'), false],
    ['Not counted', done.filter((r) => r.answer.aside && r.answer.status === 'Info'), false],
    ['Background', done.filter((r) => !judges(r) && r.answer.status !== 'No answer' && !r.answer.aside), false],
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
        <CareNote care={row.care} />
        {row.savedIn.length > 0 && <p className="small soft">Saved in {row.savedIn.map((c, i) => <span key={c.id}>{i > 0 && ', '}<a href={'#/collection/' + c.id}>{c.name}</a></span>)}.</p>}
        <button type="button" className="btn" onClick={save}>Save this one</button>
      </div>
      {done.length > 0 && <div className="between small soft">
        <span>{reused.length ? 'Oldest answer: ' + ago(Math.min(...reused), now) : 'All asked for this lookup'}</span>
        <button type="button" className="link" onClick={() => again()}>Ask all again</button>
      </div>}
      <div className="drops">
        <TeamDrop where={{ lookup: id }} red={red} ioc={row} team={row.team} onSaved={reload} />
        {groups.filter(([, l]) => l.length).map(([title, l, open]) => (
          <Drop key={title} title={title} n={plural(l.length, 'source')} start={open}>
            <ul>{l.map((r) => <SourceAnswer key={r.source + (r.answer?.id ?? '')} source={r.source} answer={r.answer} verdict={row.verdict} now={now} scanners={'scanners/' + r.answer?.id} again={() => again(r.source)} />)}</ul>
          </Drop>
        ))}
        {row.links > 0 && <a className="link" href={`#/related/${id}/${row.pos}`} style={{ padding: '12px 0' }}>Connected to {plural(row.links, 'other indicator')}</a>}
        {row.seen.length > 0 && <Drop title="Seen before" n={plural(row.seen.length, 'time')}>
          <ul className="scan">{row.seen.map((s) => <li key={s.at + s.by} style={{ alignItems: 'center' }}>{s.lookup ? <a href={'#/lookup/' + s.lookup}>{dateTime(s.at)}</a> : <span>{s.by}, {dateTime(s.at)}</span>}<Pill v={s.verdict} /></li>)}</ul>
        </Drop>}
      </div>
    </>
  );
}
