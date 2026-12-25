import { useEffect, useState, type FormEvent } from 'react';
import type { Alert, CollectionRow } from '../core/api.ts';
import type { Tlp } from '../core/tlp.ts';
import { call, date } from './data.ts';
import { useMe } from './me.ts';
import { Failed, LabelPicker, Pill, plural, Tag } from './ui.tsx';

/** What automatic rechecks found since this person last looked. */
function Alerts() {
  const [list, setList] = useState<Alert[]>([]);
  const [read, setRead] = useState(false);
  useEffect(() => { call<Alert[]>('GET', 'alerts').then(setList, () => {}); }, []);
  if (!list.length) return read ? <p role="status" className="soft">All read. The old and new verdicts stay in each collection.</p> : null;
  return (
    <section className="target stack" aria-label="Changes found">
      <div className="between"><h2>{plural(list.length, 'change')} found by automatic rechecks</h2><button type="button" className="btn" onClick={() => call<Alert[]>('POST', 'alerts/read', { upto: list[0].id }).then((l) => { setList(l); setRead(true); }, () => {})}>Mark all as read</button></div>
      <ul className="found">{list.map((a) => <li key={a.id}><span className="what"><a className="mono" href={'#/collection/' + a.collection}>{a.value}</a><span className="small soft">{a.why}</span><span className="small mute">{a.name}, {date(a.at)}</span></span><span className="row" style={{ gap: 8, padding: '8px 0' }}><Pill v={a.was} /><span className="small">to</span><Pill v={a.now} /></span></li>)}</ul>
    </section>
  );
}

export function Saved() {
  const [q, setQ] = useState('');
  const [rows, setRows] = useState<CollectionRow[] | null>(null);
  const [form, setForm] = useState(false);
  const [tlp, setTlp] = useState<Tlp | null>(null);
  const { on, canWrite } = useMe();
  const [show, setShow] = useState<'all' | 'cases' | 'mine'>('all');
  const [error, setError] = useState('');
  useEffect(() => {
    let live = true;
    const t = setTimeout(() => call<CollectionRow[]>('GET', 'collections?q=' + encodeURIComponent(q)).then((r) => { if (live) { setRows(r); setError(''); } }, (e) => { if (live) setError(e.message); }), q ? 250 : 0);
    return () => { live = false; clearTimeout(t); };
  }, [q]);
  async function create(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    try { location.hash = '#/collection/' + (await call<{ id: string }>('POST', 'collections', { name: new FormData(e.currentTarget).get('name'), tlp })).id; } catch (x) { setError((x as Error).message); }
  }
  const cases = rows?.filter((c) => c.file && c.file.status !== 'Closed') ?? [];
  const mine = cases.filter((c) => c.file!.mine);
  const shown = show === 'cases' ? cases : show === 'mine' ? mine : rows;
  return (
    <>
      <div className="head">
        <div><h1>Saved collections</h1><p className="lead">Answers are kept as they were on the day you saved them.</p></div>
        {canWrite && <div className="row"><a className="btn" href="#/import">Import STIX</a><button type="button" className="btn cta" aria-expanded={form} onClick={() => setForm(!form)}>New collection</button></div>}
      </div>
      {form && <form className="target stack" aria-label="New collection" onSubmit={create}>
        <label className="field" style={{ maxWidth: 420 }}>Name<input name="name" required maxLength={100} className="input" autoComplete="off" autoFocus /></label>
        <LabelPicker value={tlp} onPick={setTlp} />
        <div className="row"><button className="btn cta">Create collection</button><button type="button" className="btn" onClick={() => setForm(false)}>Cancel</button></div>
      </form>}
      {error && <Failed text={error} />}
      <Alerts />
      <label className="field" style={{ maxWidth: 520 }}>Search collections, indicators, tags and notes<input type="search" className="input" spellCheck={false} value={q} onChange={(e) => setQ(e.target.value)} /></label>
      {rows?.some((c) => c.file) && <div role="group" aria-label="Filter collections" className="row">{([['all', 'All', rows.length], ['cases', 'Open cases', cases.length], ...(on ? [['mine', 'For me', mine.length]] : [])] as [typeof show, string, number][]).map(([s, name, k]) => <button type="button" key={s} className="chip" aria-pressed={show === s} onClick={() => setShow(s)}>{name}<b>{k}</b></button>)}</div>}
      <p role="status" className="soft">{!rows ? 'Loading' : shown!.length ? plural(shown!.length, 'collection') : rows.length ? 'None right now.' : q.trim() ? 'Nothing saved matches that. Try part of an indicator, a tag or a word from a note.' : canWrite ? 'Nothing saved yet. Look something up, then choose Save to collection.' : 'Nothing is shared with you yet.'}</p>
      {!!shown?.length && <div className="panel tpanel">
        <table role="table">
          <thead role="rowgroup"><tr role="row">{(on ? [['Collection', 23], ['Indicators', 10], ['Most serious', 14], ['Since saving', 12], ['Last checked', 12], ['Sharing label', 15], ['Shared with', 14]] : [['Collection', 28], ['Indicators', 11], ['Most serious', 15], ['Since saving', 16], ['Last checked', 14], ['Sharing label', 16]]).map(([h, w]) => <th key={h} role="columnheader" scope="col" style={{ width: w + '%' }}>{h}</th>)}</tr></thead>
          <tbody role="rowgroup">{shown.map((c) => (
            <tr role="row" key={c.id}>
              <th role="rowheader" scope="row"><a href={'#/collection/' + c.id} style={{ fontWeight: 600 }}>{c.name}</a>{c.file && <span className="tiny mute" style={{ display: 'block' }}>Case, {c.file.status.toLowerCase()}{c.file.lead && `, led by ${c.file.lead}`}</span>}{c.hit && <span className="tiny mute" style={{ display: 'block' }}>Has {c.hit}</span>}</th>
              <td role="cell" data-label="Indicators">{c.count}</td>
              <td role="cell" data-label="Most serious">{c.worst ? <Pill v={c.worst} /> : <span className="mute">None yet</span>}</td>
              <td role="cell" data-label="Since saving">{c.changed ? `${c.changed} changed` : <span className="mute">No change</span>}</td>
              <td role="cell" data-label="Last checked">{c.last ? date(c.last) : <span className="mute">Never</span>}{c.every > 0 && <span className="tiny mute" style={{ display: 'block' }}>{c.every === 1 ? 'Every day' : 'Every week'}</span>}</td>
              <td role="cell" data-label="Sharing label"><Tag tlp={c.tlp} /></td>
              {on && <td role="cell" data-label="Shared with">{c.access === 'owner' ? c.shared || <span className="mute">Only you</span> : `You, by ${c.owner}`}</td>}
            </tr>
          ))}</tbody>
        </table>
      </div>}
    </>
  );
}
