import { useEffect, useState, type FormEvent } from 'react';
import type { CollectionRow } from '../core/api.ts';
import type { Tlp } from '../core/tlp.ts';
import { call, date } from './data.ts';
import { useMe } from './me.ts';
import { Failed, LabelPicker, Pill, plural, Tag } from './ui.tsx';

export function Saved() {
  const [q, setQ] = useState('');
  const [rows, setRows] = useState<CollectionRow[] | null>(null);
  const [form, setForm] = useState(false);
  const [tlp, setTlp] = useState<Tlp | null>(null);
  const { on, canWrite } = useMe();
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
  return (
    <>
      <div className="head">
        <div><h1>Saved collections</h1><p className="lead">Answers are kept as they were on the day you saved them.</p></div>
        {canWrite && <button type="button" className="btn cta" aria-expanded={form} onClick={() => setForm(!form)}>New collection</button>}
      </div>
      {form && <form className="target stack" aria-label="New collection" onSubmit={create}>
        <label className="field" style={{ maxWidth: 420 }}>Name<input name="name" required maxLength={100} className="input" autoComplete="off" autoFocus /></label>
        <LabelPicker value={tlp} onPick={setTlp} />
        <div className="row"><button className="btn cta">Create collection</button><button type="button" className="btn" onClick={() => setForm(false)}>Cancel</button></div>
      </form>}
      {error && <Failed text={error} />}
      <label className="field" style={{ maxWidth: 520 }}>Search collections, indicators, tags and notes<input type="search" className="input" spellCheck={false} value={q} onChange={(e) => setQ(e.target.value)} /></label>
      <p role="status" className="soft">{!rows ? 'Loading' : rows.length ? plural(rows.length, 'collection') : q.trim() ? 'Nothing saved matches that. Try part of an indicator, a tag or a word from a note.' : canWrite ? 'Nothing saved yet. Look something up, then choose Save to collection.' : 'Nothing is shared with you yet.'}</p>
      {!!rows?.length && <div className="panel tpanel">
        <table role="table">
          <thead role="rowgroup"><tr role="row">{(on ? [['Collection', 23], ['Indicators', 10], ['Most serious', 14], ['Since saving', 12], ['Last checked', 12], ['Sharing label', 15], ['Shared with', 14]] : [['Collection', 28], ['Indicators', 11], ['Most serious', 15], ['Since saving', 16], ['Last checked', 14], ['Sharing label', 16]]).map(([h, w]) => <th key={h} role="columnheader" scope="col" style={{ width: w + '%' }}>{h}</th>)}</tr></thead>
          <tbody role="rowgroup">{rows.map((c) => (
            <tr role="row" key={c.id}>
              <th role="rowheader" scope="row"><a href={'#/collection/' + c.id} style={{ fontWeight: 600 }}>{c.name}</a>{c.hit && <span className="tiny mute" style={{ display: 'block' }}>Has {c.hit}</span>}</th>
              <td role="cell" data-label="Indicators">{c.count}</td>
              <td role="cell" data-label="Most serious">{c.worst ? <Pill v={c.worst} /> : <span className="mute">None yet</span>}</td>
              <td role="cell" data-label="Since saving">{c.changed ? `${c.changed} changed` : <span className="mute">No change</span>}</td>
              <td role="cell" data-label="Last checked">{c.last ? date(c.last) : <span className="mute">Never</span>}</td>
              <td role="cell" data-label="Sharing label"><Tag tlp={c.tlp} /></td>
              {on && <td role="cell" data-label="Shared with">{c.access === 'owner' ? c.shared || <span className="mute">Only you</span> : `You, by ${c.owner}`}</td>}
            </tr>
          ))}</tbody>
        </table>
      </div>}
    </>
  );
}
