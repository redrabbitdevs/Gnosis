import { useEffect, useRef, useState, type FormEvent } from 'react';
import type { CollectionRow, Row, SaveResult } from '../core/api.ts';
import { raises, type Tlp } from '../core/tlp.ts';
import { call } from './data.ts';
import { Failed, LabelPicker, plural } from './ui.tsx';

/** One form for saving, whether it is opened for everything or for one indicator. */
export function SaveForm({ lookup, rows, one, start, from, onClose }: { lookup: string; rows: Row[]; one: Row; start: 'all' | 'one'; from: Tlp | null; onClose: (saved: boolean) => void }) {
  const [list, setList] = useState<CollectionRow[] | null>(null);
  const [scope, setScope] = useState(start);
  const [into, setInto] = useState('');
  const [tlp, setTlp] = useState<Tlp | null>(from);
  const [error, setError] = useState('');
  const [done, setDone] = useState<{ id: string; text: string } | null>(null);
  const box = useRef<HTMLElement>(null);
  useEffect(() => { box.current?.focus(); call<CollectionRow[]>('GET', 'collections').then((l) => { l = l.filter((c) => c.access !== 'view'); setList(l); setInto(l[0]?.id ?? 'new'); }, (e) => setError(e.message)); }, []);
  const ready = (r: Row) => r.replies.every((x) => x.answer);
  const chosen = scope === 'all' ? rows : [one];
  const waiting = chosen.filter((r) => !ready(r)).length;

  async function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    try {
      let id = into;
      if (into === 'new') {
        id = (await call<{ id: string }>('POST', 'collections', { name: f.get('name'), tlp })).id;
        // if saving fails after this, a second try goes into the same collection
        setList((await call<CollectionRow[]>('GET', 'collections')).filter((c) => c.access !== 'view')); setInto(id);
      }
      const r = await call<SaveResult>('POST', `collections/${id}/items`, { lookup, note: f.get('note'), ...(scope === 'one' ? { pos: [one.pos] } : {}) });
      const said = [r.saved ? `${r.saved} saved` : '', r.updated ? `${r.updated} already there, with today’s verdict added` : '', r.waiting ? `${r.waiting} still waiting and not saved` : ''].filter(Boolean);
      setDone({ id, text: said.join(', ') + '.' }); setError('');
    } catch (x) { setError((x as Error).message); }
  }
  return (
    <section className="target stack" aria-label="Save to collection" ref={box} tabIndex={-1}>
      {done ? <div className="between"><p role="status">{done.text} <a href={'#/collection/' + done.id}>Open collection</a></p><button type="button" className="btn" onClick={() => onClose(true)}>Close</button></div>
        : <form className="stack" onSubmit={save}>
          <fieldset><legend className="small soft">What to save</legend><div className="row" style={{ gap: '0 24px' }}>
            <label className="tick"><input type="radio" name="scope" checked={scope === 'all'} onChange={() => setScope('all')} /><span>All {plural(rows.length, 'indicator')}</span></label>
            <label className="tick"><input type="radio" name="scope" checked={scope === 'one'} onChange={() => setScope('one')} /><span>Only <span className="mono">{one.value}</span></span></label>
          </div></fieldset>
          <div className="row" style={{ alignItems: 'flex-start', gap: 16 }}>
            <label className="field" style={{ flex: '1 1 220px' }}>Collection<select className="input" value={into} onChange={(e) => setInto(e.target.value)} disabled={!list}>{list?.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}<option value="new">New collection</option></select></label>
            {into === 'new' && <label className="field" style={{ flex: '1 1 220px' }}>Name of the new collection<input name="name" required maxLength={100} className="input" autoComplete="off" /></label>}
            <label className="field" style={{ flex: '2 1 220px' }}>Note (optional)<input name="note" maxLength={5000} className="input" autoComplete="off" /></label>
          </div>
          {into === 'new' && <LabelPicker value={tlp} onPick={setTlp} floor={from ?? undefined} />}
          {into !== 'new' && raises(from, list?.find((c) => c.id === into)?.tlp ?? null) && <p className="small">These came with {from}, so the collection gets that label too.</p>}
          <p className="small soft">The verdict, its reason and every answer are saved as they are now.{waiting > 0 && ` ${plural(waiting, 'indicator is', 'indicators are')} still waiting for an answer and will be left out.`}</p>
          {error && <Failed text={error} />}
          <div className="row"><button className="btn cta" disabled={!list || waiting === chosen.length}>Save {waiting < chosen.length ? plural(chosen.length - waiting, 'indicator') : ''}</button><button type="button" className="btn" onClick={() => onClose(false)}>Cancel</button></div>
        </form>}
    </section>
  );
}
