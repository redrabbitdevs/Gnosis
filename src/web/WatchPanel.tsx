import { useState, type FormEvent } from 'react';
import type { CollectionView } from '../core/api.ts';
import { date, PAGES } from './data.ts';
import { plural } from './ui.tsx';

/** Whether a collection is checked by itself, and how often. */
export function WatchPanel({ data, set }: { data: CollectionView; set: (w: { days: number; keep: number; alert: string }) => void }) {
  const [open, setOpen] = useState(false);
  const w = data.watch;
  const owner = data.access === 'owner';
  function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    set({ days: Number(f.get('days')), keep: Number(f.get('keep')), alert: String(f.get('alert')) });
    setOpen(false);
  }
  return (
    <section className="box stack" aria-label="Automatic rechecks" style={{ gap: 12 }}>
      <div className="between"><p><b>Automatic rechecks</b> <span className="soft">{w ? `${w.days === 1 ? 'Every day' : 'Every week'} until ${date(w.until)}. Next on ${date(w.next)}, ${PAGES ? 'the next time Gnosis is open' : 'overnight'}.` : 'Off. Checked only when someone asks.'}</span></p>
        {owner && <button type="button" className="btn" aria-expanded={open} aria-label={open ? 'Close automatic rechecks' : 'Change automatic rechecks'} onClick={() => setOpen(!open)}>{open ? 'Close' : 'Change'}</button>}</div>
      {w?.note && <p className="small" style={{ color: 'var(--care)' }}>The last one did not run. {w.note}</p>}
      {open && <form className="stack" onSubmit={save}>
        <div className="row" style={{ alignItems: 'flex-end', gap: 16 }}>
          <label className="field" style={{ flex: '1 1 160px' }}>Check again<select name="days" className="input" defaultValue={w?.days ?? 7}><option value="0">Off</option><option value="1">Every day</option><option value="7">Every week</option></select></label>
          <label className="field" style={{ flex: '1 1 160px' }}>Stop after<select name="keep" className="input" defaultValue="90"><option value="30">30 days</option><option value="90">90 days</option><option value="365">1 year</option></select></label>
          <label className="field" style={{ flex: '1 1 220px' }}>Tell me when<select name="alert" className="input" defaultValue={w?.alert ?? 'verdict'}><option value="verdict">A verdict changes</option><option value="count">A verdict or count changes</option></select></label>
          <button className="btn cta">Save</button>
        </div>
        <p className="small soft">Uses your keys and counts toward their daily limits: {plural(data.items.length, 'indicator')} each time.</p>
      </form>}
    </section>
  );
}
